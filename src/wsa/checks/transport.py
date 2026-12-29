"""Checks on HTTPS, the certificate and TLS versions."""

from datetime import UTC, datetime, timedelta

import httpx

from wsa.checks.references import CRYPTOGRAPHY, wstg
from wsa.models import (
    Certificate,
    CheckInfo,
    Finding,
    OldTlsOutcome,
    Page,
    Severity,
    SiteSnapshot,
    Status,
    Unavailable,
)
from wsa.scope import Target

WEAK_TLS = wstg("13-Weak_Cryptography/01-Weak_Transport_Layer_Security")

HTTPS_REDIRECT = CheckInfo(
    id="TLS-01",
    title="HTTPS is available and HTTP redirects to it",
    problem="The site can be used without HTTPS",
    why_it_matters=(
        "Plain HTTP can be read and changed by anyone on the same network, "
        "including passwords and page content."
    ),
    how_to_fix=(
        "Install a certificate (Let's Encrypt is free), then answer every HTTP request with a "
        "301 redirect to the same address over HTTPS."
    ),
    how_to_retest="Run the scan again, or check the Location header in 'curl -sI http://your-site/'.",
    reference=(
        CRYPTOGRAPHY,
        wstg(
            "13-Weak_Cryptography/03-Sensitive_Information_Sent_via_Unencrypted_Channels",
        ),
    ),
)
CERTIFICATE = CheckInfo(
    id="TLS-02",
    title="The certificate is valid and not close to expiry",
    problem="The certificate is invalid or about to expire",
    why_it_matters=(
        "Browsers block a site whose certificate is expired or wrong. "
        "Visitors who click past the warning lose the protection of HTTPS."
    ),
    how_to_fix="Renew the certificate for the exact host name and automate the renewal.",
    how_to_retest="Run the scan again, or open the certificate details in your browser.",
    reference=(CRYPTOGRAPHY, WEAK_TLS),
)
OLD_TLS = CheckInfo(
    id="TLS-03",
    title="Old TLS versions are not accepted",
    problem="Old, unsafe TLS versions are accepted",
    why_it_matters=(
        "TLS 1.0 and 1.1 use outdated cryptography and were retired in 2021. "
        "Accepting them can also break rules such as PCI DSS."
    ),
    how_to_fix="Allow only TLS 1.2 and TLS 1.3 in the web server, CDN or load balancer settings.",
    how_to_retest="Run the scan again after the server has reloaded its settings.",
    reference=(CRYPTOGRAPHY, WEAK_TLS, "https://www.rfc-editor.org/rfc/rfc8996"),
)

EXPIRY_WARNING = timedelta(days=14)


def check_https_redirect(site: SiteSnapshot) -> Finding:
    def result(
        status: Status, evidence: str, severity: Severity = Severity.INFO, url: str = site.target
    ) -> Finding:
        return HTTPS_REDIRECT.finding(status, url=url, evidence=evidence, severity=severity)

    http, https = site.plain_http, site.https
    if http is None or https is None:
        target = Target.parse(site.target)
        if target.is_local and target.url.scheme == "http":
            return result(
                Status.NOT_APPLICABLE, "Plain HTTP is normal for a site on this computer."
            )
        return result(
            Status.NOT_TESTED,
            "The site uses a custom port, so the matching HTTP and HTTPS addresses are unknown.",
        )

    if isinstance(https, Unavailable):
        if https.refused and isinstance(http, Page):
            return result(
                Status.FAIL, "The site answers over HTTP, and port 443 is closed.", Severity.MEDIUM
            )
        return result(Status.NOT_TESTED, f"HTTPS could not be opened: {https.reason}")

    if isinstance(http, Unavailable):
        if http.refused:
            return result(Status.PASS, "HTTPS works, and port 80 is closed.")
        return result(Status.NOT_TESTED, f"HTTPS works, but HTTP gave no answer: {http.reason}")

    location = next(iter(http.header_values("Location")), "")
    destination = httpx.URL(http.url).join(location) if location else None
    if destination is not None and destination.scheme == "https":
        return result(Status.PASS, f"HTTP redirects to HTTPS on {destination.host}.", url=http.url)
    return result(
        Status.FAIL,
        f"HTTP answered with status {http.status_code} and no redirect to HTTPS.",
        Severity.MEDIUM,
        http.url,
    )


def check_certificate(site: SiteSnapshot) -> Finding:
    certificate = site.certificate
    if certificate is None:
        return CERTIFICATE.finding(
            Status.NOT_APPLICABLE, url=site.target, evidence="The site was opened over HTTP."
        )
    if isinstance(certificate, Unavailable):
        if certificate.reason.startswith("The certificate is not valid"):
            return CERTIFICATE.finding(
                Status.FAIL, url=site.target, evidence=certificate.reason, severity=Severity.HIGH
            )
        return CERTIFICATE.finding(Status.NOT_TESTED, url=site.target, evidence=certificate.reason)

    left = certificate.not_after - datetime.now(UTC)
    evidence = f"Valid until {certificate.not_after:%Y-%m-%d} ({left.days} days left)."
    if left < _warning_period(certificate):
        return CERTIFICATE.finding(
            Status.FAIL, url=site.target, evidence=evidence, severity=Severity.LOW
        )
    return CERTIFICATE.finding(Status.PASS, url=site.target, evidence=evidence)


def _warning_period(certificate: Certificate) -> timedelta:
    """Some certificates live only six days, so a fixed limit would always warn."""
    lifetime = certificate.not_after - certificate.not_before
    return min(EXPIRY_WARNING, lifetime / 4)


def check_old_tls(site: SiteSnapshot) -> Finding:
    if not site.old_tls:
        return OLD_TLS.finding(
            Status.NOT_APPLICABLE, url=site.target, evidence="The site was opened over HTTP."
        )
    evidence = "\n".join(
        f"{attempt.version}: {attempt.outcome}" + (f" ({attempt.detail})" if attempt.detail else "")
        for attempt in site.old_tls
    )
    outcomes = {attempt.outcome for attempt in site.old_tls}
    if OldTlsOutcome.ACCEPTED in outcomes:
        return OLD_TLS.finding(
            Status.FAIL, url=site.target, evidence=evidence, severity=Severity.MEDIUM
        )
    if OldTlsOutcome.UNKNOWN in outcomes:
        evidence += "\nNo clear refusal came from the server, so this is not a pass."
        return OLD_TLS.finding(Status.NOT_TESTED, url=site.target, evidence=evidence)
    return OLD_TLS.finding(Status.PASS, url=site.target, evidence=evidence)
