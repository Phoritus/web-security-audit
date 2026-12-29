"""Checks on security response headers."""

import re
from ipaddress import ip_address

import httpx

from wsa.models import CheckInfo, Finding, Severity, SiteSnapshot, Status

ONE_YEAR_SECONDS = 31_536_000  # Minimum recommended by WSTG-CONF-06.

HSTS = CheckInfo(
    id="HDR-01",
    title="Browsers are told to always use HTTPS (HSTS)",
    why_it_matters=(
        "Without HSTS, a visit that starts over HTTP can be intercepted on an untrusted network, "
        "such as public Wi-Fi, before the site redirects to HTTPS."
    ),
    how_to_fix=(
        "Send 'Strict-Transport-Security: max-age=31536000' on every HTTPS response. Start with a "
        "short max-age and raise it once the whole site works over HTTPS, because browsers will "
        "refuse plain HTTP until it expires."
    ),
    how_to_retest="Run the scan again, or look for the header in 'curl -sI https://your-site/'.",
    reference=(
        "https://top10.owasp.org/2025/A04_2025-Cryptographic_Failures/",
        "https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/06-HTTP_Strict_Transport_Security",
        "https://www.rfc-editor.org/rfc/rfc6797",
    ),
)


def check_hsts(site: SiteSnapshot) -> Finding:
    if site.home is None:
        return HSTS.finding(
            Status.NOT_TESTED, url=site.target, evidence=f"No page was received: {site.home_error}"
        )

    url = httpx.URL(site.home.url)
    if url.scheme != "https":
        return HSTS.finding(
            Status.NOT_APPLICABLE,
            url=site.home.url,
            evidence="The page was served over HTTP, where browsers ignore HSTS.",
        )
    if _is_ip_address(url.host):
        return HSTS.finding(
            Status.NOT_APPLICABLE,
            url=site.home.url,
            evidence="The site was opened by IP address, where browsers ignore HSTS.",
        )

    values = site.home.header_values("Strict-Transport-Security")
    if not values:
        return _failed(site.home.url, "The Strict-Transport-Security header is missing.")

    # RFC 6797 section 8.1: browsers process only the first header.
    evidence = f"Strict-Transport-Security: {values[0]}"
    max_age = _max_age(values[0])
    if max_age is None:
        return _failed(site.home.url, f"{evidence} (no valid max-age, so browsers ignore it)")
    if max_age < ONE_YEAR_SECONDS:
        return _failed(site.home.url, f"{evidence} (max-age is shorter than one year)")
    return HSTS.finding(Status.PASS, url=site.home.url, evidence=evidence)


def _failed(url: str, evidence: str) -> Finding:
    return HSTS.finding(Status.FAIL, severity=Severity.LOW, url=url, evidence=evidence)


def _is_ip_address(host: str) -> bool:
    try:
        ip_address(host)
    except ValueError:
        return False
    return True


def _max_age(header: str) -> int | None:
    """Return max-age in seconds, or None if a browser would reject the header."""
    directives: dict[str, str] = {}
    for part in filter(None, (piece.strip() for piece in header.split(";"))):
        name, _, value = part.partition("=")
        name = name.strip().lower()
        if name in directives:
            return None
        directives[name] = value.strip()
    match = re.fullmatch(r'([0-9]{1,18})|"([0-9]{1,18})"', directives.get("max-age", ""))
    return int(match[1] or match[2]) if match else None
