"""Checks on the files that pages load."""

import httpx

from wsa.checks.references import CRYPTOGRAPHY, INTEGRITY, SUPPLY_CHAIN, wstg
from wsa.client import url_for_report
from wsa.models import CheckInfo, Finding, Page, Severity, SiteSnapshot, Status, Unavailable
from wsa.page_content import embeds

MIXED_CONTENT = CheckInfo(
    id="CNT-01",
    title="Secure pages do not load content over HTTP",
    problem="Secure pages load content over HTTP",
    why_it_matters=(
        "A file loaded over HTTP can be changed on the way. A changed script controls the whole "
        "page, and a form that submits over HTTP reveals what the visitor typed."
    ),
    how_to_fix="Change the addresses to https://, or host the files on your own site.",
    how_to_retest="Run the scan again and look for mixed content warnings in the browser console.",
    reference=(
        CRYPTOGRAPHY,
        wstg("13-Weak_Cryptography/03-Sensitive_Information_Sent_via_Unencrypted_Channels"),
    ),
)
EXTERNAL_SCRIPTS = CheckInfo(
    id="CNT-02",
    title="External scripts are known and protected",
    problem="External scripts run without an integrity check",
    why_it_matters=(
        "A script from another site has full control of your page. If that site is hacked, "
        "so are your visitors. An integrity value makes the browser refuse a changed file."
    ),
    how_to_fix=(
        "Remove scripts you do not need. Host the rest yourself, or add integrity and crossorigin "
        "attributes. Services that change their script often cannot use integrity."
    ),
    how_to_retest="Run the scan again and compare the list of scripts.",
    reference=(
        SUPPLY_CHAIN,
        INTEGRITY,
        "https://developer.mozilla.org/en-US/docs/Web/Security/Defenses/Subresource_Integrity",
    ),
)

HARMLESS_IF_CHANGED = {"img", "audio", "video", "source"}
MAX_LISTED = 20


def check_mixed_content(site: SiteSnapshot) -> Finding:
    if isinstance(site.home, Unavailable):
        return MIXED_CONTENT.finding(Status.NOT_TESTED, url=site.target, evidence=site.home.reason)
    secure_pages = [page for page in site.pages if page.is_https]
    if not secure_pages:
        return MIXED_CONTENT.finding(
            Status.NOT_APPLICABLE, url=site.target, evidence="No page was opened over HTTPS."
        )

    insecure = [
        (page, embed)
        for page in secure_pages
        if not _upgrades_http(page)
        for embed in embeds(page)
        if embed.url.scheme == "http"
    ]
    if insecure:
        only_media = all(embed.tag in HARMLESS_IF_CHANGED for _, embed in insecure)
        lines = [f"<{embed.tag}> {url_for_report(embed.url)}" for _, embed in insecure]
        return MIXED_CONTENT.finding(
            Status.FAIL,
            url=insecure[0][0].url,
            evidence=_short_list(lines),
            severity=Severity.LOW if only_media else Severity.MEDIUM,
        )
    return MIXED_CONTENT.finding(
        Status.PASS, url=site.target, evidence=f"{len(secure_pages)} pages load nothing over HTTP."
    )


def check_external_scripts(site: SiteSnapshot) -> Finding:
    if isinstance(site.home, Unavailable):
        return EXTERNAL_SCRIPTS.finding(
            Status.NOT_TESTED, url=site.target, evidence=site.home.reason
        )
    scripts = {
        url_for_report(embed.url): embed.has_integrity
        for page in site.pages
        for embed in embeds(page)
        if embed.tag == "script" and embed.url.host != httpx.URL(page.url).host
    }
    lines = [
        f"{url} ({'has' if protected else 'no'} integrity check)"
        for url, protected in scripts.items()
    ]
    if not all(scripts.values()):
        return EXTERNAL_SCRIPTS.finding(
            Status.NEEDS_REVIEW,
            url=site.target,
            evidence=_short_list(lines),
            severity=Severity.LOW,
        )
    evidence = _short_list(lines) or f"No external scripts on {len(site.pages)} pages."
    return EXTERNAL_SCRIPTS.finding(Status.PASS, url=site.target, evidence=evidence)


def _upgrades_http(page: Page) -> bool:
    policies = page.header_values("Content-Security-Policy")
    return any("upgrade-insecure-requests" in policy.lower() for policy in policies)


def _short_list(lines: list[str]) -> str:
    unique = list(dict.fromkeys(lines))
    more = [f"... and {len(unique) - MAX_LISTED} more"] if len(unique) > MAX_LISTED else []
    return "\n".join(unique[:MAX_LISTED] + more)
