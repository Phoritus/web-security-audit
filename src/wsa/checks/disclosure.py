"""Checks on technical details that a site reveals."""

import re

from wsa.checks.references import ERROR_HANDLING, MISCONFIGURATION, wstg
from wsa.models import (
    CheckInfo,
    Confidence,
    Finding,
    Page,
    Severity,
    SiteSnapshot,
    Status,
    Unavailable,
)
from wsa.page_content import meta_content, parse

SOFTWARE_VERSIONS = CheckInfo(
    id="INF-01",
    title="Responses do not reveal exact software versions",
    problem="Responses reveal exact software versions",
    why_it_matters=(
        "An exact version tells an attacker which known problems to try first. "
        "Hiding it is a small step. Keeping the software updated matters more."
    ),
    how_to_fix=(
        "Turn the version off, for example 'server_tokens off' in nginx, "
        "'ServerTokens Prod' in Apache or 'expose_php = Off' in PHP. Then check for updates."
    ),
    how_to_retest="Run the scan again, or look at the headers in 'curl -sI https://your-site/'.",
    reference=(MISCONFIGURATION, wstg("05-Information_Gathering/02-Fingerprint_Web_Server")),
)
ERROR_DETAILS = CheckInfo(
    id="INF-02",
    title="Error pages do not show stack traces or internal paths",
    problem="Error pages show internal details",
    why_it_matters=(
        "Error details show attackers how the code is built and where files are stored. "
        "They sometimes include passwords or personal data."
    ),
    how_to_fix="Turn off debug mode in production. Show a simple error page and log the details.",
    how_to_retest="Run the scan again, then cause a real error on a test copy of the site.",
    reference=(
        ERROR_HANDLING,
        MISCONFIGURATION,
        wstg("12-Error_Handling/01-Improper_Error_Handling"),
    ),
)

VERSION_HEADERS = (
    "Server",
    "X-Powered-By",
    "X-AspNet-Version",
    "X-AspNetMvc-Version",
    "X-Generator",
)
VERSION_NUMBER = re.compile(r"\d+\.\d+")
FOOTER_VERSION = re.compile(
    r"(?:version:?|powered by [\w ]{1,30}?) v?\d+\.\d+[\w.-]*", re.IGNORECASE
)
INTERNAL_DETAILS = {
    "Python stack trace": re.compile(r"Traceback \(most recent call last\)"),
    "Node.js stack trace": re.compile(r"\bat .{1,200}?:\d+:\d+\)?"),
    "Java stack trace": re.compile(r"\bat [\w.$<>]{1,200}\(\w+\.java:\d+\)"),
    ".NET stack trace": re.compile(r"\bat .{1,200}? in .{1,200}?:line \d+"),
    "PHP error": re.compile(r"(?:Fatal error|Warning|Parse error): .{1,300}? on line \d+"),
    "Django debug page": re.compile(r"DEBUG = True"),
    "internal file path": re.compile(
        r"(?:/(?:var|usr|srv|opt|home)/[\w.-]+/|\b[A-Z]:\\)[\w./\\-]{0,200}\.\w{1,5}\b"
    ),
}


def check_software_versions(site: SiteSnapshot) -> Finding:
    if isinstance(site.home, Unavailable):
        return SOFTWARE_VERSIONS.finding(
            Status.NOT_TESTED, url=site.target, evidence=site.home.reason
        )

    shown: dict[str, str] = {}
    for page in site.responses:
        values = [(name, value) for name in VERSION_HEADERS for value in page.header_values(name)]
        if page.is_html:
            values += [("Generator tag", text) for text in meta_content(page, "name", "generator")]
        for name, value in values:
            if VERSION_NUMBER.search(value):
                shown.setdefault(f"{name}: {value[:100]}", page.url)
    if shown:
        return SOFTWARE_VERSIONS.finding(
            Status.FAIL,
            url=next(iter(shown.values())),
            evidence="\n".join(shown),
            severity=Severity.LOW,
        )
    in_footer = {
        " ".join(found[0].split()): page.url
        for page in site.responses
        if page.is_html
        for footer in parse(page).find_all("footer")
        if (found := FOOTER_VERSION.search(" ".join(footer.get_text(" ").split())))
    }
    if in_footer:
        return SOFTWARE_VERSIONS.finding(
            Status.NEEDS_REVIEW,
            url=next(iter(in_footer.values())),
            evidence="\n".join(f"Page footer: {text}" for text in in_footer),
            severity=Severity.LOW,
            confidence=Confidence.MEDIUM,
        )
    return SOFTWARE_VERSIONS.finding(
        Status.PASS, url=site.target, evidence=f"No version in {len(site.responses)} responses."
    )


def check_error_details(site: SiteSnapshot) -> Finding:
    if isinstance(site.missing_page, Unavailable):
        return ERROR_DETAILS.finding(
            Status.NOT_TESTED, url=site.target, evidence=site.missing_page.reason
        )

    errors = [site.missing_page, *(page for page in site.responses if page.status_code >= 400)]
    for page in errors:
        details = _internal_details(page)
        if details:
            return ERROR_DETAILS.finding(
                Status.FAIL, url=page.url, evidence="\n".join(details), severity=Severity.LOW
            )
    return ERROR_DETAILS.finding(
        Status.PASS,
        url=site.missing_page.url,
        evidence="A missing page showed no internal details. Other errors were not provoked.",
    )


def _internal_details(page: Page) -> list[str]:
    """Name each kind of detail, without copying the text, which may hold secrets."""
    text = parse(page).get_text()
    return [f"Shown: {name}." for name, look in INTERNAL_DETAILS.items() if look.search(text)]
