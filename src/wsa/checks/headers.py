"""Checks on security response headers."""

import re
from ipaddress import ip_address

import httpx

from wsa.checks.references import CRYPTOGRAPHY, INJECTION, MISCONFIGURATION, wstg
from wsa.models import CheckInfo, Finding, Page, Severity, SiteSnapshot, Status, Unavailable
from wsa.page_content import meta_content

ONE_YEAR_SECONDS = 31_536_000  # Minimum recommended by WSTG-CONF-06.

HSTS = CheckInfo(
    id="HDR-01",
    title="Browsers are told to always use HTTPS (HSTS)",
    problem="Browsers are not told to always use HTTPS (HSTS)",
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
        CRYPTOGRAPHY,
        wstg("06-Configuration_and_Deployment_Management/06-HTTP_Strict_Transport_Security"),
        "https://www.rfc-editor.org/rfc/rfc6797",
    ),
)


CONTENT_SECURITY_POLICY = CheckInfo(
    id="HDR-02",
    title="A Content Security Policy limits which scripts can run",
    problem="No effective policy limits which scripts can run (CSP)",
    why_it_matters=(
        "If an attacker manages to insert a script into a page, a good policy stops the browser "
        "from running it. It is a second line of defence, not a hole by itself."
    ),
    how_to_fix=(
        "Start with \"Content-Security-Policy: default-src 'self'\". Move inline scripts into "
        "files or give them a nonce. Test with Content-Security-Policy-Report-Only first."
    ),
    how_to_retest="Run the scan again and check the browser console for blocked files.",
    reference=(
        MISCONFIGURATION,
        INJECTION,
        wstg("06-Configuration_and_Deployment_Management/10-Content_Security_Policy"),
    ),
)
PROTECTION_HEADERS = CheckInfo(
    id="HDR-03",
    title="Clickjacking, content type and referrer protections are set",
    problem="Browser protections are missing",
    why_it_matters=(
        "Without them, another site can show your pages in a hidden frame and trick visitors into "
        "clicking, a browser can treat an upload as a script, or full page addresses can leak."
    ),
    how_to_fix=(
        "Send \"Content-Security-Policy: frame-ancestors 'self'\", 'X-Content-Type-Options: "
        "nosniff' and 'Referrer-Policy: strict-origin-when-cross-origin'."
    ),
    how_to_retest="Run the scan again, or look for the headers in 'curl -sI https://your-site/'.",
    reference=(
        MISCONFIGURATION,
        wstg("15-Client-side/08-Clickjacking"),
        wstg("06-Configuration_and_Deployment_Management/12-Additional_Browser_Security_Controls"),
    ),
)

SAFE_BY_DEFAULT = "Referrer-Policy is not set, and browsers use a safe default."
LEAKY_REFERRER = {"unsafe-url", "no-referrer-when-downgrade"}


def check_hsts(site: SiteSnapshot) -> Finding:
    if isinstance(site.home, Unavailable):
        return HSTS.finding(Status.NOT_TESTED, url=site.target, evidence=site.home.reason)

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


def check_content_security_policy(site: SiteSnapshot) -> Finding:
    home = site.home
    if isinstance(home, Unavailable):
        return CONTENT_SECURITY_POLICY.finding(
            Status.NOT_TESTED, url=site.target, evidence=home.reason
        )
    if not home.is_html:
        return CONTENT_SECURITY_POLICY.finding(
            Status.NOT_APPLICABLE, url=home.url, evidence="The address does not return a web page."
        )

    policies = _policies(home) + [
        _parse_policy(text) for text in meta_content(home, "http-equiv", "content-security-policy")
    ]
    if not policies:
        evidence = "The page has no Content-Security-Policy."
        if home.header_values("Content-Security-Policy-Report-Only"):
            evidence += " A report-only policy exists, but it blocks nothing."
        return CONTENT_SECURITY_POLICY.finding(
            Status.FAIL, url=home.url, evidence=evidence, severity=Severity.LOW
        )

    # Browsers enforce every policy, so only a weakness that all of them share matters.
    shared = set.intersection(*(_script_weaknesses(policy) for policy in policies))
    if shared:
        return CONTENT_SECURITY_POLICY.finding(
            Status.FAIL, url=home.url, evidence="\n".join(sorted(shared)), severity=Severity.LOW
        )
    return CONTENT_SECURITY_POLICY.finding(
        Status.PASS, url=home.url, evidence="The policy limits scripts to known sources."
    )


def check_protection_headers(site: SiteSnapshot) -> Finding:
    home = site.home
    if isinstance(home, Unavailable):
        return PROTECTION_HEADERS.finding(Status.NOT_TESTED, url=site.target, evidence=home.reason)

    problems = []
    if home.is_html and not _limits_framing(home):
        problems.append("Clickjacking: no working frame-ancestors or X-Frame-Options.")
    if [v.lower() for v in _items(home, "X-Content-Type-Options")][:1] != ["nosniff"]:
        problems.append("Content type: X-Content-Type-Options is not 'nosniff'.")
    referrer = [v.lower() for v in _items(home, "Referrer-Policy")][-1:]
    if LEAKY_REFERRER & set(referrer):
        problems.append(f"Referrer: '{referrer[0]}' can leak full page addresses.")

    if problems:
        return PROTECTION_HEADERS.finding(
            Status.FAIL, url=home.url, evidence="\n".join(problems), severity=Severity.LOW
        )
    evidence = "The protections are set." if referrer else f"No problem. {SAFE_BY_DEFAULT}"
    return PROTECTION_HEADERS.finding(Status.PASS, url=home.url, evidence=evidence)


def _items(page: Page, name: str) -> list[str]:
    return [item.strip() for value in page.header_values(name) for item in value.split(",")]


def _policies(page: Page) -> list[dict[str, list[str]]]:
    return [_parse_policy(text) for text in _items(page, "Content-Security-Policy")]


def _parse_policy(text: str) -> dict[str, list[str]]:
    policy: dict[str, list[str]] = {}
    for directive in text.split(";"):
        name, *sources = directive.lower().split() or [""]
        if name:
            policy.setdefault(name, sources)  # Browsers ignore a repeated directive.
    return policy


def _script_weaknesses(policy: dict[str, list[str]]) -> set[str]:
    sources = policy.get("script-src", policy.get("default-src"))
    if sources is None:
        return {"The policy does not limit scripts: it has no script-src or default-src."}

    weaknesses = set()
    has_nonce_or_hash = any(source.startswith(("'nonce-", "'sha")) for source in sources)
    if "'unsafe-inline'" in sources and not has_nonce_or_hash:
        weaknesses.add("'unsafe-inline' lets an inserted script run.")
    if "'unsafe-eval'" in sources:
        weaknesses.add("'unsafe-eval' lets text run as code.")
    if "'strict-dynamic'" not in sources:
        weaknesses |= {
            f"'{source}' allows scripts from almost anywhere."
            for source in sources
            if source in {"*", "http:", "https:", "data:"}
        }
    return weaknesses


def _limits_framing(page: Page) -> bool:
    ancestors = [p["frame-ancestors"] for p in _policies(page) if "frame-ancestors" in p]
    if ancestors:  # Browsers ignore X-Frame-Options when frame-ancestors exists.
        return any(not {"*", "http:", "https:"} & set(sources) for sources in ancestors)
    options = {value.lower() for value in _items(page, "X-Frame-Options")}
    return bool(options) and options <= {"deny", "sameorigin"}
