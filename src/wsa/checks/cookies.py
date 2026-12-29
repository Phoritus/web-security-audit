"""Checks on cookies."""

import re

from wsa.checks.references import MISCONFIGURATION, wstg
from wsa.models import CheckInfo, Confidence, Finding, Severity, SiteSnapshot, Status, Unavailable

SESSION_COOKIES = CheckInfo(
    id="CKE-01",
    title="Session cookies are protected",
    problem="Session cookies are not fully protected",
    why_it_matters=(
        "A session cookie is the key to a logged-in account. Without these settings it can travel "
        "over plain HTTP (Secure), be read by an inserted script (HttpOnly) or be sent along with "
        "a request that another site triggers (SameSite)."
    ),
    how_to_fix="Set the cookie with 'Secure; HttpOnly; SameSite=Lax' in your framework's settings.",
    how_to_retest="Delete your cookies, run the scan again and compare the names in the evidence.",
    reference=(MISCONFIGURATION, wstg("10-Session_Management/02-Cookies_Attributes")),
)

SESSION_NAME = re.compile(r"sess|sid\b|auth|token|jwt|login|remember|identity", re.IGNORECASE)
ANTI_FORGERY_NAME = re.compile(r"csrf|xsrf|antiforgery", re.IGNORECASE)


def check_session_cookies(site: SiteSnapshot) -> Finding:
    if isinstance(site.home, Unavailable):
        return SESSION_COOKIES.finding(
            Status.NOT_TESTED, url=site.target, evidence=site.home.reason
        )

    seen: dict[str, tuple[str, set[str]]] = {}
    possible: dict[str, tuple[str, set[str]]] = {}
    for page in site.responses:
        for header in page.header_values("Set-Cookie"):
            name, value, attributes = _parse_cookie(header)
            if attributes.get("max-age") == "0" or ANTI_FORGERY_NAME.search(name):
                continue
            if SESSION_NAME.search(name):
                group = seen
            elif "httponly" in attributes and _looks_random(value):
                group = possible
            else:
                continue
            _, earlier = group.get(name, ("", set()))
            group[name] = (page.url, earlier | _missing_protections(attributes, page.is_https))

    unclear = {name: weak for name, weak in possible.items() if weak[1]}
    if unclear and not any(missing for _, missing in seen.values()):
        return SESSION_COOKIES.finding(
            Status.NEEDS_REVIEW,
            url=next(iter(unclear.values()))[0],
            evidence=f"These may be session cookies.\n{_describe(unclear)}",
            severity=Severity.LOW,
            confidence=Confidence.LOW,
        )
    if not seen:
        return SESSION_COOKIES.finding(
            Status.NOT_TESTED,
            url=site.target,
            evidence="No session cookie was seen. A site may set one only after login.",
        )

    weak = {name: (url, missing) for name, (url, missing) in seen.items() if missing}
    if weak:
        problems = {problem for _, missing in weak.values() for problem in missing}
        return SESSION_COOKIES.finding(
            Status.FAIL,
            url=next(iter(weak.values()))[0],
            evidence=_describe(weak),
            severity=Severity.MEDIUM if problems & {"Secure", "HttpOnly"} else Severity.LOW,
        )

    names = ", ".join(f"'{name}'" for name in seen)
    if any(url.startswith("http:") for url, _ in seen.values()):
        return SESSION_COOKIES.finding(
            Status.NEEDS_REVIEW,
            url=site.target,
            evidence=f"{names}: HttpOnly and SameSite are set. Check Secure on the HTTPS site.",
        )
    return SESSION_COOKIES.finding(
        Status.PASS, url=site.target, evidence=f"{names}: Secure, HttpOnly and SameSite are set."
    )


def _describe(cookies: dict[str, tuple[str, set[str]]]) -> str:
    """Name each cookie, but never show its value."""
    return "\n".join(
        f"Cookie '{name}' lacks: {', '.join(sorted(missing))}"
        for name, (_, missing) in cookies.items()
    )


def _parse_cookie(header: str) -> tuple[str, str, dict[str, str]]:
    first, *rest = header.split(";")
    attributes = {}
    for part in rest:
        key, _, setting = part.partition("=")
        attributes[key.strip().lower()] = setting.strip().lower()
    name, _, value = first.partition("=")
    return name.strip(), value.strip(), attributes


def _looks_random(value: str) -> bool:
    return bool(re.fullmatch(r"(?=.*\d)(?=.*[A-Za-z])[\w.%+/=-]{16,}", value))


def _missing_protections(attributes: dict[str, str], is_https: bool) -> set[str]:
    missing = set()
    if is_https and "secure" not in attributes:
        missing.add("Secure")
    if "httponly" not in attributes:
        missing.add("HttpOnly")
    if attributes.get("samesite") not in {"lax", "strict"}:
        missing.add("SameSite")
    return missing
