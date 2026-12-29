"""Checks on cookies."""

import re

from wsa.checks.references import MISCONFIGURATION, wstg
from wsa.models import CheckInfo, Finding, Severity, SiteSnapshot, Status, Unavailable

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
    for page in site.responses:
        for header in page.header_values("Set-Cookie"):
            name, attributes = _parse_cookie(header)
            if _is_session_cookie(name) and attributes.get("max-age") != "0":
                _, earlier = seen.get(name, ("", set()))
                missing = _missing_protections(attributes, is_https=page.is_https)
                seen[name] = (page.url, earlier | missing)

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
            evidence="\n".join(
                f"Cookie '{name}' lacks: {', '.join(sorted(missing))}"
                for name, (_, missing) in weak.items()
            ),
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


def _parse_cookie(header: str) -> tuple[str, dict[str, str]]:
    first, *rest = header.split(";")
    attributes = {}
    for part in rest:
        key, _, value = part.partition("=")
        attributes[key.strip().lower()] = value.strip().lower()
    return first.partition("=")[0].strip(), attributes


def _is_session_cookie(name: str) -> bool:
    return bool(SESSION_NAME.search(name)) and not ANTI_FORGERY_NAME.search(name)


def _missing_protections(attributes: dict[str, str], *, is_https: bool) -> set[str]:
    missing = set()
    if is_https and "secure" not in attributes:
        missing.add("Secure")
    if "httponly" not in attributes:
        missing.add("HttpOnly")
    if attributes.get("samesite") not in {"lax", "strict"}:
        missing.add("SameSite")
    return missing
