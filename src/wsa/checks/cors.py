"""Checks on which other websites may read this site's responses."""

from wsa.checks.references import ACCESS_CONTROL, MISCONFIGURATION, wstg
from wsa.crawler import UNKNOWN_ORIGIN
from wsa.models import CheckInfo, Finding, Severity, SiteSnapshot, Status, Unavailable

CORS = CheckInfo(
    id="COR-01",
    title="Other websites cannot read private responses (CORS)",
    problem="Unknown websites may be able to read responses (CORS)",
    why_it_matters=(
        "CORS lets a site share responses with other websites. If it trusts every website and "
        "allows cookies, a malicious page can read a logged-in visitor's private data."
    ),
    how_to_fix=(
        "Compare the Origin header with a fixed list of trusted sites. "
        "Never copy it into the answer unchecked, and never trust 'null'."
    ),
    how_to_retest="Run the scan again with an API address as the target, as APIs often differ.",
    reference=(
        ACCESS_CONTROL,
        MISCONFIGURATION,
        wstg("15-Client-side/07-Cross_Origin_Resource_Sharing"),
    ),
)


def check_cors(site: SiteSnapshot) -> Finding:
    """Judge the reply to one request that claims to come from an unknown website."""
    reply = site.cross_origin
    if isinstance(reply, Unavailable):
        return CORS.finding(Status.NOT_TESTED, url=site.target, evidence=reply.reason)

    allowed = next(iter(reply.header_values("Access-Control-Allow-Origin")), "").strip()
    with_credentials = reply.header_values("Access-Control-Allow-Credentials") == ["true"]
    evidence = f"Access-Control-Allow-Origin: {allowed}" + (
        ", with credentials" if with_credentials else ", without credentials"
    )

    if allowed == "*" and with_credentials:
        return CORS.finding(
            Status.FAIL,
            url=reply.url,
            evidence=f"{evidence}. Browsers refuse this pair, so the settings are wrong.",
            severity=Severity.LOW,
        )
    if allowed in {UNKNOWN_ORIGIN, "null"} and with_credentials:
        return CORS.finding(Status.FAIL, url=reply.url, evidence=evidence, severity=Severity.HIGH)
    if allowed in {UNKNOWN_ORIGIN, "null", "*"}:
        return CORS.finding(
            Status.NEEDS_REVIEW,
            url=reply.url,
            evidence=f"{evidence}. This is fine only if everything here is public.",
            severity=Severity.LOW,
        )
    return CORS.finding(
        Status.PASS,
        url=reply.url,
        evidence="An unknown website was not trusted. Only this address was tested.",
    )
