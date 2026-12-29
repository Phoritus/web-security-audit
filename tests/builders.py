"""Short ways to describe a site in a test."""

from datetime import UTC, datetime
from typing import Any

from wsa.client import Limits
from wsa.models import Confidence, Finding, Page, Severity, SiteSnapshot, Status, Unavailable
from wsa.scan import ScanResult

SITE = "https://example.com/"
FAILED = Unavailable(reason="connection timed out")


def page(
    body: str = "<h1>Hello</h1>",
    *headers: tuple[str, str],
    url: str = SITE,
    status_code: int = 200,
) -> Page:
    html = ("Content-Type", "text/html; charset=utf-8")
    return Page(url=url, status_code=status_code, headers=(html, *headers), body=body)


def site(home: Page | Unavailable | None = None, **parts: Any) -> SiteSnapshot:
    """Describe a site. The home page also counts as a visited page and a response."""
    home = home or page()
    visited = (home,) if isinstance(home, Page) else ()
    return SiteSnapshot(
        **{"target": SITE, "home": home, "pages": visited, "responses": visited} | parts
    )


def finding(
    check: str = "HDR-01",
    status: str = "FAIL",
    severity: str = "LOW",
    evidence: str = "evidence",
    title: str = "",
) -> Finding:
    return Finding(
        id=check,
        title=title or f"Title of {check}",
        status=Status(status),
        severity=Severity(severity),
        confidence=Confidence.HIGH,
        url=SITE,
        evidence=evidence,
        why_it_matters="why",
        how_to_fix="how",
        how_to_retest="again",
        reference=("https://owasp.org/",),
    )


def result(*findings: Finding, **changes: Any) -> ScanResult:
    fields = {
        "tool_version": "1",
        "target": SITE,
        "started_at": datetime(2026, 12, 29, 9, 30, tzinfo=UTC),
        "settings": Limits(),
        "max_pages": 10,
        "reached": True,
        "pages_visited": (SITE,),
        "blocked_redirects": (),
        "stopped_early": None,
        "findings": findings,
    }
    return ScanResult(**fields | changes)
