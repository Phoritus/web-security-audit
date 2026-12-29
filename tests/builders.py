"""Short ways to describe a site in a test."""

from typing import Any

from wsa.models import Page, SiteSnapshot, Unavailable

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
