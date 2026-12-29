import httpx
import pytest

from tests.conftest import LocalSite, StartSite
from wsa.client import Limits, ScopedClient
from wsa.crawler import UNKNOWN_ORIGIN, Collected, Collector
from wsa.models import Page, Unavailable
from wsa.scope import Target

FAST = Limits(requests_per_second=1000)


def collect(site: LocalSite, *, max_pages: int = 10, limits: Limits = FAST) -> Collected:
    target = Target.parse(f"http://127.0.0.1:{site.port}")
    with ScopedClient(target, limits=limits) as client:
        return Collector(client, target, max_pages).collect()


@pytest.fixture
def site(start_site: StartSite) -> LocalSite:
    return start_site(https=False)


def paths(collected: Collected) -> list[str]:
    return [httpx.URL(page.url).path for page in collected.site.pages]


def test_visits_linked_pages_once(site: LocalSite) -> None:
    site.respond("/", body=b"<a href='/a'>a</a><a href='/b?x=1'>b</a><a href='/b?x=2'>b</a>")
    site.respond("/a", body=b"<a href='/'>home</a><a href='/a#top'>a</a>")
    site.respond("/b?x=1")

    assert paths(collect(site)) == ["/", "/a", "/b"]
    assert "/b?x=2" not in site.requests


def test_does_not_visit_other_sites(site: LocalSite, start_site: StartSite) -> None:
    other = start_site(https=False)
    address = f"//localhost:{other.port}/"
    body = f"<a href='{address}'>x</a><script src='{address}a.js'></script>"
    site.respond("/", body=body.encode())

    collect(site)

    assert other.requests == []


def test_stops_at_the_page_limit(site: LocalSite) -> None:
    links = "".join(f"<a href='/{n}'>{n}</a>" for n in range(20))
    site.respond("/", body=links.encode())
    for n in range(20):
        site.respond(f"/{n}")

    assert len(collect(site, max_pages=3).site.pages) == 3


def test_never_requests_an_excluded_path(site: LocalSite) -> None:
    site.respond("/", body=b"<a href='/logout'>log out</a><a href='/go'>go</a>")
    site.respond("/go", status=302, headers=[("Location", "/logout")])

    collect(site, limits=Limits(requests_per_second=1000, exclude_paths=("/logout",)))

    assert "/logout" not in site.requests


def test_reads_scripts_from_the_same_host(site: LocalSite) -> None:
    site.respond("/", body=b"<script src='/app.js'></script>")
    site.respond("/app.js", body=b"let a = 1", content_type="text/javascript")

    assert [script.body for script in collect(site).site.scripts] == ["let a = 1"]


def test_asks_for_a_missing_page_and_as_an_unknown_website(site: LocalSite) -> None:
    collected = collect(site)

    assert isinstance(collected.site.missing_page, Page)
    assert collected.site.missing_page.status_code == 404
    assert [h["origin"] for h in site.request_headers if "origin" in h] == [UNKNOWN_ORIGIN]


def test_stops_when_the_site_asks_to_slow_down(site: LocalSite) -> None:
    site.respond("/", body=b"<a href='/busy'>busy</a><a href='/next'>next</a>")
    site.respond("/busy", status=429)

    collected = collect(site)

    assert site.requests == ["/", "/busy"]
    assert isinstance(collected.site.missing_page, Unavailable)
    assert "slow down" in collected.site.missing_page.reason


def test_survives_strange_html(site: LocalSite) -> None:
    site.respond(
        "/", body=b"<a href='http://[bad'>x</a><a href>y</a><base href='::'><a href='/ok'>"
    )

    assert isinstance(collect(site).site.home, Page)


@pytest.mark.parametrize("max_pages", [1, 10])
def test_reads_a_script_that_a_page_also_links_to(site: LocalSite, max_pages: int) -> None:
    """Found on Gitea 1.4.0, whose licence page links to every script."""
    site.respond("/", body=b"<a href='/app.js'>source</a><script src='/app.js'></script>")
    site.respond("/app.js", body=b"let a = 1", content_type="text/javascript")

    collected = collect(site, max_pages=max_pages)

    assert [script.body for script in collected.site.scripts] == ["let a = 1"]
    assert site.requests.count("/app.js") == 1
