"""The HTTP client. A scripted scope check isolates it from the real rules."""

import socket
import time
from collections.abc import Callable, Sequence
from ipaddress import ip_address

import httpx
import pytest

from tests.conftest import StartSite
from wsa.client import FetchError, Limits, ScanStopped, ScopedClient
from wsa.scope import IPAddress, ScopeVerdict, Target

LOOPBACK = [ip_address("127.0.0.1")]
FAST = Limits(requests_per_second=1000)

Allow = Callable[..., None]


@pytest.fixture
def allow_only(monkeypatch: pytest.MonkeyPatch) -> Allow:
    def configure(*urls: str) -> None:
        def scripted(
            target: Target, url: httpx.URL, addresses: Sequence[IPAddress]
        ) -> ScopeVerdict:
            return ScopeVerdict.IN_SCOPE if str(url) in urls else ScopeVerdict.WRONG_HOST

        monkeypatch.setattr("wsa.client.check_scope", scripted)

    return configure


def client_for(url: str, **options: object) -> ScopedClient:
    settings = {"limits": FAST, "resolve": lambda host: LOOPBACK} | options
    return ScopedClient(Target.parse(url), **settings)  # type: ignore[arg-type]


def test_sends_nothing_when_the_url_is_out_of_scope(
    start_site: StartSite, allow_only: Allow
) -> None:
    site = start_site(https=False)
    url = f"http://localhost:{site.port}/"
    allow_only()

    with client_for(url) as client, pytest.raises(FetchError, match="WRONG_HOST"):
        client.get(httpx.URL(url))

    assert site.requests == []


def test_does_not_follow_a_redirect_that_leaves_the_scope(
    start_site: StartSite, allow_only: Allow
) -> None:
    site, other = start_site(https=False), start_site(https=False)
    url = f"http://localhost:{site.port}/"
    site.respond("/", status=302, headers=[("Location", f"http://127.0.0.1:{other.port}/x?t=1")])
    allow_only(url)

    with client_for(url) as client:
        reply = client.get(httpx.URL(url))

    assert other.requests == []
    assert reply.page.status_code == 302
    assert reply.blocked_redirect == f"http://127.0.0.1:{other.port}/x"


def test_follows_a_redirect_that_stays_in_scope(start_site: StartSite, allow_only: Allow) -> None:
    site = start_site(https=False)
    url = f"http://localhost:{site.port}/"
    site.respond("/", status=302, headers=[("Location", "/home?token=abc")])
    site.respond("/home?token=abc")
    allow_only(url, f"{url}home?token=abc")

    with client_for(url) as client:
        reply = client.get(httpx.URL(url))

    assert site.requests == ["/", "/home?token=abc"]
    assert reply.page.url == f"{url}home"
    assert reply.blocked_redirect is None


def test_stops_a_redirect_loop(start_site: StartSite, allow_only: Allow) -> None:
    site = start_site(https=False)
    url = f"http://localhost:{site.port}/"
    site.respond("/", status=302, headers=[("Location", "/")])
    allow_only(url)

    with client_for(url) as client, pytest.raises(FetchError, match="redirects"):
        client.get(httpx.URL(url))

    assert len(site.requests) == 6


def test_a_dns_change_during_the_scan_has_no_effect(
    start_site: StartSite, allow_only: Allow
) -> None:
    site = start_site(https=False)
    url = f"http://localhost:{site.port}/"
    allow_only(url)
    answers = iter([LOOPBACK, [ip_address("10.0.0.5")]])

    with client_for(url, resolve=lambda host: next(answers)) as client:
        client.get(httpx.URL(url))
        client.get(httpx.URL(url))

    assert site.requests == ["/", "/"]


def test_reports_a_dns_failure(allow_only: Allow) -> None:
    def fail(host: str) -> list[IPAddress]:
        raise socket.gaierror("name not known")

    allow_only("http://localhost/")
    with (
        client_for("http://localhost", resolve=fail) as client,
        pytest.raises(FetchError, match="name not known"),
    ):
        client.get(httpx.URL("http://localhost/"))


def test_sends_the_original_host_and_a_clear_user_agent(
    start_site: StartSite, allow_only: Allow
) -> None:
    site = start_site(https=False)
    url = f"http://localhost:{site.port}/"
    allow_only(url)

    with client_for(url) as client:
        client.get(httpx.URL(url))

    assert site.request_headers[0]["host"] == f"localhost:{site.port}"
    assert site.request_headers[0]["user-agent"].startswith("web-security-audit/")


@pytest.mark.parametrize(
    ("certificate_for", "trusted"), [("localhost", False), ("other.example", True)]
)
def test_refuses_a_bad_certificate(
    start_site: StartSite, allow_only: Allow, certificate_for: str, trusted: bool
) -> None:
    site = start_site(certificate_for=certificate_for)
    url = f"https://localhost:{site.port}/"
    allow_only(url)
    ca_file = site.ca_file if trusted else None

    with (
        client_for(url, ca_file=ca_file) as client,
        pytest.raises(FetchError, match=r"(?i)certificate verify failed"),
    ):
        client.get(httpx.URL(url))

    assert site.requests == []


def test_accepts_a_certificate_from_the_given_authority(
    start_site: StartSite, allow_only: Allow
) -> None:
    site = start_site()
    url = f"https://localhost:{site.port}/"
    allow_only(url)

    with client_for(url, ca_file=site.ca_file) as client:
        assert client.get(httpx.URL(url)).page.status_code == 200


def test_stops_reading_at_the_size_limit(start_site: StartSite, allow_only: Allow) -> None:
    site = start_site(https=False)
    url = f"http://localhost:{site.port}/"
    site.respond("/", body=b"x" * 5000)
    allow_only(url)
    limits = Limits(requests_per_second=1000, max_response_bytes=1000)

    with client_for(url, limits=limits) as client:
        assert len(client.get(httpx.URL(url)).page.body) == 1000


def test_waits_between_requests(start_site: StartSite, allow_only: Allow) -> None:
    site = start_site(https=False)
    url = f"http://localhost:{site.port}/"
    allow_only(url)

    with client_for(url, limits=Limits(requests_per_second=5)) as client:
        client.get(httpx.URL(url))
        start = time.monotonic()
        client.get(httpx.URL(url))

    assert time.monotonic() - start >= 0.15


@pytest.mark.parametrize("status", [429, 503])
def test_stops_when_the_site_asks_to_slow_down(
    start_site: StartSite, allow_only: Allow, status: int
) -> None:
    site = start_site(https=False)
    url = f"http://localhost:{site.port}/"
    site.respond("/", status=status)
    allow_only(url)

    with client_for(url) as client:
        client.get(httpx.URL(url))
        with pytest.raises(ScanStopped):
            client.get(httpx.URL(url))

    assert site.requests == ["/"]


def test_stops_after_three_errors_in_a_row(start_site: StartSite, allow_only: Allow) -> None:
    site = start_site(https=False)
    url = f"http://localhost:{site.port}/"
    site.respond("/", status=500)
    allow_only(url)

    with client_for(url) as client:
        for _ in range(3):
            client.get(httpx.URL(url))
        with pytest.raises(ScanStopped):
            client.get(httpx.URL(url))

    assert len(site.requests) == 3


@pytest.mark.parametrize(
    ("path", "excluded"),
    [("/logout", True), ("/logout/now", True), ("/logout-help", False), ("/", False)],
)
def test_excluded_paths_are_never_requested(
    start_site: StartSite, allow_only: Allow, path: str, excluded: bool
) -> None:
    site = start_site(https=False)
    site.respond(path)
    url = f"http://localhost:{site.port}{path}"
    allow_only(url)
    limits = Limits(requests_per_second=1000, exclude_paths=("/logout",))

    with client_for(url, limits=limits) as client:
        if excluded:
            with pytest.raises(FetchError, match="excluded"):
                client.get(httpx.URL(url))
        else:
            client.get(httpx.URL(url))

    assert site.requests == ([] if excluded else [path])


def test_tells_a_closed_port_apart_from_other_failures(allow_only: Allow) -> None:
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
    url = f"http://localhost:{port}/"
    allow_only(url)

    with client_for(url) as client, pytest.raises(FetchError) as error:
        client.get(httpx.URL(url))

    assert error.value.refused
