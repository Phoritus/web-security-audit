import http.client
import ssl
import time

import pytest

from tests.conftest import LocalSite, StartSite
from wsa.client import Limits, ScopedClient
from wsa.integrations.gateway import Gateway
from wsa.scope import Target


def client_for(site: LocalSite, scheme: str = "http", **limits: object) -> ScopedClient:
    target = Target.parse(f"{scheme}://127.0.0.1:{site.port}")
    return ScopedClient(
        target,
        limits=Limits.model_validate({"requests_per_second": 100} | limits),
        extra_headers={"X-Researcher": "me"},
    )


def ask(gateway: Gateway, url: str, method: str = "GET", **options: object) -> tuple[int, bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", gateway.port, timeout=5)
    connection.request(method, url, **options)  # type: ignore[arg-type]
    reply = connection.getresponse()
    return reply.status, reply.read()


def test_passes_a_request_to_the_target_without_changing_the_attack(
    start_site: StartSite,
) -> None:
    site = start_site(https=False)
    attack = "/search?q=%3Cscript%3E'%22//..%2f"
    site.respond(attack, body=b"found")

    with client_for(site) as client, Gateway(client) as gateway:
        status, body = ask(
            gateway, f"http://127.0.0.1:{site.port}{attack}", headers={"User-Agent": "Mozilla"}
        )

    assert (status, body) == (200, b"found")
    assert site.requests == [attack]
    assert site.request_headers[0]["user-agent"].startswith("web-security-audit/")
    assert site.request_headers[0]["x-researcher"] == "me"
    assert (gateway.passed, gateway.blocked) == (1, 0)
    assert gateway.blocked_hosts == set()


def test_blocks_every_other_host_and_excluded_paths(start_site: StartSite) -> None:
    site, other = start_site(https=False), start_site(https=False)

    with client_for(site, exclude_paths=("/logout",)) as client, Gateway(client) as gateway:
        for url in (
            f"http://127.0.0.1:{other.port}/",
            f"http://localhost:{site.port}/",
            "http://example.com/",
            f"http://127.0.0.1:{site.port}@example.com/",
            f"http://127.0.0.1:{site.port}/logout",
            "/",
        ):
            assert ask(gateway, url)[0] == 403, url

    assert site.requests == other.requests == []
    assert (gateway.passed, gateway.blocked) == (0, 6)
    assert gateway.blocked_hosts == {"127.0.0.1", "localhost", "example.com"}


def test_opens_an_https_tunnel_to_the_target_only(start_site: StartSite) -> None:
    site, other = start_site(certificate_for="127.0.0.1"), start_site()
    trust = ssl.create_default_context(cafile=str(site.ca_file))

    with client_for(site, "https") as client, Gateway(client) as gateway:
        tunnel = http.client.HTTPSConnection("127.0.0.1", gateway.port, context=trust, timeout=5)
        tunnel.set_tunnel("127.0.0.1", site.port)
        tunnel.request("GET", "/")
        assert tunnel.getresponse().read() == b"<h1>Hello</h1>"
        tunnel.close()

        blocked = http.client.HTTPSConnection("127.0.0.1", gateway.port, timeout=5)
        blocked.set_tunnel("127.0.0.1", other.port)
        with pytest.raises(OSError, match="403"):
            blocked.request("GET", "/")

    assert site.requests == ["/"]
    assert other.requests == []
    assert gateway.blocked == 1


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_keeps_the_speed_limit(start_site: StartSite, scheme: str) -> None:
    site = start_site(https=scheme == "https", certificate_for="127.0.0.1")
    trust = ssl.create_default_context(cafile=str(site.ca_file))

    with client_for(site, scheme, requests_per_second=10) as client, Gateway(client) as gateway:
        started = time.monotonic()
        for _ in range(4):
            if scheme == "http":
                ask(gateway, f"http://127.0.0.1:{site.port}/")
            else:
                tunnel = http.client.HTTPSConnection(
                    "127.0.0.1", gateway.port, context=trust, timeout=5
                )
                tunnel.set_tunnel("127.0.0.1", site.port)
                tunnel.request("GET", "/")
                tunnel.getresponse().read()
                tunnel.close()
        elapsed = time.monotonic() - started

    assert len(site.requests) == 4
    # Three waits of 0.1 seconds, minus the inaccuracy of the Windows clock.
    assert elapsed >= 0.25


def test_sends_nothing_after_the_scan_stopped(start_site: StartSite) -> None:
    site = start_site(https=False)

    with client_for(site) as client, Gateway(client) as gateway:
        client.stopped = "The site answered 429."
        assert ask(gateway, f"http://127.0.0.1:{site.port}/")[0] == 502

    assert site.requests == []


def test_forwards_the_body_of_a_form(start_site: StartSite) -> None:
    site = start_site(https=False)

    with client_for(site) as client, Gateway(client) as gateway:
        status, _ = ask(
            gateway, f"http://127.0.0.1:{site.port}/login", "POST", body=b"user=a&pass=b"
        )

    assert status == 200
    assert site.bodies == [b"user=a&pass=b"]


@pytest.mark.parametrize(
    "headers", [{"Content-Length": "many"}, {"Transfer-Encoding": "chunked"}, {"X": "a\x00b"}]
)
def test_an_unusual_request_does_not_break_the_gateway(
    start_site: StartSite, headers: dict[str, str]
) -> None:
    site = start_site(https=False)
    url = f"http://127.0.0.1:{site.port}/"

    with client_for(site) as client, Gateway(client) as gateway:
        assert ask(gateway, url, headers=headers)[0] in {200, 501}
        assert ask(gateway, url)[0] == 200


def test_never_sends_an_https_address_unencrypted(start_site: StartSite) -> None:
    site = start_site(https=False)

    with client_for(site) as client, Gateway(client) as gateway:
        assert ask(gateway, f"https://127.0.0.1:{site.port}/")[0] == 403

    assert site.requests == []
