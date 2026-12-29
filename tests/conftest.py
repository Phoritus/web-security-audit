import ssl
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import trustme


@dataclass
class LocalSite:
    """A web server on 127.0.0.1 that records each request path it receives."""

    port: int
    ca_file: Path
    responses: dict[str, tuple[int, list[tuple[str, str]], bytes]] = field(default_factory=dict)
    requests: list[str] = field(default_factory=list)
    request_headers: list[dict[str, str]] = field(default_factory=list)
    bodies: list[bytes] = field(default_factory=list)

    def respond(
        self,
        path: str = "/",
        *,
        status: int = 200,
        headers: list[tuple[str, str]] | None = None,
        body: bytes = b"<h1>Hello</h1>",
        content_type: str = "text/html",
    ) -> None:
        self.responses[path] = (
            status,
            [("Content-Type", content_type), *(headers or [])],
            body,
        )


StartSite = Callable[..., LocalSite]


@pytest.fixture(scope="session")
def test_ca() -> trustme.CA:
    return trustme.CA()


@pytest.fixture
def start_site(test_ca: trustme.CA, tmp_path: Path) -> Iterator[StartSite]:
    servers: list[ThreadingHTTPServer] = []
    ca_file = tmp_path / "test-ca.pem"
    test_ca.cert_pem.write_to_path(ca_file)

    def start(
        *,
        https: bool = True,
        certificate_for: str = "localhost",
        configure_tls: Callable[[ssl.SSLContext], None] = lambda context: None,
    ) -> LocalSite:
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                site.requests.append(self.path)
                site.request_headers.append({k.lower(): v for k, v in self.headers.items()})
                status, headers, body = site.responses.get(self.path, (404, [], b"Not found"))
                self.send_response_only(status)
                for name, value in headers:
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                site.bodies.append(self.rfile.read(int(self.headers["Content-Length"])))
                self.send_response_only(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, format: str, *args: object) -> None:
                pass

        class QuietServer(ThreadingHTTPServer):
            def handle_error(self, request: object, client_address: object) -> None:
                pass

        server = QuietServer(("127.0.0.1", 0), Handler)
        if https:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            test_ca.issue_cert(certificate_for).configure_cert(context)
            configure_tls(context)
            server.socket = context.wrap_socket(
                server.socket, server_side=True, do_handshake_on_connect=False
            )
        site = LocalSite(port=server.server_address[1], ca_file=ca_file)
        site.respond("/")
        servers.append(server)
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        return site

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()
