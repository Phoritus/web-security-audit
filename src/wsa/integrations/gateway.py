"""A small proxy on this computer. An outside scanner reaches the target only through it.

It applies the same scope check, checked addresses and speed limit as every other request,
so the scanner cannot leave the target even if a page sends it elsewhere.
"""

import re
import select
import socket
import threading
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import TracebackType
from typing import Self

import httpx

from wsa.client import FetchError, ScopedClient

IDLE_SECONDS = 30
CHUNK = 65536


class Gateway:
    def __init__(self, client: ScopedClient) -> None:
        self.client = client
        self.passed = 0
        self.blocked = 0
        self.blocked_hosts: set[str] = set()
        self._count = threading.Lock()

        class Handler(_Handler):
            gateway = self

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self.port: int = self._server.server_address[1]

    def __enter__(self) -> Self:
        threading.Thread(target=self._server.serve_forever, args=(0.05,), daemon=True).start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self._server.shutdown()
        self._server.server_close()

    def note_passed(self) -> None:
        with self._count:
            self.passed += 1

    def note_blocked(self, host: str) -> None:
        with self._count:
            self.blocked += 1
            if host:
                self.blocked_hosts.add(host)


class _Handler(BaseHTTPRequestHandler):
    gateway: Gateway
    timeout = IDLE_SECONDS

    def do_CONNECT(self) -> None:
        """Open a tunnel for HTTPS. The content stays encrypted."""
        site = self._open(f"https://{self.path}/")
        if site is None:
            return
        with site:
            self.send_response_only(200)
            self.end_headers()
            _relay(self.connection, site, self._next_exchange)
        self.close_connection = True

    def _forward(self) -> None:
        """Pass on one plain HTTP request."""
        length = self.headers.get("Content-Length") or "0"
        if "Transfer-Encoding" in self.headers or not length.isdecimal():
            self.send_error(501)
            return
        body = self.rfile.read(int(length))
        # Keep the path exactly as the scanner wrote it, because it can hold a test input.
        address = re.fullmatch(r"http://[^/?#]*(.*)", self.path, flags=re.IGNORECASE)
        site = self._open(self.path if address else "")
        if site is None or address is None:
            return
        path = address[1]
        lines = [f"{self.command} {path if path.startswith('/') else '/' + path} HTTP/1.1"]
        lines += [f"{name}: {value}" for name, value in self._headers()]
        with site:
            site.sendall("\r\n".join([*lines, "", ""]).encode("latin-1", "replace") + body)
            while data := site.recv(CHUNK):
                self.connection.sendall(data)
        self.close_connection = True

    def __getattr__(self, name: str) -> Callable[[], None]:
        # The base class looks for do_GET, do_POST and so on. A scanner may use any method.
        if name.startswith("do_"):
            return self._forward
        raise AttributeError(name)

    def _headers(self) -> list[tuple[str, str]]:
        ours = {name.lower(): (name, value) for name, value in self.gateway.client.headers.items()}
        skipped = {"connection", "keep-alive", "proxy-connection", "proxy-authorization", *ours}
        kept = [
            (name, value.replace("\r", "").replace("\n", ""))
            for name, value in self.headers.items()
            if name.lower() not in skipped
        ]
        return [*kept, *ours.values(), ("Connection", "close")]

    def _open(self, address: str) -> socket.socket | None:
        """Connect to the target, or answer the scanner with an error."""
        client = self.gateway.client
        try:
            url = httpx.URL(address)
        except httpx.InvalidURL:
            url = httpx.URL("")
        try:
            allowed = client.allows(url)
        except FetchError:
            allowed = False
        if not allowed:
            self.gateway.note_blocked(url.host)
            self.send_error(403)
            return None
        try:
            site = client.connect(url)
        except FetchError:
            self.send_error(502)
            return None
        self.gateway.note_passed()
        return site

    def _next_exchange(self) -> None:
        self.gateway.client.wait_for_turn()
        self.gateway.note_passed()

    def handle(self) -> None:
        try:
            super().handle()
        except (OSError, FetchError):
            self.close_connection = True

    def log_message(self, format: str, *args: object) -> None:
        pass


def _relay(scanner: socket.socket, site: socket.socket, wait: Callable[[], None]) -> None:
    """Copy data both ways. Each time the scanner speaks after the site, it waits for its turn."""
    site_spoke = False
    while True:
        readable, _, _ = select.select([scanner, site], [], [], IDLE_SECONDS)
        if not readable:
            return
        for source in readable:
            data = source.recv(CHUNK)
            if not data:
                return
            if source is site:
                site_spoke = True
                scanner.sendall(data)
                continue
            if site_spoke:
                wait()
                site_spoke = False
            site.sendall(data)
