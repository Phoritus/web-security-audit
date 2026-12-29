"""The only code that sends requests. Every request passes the scope check first."""

import socket
import ssl
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from importlib.metadata import version
from ipaddress import ip_address
from pathlib import Path
from types import TracebackType
from typing import Self

import httpx
from pydantic import BaseModel, ConfigDict, Field

from wsa.models import Page
from wsa.scope import IPAddress, ScopeVerdict, Target, check_scope, effective_port

USER_AGENT = f"web-security-audit/{version('web-security-audit')}"
REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})


STOP_CODES = frozenset({429, 503})
MAX_ERRORS_IN_A_ROW = 3


class FetchError(Exception):
    """A page could not be fetched. The message is safe to show in a report."""

    def __init__(self, message: str, *, refused: bool = False) -> None:
        super().__init__(message)
        self.refused = refused


class ScanStopped(FetchError):
    """The site is struggling or asked the tool to slow down, so no more requests are sent."""


class Limits(BaseModel):
    model_config = ConfigDict(frozen=True)

    requests_per_second: float = Field(default=1, gt=0)
    timeout_seconds: float = Field(default=10, gt=0)
    max_response_bytes: int = Field(default=2_000_000, gt=0)
    max_redirects: int = Field(default=5, ge=0)
    exclude_paths: tuple[str, ...] = ()

    def excludes(self, url: httpx.URL) -> bool:
        path = url.path.rstrip("/") + "/"
        return any(path.startswith(excluded.rstrip("/") + "/") for excluded in self.exclude_paths)


class Reply(BaseModel):
    model_config = ConfigDict(frozen=True)

    page: Page
    hops: tuple[Page, ...] = ()
    """The redirects that led to the page, in order."""
    blocked_redirect: str | None = None


def resolve_host(host: str) -> list[IPAddress]:
    answers = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return [ip_address(str(answer[4][0]).partition("%")[0]) for answer in answers]


def url_for_report(url: httpx.URL) -> str:
    """Drop the parts of a URL that can hold passwords, tokens or personal data."""
    return str(url.copy_with(username=None, password=None, query=None, fragment=None))


class ScopedClient:
    """Fetches pages from one target.

    The host is resolved once, and every connection goes to one of those checked
    addresses. A DNS answer that changes later cannot move the scan elsewhere.
    """

    def __init__(
        self,
        target: Target,
        *,
        limits: Limits | None = None,
        ca_file: Path | None = None,
        extra_headers: Mapping[str, str] | None = None,
        resolve: Callable[[str], Sequence[IPAddress]] = resolve_host,
    ) -> None:
        self._target = target
        self.limits = limits or Limits()
        self.ca_file = ca_file
        self._resolve = resolve
        self._addresses: Sequence[IPAddress] | None = None
        self._next_request_at = 0.0
        self._turn = threading.Lock()
        self._errors_in_a_row = 0
        self.stopped: str | None = None
        self.headers = {"User-Agent": USER_AGENT, **(extra_headers or {})}
        self.certificates = ssl.create_default_context()
        if ca_file is not None:
            self.certificates.load_verify_locations(cafile=ca_file)
        # Proxy settings from the environment would bypass the checked addresses.
        self._http = httpx.Client(
            verify=self.certificates,
            trust_env=False,
            timeout=self.limits.timeout_seconds,
            headers={"Accept-Encoding": "identity", **self.headers},
        )

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self._http.close()

    def allows(self, url: httpx.URL) -> bool:
        """Tell whether a request to this URL would be sent."""
        return check_scope(
            self._target, url, self._target_addresses()
        ) is ScopeVerdict.IN_SCOPE and not self.limits.excludes(url)

    def get(
        self, url: httpx.URL, *, follow: bool = True, headers: Mapping[str, str] | None = None
    ) -> Reply:
        """Fetch a page, following redirects only while they stay in scope."""
        self._require_scope(url)
        hops: list[Page] = []
        while True:
            page, location = self._request(url, headers or {})
            if location is None or not follow:
                return Reply(page=page, hops=tuple(hops))
            try:
                next_url = url.join(location)
            except httpx.InvalidURL:
                return Reply(page=page, hops=tuple(hops), blocked_redirect="(invalid address)")
            if not self.allows(next_url):
                blocked = url_for_report(next_url)
                return Reply(page=page, hops=tuple(hops), blocked_redirect=blocked)
            hops.append(page)
            if len(hops) > self.limits.max_redirects:
                raise FetchError(f"More than {self.limits.max_redirects} redirects")
            url = next_url

    def connect(self, url: httpx.URL) -> socket.socket:
        """Open a plain connection for a TLS probe, under the same rules as a request."""
        self._require_scope(url)
        self.wait_for_turn()
        failure: OSError | None = None
        for address in self._target_addresses():
            try:
                connection = socket.create_connection(
                    (str(address), effective_port(url)), timeout=self.limits.timeout_seconds
                )
            except OSError as error:
                failure = error
            else:
                self._try_first(address)
                return connection
        raise FetchError(f"Could not connect: {failure}", refused=_was_refused(failure))

    def _require_scope(self, url: httpx.URL) -> None:
        verdict = check_scope(self._target, url, self._target_addresses())
        if verdict is not ScopeVerdict.IN_SCOPE:
            raise FetchError(f"{url_for_report(url)} is out of scope: {verdict}")
        if self.limits.excludes(url):
            raise FetchError(f"{url_for_report(url)} is excluded by the settings")

    def _target_addresses(self) -> Sequence[IPAddress]:
        if self._addresses is None:
            try:
                self._addresses = self._resolve(self._target.host)
            except OSError as error:
                raise FetchError(f"Could not find the host: {error}") from error
        return self._addresses

    def _try_first(self, working: IPAddress) -> None:
        """Start with the address that worked, so a dead one is not retried every time."""
        others = [address for address in self._target_addresses() if address != working]
        self._addresses = [working, *others]

    def _request(self, url: httpx.URL, headers: Mapping[str, str]) -> tuple[Page, str | None]:
        self.wait_for_turn()
        failure: httpx.HTTPError | None = None
        for address in self._target_addresses():
            try:
                page, location = self._request_from(address, url, headers)
            except httpx.HTTPError as error:
                failure = error
                if not isinstance(error, httpx.ConnectError):
                    break
            else:
                self._note_result(page.status_code)
                self._try_first(address)
                return page, location
        self._note_result(None)
        raise FetchError(
            f"{type(failure).__name__}: {failure}", refused=_was_refused(failure)
        ) from failure

    def _note_result(self, status_code: int | None) -> None:
        if status_code in STOP_CODES:
            self.stopped = f"The site answered {status_code}, which asks clients to slow down."
        failed = status_code is None or status_code >= 500
        self._errors_in_a_row = self._errors_in_a_row + 1 if failed else 0
        if self._errors_in_a_row >= MAX_ERRORS_IN_A_ROW:
            self.stopped = f"The site returned {MAX_ERRORS_IN_A_ROW} errors in a row."

    def _request_from(
        self, address: IPAddress, url: httpx.URL, headers: Mapping[str, str]
    ) -> tuple[Page, str | None]:
        # Connect to the checked address, but keep the real name for the Host header
        # and for certificate verification.
        with self._http.stream(
            "GET",
            url.copy_with(host=str(address)),
            headers={**headers, "Host": url.netloc.decode("ascii")},
            extensions={"sni_hostname": url.raw_host.decode("ascii")},
        ) as response:
            body = self._read_limited(response)
            page = Page(
                url=url_for_report(url),
                status_code=response.status_code,
                headers=tuple(response.headers.multi_items()),
                body=_decode(body, response.charset_encoding),
            )
            redirected = response.status_code in REDIRECT_CODES
            return page, response.headers.get("Location") if redirected else None

    def _read_limited(self, response: httpx.Response) -> bytes:
        body = bytearray()
        deadline = time.monotonic() + self.limits.timeout_seconds
        for chunk in response.iter_bytes():
            body += chunk
            if len(body) >= self.limits.max_response_bytes or time.monotonic() > deadline:
                break
        return bytes(body[: self.limits.max_response_bytes])

    def wait_for_turn(self) -> None:
        """Keep the speed limit. The active scan calls this from several threads."""
        with self._turn:
            if self.stopped:
                raise ScanStopped(f"The scan stopped early. {self.stopped}")
            time.sleep(max(0.0, self._next_request_at - time.monotonic()))
            self._next_request_at = time.monotonic() + 1 / self.limits.requests_per_second


def _decode(body: bytes, encoding: str | None) -> str:
    try:
        return body.decode(encoding or "utf-8", errors="replace")
    except LookupError:
        return body.decode("utf-8", errors="replace")


def _was_refused(error: BaseException | None) -> bool:
    """Tell a closed port apart from a timeout or a certificate problem."""
    while error is not None:
        if isinstance(error, ConnectionRefusedError):
            return True
        error = error.__cause__ or error.__context__
    return False
