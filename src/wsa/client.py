"""The only code that sends requests. Every request passes the scope check first."""

import socket
import ssl
import time
from collections.abc import Callable, Sequence
from importlib.metadata import version
from ipaddress import ip_address
from pathlib import Path
from types import TracebackType
from typing import Self

import httpx
from pydantic import BaseModel, ConfigDict, Field

from wsa.models import Page
from wsa.scope import IPAddress, ScopeVerdict, Target, check_scope

USER_AGENT = f"web-security-audit/{version('web-security-audit')}"
REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})


class FetchError(Exception):
    """A page could not be fetched. The message is safe to show in a report."""


class Limits(BaseModel):
    model_config = ConfigDict(frozen=True)

    requests_per_second: float = Field(default=1, gt=0)
    timeout_seconds: float = Field(default=10, gt=0)
    max_response_bytes: int = Field(default=2_000_000, gt=0)
    max_redirects: int = Field(default=5, ge=0)


class Reply(BaseModel):
    model_config = ConfigDict(frozen=True)

    page: Page
    body: bytes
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
        resolve: Callable[[str], Sequence[IPAddress]] = resolve_host,
    ) -> None:
        self._target = target
        self._limits = limits or Limits()
        self._resolve = resolve
        self._addresses: Sequence[IPAddress] | None = None
        self._next_request_at = 0.0
        certificates = ssl.create_default_context()
        if ca_file is not None:
            certificates.load_verify_locations(cafile=ca_file)
        # Proxy settings from the environment would bypass the checked addresses.
        self._http = httpx.Client(
            verify=certificates,
            trust_env=False,
            timeout=self._limits.timeout_seconds,
            headers={"User-Agent": USER_AGENT, "Accept-Encoding": "identity"},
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

    def get(self, url: httpx.URL) -> Reply:
        """Fetch a page, following redirects only while they stay in scope."""
        addresses = self._target_addresses()
        verdict = check_scope(self._target, url, addresses)
        if verdict is not ScopeVerdict.IN_SCOPE:
            raise FetchError(f"{url_for_report(url)} is out of scope: {verdict}")

        for _ in range(self._limits.max_redirects + 1):
            reply, location = self._request(url, addresses)
            if location is None:
                return reply
            try:
                next_url = url.join(location)
            except httpx.InvalidURL:
                return reply.model_copy(update={"blocked_redirect": "(invalid address)"})
            if check_scope(self._target, next_url, addresses) is not ScopeVerdict.IN_SCOPE:
                return reply.model_copy(update={"blocked_redirect": url_for_report(next_url)})
            url = next_url
        raise FetchError(f"More than {self._limits.max_redirects} redirects")

    def _target_addresses(self) -> Sequence[IPAddress]:
        if self._addresses is None:
            try:
                self._addresses = self._resolve(self._target.host)
            except OSError as error:
                raise FetchError(f"Could not find the host: {error}") from error
        return self._addresses

    def _request(self, url: httpx.URL, addresses: Sequence[IPAddress]) -> tuple[Reply, str | None]:
        self._wait_for_turn()
        failure: httpx.HTTPError | None = None
        for address in addresses:
            try:
                return self._request_from(address, url)
            except httpx.ConnectError as error:
                failure = error
            except httpx.HTTPError as error:
                failure = error
                break
        raise FetchError(f"{type(failure).__name__}: {failure}") from failure

    def _request_from(self, address: IPAddress, url: httpx.URL) -> tuple[Reply, str | None]:
        # Connect to the checked address, but keep the real name for the Host header
        # and for certificate verification.
        with self._http.stream(
            "GET",
            url.copy_with(host=str(address)),
            headers={"Host": url.netloc.decode("ascii")},
            extensions={"sni_hostname": url.raw_host.decode("ascii")},
        ) as response:
            page = Page(
                url=url_for_report(url),
                status_code=response.status_code,
                headers=tuple(response.headers.multi_items()),
            )
            redirected = response.status_code in REDIRECT_CODES
            location = response.headers.get("Location") if redirected else None
            return Reply(page=page, body=self._read_limited(response)), location

    def _read_limited(self, response: httpx.Response) -> bytes:
        body = bytearray()
        deadline = time.monotonic() + self._limits.timeout_seconds
        for chunk in response.iter_bytes():
            body += chunk
            if len(body) >= self._limits.max_response_bytes or time.monotonic() > deadline:
                break
        return bytes(body[: self._limits.max_response_bytes])

    def _wait_for_turn(self) -> None:
        time.sleep(max(0.0, self._next_request_at - time.monotonic()))
        self._next_request_at = time.monotonic() + 1 / self._limits.requests_per_second
