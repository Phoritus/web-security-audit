"""Decides which addresses a scan may contact."""

from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from ipaddress import IPv4Address, IPv6Address, ip_address

import httpx

IPAddress = IPv4Address | IPv6Address

DEFAULT_PORTS = {"http": 80, "https": 443}


class InvalidTarget(ValueError):
    """The text is not a website address that can be audited."""


class ScopeVerdict(StrEnum):
    IN_SCOPE = "IN_SCOPE"
    WRONG_SCHEME = "WRONG_SCHEME"
    WRONG_HOST = "WRONG_HOST"
    WRONG_PORT = "WRONG_PORT"
    WRONG_ADDRESS = "WRONG_ADDRESS"


@dataclass(frozen=True)
class Target:
    """The one website the user asked to audit."""

    url: httpx.URL
    host: str
    port: int
    is_training: bool = False
    """A practice machine on a private network, confirmed by an authorisation file."""

    @classmethod
    def parse(cls, text: str) -> "Target":
        try:
            url = httpx.URL(text)
        except httpx.InvalidURL:
            raise InvalidTarget("This is not a valid website address.") from None
        port = effective_port(url)
        if port is None or not url.host:
            raise InvalidTarget("Give the full address, such as https://example.com.")
        if port > 65535:
            raise InvalidTarget("The port number must be 65535 or lower.")
        if url.userinfo:
            raise InvalidTarget("Remove the user name and password from the address.")
        return cls(url=url, host=url.host, port=port)

    @property
    def is_local(self) -> bool:
        address = parse_ip(self.host)
        return self.host == "localhost" or (address is not None and address.is_loopback)


def parse_ip(text: str) -> IPAddress | None:
    try:
        return ip_address(text)
    except ValueError:
        return None


def is_private_machine(address: IPAddress) -> bool:
    """Tell a machine on a private network apart from this computer and special addresses."""
    special = address.is_loopback or address.is_link_local or address.is_unspecified
    return address.is_private and not special


def effective_port(url: httpx.URL) -> int | None:
    """Return the port a browser would use, or None if the scheme is not HTTP or HTTPS."""
    default = DEFAULT_PORTS.get(url.scheme)
    return None if default is None else url.port or default


def check_scope(target: Target, url: httpx.URL, addresses: Sequence[IPAddress]) -> ScopeVerdict:
    """Decide whether a scan of `target` may request `url`.

    `addresses` holds every IP address the target's host resolved to. The client
    calls this before each request, including each redirect, and connects only to
    these addresses.

    Rules, in order:
      1. The scheme is http or https, otherwise WRONG_SCHEME.
      2. The host is exactly the target's host, otherwise WRONG_HOST.
      3. The port is the target's port, otherwise WRONG_PORT. One exception: when the
         target uses port 80 or 443, both are allowed, so an HTTP to HTTPS redirect works.
      4. There is at least one address and every address is acceptable, otherwise
         WRONG_ADDRESS. A local target needs loopback addresses, a training machine
         needs private ones, and any other target needs public ones.
    """
    port = effective_port(url)
    if port is None:
        return ScopeVerdict.WRONG_SCHEME
    if url.host != target.host:
        return ScopeVerdict.WRONG_HOST
    web_ports = set(DEFAULT_PORTS.values())
    allowed_ports = web_ports if target.port in web_ports else {target.port}
    if port not in allowed_ports:
        return ScopeVerdict.WRONG_PORT
    if not addresses or not all(_is_acceptable(target, address) for address in addresses):
        return ScopeVerdict.WRONG_ADDRESS
    return ScopeVerdict.IN_SCOPE


def _is_acceptable(target: Target, address: IPAddress) -> bool:
    if target.is_local:
        return address.is_loopback
    if target.is_training:
        return is_private_machine(address)
    # is_global also rejects shared ranges such as 100.64.0.0/10, which is_private misses.
    return address.is_global
