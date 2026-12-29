"""Specification for check_scope."""

from dataclasses import replace
from ipaddress import ip_address

import httpx
import pytest

from wsa.scope import ScopeVerdict, Target, check_scope

PUBLIC = "93.184.215.14"
LOOPBACK = "127.0.0.1"


def verdict(target: str, url: str, *addresses: str) -> ScopeVerdict:
    return check_scope(Target.parse(target), httpx.URL(url), [ip_address(a) for a in addresses])


@pytest.mark.parametrize(
    ("target", "url", "address"),
    [
        ("https://example.com", "https://example.com/", PUBLIC),
        ("https://example.com", "https://example.com:443/about?page=2", PUBLIC),
        ("https://example.com", "https://EXAMPLE.com/", PUBLIC),
        ("https://example.com", "http://example.com/", PUBLIC),
        ("http://example.com", "https://example.com/", PUBLIC),
        ("https://example.com:8443", "https://example.com:8443/", PUBLIC),
        ("http://localhost:3000", "http://localhost:3000/login", LOOPBACK),
        ("http://127.0.0.1:3000", "http://127.0.0.1:3000/", LOOPBACK),
        ("http://[::1]:3000", "http://[::1]:3000/", "::1"),
    ],
)
def test_the_requested_site_is_in_scope(target: str, url: str, address: str) -> None:
    assert verdict(target, url, address) is ScopeVerdict.IN_SCOPE


@pytest.mark.parametrize("url", ["ftp://example.com/", "ws://example.com/", "//example.com/"])
def test_only_http_and_https_are_allowed(url: str) -> None:
    assert verdict("https://example.com", url, PUBLIC) is ScopeVerdict.WRONG_SCHEME


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example/",
        "https://www.example.com/",
        "https://example.com.evil.example/",
        "https://evilexample.com/",
        "https://example.co/",
        "https://example.com@evil.example/",
        "https://example.com%2eevil.example/",
        "https://ex\u0430mple.com/",  # Cyrillic letter that looks like "a"
        f"https://{PUBLIC}/",
    ],
)
def test_redirects_and_look_alike_hosts_are_refused(url: str) -> None:
    assert verdict("https://example.com", url, PUBLIC) is ScopeVerdict.WRONG_HOST


@pytest.mark.parametrize(
    ("target", "url", "address"),
    [
        ("https://example.com", "https://example.com:8443/", PUBLIC),
        ("https://example.com", "http://example.com:8080/", PUBLIC),
        ("https://example.com:8443", "https://example.com/", PUBLIC),
        ("http://localhost:3000", "http://localhost:3001/", LOOPBACK),
        ("http://localhost:3000", "http://localhost/", LOOPBACK),
    ],
)
def test_other_ports_are_refused(target: str, url: str, address: str) -> None:
    assert verdict(target, url, address) is ScopeVerdict.WRONG_PORT


@pytest.mark.parametrize(
    "address",
    [
        "10.0.0.5",
        "172.16.0.1",
        "192.168.1.1",
        "127.0.0.1",
        "169.254.169.254",  # Cloud metadata service
        "100.64.0.1",  # Shared carrier network
        "0.0.0.0",  # noqa: S104
        "::1",
        "fc00::1",
        "::ffff:10.0.0.5",  # Private IPv4 address written as IPv6
    ],
)
def test_a_public_site_must_not_lead_to_an_internal_address(address: str) -> None:
    url = "https://example.com/"
    assert verdict("https://example.com", url, address) is ScopeVerdict.WRONG_ADDRESS


@pytest.mark.parametrize("address", [PUBLIC, "192.168.1.1"])
def test_localhost_must_stay_on_this_machine(address: str) -> None:
    url = "http://localhost:3000/"
    assert verdict("http://localhost:3000", url, address) is ScopeVerdict.WRONG_ADDRESS


@pytest.mark.parametrize("addresses", [(PUBLIC, "10.0.0.5"), ("10.0.0.5", PUBLIC), ()])
def test_every_address_must_be_acceptable_and_at_least_one_must_exist(
    addresses: tuple[str, ...],
) -> None:
    url = "https://example.com/"
    assert verdict("https://example.com", url, *addresses) is ScopeVerdict.WRONG_ADDRESS


@pytest.mark.parametrize(
    ("address", "expected"),
    [
        ("10.129.4.7", ScopeVerdict.IN_SCOPE),
        (PUBLIC, ScopeVerdict.WRONG_ADDRESS),
        (LOOPBACK, ScopeVerdict.WRONG_ADDRESS),
        ("169.254.169.254", ScopeVerdict.WRONG_ADDRESS),
    ],
)
def test_a_training_machine_must_stay_on_the_private_network(
    address: str, expected: ScopeVerdict
) -> None:
    target = replace(Target.parse("http://10.129.4.7"), is_training=True)
    url = httpx.URL("http://10.129.4.7/")
    assert check_scope(target, url, [ip_address(address)]) is expected
