import ssl

import httpx
import pytest

from tests.conftest import StartSite
from wsa.checks import run_checks
from wsa.checks.headers import check_hsts
from wsa.models import Page, SiteSnapshot, Status, Unavailable

ONE_YEAR = "max-age=31536000"


def snapshot(*hsts: str, url: str = "https://example.com/") -> SiteSnapshot:
    headers = [("Strict-Transport-Security", value) for value in hsts]
    return SiteSnapshot(target=url, home=Page(url=url, status_code=200, headers=tuple(headers)))


@pytest.mark.parametrize(
    "value",
    [
        ONE_YEAR,
        "max-age=31536000; includeSubDomains; preload",
        "MAX-AGE=31536000",
        'max-age="31536000"',
        "includeSubDomains ; max-age = 31536000 ;",
        "max-age=63072000",
    ],
)
def test_passes_when_browsers_would_remember_https(value: str) -> None:
    assert check_hsts(snapshot(value)).status is Status.PASS


@pytest.mark.parametrize(
    "value",
    [
        "",
        "max-age=0",
        "max-age=31535999",
        "max-age=-1",
        "max-age=soon",
        "max-age=\u0663\u0661\u0665\u0663\u0666\u0660\u0660\u0660",
        "includeSubDomains",
        "max-age=31536000; max-age=0",
        "max-age=31536000, max-age=31536000",
    ],
)
def test_fails_when_the_header_does_not_protect_visitors(value: str) -> None:
    finding = check_hsts(snapshot(value))

    assert finding.status is Status.FAIL
    assert value in finding.evidence


def test_fails_when_the_header_is_missing() -> None:
    assert check_hsts(snapshot()).status is Status.FAIL


def test_only_the_first_header_counts_because_browsers_ignore_the_rest() -> None:
    assert check_hsts(snapshot("max-age=0", ONE_YEAR)).status is Status.FAIL
    assert check_hsts(snapshot(ONE_YEAR, "max-age=0")).status is Status.PASS


@pytest.mark.parametrize(
    "url", ["http://example.com/", "https://192.0.2.1/", "https://[2001:db8::1]/"]
)
def test_not_applicable_where_browsers_ignore_the_header(url: str) -> None:
    assert check_hsts(snapshot(ONE_YEAR, url=url)).status is Status.NOT_APPLICABLE


def test_not_tested_with_the_reason_when_no_page_was_received() -> None:
    site = SiteSnapshot(
        target="https://example.com/", home=Unavailable(reason="connection refused")
    )

    finding = check_hsts(site)

    assert finding.status is Status.NOT_TESTED
    assert "connection refused" in finding.evidence


def test_hdr_01_runs_as_part_of_an_audit() -> None:
    assert "HDR-01" in [finding.id for finding in run_checks(snapshot(ONE_YEAR))]


@pytest.mark.parametrize(
    ("headers", "expected"),
    [([("Strict-Transport-Security", ONE_YEAR)], Status.PASS), ([], Status.FAIL)],
)
def test_with_a_real_https_response(
    start_site: StartSite, headers: list[tuple[str, str]], expected: Status
) -> None:
    site = start_site()
    site.respond("/", headers=headers)
    url = f"https://localhost:{site.port}/"
    trust_test_ca = ssl.create_default_context(cafile=str(site.ca_file))

    response = httpx.get(url, verify=trust_test_ca, trust_env=False)

    page = Page(
        url=url, status_code=response.status_code, headers=tuple(response.headers.multi_items())
    )
    assert check_hsts(SiteSnapshot(target=url, home=page)).status is expected


def test_the_title_says_what_is_wrong_only_when_something_is() -> None:
    assert "are not told" in check_hsts(snapshot()).title
    assert "are told" in check_hsts(snapshot(ONE_YEAR)).title
