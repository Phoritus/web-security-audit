import pytest

from tests.builders import FAILED, page, site
from wsa.checks.libraries import check_libraries, is_older
from wsa.models import Confidence, Page, Status

OLD_JQUERY = "/*! jQuery v1.12.4 | (c) jQuery Foundation */"
NEW_JQUERY = "/*! jQuery v3.7.1 | (c) OpenJS Foundation */"


def script(body: str) -> Page:
    return Page(url="https://example.com/app.js", status_code=200, body=body)


def test_lib_01_fails_when_file_content_shows_a_vulnerable_version() -> None:
    finding = check_libraries(site(scripts=(script(OLD_JQUERY),)))

    assert finding.status is Status.FAIL
    assert finding.confidence is Confidence.MEDIUM
    assert "jquery 1.12.4" in finding.evidence
    assert "CVE-2020-11022" in finding.evidence


def test_lib_01_only_asks_for_review_when_the_version_comes_from_a_url() -> None:
    home = page('<script src="https://code.jquery.com/jquery-1.12.4.min.js"></script>')
    assert check_libraries(site(home)).status is Status.NEEDS_REVIEW


def test_lib_01_trusts_file_content_over_the_file_name() -> None:
    url = "https://example.com/jquery-1.12.4.min.js"
    home = page(f'<script src="{url}"></script>')
    renamed = Page(url=url, status_code=200, body=NEW_JQUERY)
    assert check_libraries(site(home, scripts=(renamed,))).status is Status.PASS


def test_lib_01_passes_when_every_script_was_read_and_is_up_to_date() -> None:
    assert check_libraries(site(scripts=(script(NEW_JQUERY),))).status is Status.PASS


@pytest.mark.parametrize(
    "url",
    [
        "https://code.jquery.com/jquery-3.7.1.min.js",  # A version in a URL is never a PASS
        "https://cdn.example/bundle.js",
        "/not-read.js",
    ],
)
def test_lib_01_is_not_tested_when_a_script_was_not_read(url: str) -> None:
    home = page(f'<script src="{url}"></script>')
    finding = check_libraries(site(home, scripts=(script(NEW_JQUERY),)))

    assert finding.status is Status.NOT_TESTED
    assert url in finding.evidence


def test_lib_01_is_not_tested_when_no_library_is_recognised() -> None:
    assert check_libraries(site(scripts=(script("let a = 1"),))).status is Status.NOT_TESTED


def test_lib_01_does_not_apply_to_a_site_without_script_files() -> None:
    assert check_libraries(site()).status is Status.NOT_APPLICABLE
    assert check_libraries(site(FAILED)).status is Status.NOT_TESTED


@pytest.mark.parametrize(
    ("version", "limit", "older"),
    [
        ("1.9.1", "1.10.0", True),
        ("1.10.0", "1.9.1", False),
        ("1.10", "1.10.0", False),
        ("3.0.0-rc1", "3.0.0", True),
        ("3.0.0", "3.0.0-rc1", False),
        ("3.0.0-beta1", "3.0.0-rc1", True),
        ("3.5.0", "3.5.0", False),
    ],
)
def test_version_order(version: str, limit: str, older: bool) -> None:
    assert is_older(version, limit) is older
