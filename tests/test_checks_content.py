import pytest

from tests.builders import FAILED, page, site
from wsa.checks.content import check_external_scripts, check_mixed_content
from wsa.models import Severity, Status


@pytest.mark.parametrize(
    ("body", "severity"),
    [
        ('<script src="http://cdn.example/a.js"></script>', Severity.MEDIUM),
        ('<link rel="stylesheet" href="http://cdn.example/a.css">', Severity.MEDIUM),
        ('<form action="http://example.com/login"></form>', Severity.MEDIUM),
        ('<img src="http://cdn.example/a.png">', Severity.LOW),
        ('<base href="http://example.com/"><script src="a.js"></script>', Severity.MEDIUM),
    ],
)
def test_cnt_01_fails_when_a_secure_page_loads_over_http(body: str, severity: Severity) -> None:
    finding = check_mixed_content(site(page(body)))

    assert (finding.status, finding.severity) == (Status.FAIL, severity)


@pytest.mark.parametrize(
    "body",
    [
        '<script src="/a.js"></script><img src="//cdn.example/a.png">',
        '<a href="http://other.example/">A link is not loaded by the page</a>',
        '<link rel="canonical" href="http://example.com/">',
        "<!-- <script src='http://cdn.example/a.js'></script> -->",
    ],
)
def test_cnt_01_passes_when_nothing_is_loaded_over_http(body: str) -> None:
    assert check_mixed_content(site(page(body))).status is Status.PASS


def test_cnt_01_passes_when_the_policy_upgrades_http_requests() -> None:
    policy = ("Content-Security-Policy", "upgrade-insecure-requests")
    home = page('<img src="http://cdn.example/a.png">', policy)
    assert check_mixed_content(site(home)).status is Status.PASS


def test_cnt_01_applies_only_to_https_pages() -> None:
    home = page('<img src="http://cdn.example/a.png">', url="http://example.com/")

    assert check_mixed_content(site(home)).status is Status.NOT_APPLICABLE
    assert check_mixed_content(site(FAILED)).status is Status.NOT_TESTED


def test_cnt_02_lists_external_scripts_without_an_integrity_check() -> None:
    home = page(
        '<script src="https://cdn.example/a.js?key=SECRET"></script>'
        '<script src="https://cdn.example/b.js" integrity="sha384-x"></script>'
    )

    finding = check_external_scripts(site(home))

    assert finding.status is Status.NEEDS_REVIEW
    assert "https://cdn.example/a.js" in finding.evidence
    assert "https://cdn.example/b.js" in finding.evidence
    assert "SECRET" not in finding.evidence


@pytest.mark.parametrize(
    "body",
    [
        "",
        '<script src="/a.js"></script>',
        '<script src="https://cdn.example/b.js" integrity="sha384-x"></script>',
    ],
)
def test_cnt_02_passes_when_no_external_script_is_unprotected(body: str) -> None:
    assert check_external_scripts(site(page(body))).status is Status.PASS


def test_cnt_02_is_not_tested_without_a_page() -> None:
    assert check_external_scripts(site(FAILED)).status is Status.NOT_TESTED
