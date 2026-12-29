import pytest

from tests.builders import FAILED, page, site
from wsa.checks.headers import check_content_security_policy, check_protection_headers
from wsa.models import Page, Status

CSP = "Content-Security-Policy"


@pytest.mark.parametrize(
    "policy",
    [
        "default-src 'self'",
        "default-src 'none'; script-src 'self' https://cdn.example.com",
        "DEFAULT-SRC 'self'; style-src 'self' 'unsafe-inline'",
        "script-src 'nonce-abc123' 'unsafe-inline'",
        "script-src 'sha256-abc=' 'unsafe-inline'; default-src *",
        "script-src 'strict-dynamic' 'nonce-abc123' https: 'unsafe-inline'",
        "default-src 'self'; default-src *",
    ],
)
def test_hdr_02_accepts_a_policy_that_limits_scripts(policy: str) -> None:
    assert check_content_security_policy(site(page("", (CSP, policy)))).status is Status.PASS


@pytest.mark.parametrize(
    "policy",
    [
        "default-src 'self' 'unsafe-inline'",
        "script-src 'self' 'unsafe-eval'",
        "script-src *",
        "script-src https:",
        "script-src 'sha256-abc=' https:",
        "script-src 'self' data:",
        "default-src *; script-src 'self' http:",
        "img-src 'self'",
        "frame-ancestors 'none'",
        "",
    ],
)
def test_hdr_02_fails_a_policy_that_lets_attackers_run_scripts(policy: str) -> None:
    assert check_content_security_policy(site(page("", (CSP, policy)))).status is Status.FAIL


def test_hdr_02_fails_without_a_policy_or_with_a_report_only_policy() -> None:
    report_only = page("", ("Content-Security-Policy-Report-Only", "default-src 'self'"))

    assert check_content_security_policy(site()).status is Status.FAIL
    assert check_content_security_policy(site(report_only)).status is Status.FAIL


def test_hdr_02_combines_policies_because_browsers_enforce_all_of_them() -> None:
    home = page("", (CSP, "script-src *"), (CSP, "script-src 'self'"))
    assert check_content_security_policy(site(home)).status is Status.PASS


def test_hdr_02_reads_a_policy_from_a_meta_tag() -> None:
    home = page("""<meta http-equiv="content-security-policy" content="default-src 'self'">""")
    assert check_content_security_policy(site(home)).status is Status.PASS


def test_hdr_02_needs_a_page() -> None:
    api = Page(url="https://example.com/", status_code=200, body="{}")

    assert check_content_security_policy(site(FAILED)).status is Status.NOT_TESTED
    assert check_content_security_policy(site(api)).status is Status.NOT_APPLICABLE


FRAME = ("X-Frame-Options", "SAMEORIGIN")
SNIFF = ("X-Content-Type-Options", "nosniff")
REFERRER = ("Referrer-Policy", "no-referrer")


@pytest.mark.parametrize(
    "headers",
    [
        (FRAME, SNIFF, REFERRER),
        ((CSP, "frame-ancestors 'none'"), SNIFF, REFERRER),
        (FRAME, SNIFF),  # Browsers use a safe referrer policy by default
        (FRAME, SNIFF, ("Referrer-Policy", "unsafe-url, no-referrer")),
    ],
)
def test_hdr_03_passes_when_the_protections_are_set(headers: tuple[tuple[str, str], ...]) -> None:
    assert check_protection_headers(site(page("", *headers))).status is Status.PASS


@pytest.mark.parametrize(
    ("headers", "problem"),
    [
        ((SNIFF, REFERRER), "clickjacking"),
        ((("X-Frame-Options", "ALLOW-FROM https://a.example"), SNIFF), "clickjacking"),
        (((CSP, "frame-ancestors *"), SNIFF), "clickjacking"),
        ((FRAME, REFERRER), "content type"),
        ((FRAME, SNIFF, ("Referrer-Policy", "unsafe-url")), "referrer"),
    ],
)
def test_hdr_03_names_each_missing_protection(
    headers: tuple[tuple[str, str], ...], problem: str
) -> None:
    finding = check_protection_headers(site(page("", *headers)))

    assert finding.status is Status.FAIL
    assert problem in finding.evidence.lower()


def test_hdr_03_is_not_tested_without_a_page() -> None:
    assert check_protection_headers(site(FAILED)).status is Status.NOT_TESTED
