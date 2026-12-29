import pytest

from tests.builders import FAILED, page, site
from wsa.checks.cookies import check_session_cookies
from wsa.models import Severity, SiteSnapshot, Status


def with_cookies(*cookies: str, url: str = "https://example.com/") -> SiteSnapshot:
    return site(page("", *(("Set-Cookie", cookie) for cookie in cookies), url=url))


@pytest.mark.parametrize(
    "cookie",
    [
        "session=abc; Secure; HttpOnly; SameSite=Lax",
        "PHPSESSID=abc; path=/; secure; httponly; samesite=STRICT",
        "__Host-auth_token=abc; Path=/; HttpOnly; Secure; SameSite=Lax",
    ],
)
def test_cke_01_passes_a_protected_session_cookie(cookie: str) -> None:
    assert check_session_cookies(with_cookies(cookie)).status is Status.PASS


@pytest.mark.parametrize(
    ("cookie", "missing", "severity"),
    [
        ("sid=abc; HttpOnly; SameSite=Lax", "Secure", Severity.MEDIUM),
        ("sid=abc; Secure; SameSite=Lax", "HttpOnly", Severity.MEDIUM),
        ("sid=abc; Secure; HttpOnly", "SameSite", Severity.LOW),
        ("sid=abc; Secure; HttpOnly; SameSite=None", "SameSite", Severity.LOW),
        ("sid=abc; Secure; HttpOnly; SameSite=Whatever", "SameSite", Severity.LOW),
        ("sid=abc; Comment=Secure; HttpOnly; SameSite=Lax", "Secure", Severity.MEDIUM),
    ],
)
def test_cke_01_names_the_missing_protection(cookie: str, missing: str, severity: Severity) -> None:
    finding = check_session_cookies(with_cookies(cookie))

    assert finding.status is Status.FAIL
    assert finding.severity is severity
    assert missing in finding.evidence


def test_cke_01_never_shows_a_cookie_value() -> None:
    finding = check_session_cookies(with_cookies("sid=TOPSECRET", "other=ALSOSECRET"))
    assert "SECRET" not in finding.model_dump_json()


@pytest.mark.parametrize(
    "cookies",
    [
        (),
        ("theme=dark",),
        ("csrftoken=abc",),  # Pages must be able to read this one
        ("sid=; Max-Age=0",),  # The site is deleting the cookie
    ],
)
def test_cke_01_is_not_tested_when_no_session_cookie_was_seen(cookies: tuple[str, ...]) -> None:
    assert check_session_cookies(with_cookies(*cookies)).status is Status.NOT_TESTED


def test_cke_01_reports_a_weak_cookie_even_when_another_is_fine() -> None:
    snapshot = with_cookies("session=a; Secure; HttpOnly; SameSite=Lax", "auth=b")
    assert check_session_cookies(snapshot).status is Status.FAIL


def test_cke_01_cannot_judge_secure_over_plain_http() -> None:
    url = "http://localhost:3000/"
    good = with_cookies("sid=a; HttpOnly; SameSite=Lax", url=url)
    bad = with_cookies("sid=a; SameSite=Lax", url=url)

    assert check_session_cookies(good).status is Status.NEEDS_REVIEW
    assert check_session_cookies(bad).status is Status.FAIL


def test_cke_01_sees_cookies_set_during_a_redirect() -> None:
    redirect = page("", ("Set-Cookie", "sid=a"), status_code=302)
    assert check_session_cookies(site(responses=(redirect, page()))).status is Status.FAIL


def test_cke_01_is_not_tested_when_the_site_was_unreachable() -> None:
    finding = check_session_cookies(site(FAILED))

    assert finding.status is Status.NOT_TESTED
    assert "timed out" in finding.evidence


@pytest.mark.parametrize(
    ("cookie", "expected"),
    [
        # Found on Gitea 1.4.0: the name says nothing, but the rest looks like a session.
        ("i_like_gitea=4f1c2a9b77d0e3c5; Path=/; HttpOnly", Status.NEEDS_REVIEW),
        ("i_like_gitea=4f1c2a9b77d0e3c5; Secure; HttpOnly; SameSite=Lax", Status.NOT_TESTED),
        ("_ga=GA1.2.1234567890.1234567890; Path=/", Status.NOT_TESTED),
        ("lang=en-US; Path=/; HttpOnly", Status.NOT_TESTED),
        ("_csrf=4f1c2a9b77d0e3c5; Path=/; HttpOnly", Status.NOT_TESTED),
    ],
)
def test_cke_01_asks_for_review_of_a_cookie_that_behaves_like_a_session(
    cookie: str, expected: Status
) -> None:
    assert check_session_cookies(with_cookies(cookie)).status is expected
