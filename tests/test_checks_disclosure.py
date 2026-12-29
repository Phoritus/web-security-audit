import pytest

from tests.builders import FAILED, page, site
from wsa.checks.disclosure import check_error_details, check_software_versions
from wsa.models import Page, Status


@pytest.mark.parametrize(
    "header",
    [
        ("Server", "nginx/1.18.0"),
        ("Server", "Apache/2.4.41 (Ubuntu)"),
        ("X-Powered-By", "PHP/7.4.3"),
        ("X-AspNet-Version", "4.0.30319"),
    ],
)
def test_inf_01_fails_when_a_header_shows_an_exact_version(header: tuple[str, str]) -> None:
    finding = check_software_versions(site(page("", header)))

    assert finding.status is Status.FAIL
    assert header[1] in finding.evidence


def test_inf_01_reads_the_generator_tag() -> None:
    home = page('<meta name="generator" content="WordPress 6.1.1">')
    assert check_software_versions(site(home)).status is Status.FAIL


@pytest.mark.parametrize(
    "header", [("Server", "cloudflare"), ("X-Powered-By", "Express"), ("Date", "1.2.3")]
)
def test_inf_01_passes_when_no_version_is_shown(header: tuple[str, str]) -> None:
    assert check_software_versions(site(page("", header))).status is Status.PASS


def test_inf_01_is_not_tested_without_a_response() -> None:
    assert check_software_versions(site(FAILED)).status is Status.NOT_TESTED


@pytest.mark.parametrize(
    "body",
    [
        'Traceback (most recent call last):\n  File "/srv/app/main.py", line 3, in home',
        "Error: no\n    at Layer.handle (/usr/src/app/node_modules/express/lib/layer.js:95:5)",
        "java.lang.NullPointerException\n\tat com.shop.Cart.total(Cart.java:42)",
        "<b>Fatal error</b>: Uncaught Error in <b>/var/www/html/a.php</b> on line <b>3</b>",
        "at Shop.Cart.Total() in C:\\inetpub\\shop\\Cart.cs:line 42",
        "You're seeing this error because you have <code>DEBUG = True</code>",
        "Not found: /home/deploy/site/public/x.html",
    ],
)
def test_inf_02_fails_when_an_error_page_shows_internal_details(body: str) -> None:
    missing = page(body, status_code=404)
    assert check_error_details(site(missing_page=missing)).status is Status.FAIL


@pytest.mark.parametrize(
    "body",
    [
        "<h1>Page not found</h1>",
        "Error at checkout. Look at our home page.",
        'See <a href="/home/help/">help</a> and <a href="/var/">variables</a>',
    ],
)
def test_inf_02_passes_a_plain_error_page(body: str) -> None:
    missing = page(body, status_code=404)
    assert check_error_details(site(missing_page=missing)).status is Status.PASS


def test_inf_02_also_looks_at_errors_met_while_crawling() -> None:
    broken = page("Traceback (most recent call last):", status_code=500)
    snapshot = site(missing_page=page(status_code=404), responses=(page(), broken))
    assert check_error_details(snapshot).status is Status.FAIL


def test_inf_02_ignores_ordinary_pages_that_discuss_errors() -> None:
    article = page("How to read 'Traceback (most recent call last):'")
    snapshot = site(article, missing_page=page(status_code=404))
    assert check_error_details(snapshot).status is Status.PASS


def test_inf_02_hides_secrets_in_its_evidence() -> None:
    body = "Fatal error: login failed password=hunter2 for ann@example.com in /var/www/a.php"
    finding = check_error_details(site(missing_page=page(body, status_code=500)))

    assert finding.status is Status.FAIL
    assert "hunter2" not in finding.evidence
    assert "ann@example.com" not in finding.evidence


def test_inf_02_is_not_tested_when_the_request_failed() -> None:
    assert check_error_details(site(missing_page=FAILED)).status is Status.NOT_TESTED


def test_inf_01_does_not_depend_on_the_page_type() -> None:
    script = Page(
        url="https://example.com/a.js", status_code=200, headers=(("Server", "nginx/1.25.3"),)
    )
    assert check_software_versions(site(responses=(page(), script))).status is Status.FAIL


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        # Found on Gitea 1.4.0.
        ("<footer>© Gitea Version: 1.4.0 Page: 3ms</footer>", Status.NEEDS_REVIEW),
        ("<footer>Powered by phpBB 3.0.11</footer>", Status.NEEDS_REVIEW),
        ("<footer>© 2026 Shop. Open 9.30 to 17.00</footer>", Status.PASS),
        ("<p>We released version 2.0 of our app</p>", Status.PASS),
    ],
)
def test_inf_01_asks_for_review_of_a_version_in_the_footer(body: str, expected: Status) -> None:
    assert check_software_versions(site(page(body))).status is expected
