import pytest

from tests.builders import FAILED, page, site
from wsa.checks.cors import check_cors
from wsa.crawler import UNKNOWN_ORIGIN
from wsa.models import Page, Severity, Status, Unavailable

ALLOW = "Access-Control-Allow-Origin"
CREDENTIALS = ("Access-Control-Allow-Credentials", "true")


@pytest.mark.parametrize(
    ("reply", "status", "severity"),
    [
        (page(), Status.PASS, Severity.INFO),
        (page("", (ALLOW, "https://partner.example")), Status.PASS, Severity.INFO),
        (page("", (ALLOW, "https://partner.example"), CREDENTIALS), Status.PASS, Severity.INFO),
        (page("", (ALLOW, UNKNOWN_ORIGIN), CREDENTIALS), Status.FAIL, Severity.HIGH),
        (page("", (ALLOW, UNKNOWN_ORIGIN)), Status.NEEDS_REVIEW, Severity.LOW),
        (page("", (ALLOW, "*")), Status.NEEDS_REVIEW, Severity.LOW),
        # Browsers refuse this pair, but it shows that the settings are wrong.
        (page("", (ALLOW, "*"), CREDENTIALS), Status.FAIL, Severity.LOW),
        (page("", (ALLOW, "null"), CREDENTIALS), Status.FAIL, Severity.HIGH),
        (page("", (ALLOW, "null")), Status.NEEDS_REVIEW, Severity.LOW),
        (FAILED, Status.NOT_TESTED, Severity.INFO),
    ],
)
def test_cor_01(reply: Page | Unavailable, status: Status, severity: Severity) -> None:
    finding = check_cors(site(cross_origin=reply))

    assert (finding.status, finding.severity) == (status, severity)
