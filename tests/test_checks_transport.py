import ssl
import warnings
from datetime import UTC, datetime, timedelta

import pytest

from tests.builders import FAILED, page, site
from tests.conftest import StartSite
from wsa.checks.transport import check_certificate, check_https_redirect, check_old_tls
from wsa.client import Limits, ScopedClient
from wsa.crawler import Collector
from wsa.models import (
    Certificate,
    OldTlsAttempt,
    OldTlsOutcome,
    SiteSnapshot,
    Status,
    Unavailable,
)
from wsa.scope import Target

HTTP = "http://example.com/"
REFUSED = Unavailable(reason="refused", refused=True)


def redirect(location: str, url: str = HTTP) -> object:
    return page("", ("Location", location), url=url, status_code=301)


@pytest.mark.parametrize(
    ("plain_http", "https", "expected"),
    [
        (redirect("https://example.com/"), page(), Status.PASS),
        (redirect("https://www.example.com/"), page(), Status.PASS),
        (redirect("HTTPS://example.com/"), page(), Status.PASS),
        (REFUSED, page(), Status.PASS),
        (page(url=HTTP), page(), Status.FAIL),
        (redirect("/home"), page(), Status.FAIL),
        (redirect("http://www.example.com/"), page(), Status.FAIL),
        (page(url=HTTP), REFUSED, Status.FAIL),
        (FAILED, page(), Status.NOT_TESTED),
        (page(url=HTTP), FAILED, Status.NOT_TESTED),
        (REFUSED, REFUSED, Status.NOT_TESTED),
        (None, None, Status.NOT_TESTED),
    ],
)
def test_tls_01(plain_http: object, https: object, expected: Status) -> None:
    assert check_https_redirect(site(plain_http=plain_http, https=https)).status is expected


def test_tls_01_does_not_apply_to_plain_http_on_localhost() -> None:
    url = "http://localhost:3000/"
    assert check_https_redirect(site(page(url=url), target=url)).status is Status.NOT_APPLICABLE


def certificate(*, age_days: float, days_left: float) -> Certificate:
    now = datetime.now(UTC)
    return Certificate(
        not_before=now - timedelta(days=age_days), not_after=now + timedelta(days=days_left)
    )


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (certificate(age_days=10, days_left=80), Status.PASS),
        (certificate(age_days=80, days_left=10), Status.FAIL),
        (certificate(age_days=2, days_left=4), Status.PASS),  # Six-day certificate
        (certificate(age_days=5.5, days_left=0.5), Status.FAIL),
        (Unavailable(reason="The certificate is not valid: expired"), Status.FAIL),
        (FAILED, Status.NOT_TESTED),
        (None, Status.NOT_APPLICABLE),
    ],
)
def test_tls_02(value: Certificate | Unavailable | None, expected: Status) -> None:
    assert check_certificate(site(certificate=value)).status is expected


@pytest.mark.parametrize(
    ("outcomes", "expected"),
    [
        (("REFUSED", "REFUSED"), Status.PASS),
        (("ACCEPTED", "REFUSED"), Status.FAIL),
        (("UNKNOWN", "ACCEPTED"), Status.FAIL),
        (("REFUSED", "UNKNOWN"), Status.NOT_TESTED),
        (("UNKNOWN", "UNKNOWN"), Status.NOT_TESTED),
        ((), Status.NOT_APPLICABLE),
    ],
)
def test_tls_03(outcomes: tuple[str, ...], expected: Status) -> None:
    attempts = tuple(
        OldTlsAttempt(version=name, outcome=OldTlsOutcome(outcome))
        for name, outcome in zip(("TLS 1.0", "TLS 1.1"), outcomes, strict=False)
    )
    assert check_old_tls(site(old_tls=attempts)).status is expected


def snapshot_of(start_site: StartSite, **options: object) -> SiteSnapshot:
    local = start_site(**options)
    target = Target.parse(f"https://localhost:{local.port}")
    limits = Limits(requests_per_second=1000)
    with ScopedClient(target, limits=limits, ca_file=local.ca_file) as client:
        return Collector(client, target, max_pages=1).collect().site


def test_tls_03_detects_a_real_server_that_accepts_old_versions(start_site: StartSite) -> None:
    def allow_old_versions(context: ssl.SSLContext) -> None:
        context.set_ciphers("ALL:@SECLEVEL=0")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = ssl.TLSVersion.TLSv1

    snapshot = snapshot_of(start_site, configure_tls=allow_old_versions)

    assert [attempt.outcome for attempt in snapshot.old_tls] == ["ACCEPTED", "ACCEPTED"]
    assert check_old_tls(snapshot).status is Status.FAIL


def test_tls_03_passes_a_real_server_that_refuses_old_versions(start_site: StartSite) -> None:
    snapshot = snapshot_of(start_site)

    assert [attempt.outcome for attempt in snapshot.old_tls] == ["REFUSED", "REFUSED"]
    assert check_old_tls(snapshot).status is Status.PASS


def test_tls_03_is_not_tested_when_this_machine_cannot_use_old_versions(
    start_site: StartSite, monkeypatch: pytest.MonkeyPatch
) -> None:
    def modern_only(version: ssl.TLSVersion) -> ssl.SSLContext:
        context = ssl.create_default_context()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = version
            context.maximum_version = version
        return context

    monkeypatch.setattr("wsa.tls._old_tls_context", modern_only)

    assert check_old_tls(snapshot_of(start_site)).status is Status.NOT_TESTED


def test_tls_02_reads_a_real_certificate(start_site: StartSite) -> None:
    assert check_certificate(snapshot_of(start_site)).status is Status.PASS


def test_tls_02_fails_a_real_certificate_for_another_host(start_site: StartSite) -> None:
    finding = check_certificate(snapshot_of(start_site, certificate_for="other.example"))

    assert finding.status is Status.FAIL
    assert "localhost" in finding.evidence
