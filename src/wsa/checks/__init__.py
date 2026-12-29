"""All passive checks. To add one, write a function and list it here."""

from collections.abc import Callable

from wsa.checks.content import check_external_scripts, check_mixed_content
from wsa.checks.cookies import check_session_cookies
from wsa.checks.cors import check_cors
from wsa.checks.disclosure import check_error_details, check_software_versions
from wsa.checks.headers import (
    check_content_security_policy,
    check_hsts,
    check_protection_headers,
)
from wsa.checks.libraries import check_libraries
from wsa.checks.transport import check_certificate, check_https_redirect, check_old_tls
from wsa.models import Finding, SiteSnapshot, Unavailable

CHECKS: tuple[Callable[[SiteSnapshot], Finding], ...] = (
    check_https_redirect,
    check_certificate,
    check_old_tls,
    check_hsts,
    check_content_security_policy,
    check_protection_headers,
    check_session_cookies,
    check_cors,
    check_software_versions,
    check_error_details,
    check_mixed_content,
    check_external_scripts,
    check_libraries,
)


def run_checks(site: SiteSnapshot) -> list[Finding]:
    return [check(site) for check in CHECKS]


def known_check_ids() -> set[str]:
    nothing = SiteSnapshot(target="https://example.com", home=Unavailable(reason="No scan"))
    return {finding.id for finding in run_checks(nothing)}
