"""All passive checks. To add one, write a function and list it here."""

from collections.abc import Callable

from wsa.checks.headers import check_hsts
from wsa.models import Finding, SiteSnapshot

CHECKS: tuple[Callable[[SiteSnapshot], Finding], ...] = (check_hsts,)


def run_checks(site: SiteSnapshot) -> list[Finding]:
    return [check(site) for check in CHECKS]
