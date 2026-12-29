"""Runs a passive audit of one target."""

from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict

from wsa.checks import run_checks
from wsa.client import FetchError, Limits, ScopedClient, url_for_report
from wsa.models import Finding, SiteSnapshot
from wsa.scope import Target


class ScanResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    tool_version: str
    target: str
    started_at: datetime
    scan_type: Literal["passive"] = "passive"
    settings: Limits
    reached: bool
    blocked_redirects: tuple[str, ...]
    findings: tuple[Finding, ...]


def scan(target: Target, *, ca_file: Path | None = None) -> ScanResult:
    started_at = datetime.now(UTC)
    limits = Limits()
    address = url_for_report(target.url)
    blocked: tuple[str, ...] = ()
    with ScopedClient(target, limits=limits, ca_file=ca_file) as client:
        try:
            reply = client.get(target.url)
        except FetchError as error:
            site = SiteSnapshot(target=address, home_error=str(error))
        else:
            site = SiteSnapshot(target=address, home=reply.page)
            if reply.blocked_redirect is not None:
                blocked = (reply.blocked_redirect,)
    return ScanResult(
        tool_version=version("web-security-audit"),
        target=address,
        started_at=started_at,
        settings=limits,
        reached=site.home is not None,
        blocked_redirects=blocked,
        findings=tuple(run_checks(site)),
    )
