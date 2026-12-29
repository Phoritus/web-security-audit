"""Runs an audit of one target."""

from collections.abc import Mapping
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from wsa.authorisation import Authorisation, NotAuthorised, Publication, permit
from wsa.checks import run_checks
from wsa.client import Limits, ScopedClient
from wsa.config import Config
from wsa.crawler import Collector
from wsa.integrations.zap import ZAP, run_active_scan
from wsa.models import Finding, Page, Status
from wsa.scope import Target
from wsa.verification import Proof, require_control

LOCAL_ACTIVE_SPEED = 100


class ScanResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    tool_version: str
    target: str
    started_at: datetime
    scan_type: Literal["passive", "passive and active"] = "passive"
    permission: str = "This computer"
    publication: Publication | None = None
    settings: Limits
    max_pages: int
    reached: bool
    pages_visited: tuple[str, ...]
    blocked_redirects: tuple[str, ...]
    stopped_early: str | None
    findings: tuple[Finding, ...]


def scan(
    target: Target,
    config: Config,
    *,
    authorisation: Authorisation | None = None,
    ca_file: Path | None = None,
    active: bool = False,
    proof: Proof | None = None,
) -> ScanResult:
    """Audit a target. A target that is not on this computer needs an authorisation.

    An active scan also needs proof of control, or a training machine.
    """
    started_at = datetime.now(UTC)
    speed = config.requests_per_second
    details: dict[str, Any] = {}
    if not target.is_local:
        if authorisation is None:
            raise NotAuthorised("Every site except localhost needs an authorisation file.")
        target = permit(authorisation, target, started_at.astimezone().date())
        speed = min(speed, authorisation.requests_per_second)
        details = {
            "permission": f"{authorisation.type}, until {authorisation.expires_on}",
            "publication": authorisation.publication,
        }
    limits = Limits(requests_per_second=speed, exclude_paths=config.exclude_paths)
    headers = authorisation.required_headers if authorisation else {}
    with ScopedClient(target, limits=limits, ca_file=ca_file, extra_headers=headers) as client:
        if active:
            require_control(client, target, authorisation, proof, started_at)
        collected = Collector(client, target, config.max_pages).collect()
        site = collected.site
        findings = run_checks(site)
        if active and (not isinstance(site.home, Page) or client.stopped):
            reason = "The passive scan could not read the site, so the active scan did not start."
            findings.append(ZAP.finding(Status.NOT_TESTED, url=site.target, evidence=reason))
        elif active:
            findings += _attack(client, target, headers, findings, config.active_scan_minutes)
    return ScanResult(
        tool_version=version("web-security-audit"),
        target=site.target,
        started_at=started_at,
        scan_type="passive and active" if active else "passive",
        settings=limits,
        **details,
        max_pages=config.max_pages,
        reached=isinstance(site.home, Page),
        pages_visited=tuple(page.url for page in site.pages),
        blocked_redirects=collected.blocked_redirects,
        stopped_early=client.stopped,
        findings=tuple(findings),
    )


def _attack(
    client: ScopedClient,
    target: Target,
    headers: Mapping[str, str],
    findings: list[Finding],
    minutes: int,
) -> list[Finding]:
    if not target.is_local:
        return run_active_scan(client, target, headers, findings, minutes)
    # Nobody else uses a site on this computer, so the scan does not need to be slow.
    fast = client.limits.model_copy(update={"requests_per_second": LOCAL_ACTIVE_SPEED})
    with ScopedClient(target, limits=fast, ca_file=client.ca_file) as local_client:
        return run_active_scan(local_client, target, headers, findings, minutes)
