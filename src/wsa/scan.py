"""Runs a passive audit of one target."""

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
from wsa.models import Finding, Page
from wsa.scope import Target


class ScanResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    tool_version: str
    target: str
    started_at: datetime
    scan_type: Literal["passive"] = "passive"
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
) -> ScanResult:
    """Audit a target. A target that is not on this computer needs an authorisation."""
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
        collected = Collector(client, target, config.max_pages).collect()
    site = collected.site
    return ScanResult(
        tool_version=version("web-security-audit"),
        target=site.target,
        started_at=started_at,
        settings=limits,
        **details,
        max_pages=config.max_pages,
        reached=isinstance(site.home, Page),
        pages_visited=tuple(page.url for page in site.pages),
        blocked_redirects=collected.blocked_redirects,
        stopped_early=client.stopped,
        findings=tuple(run_checks(site)),
    )
