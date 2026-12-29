"""Runs a passive audit of one target."""

from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict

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
    settings: Limits
    max_pages: int
    reached: bool
    pages_visited: tuple[str, ...]
    blocked_redirects: tuple[str, ...]
    stopped_early: str | None
    findings: tuple[Finding, ...]


def scan(target: Target, config: Config, *, ca_file: Path | None = None) -> ScanResult:
    started_at = datetime.now(UTC)
    limits = Limits(
        requests_per_second=config.requests_per_second, exclude_paths=config.exclude_paths
    )
    with ScopedClient(target, limits=limits, ca_file=ca_file) as client:
        collected = Collector(client, target, config.max_pages).collect()
    site = collected.site
    return ScanResult(
        tool_version=version("web-security-audit"),
        target=site.target,
        started_at=started_at,
        settings=limits,
        max_pages=config.max_pages,
        reached=isinstance(site.home, Page),
        pages_visited=tuple(page.url for page in site.pages),
        blocked_redirects=collected.blocked_redirects,
        stopped_early=client.stopped,
        findings=tuple(run_checks(site)),
    )
