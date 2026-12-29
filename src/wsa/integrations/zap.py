"""Runs OWASP ZAP in Docker and turns its alerts into findings."""

import json
import re
import subprocess  # nosec B404
import sys
import time
from collections.abc import Mapping, Sequence
from contextlib import suppress
from datetime import timedelta
from pathlib import Path
from secrets import token_hex
from tempfile import TemporaryDirectory
from typing import IO, Any

import httpx
from bs4 import BeautifulSoup
from pydantic import BaseModel, Field, ValidationError

from wsa.client import USER_AGENT, FetchError, Limits, ScopedClient, url_for_report
from wsa.integrations.gateway import Gateway
from wsa.models import CheckInfo, Confidence, Finding, Severity, Status
from wsa.scope import DEFAULT_PORTS, Target

IMAGE = "zaproxy/zap-stable:2.17.1"
HOME = "/home/zap"
HEALTH_CHECK_EVERY = timedelta(seconds=15)
PROGRESS_EVERY = timedelta(minutes=1)
CRAWL_MINUTES = 2
EXTRA_MINUTES = 8
"""Time for the start, the crawl and the report, on top of the attack time."""

SEVERITIES = (Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH)
CONFIDENCES = {2: Confidence.MEDIUM, 3: Confidence.HIGH, 4: Confidence.HIGH}
FALSE_POSITIVE = 0
SHOWN_CASES = 3
SHOWN_HOSTS = 10

ALREADY_CHECKED = {
    "10003": "LIB-01",
    "10009": "INF-01",
    "10010": "CKE-01",
    "10011": "CKE-01",
    "10017": "CNT-02",
    "10020": "HDR-03",
    "10021": "HDR-03",
    "10035": "HDR-01",
    "10036": "INF-01",
    "10037": "INF-01",
    "10038": "HDR-02",
    "10040": "CNT-01",
    "10054": "CKE-01",
    "10055": "HDR-02",
    "10098": "COR-01",
    "90003": "CNT-02",
    "90022": "INF-02",
}
"""ZAP rules that ask the same question as one of our checks."""

ZAP = CheckInfo(
    id="ZAP",
    title="Active scan with OWASP ZAP",
    problem="The active scan did not finish",
    why_it_matters="Some problems show only when a scanner sends test attacks.",
    how_to_fix="Nothing to fix. Look at each ZAP alert by hand.",
    how_to_retest="Run the active scan again.",
    reference=("https://www.zaproxy.org/docs/",),
)


class ActiveScanFailed(Exception):
    """ZAP gave no usable result. The message is safe to show in a report."""


class _Case(BaseModel):
    uri: str
    method: str = ""
    param: str = ""
    attack: str = ""


class _Alert(BaseModel):
    pluginid: str = Field(pattern=r"^-?\d+$")
    ref: str = Field(alias="alertRef", pattern=r"^[\w-]+$")
    name: str
    risk: int = Field(alias="riskcode", ge=0, le=3)
    confidence: int
    desc: str = ""
    solution: str = ""
    reference: str = ""
    count: int = 0
    instances: tuple[_Case, ...] = ()


class _Site(BaseModel):
    alerts: tuple[_Alert, ...]


class _Report(BaseModel):
    site: tuple[_Site, ...]

    @property
    def alerts(self) -> list[_Alert]:
        return [
            alert
            for site in self.site
            for alert in site.alerts
            if alert.confidence != FALSE_POSITIVE
        ]


def run_active_scan(
    client: ScopedClient,
    target: Target,
    headers: Mapping[str, str],
    own_findings: Sequence[Finding],
    minutes: int,
) -> list[Finding]:
    """Attack the target with ZAP. Call this only after `require_control`."""
    site = url_for_report(target.url)
    try:
        with Gateway(client) as gateway:
            output, report = _run_zap(client, target, headers, gateway.port, minutes)
        if gateway.passed == 0:
            raise ActiveScanFailed("ZAP did not reach the site.")
        alerts = read_alerts(report, own_findings)
        notes = _informational(report)
    except ActiveScanFailed as error:
        return [ZAP.finding(Status.NOT_TESTED, url=site, evidence=str(error))]

    evidence = f"The gateway passed about {gateway.passed} requests to the site."
    if gateway.blocked:
        hosts = sorted(gateway.blocked_hosts)
        names = ", ".join(hosts[:SHOWN_HOSTS]) + (", ..." if len(hosts) > SHOWN_HOSTS else "")
        evidence += f" It blocked {gateway.blocked} that were out of scope: {names or 'no host'}."
    if notes:
        evidence += f"\nZAP also noted, for information: {', '.join(notes)}."
    status = Status.PASS
    if not is_complete(output, minutes):
        status = Status.NOT_TESTED
        evidence = (
            f"ZAP reached the time limit of {minutes} minutes, so it is incomplete. {evidence}"
        )
    failures = failed_jobs(output)
    if failures:
        status = Status.NOT_TESTED
        evidence = f"Part of the scan failed. ZAP says: {'; '.join(failures)}\n{evidence}"
    return [ZAP.finding(status, url=site, evidence=evidence), *alerts]


def build_plan(
    target: Target,
    limits: Limits,
    headers: Mapping[str, str],
    gateway: tuple[str, int],
    minutes: int,
) -> dict[str, Any]:
    """Describe the scan in the format of ZAP's Automation Framework."""
    port = None if target.port == DEFAULT_PORTS[target.url.scheme] else target.port
    root = str(target.url.copy_with(port=port, raw_path=b"/", fragment=None))
    # ZAP rejects an address without the slash, because the context starts with one.
    start = str(target.url.copy_with(port=port, raw_path=target.url.raw_path, fragment=None))
    excluded = [
        f"{re.escape(root.rstrip('/') + path.rstrip('/'))}([/?].*)?"
        for path in limits.exclude_paths
    ]
    # More threads would only wait for the gateway's speed limit.
    threads = 8 if target.is_local else 1
    return {
        "env": {
            "contexts": [{"name": "target", "urls": [root], "excludePaths": excluded}],
            "proxy": {"hostname": gateway[0], "port": gateway[1]},
            "parameters": {"failOnError": False, "progressToStdout": True},
        },
        "jobs": [
            {
                "type": "replacer",
                "rules": [
                    {
                        "description": name,
                        "matchType": "req_header",
                        "matchString": name,
                        "replacementString": value,
                    }
                    for name, value in {"User-Agent": USER_AGENT, **headers}.items()
                ],
            },
            {
                "type": "spider",
                "parameters": {
                    "url": start,
                    "maxDuration": CRAWL_MINUTES,
                    "threadCount": threads,
                },
            },
            # Pages that JavaScript builds call addresses that only a browser discovers.
            {
                "type": "spiderAjax",
                "parameters": {
                    "url": start,
                    "maxDuration": CRAWL_MINUTES,
                    "browserId": "firefox-headless",
                    "numberOfBrowsers": 1,
                },
            },
            {"type": "passiveScan-wait", "parameters": {"maxDuration": 1}},
            {
                "type": "activeScan",
                "parameters": {"maxScanDurationInMins": minutes, "threadPerHost": threads},
                # This rule only repeats requests under the names of other browsers.
                "policyDefinition": {"rules": [{"id": 10104, "threshold": "Off"}]},
            },
            {"type": "passiveScan-wait", "parameters": {"maxDuration": 1}},
            {
                "type": "report",
                "alwaysRun": True,
                "parameters": {
                    "template": "traditional-json",
                    "reportDir": HOME,
                    "reportFile": "report.json",
                },
            },
        ],
    }


def is_complete(output: str, minutes: int) -> bool:
    """Tell whether the attack ended by itself, before its time limit."""
    taken = re.search(r"Job activeScan finished, time taken: (\d+):(\d+):(\d+)", output)
    if taken is None:
        return False
    hours, mins, seconds = map(int, taken.groups())
    return timedelta(hours=hours, minutes=mins, seconds=seconds) < timedelta(minutes=minutes)


def failed_jobs(output: str) -> list[str]:
    """Return what ZAP lists under its last heading. ZAP writes a report even after a failure."""
    _, heading, failures = output.partition("Automation plan failures:")
    lines = failures.splitlines() if heading else []
    return [line.strip() for line in lines if line.startswith("\t")]


def read_alerts(text: str, own_findings: Sequence[Finding]) -> list[Finding]:
    """Turn ZAP's report into findings, without repeats of what our checks already found."""
    known = {
        finding.id
        for finding in own_findings
        if finding.status in {Status.FAIL, Status.NEEDS_REVIEW}
    }
    grouped: dict[str, list[_Alert]] = {}
    for alert in _parse(text).alerts:
        if alert.risk > 0 and ALREADY_CHECKED.get(alert.pluginid) not in known:
            grouped.setdefault(alert.ref, []).append(alert)
    return [_to_finding(alerts) for alerts in grouped.values()]


def _parse(text: str) -> _Report:
    try:
        return _Report.model_validate_json(text)
    except ValidationError:
        raise ActiveScanFailed("ZAP's report could not be read.") from None


def _informational(text: str) -> list[str]:
    return sorted({_plain(alert.name) for alert in _parse(text).alerts if alert.risk == 0})


def _to_finding(alerts: Sequence[_Alert]) -> Finding:
    first = alerts[0]
    cases = [case for alert in alerts for case in alert.instances]
    lines = list(dict.fromkeys(map(_describe, cases)))[:SHOWN_CASES]
    total = sum(alert.count for alert in alerts)
    if total > len(lines):
        lines.append(f"ZAP counted {total} cases.")
    links = [link for link in _plain(first.reference).split() if link.startswith("https://")]
    return Finding(
        id=f"ZAP-{first.ref}",
        title=_plain(first.name),
        status=Status.NEEDS_REVIEW,
        severity=SEVERITIES[first.risk],
        confidence=CONFIDENCES.get(first.confidence, Confidence.LOW),
        url=_address(cases[0].uri) if cases else "",
        evidence="\n".join(lines),
        why_it_matters=_plain(first.desc) or "ZAP gives no explanation.",
        how_to_fix=_plain(first.solution) or "ZAP gives no advice.",
        how_to_retest="Repeat the request by hand first. After a fix, run the active scan again.",
        reference=(*links[:3], f"https://www.zaproxy.org/docs/alerts/{first.ref}/"),
    )


def _describe(case: _Case) -> str:
    """Show where an alert came from. ZAP's own evidence can quote private page content."""
    text = f"{case.method} {_address(case.uri)}"
    if case.param:
        text += f", parameter {_plain(case.param)}"
    if case.attack:
        text += f", sent {_shorten(case.attack)}"
    return text


def _shorten(text: str) -> str:
    return text if len(text) <= 200 else f"{text[:200]}..."


def _address(uri: str) -> str:
    try:
        return url_for_report(httpx.URL(uri))
    except httpx.InvalidURL:
        return "(invalid address)"


def _plain(html: str) -> str:
    return " ".join(BeautifulSoup(html, "html.parser").get_text(" ").split())


def _run_zap(
    client: ScopedClient, target: Target, headers: Mapping[str, str], port: int, minutes: int
) -> tuple[str, str]:
    """Run ZAP in a container and return its output and its report."""
    # Docker Desktop runs containers in a virtual machine with a special name for this computer.
    in_desktop = "Docker Desktop" in _docker("info", "--format", "{{.OperatingSystem}}", timeout=20)
    host = "host.docker.internal" if in_desktop else "127.0.0.1"
    network = () if in_desktop else ("--network", "host")
    name = f"wsa-zap-{token_hex(6)}"
    plan = build_plan(target, client.limits, headers, (host, port), minutes)

    with TemporaryDirectory(prefix="wsa-") as folder:
        plan_file, log_file = Path(folder, "plan.yaml"), Path(folder, "output.txt")
        report_file = Path(folder, "report.json")
        # Every JSON document is also valid YAML.
        plan_file.write_text(json.dumps(plan), encoding="utf-8")
        try:
            _docker(
                "create", "--name", name, *network, "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", IMAGE,
                "zap.sh", "-cmd", "-silent", "-autorun", f"{HOME}/plan.yaml",
                timeout=900,
            )  # fmt: skip
            _docker("cp", str(plan_file), f"{name}:{HOME}/plan.yaml", timeout=60)
            with log_file.open("wb") as log:
                process = _start(name, log)
                try:
                    _wait(process, client, target, minutes + EXTRA_MINUTES)
                finally:
                    process.kill()
                    process.wait()
            output = log_file.read_text(encoding="utf-8", errors="replace")
            _docker("cp", f"{name}:{HOME}/report.json", str(report_file), timeout=60)
            return output, report_file.read_text(encoding="utf-8")
        finally:
            _remove(name)


def _wait(
    process: subprocess.Popen[bytes], client: ScopedClient, target: Target, minutes: int
) -> None:
    """Wait for ZAP, and look at the site regularly. End the scan if the site is in trouble."""
    started = time.monotonic()
    deadline = started + minutes * 60
    next_message = started + PROGRESS_EVERY.total_seconds()
    next_look = time.monotonic() + HEALTH_CHECK_EVERY.total_seconds()
    while process.poll() is None:
        if time.monotonic() > deadline:
            raise ActiveScanFailed(f"ZAP did not finish in {minutes} minutes.")
        if time.monotonic() >= next_look:
            with suppress(FetchError):  # The client counts the errors.
                client.get(target.url)
            next_look = time.monotonic() + HEALTH_CHECK_EVERY.total_seconds()
        if time.monotonic() >= next_message:
            passed = round((time.monotonic() - started) / 60)
            print(f"ZAP is still working: {passed} of at most {minutes} minutes.", file=sys.stderr)
            next_message = time.monotonic() + PROGRESS_EVERY.total_seconds()
        if client.stopped:
            raise ActiveScanFailed(f"The active scan stopped early. {client.stopped}")
        time.sleep(0.2)


def _start(name: str, log: IO[bytes]) -> subprocess.Popen[bytes]:
    return subprocess.Popen(  # noqa: S603  # nosec B603 B607
        ["docker", "start", "--attach", name],  # noqa: S607
        stdout=log,
        stderr=subprocess.STDOUT,
    )


def _remove(name: str) -> None:
    # This fails if the container was never created or Docker stopped working.
    with suppress(ActiveScanFailed):
        _docker("rm", "--force", name, timeout=60)


def _docker(*arguments: str, timeout: float) -> str:
    try:
        done = subprocess.run(  # noqa: S603  # nosec B603 B607
            ["docker", *arguments],  # noqa: S607
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=True,
        )
    except FileNotFoundError:
        raise ActiveScanFailed("Docker is not installed. ZAP runs in Docker.") from None
    except subprocess.TimeoutExpired:
        raise ActiveScanFailed("Docker did not answer in time. Check that it is running.") from None
    except subprocess.CalledProcessError as error:
        reason = (error.stderr or "").strip().splitlines()[-1:] or ["no reason given"]
        raise ActiveScanFailed(f"Docker: {reason[0]}") from None
    return done.stdout
