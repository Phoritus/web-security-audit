import http.client
import json
import re
import subprocess
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from tests.builders import finding
from tests.conftest import LocalSite, StartSite
from wsa.client import USER_AGENT, Limits, ScopedClient
from wsa.integrations import zap
from wsa.integrations.zap import (
    ActiveScanFailed,
    build_plan,
    is_complete,
    read_alerts,
    run_active_scan,
)
from wsa.models import Finding, Severity, Status
from wsa.scope import Target

REPORT = (Path(__file__).parent / "data" / "zap-report.json").read_text(encoding="utf-8")
FINISHED = "Job activeScan finished, time taken: 00:00:30"


def alerts(*own: Finding) -> list[Finding]:
    return read_alerts(REPORT, own)


def test_an_alert_becomes_a_finding_for_a_person_to_check() -> None:
    xss = alerts()[0]

    assert (xss.id, xss.title) == ("ZAP-40012", "Cross Site Scripting (Reflected)")
    assert xss.status is Status.NEEDS_REVIEW
    assert xss.severity is Severity.HIGH
    assert xss.url == "http://localhost:3000/search"
    assert xss.why_it_matters == "An attacker's script runs. It runs in the browser."
    assert xss.how_to_fix == "Escape output."
    assert xss.reference == ("https://owasp.org/xss", "https://www.zaproxy.org/docs/alerts/40012/")


def test_the_evidence_shows_where_and_how_without_private_data() -> None:
    evidence = alerts()[0].evidence

    assert evidence.splitlines() == [
        "GET http://localhost:3000/search, parameter q, sent <script>alert(1);</script>",
        "POST http://localhost:3000/a, parameter name",
        "GET http://localhost:3000/b",
        "ZAP counted 4 cases.",
    ]
    assert "hunter2" not in evidence
    assert "secret" not in evidence


def test_repeats_and_noise_are_left_out() -> None:
    assert [alert.id for alert in alerts()] == ["ZAP-40012", "ZAP-10038-1"]
    assert [alert.id for alert in alerts(finding("HDR-02", "FAIL"))] == ["ZAP-40012"]


def test_a_server_banner_is_not_reported_twice() -> None:
    report = REPORT.replace("10038", "10009")

    found = read_alerts(report, [finding("INF-01", "FAIL")])

    assert [alert.id for alert in found] == ["ZAP-40012"]


def test_an_alert_stays_when_our_own_check_did_not_find_the_problem() -> None:
    for status in ("PASS", "NOT TESTED"):
        assert "ZAP-10038-1" in [alert.id for alert in alerts(finding("HDR-02", status))]


@pytest.mark.parametrize("text", ["", "[]", "{}", "not json", '{"site": [{"alerts": [{}]}]}'])
def test_a_broken_report_is_an_error_and_not_an_empty_result(text: str) -> None:
    with pytest.raises(ActiveScanFailed):
        read_alerts(text, ())


def plan_for(url: str = "https://example.com/shop?page=2", **limits: object) -> dict[str, object]:
    return build_plan(
        Target.parse(url),
        Limits.model_validate(limits),
        {"X-Researcher": "me"},
        ("127.0.0.1", 5000),
        minutes=7,
    )


def test_the_plan_sends_everything_through_the_gateway() -> None:
    plan = json.loads(json.dumps(plan_for()))

    assert plan["env"]["proxy"] == {"hostname": "127.0.0.1", "port": 5000}
    assert plan["env"]["contexts"][0]["urls"] == ["https://example.com/"]
    jobs = {job["type"]: job for job in plan["jobs"]}
    assert jobs["activeScan"]["parameters"]["maxScanDurationInMins"] == 7
    assert jobs["report"]["parameters"]["template"] == "traditional-json"


def test_the_plan_also_crawls_with_a_browser_before_the_attack() -> None:
    jobs = [job["type"] for job in json.loads(json.dumps(plan_for()))["jobs"]]

    assert jobs.index("spider") < jobs.index("spiderAjax") < jobs.index("activeScan")


@pytest.mark.parametrize("url", ["http://localhost:3000", "http://localhost:3000/shop"])
def test_the_crawl_starts_inside_the_context(url: str) -> None:
    plan = json.loads(json.dumps(plan_for(url)))
    root = plan["env"]["contexts"][0]["urls"][0]
    starts = [job["parameters"]["url"] for job in plan["jobs"] if "spider" in job["type"]]

    assert len(starts) == 2
    assert all(start.startswith(root) for start in starts)


def test_the_plan_names_the_tool_inside_https_too() -> None:
    plan = json.loads(json.dumps(plan_for()))
    rules = next(job["rules"] for job in plan["jobs"] if job["type"] == "replacer")

    assert {rule["matchString"]: rule["replacementString"] for rule in rules} == {
        "User-Agent": USER_AGENT,
        "X-Researcher": "me",
    }


def test_the_plan_leaves_out_excluded_paths() -> None:
    plan = json.loads(json.dumps(plan_for(exclude_paths=("/logout",))))
    patterns = plan["env"]["contexts"][0]["excludePaths"]

    def excluded(url: str) -> bool:
        return any(re.fullmatch(pattern, url) for pattern in patterns)

    assert excluded("https://example.com/logout")
    assert excluded("https://example.com/logout/now?x=1")
    assert excluded("https://example.com/logout?x=1")
    assert not excluded("https://example.com/logouts")
    assert not excluded("https://example.com/")


@pytest.mark.parametrize(
    ("output", "complete"),
    [
        ("Job activeScan finished, time taken: 00:06:59", True),
        ("Job activeScan finished, time taken: 00:07:00", False),
        ("Job activeScan finished, time taken: 01:00:00", False),
        ("Job activeScan started", False),
        ("", False),
    ],
)
def test_a_scan_that_hit_the_time_limit_is_not_complete(output: str, complete: bool) -> None:
    assert is_complete(output, minutes=7) is complete


class FakeDocker:
    """Stands in for the docker command. The real one runs in GitHub Actions."""

    def __init__(self) -> None:
        self.commands: list[list[str]] = []
        self.plan: dict[str, Any] = {}
        self.output = FINISHED
        self.report: str | None = REPORT

    def run(self, *arguments: str, timeout: float = 0) -> str:
        self.commands.append(list(arguments))
        if arguments[0] == "info":
            return "Docker Desktop\n"
        if arguments[0] == "cp" and "report" in arguments[1]:
            if self.report is None:
                raise ActiveScanFailed("Docker: no such file")
            Path(arguments[2]).write_text(self.report, encoding="utf-8")
        elif arguments[0] == "cp":
            self.plan = json.loads(Path(arguments[1]).read_text(encoding="utf-8"))
        return ""

    def start(self, name: str, log: object) -> subprocess.Popen[bytes]:
        self.commands.append(["start", name])
        self.request_the_site()
        log.write(self.output.encode())  # type: ignore[attr-defined]
        return subprocess.Popen([sys.executable, "-c", ""])

    def request_the_site(self) -> None:
        port = self.plan["env"]["proxy"]["port"]
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        connection.request("GET", self.plan["env"]["contexts"][0]["urls"][0])
        assert connection.getresponse().status == 200


@pytest.fixture
def docker(monkeypatch: pytest.MonkeyPatch) -> FakeDocker:
    fake = FakeDocker()
    monkeypatch.setattr(zap, "_docker", fake.run)
    monkeypatch.setattr(zap, "_start", fake.start)
    return fake


def run(site: LocalSite) -> list[Finding]:
    target = Target.parse(f"http://127.0.0.1:{site.port}")
    with ScopedClient(target, limits=Limits(requests_per_second=100)) as client:
        return run_active_scan(client, target, {}, (), minutes=1)


def test_a_finished_scan_reports_the_alerts_and_that_it_ran(
    start_site: StartSite, docker: FakeDocker
) -> None:
    summary, *found = run(start_site(https=False))

    assert (summary.id, summary.status) == ("ZAP", Status.PASS)
    assert "Modern Web Application" in summary.evidence
    assert [alert.id for alert in found] == ["ZAP-40012", "ZAP-10038-1"]
    assert docker.commands[-1][:2] == ["rm", "--force"]


def test_an_unfinished_scan_is_not_tested_but_keeps_its_alerts(
    start_site: StartSite, docker: FakeDocker
) -> None:
    docker.output = "Job activeScan finished, time taken: 00:01:00"

    summary, *found = run(start_site(https=False))

    assert summary.status is Status.NOT_TESTED
    assert "time limit" in summary.evidence
    assert "ran to the end" not in summary.title
    assert found


def test_a_scan_with_a_failed_job_is_not_tested(start_site: StartSite, docker: FakeDocker) -> None:
    docker.output = f"""{FINISHED}
Automation plan failures:
\tUnexpected error The starting URI does not belong to the context
"""

    summary, *found = run(start_site(https=False))

    assert summary.status is Status.NOT_TESTED
    assert "The starting URI does not belong" in summary.evidence
    assert found


def test_a_failed_scan_is_not_tested_and_the_container_is_removed(
    start_site: StartSite, docker: FakeDocker
) -> None:
    docker.report = None

    findings = run(start_site(https=False))

    assert [(item.id, item.status) for item in findings] == [("ZAP", Status.NOT_TESTED)]
    assert docker.commands[-1][:2] == ["rm", "--force"]


def test_the_scan_ends_when_the_site_asks_to_slow_down(
    start_site: StartSite, docker: FakeDocker, monkeypatch: pytest.MonkeyPatch
) -> None:
    def start_slowly(name: str, log: object) -> subprocess.Popen[bytes]:
        return subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])

    monkeypatch.setattr(zap, "HEALTH_CHECK_EVERY", timedelta(0))
    monkeypatch.setattr(zap, "_start", start_slowly)
    site = start_site(https=False)
    site.respond("/", status=429)

    findings = run(site)

    assert findings[0].status is Status.NOT_TESTED
    assert "429" in findings[0].evidence
    assert site.requests == ["/"]


def test_a_long_scan_shows_that_it_is_still_working(
    start_site: StartSite,
    docker: FakeDocker,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def start_slowly(name: str, log: object) -> subprocess.Popen[bytes]:
        return subprocess.Popen([sys.executable, "-c", "import time; time.sleep(1)"])

    monkeypatch.setattr(zap, "PROGRESS_EVERY", timedelta(seconds=0.1))
    monkeypatch.setattr(zap, "_start", start_slowly)

    run(start_site(https=False))

    assert "still working" in capsys.readouterr().err


def test_a_missing_docker_is_explained(
    start_site: StartSite, monkeypatch: pytest.MonkeyPatch
) -> None:
    def missing(*arguments: object, **options: object) -> None:
        raise FileNotFoundError("docker")

    monkeypatch.setattr(subprocess, "run", missing)

    (only,) = run(start_site(https=False))

    assert only.status is Status.NOT_TESTED
    assert "Docker" in only.evidence
