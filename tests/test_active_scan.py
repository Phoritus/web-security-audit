"""The active scan from the command line, with ZAP replaced by a recorder."""

import json
from datetime import UTC, date, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from tests.builders import finding, result
from tests.conftest import StartSite
from wsa import client, scan, verification
from wsa.cli import app
from wsa.compare import compare
from wsa.models import Finding
from wsa.verification import Proof


@pytest.fixture
def zap_runs(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    runs: list[str] = []

    def record(*arguments: object, **options: object) -> list[Finding]:
        runs.append(str(arguments[1]))
        return [finding("ZAP", "PASS"), finding("ZAP-40012", "NEEDS REVIEW", "HIGH")]

    monkeypatch.setattr(scan, "run_active_scan", record)
    return runs


def permission(folder: Path, kind: str, host: str) -> list[str]:
    path = folder / "authorisation.yaml"
    fields = {
        "type": kind,
        "program": "Program",
        "policy_url": "https://example.com/policy",
        "policy_read_on": str(date(2026, 1, 1)),
        "expires_on": str(date(2099, 1, 1)),
        "in_scope": [host],
        "automated_tools_allowed": True,
    }
    path.write_text(json.dumps(fields), encoding="utf-8")
    return ["--auth", str(path)]


def test_scans_a_site_on_this_computer(start_site: StartSite, zap_runs: list[str]) -> None:
    site = start_site(https=False)
    settings = site.ca_file.with_name("settings.yaml")
    settings.write_text("requests_per_second: 10", encoding="utf-8")

    done = CliRunner().invoke(
        app, ["scan", f"http://127.0.0.1:{site.port}", "--active", "--config", str(settings)]
    )

    assert done.exit_code == 0
    assert len(zap_runs) == 1
    assert "sends test attacks" in done.stderr
    scanned = json.loads(done.stdout)
    assert scanned["scan_type"] == "passive and active"
    assert {"ZAP", "ZAP-40012", "HDR-02"} <= {item["id"] for item in scanned["findings"]}


def test_a_normal_scan_never_starts_zap(start_site: StartSite, zap_runs: list[str]) -> None:
    site = start_site(https=False)
    settings = site.ca_file.with_name("settings.yaml")
    settings.write_text("requests_per_second: 10", encoding="utf-8")

    CliRunner().invoke(app, ["scan", f"http://127.0.0.1:{site.port}", "--config", str(settings)])

    assert zap_runs == []


@pytest.mark.parametrize(
    ("kind", "host", "reason"),
    [
        (None, "example.com", "authorisation file"),
        ("own_site", "example.com", "wsa verify"),
        ("written_permission", "example.com", "wsa verify"),
        ("bug_bounty", "example.com", "bug bounty"),
        ("training", "93.184.216.34", "private IP"),
    ],
)
@pytest.mark.parametrize("with_proof", [False, True])
def test_an_unverified_site_is_refused_before_any_request(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    zap_runs: list[str],
    kind: str | None,
    host: str,
    reason: str,
    with_proof: bool,
) -> None:
    def no_network(*arguments: object, **options: object) -> None:
        raise OSError("this test must not use the network")

    monkeypatch.setattr(client.socket, "getaddrinfo", no_network)
    monkeypatch.setattr(client.socket, "create_connection", no_network)
    monkeypatch.setattr(verification, "read_txt_records", lambda name: [])
    proof = tmp_path / "proof.json"
    if with_proof:
        proof.write_text(Proof.create(host, datetime.now(UTC)).model_dump_json(), encoding="utf-8")
    command = ["scan", f"https://{host}", "--active", "--proof", str(proof)]

    done = CliRunner().invoke(app, command + (permission(tmp_path, kind, host) if kind else []))

    assert done.exit_code == 2
    if with_proof and reason == "wsa verify":
        reason = "was not found"
    assert reason.lower() in done.output.lower()
    assert zap_runs == []


def test_compare_calls_an_alert_fixed_only_after_a_complete_active_scan() -> None:
    before = result(finding("ZAP-40012", "NEEDS REVIEW"))

    def group(*after: Finding) -> tuple[int, int]:
        changes = compare(before, result(*after))
        return len(changes.fixed), len(changes.not_confirmed)

    assert group(finding("ZAP", "PASS")) == (1, 0)
    assert group(finding("ZAP", "NOT TESTED")) == (0, 1)
    assert group() == (0, 1)
