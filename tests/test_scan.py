"""End to end: the real scope check, a real local server and the real command."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from tests.conftest import StartSite
from wsa.cli import app

HSTS = [("Strict-Transport-Security", "max-age=31536000")]


@pytest.mark.parametrize(("headers", "expected"), [(HSTS, "PASS"), ([], "FAIL")])
def test_scan_reports_hsts_on_a_local_https_site(
    start_site: StartSite, tmp_path: Path, headers: list[tuple[str, str]], expected: str
) -> None:
    site = start_site()
    site.respond("/", headers=headers)
    output = tmp_path / "out.json"
    url = f"https://localhost:{site.port}"

    result = CliRunner().invoke(
        app, ["scan", url, "--ca-file", str(site.ca_file), "--output", str(output)]
    )

    assert result.exit_code == 0, result.output
    report = json.loads(output.read_text(encoding="utf-8"))
    assert [(f["id"], f["status"]) for f in report["findings"]] == [("HDR-01", expected)]
    assert report["scan_type"] == "passive"


def test_scan_reports_but_does_not_follow_a_redirect_to_another_host(
    start_site: StartSite,
) -> None:
    site, other = start_site(https=False), start_site(https=False)
    elsewhere = f"http://localhost:{other.port}/"
    site.respond("/", status=302, headers=[("Location", elsewhere)])

    result = CliRunner().invoke(app, ["scan", f"http://127.0.0.1:{site.port}"])

    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["blocked_redirects"] == [elsewhere]
    assert other.requests == []


def test_an_unreachable_site_is_not_tested_rather_than_passed(start_site: StartSite) -> None:
    site = start_site()

    result = CliRunner().invoke(app, ["scan", f"https://127.0.0.1:{site.port}"])

    assert result.exit_code == 1
    assert json.loads(result.stdout)["findings"][0]["status"] == "NOT TESTED"


@pytest.mark.parametrize(
    "target", ["https://example.com", "http://192.168.1.1", "http://localhost.example.com"]
)
def test_refuses_every_site_except_localhost_without_any_traffic(
    monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    def no_network(*args: object, **kwargs: object) -> None:
        raise AssertionError("network used")

    monkeypatch.setattr("socket.getaddrinfo", no_network)
    monkeypatch.setattr("socket.create_connection", no_network)

    result = CliRunner().invoke(app, ["scan", target])

    assert result.exit_code == 2
    assert "authorisation file" in result.stderr


def test_an_invalid_target_gets_a_helpful_message() -> None:
    result = CliRunner().invoke(app, ["scan", "example.com"])

    assert result.exit_code == 2
    assert "https://" in result.stderr


def test_a_broken_ca_file_gets_a_helpful_message(tmp_path: Path) -> None:
    ca_file = tmp_path / "broken.pem"
    ca_file.write_text("not a certificate")

    result = CliRunner().invoke(app, ["scan", "http://localhost", "--ca-file", str(ca_file)])

    assert result.exit_code == 2
    assert "PEM" in result.stderr
