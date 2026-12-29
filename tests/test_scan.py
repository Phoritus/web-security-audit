"""End to end: the real scope check, a real local server and the real command."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from tests.conftest import StartSite
from wsa.cli import app


@pytest.fixture
def quick_settings(tmp_path: Path) -> str:
    """The fastest speed that the settings allow."""
    path = tmp_path / "quick.yaml"
    path.write_text("requests_per_second: 10")
    return str(path)


HSTS = [("Strict-Transport-Security", "max-age=31536000")]


@pytest.mark.parametrize(("headers", "expected"), [(HSTS, "PASS"), ([], "FAIL")])
def test_scan_reports_hsts_on_a_local_https_site(
    start_site: StartSite,
    tmp_path: Path,
    quick_settings: str,
    headers: list[tuple[str, str]],
    expected: str,
) -> None:
    site = start_site()
    site.respond("/", headers=headers)
    output = tmp_path / "out.json"
    url = f"https://localhost:{site.port}"

    result = CliRunner().invoke(
        app,
        [
            "scan",
            url,
            "--ca-file",
            str(site.ca_file),
            "-o",
            str(output),
            "--config",
            quick_settings,
        ],
    )

    assert result.exit_code == 0, result.output
    report = json.loads(output.read_text(encoding="utf-8"))
    assert {f["id"]: f["status"] for f in report["findings"]}["HDR-01"] == expected
    assert report["scan_type"] == "passive"


def test_scan_reports_but_does_not_follow_a_redirect_to_another_host(
    start_site: StartSite, quick_settings: str
) -> None:
    site, other = start_site(https=False), start_site(https=False)
    elsewhere = f"http://localhost:{other.port}/"
    site.respond("/", status=302, headers=[("Location", elsewhere)])

    result = CliRunner().invoke(
        app, ["scan", f"http://127.0.0.1:{site.port}", "--config", quick_settings]
    )

    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["blocked_redirects"] == [elsewhere]
    assert other.requests == []


def test_an_unreachable_site_is_not_tested_rather_than_passed(
    start_site: StartSite, quick_settings: str
) -> None:
    site = start_site()

    result = CliRunner().invoke(
        app, ["scan", f"https://127.0.0.1:{site.port}", "--config", quick_settings]
    )

    assert result.exit_code == 1
    statuses = {f["id"]: f["status"] for f in json.loads(result.stdout)["findings"]}
    assert statuses.pop("TLS-02") == "FAIL"
    assert statuses.pop("TLS-03") == "PASS"  # This needs a server, not a trusted page
    assert set(statuses.values()) == {"NOT TESTED"}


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


def test_settings_for_another_site_are_refused(tmp_path: Path) -> None:
    settings = tmp_path / "wsa.yaml"
    settings.write_text("target: http://localhost:4000")

    result = CliRunner().invoke(app, ["scan", "http://localhost:3000", "--config", str(settings)])

    assert result.exit_code == 2
    assert "another site" in result.stderr


@pytest.mark.parametrize(
    "text", ["max_pages: 0", "requests_per_second: 500", "max_page: 3", "[", "just text"]
)
def test_invalid_settings_get_a_helpful_message(tmp_path: Path, text: str) -> None:
    settings = tmp_path / "wsa.yaml"
    settings.write_text(text)

    result = CliRunner().invoke(app, ["scan", "http://localhost", "--config", str(settings)])

    assert result.exit_code == 2
    assert "wsa.yaml" in result.stderr
