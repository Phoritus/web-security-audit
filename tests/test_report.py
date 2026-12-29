import json
from pathlib import Path

import pytest
from bs4 import BeautifulSoup
from typer.testing import CliRunner

from tests.builders import finding, result
from wsa.cli import app
from wsa.compare import compare
from wsa.reporters.html import render_html


def sections(html: str) -> dict[str, str]:
    soup = BeautifulSoup(html, "html.parser")
    return {
        str(section["id"]): section.get_text(" ", strip=True)
        for section in soup.find_all("section", id=True)
    }


def test_lists_the_three_most_serious_problems_first() -> None:
    scan = result(
        finding("A-1", severity="LOW"),
        finding("A-2", severity="HIGH"),
        finding("A-3", severity="MEDIUM"),
        finding("A-4", severity="CRITICAL"),
        finding("A-5", status="NEEDS REVIEW", severity="CRITICAL"),
    )

    first = sections(render_html(scan))["fix-first"]

    order = [first.index(f"Title of A-{n}") for n in (4, 2, 3)]
    assert order == sorted(order)
    assert "A-1" not in first
    assert "A-5" not in first


def test_puts_each_finding_in_its_own_section() -> None:
    scan = result(
        finding("F-1"),
        finding("R-1", status="NEEDS REVIEW"),
        finding("N-1", status="NOT TESTED", evidence="connection refused"),
        finding("P-1", status="PASS"),
    )

    found = sections(render_html(scan))

    assert "Title of F-1" in found["problems"]
    assert "Title of R-1" in found["needs-review"]
    assert "Title of N-1" in found["not-tested"]
    assert "connection refused" in found["not-tested"]
    assert "Title of P-1" in found["passed"]


def test_untrusted_text_cannot_become_html() -> None:
    attack = "<script>alert(1)</script><img src=x onerror=alert(1)>"
    scan = result(
        finding(evidence=attack, title=attack),
        target=f"https://example.com/{attack}",
        blocked_redirects=(attack,),
    )

    soup = BeautifulSoup(render_html(scan), "html.parser")

    assert soup.find_all(["script", "img"]) == []
    assert attack in soup.get_text()


def test_only_web_addresses_become_links() -> None:
    bad = finding().model_copy(update={"reference": ("javascript:alert(1)",)})
    soup = BeautifulSoup(render_html(result(bad)), "html.parser")
    assert [link["href"] for link in soup.find_all("a") if "javascript" in link["href"]] == []


def test_always_includes_the_reminder_and_never_a_score() -> None:
    text = render_html(result(finding(status="PASS"))).lower()

    assert "does not prove" in text
    assert "score" not in text


def test_explains_a_scan_that_did_not_finish() -> None:
    assert "in a row" in render_html(result(stopped_early="Three errors in a row."))
    assert "could not be reached" in render_html(result(reached=False))


def test_shows_what_changed() -> None:
    before = result(finding("A-1"), finding("A-2"))
    after = result(finding("A-1", status="PASS"), finding("A-2"), finding("A-3"))

    changed = sections(render_html(after, compare(before, after)))["changes"]

    fixed, new, still = (changed.index(f"Title of A-{n}") for n in (1, 3, 2))
    assert fixed < new < still


@pytest.fixture
def saved(tmp_path: Path) -> dict[str, str]:
    scans = {
        "before": result(finding("A-1"), finding("A-2")),
        "after": result(finding("A-1", status="PASS"), finding("A-2")),
    }
    for name, scan in scans.items():
        (tmp_path / f"{name}.json").write_text(scan.model_dump_json(), encoding="utf-8")
    return {name: str(tmp_path / f"{name}.json") for name in scans}


def test_report_command_writes_html(saved: dict[str, str], tmp_path: Path) -> None:
    output = tmp_path / "report.html"

    done = CliRunner().invoke(app, ["report", saved["before"], "-o", str(output)])

    assert done.exit_code == 0, done.output
    assert "Title of A-1" in output.read_text(encoding="utf-8")


def test_compare_command_prints_a_summary(saved: dict[str, str]) -> None:
    done = CliRunner().invoke(app, ["compare", saved["before"], saved["after"]])

    assert done.exit_code == 0, done.output
    assert "Fixed (1)" in done.output
    assert "Still open (1)" in done.output


def test_compare_command_writes_json(saved: dict[str, str]) -> None:
    done = CliRunner().invoke(app, ["compare", saved["before"], saved["after"], "--format", "json"])

    assert [change["check"] for change in json.loads(done.stdout)["fixed"]] == ["A-1"]


def test_a_file_that_is_not_a_scan_result_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "wrong.json"
    path.write_text("{}")

    done = CliRunner().invoke(app, ["report", str(path)])

    assert done.exit_code == 2
    assert "wrong.json" in done.stderr
