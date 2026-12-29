from pathlib import Path

import pytest
from typer.testing import CliRunner

from tests.builders import finding, result
from wsa.cli import app
from wsa.evaluate import Answers, evaluate

ANSWERS = Answers.model_validate(
    {
        "target": "Practice shop",
        "problems": [
            {"check": "HDR-01", "what": "No HSTS"},
            {"check": "INF-01", "what": "Shows its version"},
            {"check": "LIB-01", "what": "Old jQuery", "evidence": "jquery 1.12"},
            {"what": "SQL injection in the login form"},
        ],
    }
)


def test_counts_found_missed_unlisted_and_out_of_reach() -> None:
    scan = result(
        finding("HDR-01"),
        finding("INF-01", status="PASS"),
        finding("LIB-01", status="NEEDS REVIEW", evidence="jquery 1.12.4 (app.js)"),
        finding("COR-01"),
        finding("HDR-03", status="PASS"),
    )

    score = evaluate(scan, ANSWERS)

    assert [problem.check for problem in score.found] == ["HDR-01", "LIB-01"]
    assert [problem.check for problem in score.missed] == ["INF-01"]
    assert [item.id for item in score.unlisted] == ["COR-01"]
    assert [problem.what for problem in score.out_of_reach] == ["SQL injection in the login form"]


def test_the_right_check_with_the_wrong_evidence_is_not_found() -> None:
    scan = result(finding("LIB-01", evidence="angular 1.2.0"))

    score = evaluate(scan, ANSWERS)

    assert "LIB-01" in [problem.check for problem in score.missed]
    assert [item.id for item in score.unlisted] == ["LIB-01"]


def test_a_misspelled_check_is_refused() -> None:
    with pytest.raises(ValueError, match="HDR-99"):
        Answers.model_validate({"target": "x", "problems": [{"check": "HDR-99", "what": "x"}]})


def test_evaluate_command(tmp_path: Path) -> None:
    results, answers = tmp_path / "results.json", tmp_path / "answers.yaml"
    results.write_text(result(finding("HDR-01")).model_dump_json())
    answers.write_text("target: Shop\nproblems:\n  - {check: HDR-01, what: No HSTS}\n")

    done = CliRunner().invoke(app, ["evaluate", str(results), "--expected", str(answers)])

    assert done.exit_code == 0, done.output
    assert "Found: 1" in done.output
    assert "Missed: 0" in done.output
    assert "Not in the answer list: 0" in done.output
