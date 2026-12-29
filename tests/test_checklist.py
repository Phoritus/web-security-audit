import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from tests.builders import SITE, finding, result
from wsa.checklist import Answer, ChecklistResult, load_questions, relevant_questions, to_finding
from wsa.cli import app
from wsa.config import Features
from wsa.models import Status

BLOG = Features()
SHOP = Features(login=True, payments=True)


def ids(features: Features) -> set[str]:
    return {question.id for question in relevant_questions(features)}


def test_a_blog_and_a_shop_get_different_questions() -> None:
    assert ids(BLOG) < ids(SHOP)
    assert "MAN-PAY-01" in ids(SHOP) - ids(BLOG)
    assert "MAN-ACCESS-01" in ids(SHOP) - ids(BLOG)
    assert "MAN-UPLOAD-01" not in ids(SHOP)
    assert "MAN-OPS-01" in ids(BLOG)


def test_every_feature_has_a_question() -> None:
    assert {q.feature for q in load_questions()} - {None} == set(Features.model_fields)


def test_every_question_is_unique_and_has_a_reference() -> None:
    questions = load_questions()

    assert len({question.id for question in questions}) == len(questions)
    assert all(link.startswith("https://") for q in questions for link in q.references)


def test_only_a_failed_answer_has_a_severity() -> None:
    question = load_questions()[0]

    failed = to_finding(question, Answer(status=Status.FAIL, note="No limit"), SITE)
    skipped = to_finding(question, Answer(status=Status.NOT_TESTED), SITE)

    assert (failed.title, failed.severity) == (question.problem, question.severity)
    assert "No limit" in failed.evidence
    assert skipped.severity == "INFO"
    assert skipped.evidence


def run_checklist(tmp_path: Path, answers: str, features: str = "") -> ChecklistResult:
    settings, output = tmp_path / "wsa.yaml", tmp_path / "checklist.json"
    settings.write_text(f"features: {{{features}}}")

    done = CliRunner().invoke(
        app, ["checklist", SITE, "--config", str(settings), "-o", str(output)], input=answers
    )

    assert done.exit_code == 0, done.output
    return ChecklistResult.model_validate_json(output.read_text(encoding="utf-8"))


def test_the_command_records_each_answer(tmp_path: Path) -> None:
    count = len(ids(BLOG))

    saved = run_checklist(tmp_path, "f\nQueries are joined\n" + "n\n\n" * (count - 1))

    assert saved.findings[0].status is Status.FAIL
    assert "Queries are joined" in saved.findings[0].evidence
    assert {f.status for f in saved.findings[1:]} == {Status.NOT_TESTED}


def test_stopping_early_leaves_the_rest_not_tested(tmp_path: Path) -> None:
    saved = run_checklist(tmp_path, "maybe\np\nI read the code\n")

    assert len(saved.findings) == len(ids(BLOG))
    assert saved.findings[0].status is Status.PASS
    assert {f.status for f in saved.findings[1:]} == {Status.NOT_TESTED}


def test_the_command_asks_about_features_without_a_settings_file(tmp_path: Path) -> None:
    output = tmp_path / "checklist.json"

    CliRunner().invoke(app, ["checklist", SITE, "-o", str(output)], input="y\nn\nn\ny\nn\n")

    saved = json.loads(output.read_text(encoding="utf-8"))
    assert {f["id"] for f in saved["findings"]} == ids(SHOP)


def test_the_report_includes_the_answers(tmp_path: Path) -> None:
    scan, checklist = tmp_path / "scan.json", tmp_path / "checklist.json"
    scan.write_text(result(finding("HDR-01")).model_dump_json())
    answers = ChecklistResult(target=SITE, findings=(finding("MAN-PAY-01", title="Prices"),))
    checklist.write_text(answers.model_dump_json())

    done = CliRunner().invoke(app, ["report", str(scan), "--checklist", str(checklist)])

    assert "Title of HDR-01" in done.stdout
    assert "Prices" in done.stdout


def test_answers_for_another_site_are_refused(tmp_path: Path) -> None:
    scan, checklist = tmp_path / "scan.json", tmp_path / "checklist.json"
    scan.write_text(result().model_dump_json())
    checklist.write_text(
        ChecklistResult(target="https://other.example/", findings=()).model_dump_json()
    )

    done = CliRunner().invoke(app, ["report", str(scan), "--checklist", str(checklist)])

    assert done.exit_code == 2


@pytest.mark.parametrize("target", ["https://app.example.com", "http://localhost:3000"])
def test_the_checklist_sends_no_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    def fail(*args: object, **kwargs: object) -> None:
        raise AssertionError("network used")

    monkeypatch.setattr("socket.getaddrinfo", fail)
    monkeypatch.setattr("socket.create_connection", fail)

    done = CliRunner().invoke(app, ["checklist", target, "-o", str(tmp_path / "c.json")], input="")

    assert done.exit_code == 0, done.output
