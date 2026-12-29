"""Guided questions about problems that a scanner cannot judge."""

from functools import cache
from importlib.resources import files

import yaml
from pydantic import BaseModel, ConfigDict, TypeAdapter

from wsa.checks.references import TOP_10, wstg
from wsa.config import Features
from wsa.models import Confidence, Finding, Frozen, Severity, Status


class Question(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    area: str
    feature: str | None = None
    """The site feature that makes this question relevant, or None for every site."""
    question: str
    problem: str
    severity: Severity
    """How serious it is when the answer is FAIL."""
    why_it_matters: str
    how_to_test: str
    good_answer: str
    how_to_fix: str
    top_10: str
    wstg: str | None = None
    reference: str | None = None

    @property
    def references(self) -> tuple[str, ...]:
        guide = wstg(self.wstg) if self.wstg else None
        return tuple(filter(None, (f"{TOP_10}{self.top_10}", guide, self.reference)))


class Answer(Frozen):
    status: Status
    note: str = ""


class ChecklistResult(Frozen):
    target: str
    findings: tuple[Finding, ...]


@cache
def load_questions() -> tuple[Question, ...]:
    text = files("wsa.checklist").joinpath("questions.yaml").read_text(encoding="utf-8")
    return TypeAdapter(tuple[Question, ...]).validate_python(yaml.safe_load(text))


def relevant_questions(features: Features) -> list[Question]:
    return [q for q in load_questions() if q.feature is None or getattr(features, q.feature)]


def to_finding(question: Question, answer: Answer, target: str) -> Finding:
    failed = answer.status is Status.FAIL
    no_note = "Not answered." if answer.status is Status.NOT_TESTED else "Answered without a note."
    return Finding(
        id=question.id,
        title=question.problem if failed else question.question,
        status=answer.status,
        severity=question.severity if failed else Severity.INFO,
        confidence=Confidence.MEDIUM,
        url=target,
        evidence=f"Owner's answer: {answer.note}" if answer.note else no_note,
        why_it_matters=question.why_it_matters,
        how_to_fix=question.how_to_fix,
        how_to_retest=question.how_to_test,
        reference=question.references,
    )
