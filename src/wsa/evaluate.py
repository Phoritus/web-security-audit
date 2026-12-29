"""Measures a scan against a list of known problems."""

from pydantic import BaseModel, ConfigDict, field_validator

from wsa.checks import known_check_ids
from wsa.compare import OPEN
from wsa.models import Finding, Frozen
from wsa.scan import ScanResult


class KnownProblem(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    what: str
    check: str | None = None
    """The check that should find it, or None when no check was designed to."""
    evidence: str = ""
    """Text that the finding must contain, to prove that it found this problem."""
    source: str = ""

    @field_validator("check")
    @classmethod
    def _exists(cls, check: str | None) -> str | None:
        if check and not check.startswith("ZAP-") and check not in known_check_ids():
            raise ValueError(f"there is no check called {check}")
        return check


class Answers(BaseModel):
    """What is known about a target. Write this before the scan."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    target: str
    problems: tuple[KnownProblem, ...] = ()


class Evaluation(Frozen):
    found: tuple[KnownProblem, ...]
    missed: tuple[KnownProblem, ...]
    unlisted: tuple[Finding, ...]
    """Reported, but not in the answers. A person decides: a false alarm, or a gap in the list."""
    out_of_reach: tuple[KnownProblem, ...]


def evaluate(result: ScanResult, answers: Answers) -> Evaluation:
    reported = {finding.id: finding for finding in result.findings if finding.status in OPEN}
    within_reach = [problem for problem in answers.problems if problem.check]
    found = [problem for problem in within_reach if _was_found(problem, reported)]
    explained = {problem.check for problem in found}
    return Evaluation(
        found=tuple(found),
        missed=tuple(problem for problem in within_reach if problem not in found),
        unlisted=tuple(finding for check, finding in reported.items() if check not in explained),
        out_of_reach=tuple(problem for problem in answers.problems if not problem.check),
    )


def _was_found(problem: KnownProblem, reported: dict[str, Finding]) -> bool:
    finding = reported.get(problem.check or "")
    return finding is not None and problem.evidence.lower() in finding.evidence.lower()
