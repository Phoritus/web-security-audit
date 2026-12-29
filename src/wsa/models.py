"""Data shared by checks, reports and the command line."""

from enum import StrEnum

from pydantic import BaseModel, ConfigDict


class Status(StrEnum):
    PASS = "PASS"  # noqa: S105  # nosec B105
    FAIL = "FAIL"
    NEEDS_REVIEW = "NEEDS REVIEW"
    NOT_TESTED = "NOT TESTED"
    NOT_APPLICABLE = "NOT APPLICABLE"


class Severity(StrEnum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Confidence(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class Frozen(BaseModel):
    model_config = ConfigDict(frozen=True)


class Page(Frozen):
    url: str
    status_code: int
    headers: tuple[tuple[str, str], ...] = ()

    def header_values(self, name: str) -> list[str]:
        """Return each value separately, because some headers must not be joined."""
        return [value for key, value in self.headers if key.lower() == name.lower()]


class SiteSnapshot(Frozen):
    """Everything the checks may look at. Checks read this and never send requests."""

    target: str
    home: Page | None = None
    home_error: str = ""


class Finding(Frozen):
    id: str
    title: str
    status: Status
    severity: Severity
    confidence: Confidence
    url: str
    evidence: str
    why_it_matters: str
    how_to_fix: str
    how_to_retest: str
    reference: tuple[str, ...]


class CheckInfo(Frozen):
    """The fixed text of a check. Only status, severity and evidence vary per site."""

    id: str
    title: str
    why_it_matters: str
    how_to_fix: str
    how_to_retest: str
    reference: tuple[str, ...]

    def finding(
        self,
        status: Status,
        *,
        url: str,
        evidence: str,
        severity: Severity = Severity.INFO,
        confidence: Confidence = Confidence.HIGH,
    ) -> Finding:
        return Finding(
            **self.model_dump(),
            status=status,
            severity=severity,
            confidence=confidence,
            url=url,
            evidence=evidence,
        )
