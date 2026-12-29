"""Data shared by checks, reports and the command line."""

from datetime import datetime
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
    """One HTTP response."""

    url: str
    status_code: int
    headers: tuple[tuple[str, str], ...] = ()
    body: str = ""

    def header_values(self, name: str) -> list[str]:
        """Return each value separately, because some headers must not be joined."""
        return [value for key, value in self.headers if key.lower() == name.lower()]

    @property
    def is_https(self) -> bool:
        return self.url.startswith("https:")

    @property
    def is_html(self) -> bool:
        return any("html" in value.lower() for value in self.header_values("Content-Type"))


class Unavailable(Frozen):
    """Something the scan tried to read and could not, with the reason."""

    reason: str
    refused: bool = False


class Certificate(Frozen):
    not_before: datetime
    not_after: datetime


class OldTlsOutcome(StrEnum):
    ACCEPTED = "ACCEPTED"
    REFUSED = "REFUSED"
    UNKNOWN = "UNKNOWN"


class OldTlsAttempt(Frozen):
    version: str
    outcome: OldTlsOutcome
    detail: str = ""


class SiteSnapshot(Frozen):
    """Everything the checks may look at. Checks read this and never send requests."""

    target: str
    home: Page | Unavailable
    pages: tuple[Page, ...] = ()
    """HTML pages, the home page first."""
    responses: tuple[Page, ...] = ()
    """Every response from the crawl, including redirects and scripts."""
    scripts: tuple[Page, ...] = ()
    """JavaScript files on the same host."""
    missing_page: Page | Unavailable = Unavailable(reason="Not requested")
    """The reply to a path that should not exist."""
    cross_origin: Page | Unavailable = Unavailable(reason="Not requested")
    """The home page, requested on behalf of an unknown website."""
    plain_http: Page | Unavailable | None = None
    """The reply on port 80, or None when the site uses a custom port."""
    https: Page | Unavailable | None = None
    """The reply on port 443, or None when the site uses a custom port."""
    certificate: Certificate | Unavailable | None = None
    """None when the site was not opened over HTTPS."""
    old_tls: tuple[OldTlsAttempt, ...] = ()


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
    problem: str
    """The title when the check finds something."""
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
        found = status in {Status.FAIL, Status.NEEDS_REVIEW}
        return Finding(
            id=self.id,
            title=self.problem if found else self.title,
            why_it_matters=self.why_it_matters,
            how_to_fix=self.how_to_fix,
            how_to_retest=self.how_to_retest,
            reference=self.reference,
            status=status,
            severity=severity,
            confidence=confidence,
            url=url,
            evidence=evidence,
        )
