"""Writes a scan result as one HTML file that works offline."""

from jinja2 import Environment, PackageLoader, StrictUndefined

from wsa.compare import Comparison
from wsa.models import Finding, Severity, Status
from wsa.scan import ScanResult

SEVERITIES = list(Severity)


def render_html(result: ScanResult, changes: Comparison | None = None) -> str:
    # Website content is untrusted, so every value is escaped.
    environment = Environment(
        loader=PackageLoader("wsa", "reporters"),
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    groups = {status.name: _with_status(result, status) for status in Status}
    return environment.get_template("report.html.j2").render(
        result=result, changes=changes, fix_first=groups["FAIL"][:3], **groups
    )


def _with_status(result: ScanResult, status: Status) -> list[Finding]:
    """The most serious findings come first. Equal ones keep the order of the checks."""
    matching = [finding for finding in result.findings if finding.status is status]
    return sorted(matching, key=lambda finding: -SEVERITIES.index(finding.severity))
