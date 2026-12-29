"""Shows what changed between two scans of the same site."""

from typing import ClassVar

from wsa.models import Finding, Frozen, Status
from wsa.scan import ScanResult

OPEN = {Status.FAIL, Status.NEEDS_REVIEW}


class Change(Frozen):
    """One check in both scans. A side is None when that scan did not include the check."""

    check: str
    title: str
    before: Finding | None
    after: Finding | None


class Comparison(Frozen):
    GROUPS: ClassVar = ("fixed", "new", "still_open", "not_confirmed")

    fixed: tuple[Change, ...]
    new: tuple[Change, ...]
    still_open: tuple[Change, ...]
    not_confirmed: tuple[Change, ...]
    """Open before, and not tested again. This is not the same as fixed."""
    warnings: tuple[str, ...]


def compare(before: ScanResult, after: ScanResult) -> Comparison:
    old = {finding.id: finding for finding in before.findings}
    new = {finding.id: finding for finding in after.findings}
    groups: dict[str, list[Change]] = {name: [] for name in Comparison.GROUPS}
    for check in dict.fromkeys([*new, *old]):
        first, second = old.get(check), new.get(check)
        if second is None and check.startswith("ZAP-"):
            # ZAP lists only problems. If it ran to the end without this one, the problem is gone.
            second = new.get("ZAP")
        group = _group(first, second)
        shown = second if second and second.id == check else first
        if group and shown:
            change = Change(check=check, title=shown.title, before=first, after=second)
            groups[group].append(change)
    return Comparison(
        fixed=tuple(groups["fixed"]),
        new=tuple(groups["new"]),
        still_open=tuple(groups["still_open"]),
        not_confirmed=tuple(groups["not_confirmed"]),
        warnings=_warnings(before, after),
    )


def _group(before: Finding | None, after: Finding | None) -> str | None:
    was_open = before is not None and before.status in OPEN
    is_open = after is not None and after.status in OPEN
    if is_open:
        return "still_open" if was_open else "new"
    if not was_open:
        return None
    return "fixed" if after is not None and after.status is Status.PASS else "not_confirmed"


def _warnings(before: ScanResult, after: ScanResult) -> tuple[str, ...]:
    warnings = []
    if before.target != after.target:
        warnings.append(f"The scans are of different sites: {before.target} and {after.target}")
    if before.started_at > after.started_at:
        warnings.append("The first scan is newer than the second. Check the order of the files.")
    return tuple(warnings)
