"""Writes short summaries for the terminal."""

from wsa.compare import Comparison

HEADINGS = {
    "fixed": "Fixed",
    "new": "New",
    "still_open": "Still open",
    "not_confirmed": "Not checked again",
}


def comparison_as_text(changes: Comparison) -> str:
    lines = [f"Note: {warning}" for warning in changes.warnings]
    for group, heading in HEADINGS.items():
        items = getattr(changes, group)
        lines.append(f"{heading} ({len(items)})")
        lines += [f"  {change.check}  {change.title}" for change in items]
    return "\n".join(lines)
