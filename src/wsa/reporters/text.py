"""Writes short summaries for the terminal."""

from wsa.compare import Comparison
from wsa.evaluate import Evaluation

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


def evaluation_as_text(score: Evaluation) -> str:
    groups = {
        "Found": [f"{problem.check}  {problem.what}" for problem in score.found],
        "Missed": [f"{problem.check}  {problem.what}" for problem in score.missed],
        "Not in the answer list": [f"{item.id}  {item.title}" for item in score.unlisted],
        "Out of reach": [problem.what for problem in score.out_of_reach],
    }
    lines = []
    for heading, items in groups.items():
        lines.append(f"{heading}: {len(items)}")
        lines += [f"  {item}" for item in items]
    return "\n".join(lines)
