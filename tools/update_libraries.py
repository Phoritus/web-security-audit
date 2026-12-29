"""Rebuild src/wsa/data/libraries.json from the RetireJS vulnerability database.

Usage: python tools/update_libraries.py jsrepository-v5.json
Source: https://github.com/RetireJS/retire.js/blob/master/repository/jsrepository-v5.json
"""

import json
import re
import sys
from pathlib import Path

OUTPUT = Path(__file__).parents[1] / "src/wsa/data/libraries.json"
VERSION = "§§version§§"


def usable(pattern: str) -> bool:
    if VERSION not in pattern:
        return False
    try:
        re.compile(pattern)
    except re.error as error:
        print(f"Skipped a pattern that Python does not support ({error}): {pattern[:70]}")
        return False
    return True


def main(source: str) -> None:
    database = json.loads(Path(source).read_text(encoding="utf-8"))
    libraries = []
    for name, entry in database.items():
        patterns = {
            kind: [p for p in entry.get("extractors", {}).get(kind, []) if usable(p)]
            for kind in ("uri", "filename", "filecontent")
        }
        if not entry.get("vulnerabilities") or not any(patterns.values()):
            continue
        problems = []
        for item in entry["vulnerabilities"]:
            identifiers = item.get("identifiers", {})
            summary = identifiers.get("summary", "known problem without an ID")
            problems.append(
                {
                    "at_or_above": item.get("atOrAbove"),
                    "below": item["below"],
                    "excludes": item.get("excludes", []),
                    "severity": item["severity"].upper(),
                    "ids": identifiers.get("CVE") or [identifiers.get("githubID") or summary],
                }
            )
        libraries.append({"name": name, **patterns, "vulnerabilities": problems})
    OUTPUT.write_text(
        json.dumps(libraries, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )
    print(f"{len(libraries)} libraries written to {OUTPUT}")


if __name__ == "__main__":
    main(sys.argv[1])
