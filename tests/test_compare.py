import pytest

from tests.builders import finding, result
from wsa.compare import compare


@pytest.mark.parametrize(
    ("before", "after", "group"),
    [
        ("FAIL", "PASS", "fixed"),
        ("NEEDS REVIEW", "PASS", "fixed"),
        ("FAIL", "FAIL", "still_open"),
        ("FAIL", "NEEDS REVIEW", "still_open"),
        ("PASS", "FAIL", "new"),
        ("NOT TESTED", "FAIL", "new"),
        # A problem that nobody looked at again is not fixed.
        ("FAIL", "NOT TESTED", "not_confirmed"),
        ("FAIL", "NOT APPLICABLE", "not_confirmed"),
        ("PASS", "PASS", None),
        ("PASS", "NOT TESTED", None),
    ],
)
def test_groups_each_check_by_what_changed(before: str, after: str, group: str | None) -> None:
    changes = compare(result(finding(status=before)), result(finding(status=after)))

    filled = {name: len(getattr(changes, name)) for name in type(changes).GROUPS}
    assert filled == {name: int(name == group) for name in type(changes).GROUPS}


def test_a_check_that_exists_only_in_one_scan() -> None:
    old, new = finding("OLD-01"), finding("NEW-01")

    changes = compare(result(old), result(new))

    assert [change.after for change in changes.new] == [new]
    assert [change.before for change in changes.not_confirmed] == [old]


def test_warns_when_the_scans_are_not_comparable() -> None:
    other_site = result(target="https://other.example/")
    earlier = result(started_at="2026-01-01T00:00:00Z")

    assert "different sites" in " ".join(compare(result(), other_site).warnings)
    assert "newer" in " ".join(compare(result(), earlier).warnings)
    assert compare(earlier, result()).warnings == ()
