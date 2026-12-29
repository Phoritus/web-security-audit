from datetime import date
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError
from typer.testing import CliRunner

from wsa.authorisation import Authorisation, NotAuthorised, permit
from wsa.cli import app
from wsa.scope import Target

TODAY = date(2027, 1, 20)
VALID = {
    "type": "bug_bounty",
    "program": "Example Program",
    "policy_url": "https://example.com/security",
    "policy_read_on": "2027-01-15",
    "expires_on": "2027-02-15",
    "in_scope": ["app.example.com"],
    "out_of_scope": ["payments.example.com"],
    "automated_tools_allowed": True,
}


def check(target: str = "https://app.example.com", **changes: object) -> Target:
    return permit(Authorisation.model_validate(VALID | changes), Target.parse(target), TODAY)


def test_allows_a_listed_host_while_the_permission_lasts() -> None:
    assert check().host == "app.example.com"
    assert check(expires_on="2027-01-20")


@pytest.mark.parametrize(
    ("target", "changes", "reason"),
    [
        ("https://example.com", {}, "not in scope"),
        ("https://app.example.com.evil.example", {}, "not in scope"),
        ("https://x.app.example.com", {}, "not in scope"),
        ("https://app.example.com", {"expires_on": "2027-01-19"}, "expired"),
        ("https://app.example.com", {"policy_read_on": "2027-01-21"}, "future"),
        ("https://app.example.com", {"out_of_scope": ["app.example.com"]}, "out of scope"),
        ("https://app.example.com", {"out_of_scope": ["APP.example.com"]}, "out of scope"),
        ("https://app.example.com", {"out_of_scope": ["*.example.com"]}, "out of scope"),
        ("https://app.example.com", {"automated_tools_allowed": False}, "automated tools"),
    ],
)
def test_refuses_everything_else(target: str, changes: dict[str, object], reason: str) -> None:
    with pytest.raises(NotAuthorised, match=reason):
        check(target, **changes)


def test_automated_tools_are_refused_unless_the_file_allows_them() -> None:
    fields = {key: value for key, value in VALID.items() if key != "automated_tools_allowed"}

    with pytest.raises(NotAuthorised, match="automated tools"):
        permit(Authorisation.model_validate(fields), Target.parse("https://app.example.com"), TODAY)


@pytest.mark.parametrize(
    "changes",
    [
        {"in_scope": ["*.example.com"]},  # Every host must be listed by name
        {"in_scope": []},
        {"in_scope": ["https://app.example.com/"]},
        {"type": "my_neighbour"},
        {"expires_on": "soon"},
        {"unknown_field": 1},
        {"policy_url": None},
        {"requests_per_second": 0},
        {"required_headers": {"Host": "other.example"}},
        {"required_headers": {"X-Name": "a\r\nX-Evil: b"}},
    ],
)
def test_rejects_an_unclear_file(changes: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        Authorisation.model_validate(VALID | changes)


@pytest.mark.parametrize(
    ("target", "allowed"),
    [
        ("http://10.129.4.7", True),
        ("http://machine.htb", False),
        ("http://93.184.215.14", False),
        ("http://169.254.169.254", False),
    ],
)
def test_training_needs_a_private_ip_address(target: str, allowed: bool) -> None:
    changes = {"type": "training", "in_scope": [Target.parse(target).host]}
    if allowed:
        assert check(target, **changes).is_training
    else:
        with pytest.raises(NotAuthorised, match="private IP"):
            check(target, **changes)


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*args: object, **kwargs: object) -> None:
        raise AssertionError("network used")

    monkeypatch.setattr("socket.getaddrinfo", fail)
    monkeypatch.setattr("socket.create_connection", fail)


@pytest.mark.usefixtures("no_network")
@pytest.mark.parametrize(
    ("target", "changes"),
    [
        ("https://app.example.com", {"expires_on": "2020-01-01", "policy_read_on": "2019-12-01"}),
        ("https://other.example.com", {}),
        ("https://payments.example.com", {"in_scope": ["payments.example.com"]}),
        ("https://app.example.com", {"automated_tools_allowed": False}),
        ("https://app.example.com", {"type": "unknown"}),
    ],
)
def test_a_refused_scan_sends_nothing(
    tmp_path: Path, target: str, changes: dict[str, object]
) -> None:
    path = tmp_path / "authorisation.yaml"
    fields = VALID | {"policy_read_on": "2026-01-01", "expires_on": "2099-01-01"} | changes
    path.write_text(yaml.safe_dump(fields))

    done = CliRunner().invoke(app, ["scan", target, "--auth", str(path)])

    assert done.exit_code == 2, done.output
    assert done.stdout == ""


@pytest.mark.usefixtures("no_network")
def test_a_missing_file_sends_nothing(tmp_path: Path) -> None:
    done = CliRunner().invoke(
        app, ["scan", "https://app.example.com", "--auth", str(tmp_path / "none.yaml")]
    )
    assert done.exit_code == 2


def test_init_creates_a_file_that_allows_a_scan_of_that_site_only(tmp_path: Path) -> None:
    path = tmp_path / "authorisation.yaml"

    done = CliRunner().invoke(
        app, ["init", "-o", str(path)], input="https://shop.example.com\ny\n30\n"
    )

    assert done.exit_code == 0, done.output
    created = Authorisation.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    assert permit(created, Target.parse("https://shop.example.com"), date.today())
    with pytest.raises(NotAuthorised):
        permit(created, Target.parse("https://example.com"), date.today())


@pytest.mark.parametrize(
    "answers", ["https://shop.example.com\nn\n", "http://localhost:3000\n", "shop\n"]
)
def test_init_creates_nothing_without_ownership_or_need(tmp_path: Path, answers: str) -> None:
    path = tmp_path / "authorisation.yaml"

    CliRunner().invoke(app, ["init", "-o", str(path)], input=answers)

    assert not path.exists()


def test_init_keeps_an_existing_file(tmp_path: Path) -> None:
    path = tmp_path / "authorisation.yaml"
    path.write_text("mine")

    done = CliRunner().invoke(
        app, ["init", "-o", str(path)], input="https://shop.example.com\ny\n30\n"
    )

    assert done.exit_code == 2
    assert path.read_text() == "mine"
