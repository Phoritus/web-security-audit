from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from tests.conftest import StartSite
from wsa import verification
from wsa.authorisation import Authorisation, NotAuthorised
from wsa.cli import app
from wsa.client import Limits, ScopedClient
from wsa.scope import Target
from wsa.verification import WELL_KNOWN_PATH, Proof, find_token, require_control

NOW = datetime(2027, 1, 20, 12, tzinfo=UTC)
PUBLIC = Target.parse("https://example.com")


def no_records(name: str) -> list[str]:
    return []


def permission(kind: str = "own_site", host: str = "example.com") -> Authorisation:
    return Authorisation.model_validate(
        {
            "type": kind,
            "program": "Program",
            "policy_url": "https://example.com/policy",
            "policy_read_on": date(2026, 1, 1),
            "expires_on": date(2099, 1, 1),
            "in_scope": [host],
            "automated_tools_allowed": True,
        }
    )


def test_each_token_belongs_to_one_host_date_and_secret() -> None:
    proof = Proof(host="example.com", created_at=NOW, secret="a" * 32)

    for change in (
        {"host": "other.example"},
        {"created_at": NOW + timedelta(days=1)},
        {"secret": "b" * 32},
    ):
        assert proof.model_copy(update=change).token != proof.token


def test_the_public_token_does_not_reveal_the_secret() -> None:
    proof = Proof.create("example.com", NOW)

    assert proof.secret not in proof.token
    assert Proof.create("example.com", NOW).token != proof.token


@pytest.mark.parametrize(
    ("body", "status", "found"),
    [
        ("{token}\n", 200, True),
        ("  {token}  ", 200, True),
        ("wsa-verification=0000", 200, False),
        ("<h1>You asked for {token}</h1>", 200, False),
        ("{token}", 404, False),
        ("", 200, False),
    ],
)
def test_reads_the_token_from_the_site(
    start_site: StartSite, body: str, status: int, found: bool
) -> None:
    site = start_site(https=False)
    proof = Proof.create("127.0.0.1", NOW)
    content = body.format(token=proof.token).encode()
    site.respond(WELL_KNOWN_PATH, body=content, status=status)
    target = Target.parse(f"http://127.0.0.1:{site.port}/shop?page=2")

    with ScopedClient(target, limits=Limits(requests_per_second=50)) as client:
        place = find_token(client, target, proof, no_records)

    assert (place is not None) is found
    assert site.requests == [WELL_KNOWN_PATH]


def test_does_not_follow_the_token_to_another_host(start_site: StartSite) -> None:
    site, other = start_site(https=False), start_site(https=False)
    proof = Proof.create("127.0.0.1", NOW)
    elsewhere = f"http://localhost:{other.port}/token"
    site.respond(WELL_KNOWN_PATH, status=302, headers=[("Location", elsewhere)])
    other.respond("/token", body=proof.token.encode())
    target = Target.parse(f"http://127.0.0.1:{site.port}")

    with ScopedClient(target, limits=Limits(requests_per_second=50)) as client:
        assert find_token(client, target, proof, no_records) is None
    assert other.requests == []


def test_finds_the_token_in_dns_without_a_request(start_site: StartSite) -> None:
    site = start_site(https=False)
    proof = Proof.create("localhost", NOW)
    records = {"_wsa-verification.localhost": ["v=spf1 -all", proof.token]}
    target = Target.parse(f"http://localhost:{site.port}")

    with ScopedClient(target) as client:
        assert find_token(client, target, proof, lambda name: records.get(name, []))
    assert site.requests == []


def refusal(
    target: Target = PUBLIC,
    authorisation: Authorisation | None = None,
    proof: Proof | None = None,
) -> str:
    """Return the reason for a refusal. The client cannot find any host, so nothing is sent."""

    def fail(host: str) -> list[object]:
        raise OSError("offline")

    with (
        ScopedClient(target, resolve=fail) as client,  # type: ignore[arg-type]
        pytest.raises(NotAuthorised) as error,
    ):
        require_control(client, target, authorisation, proof, NOW, no_records)
    return str(error.value)


def test_a_public_site_is_refused_without_a_valid_proof() -> None:
    current = Proof.create("example.com", NOW)
    old = Proof.create("example.com", NOW - timedelta(days=8))
    future = Proof.create("example.com", NOW + timedelta(days=1))
    other = Proof.create("www.example.com", NOW)

    assert "authorisation file" in refusal()
    assert "wsa verify" in refusal(authorisation=permission())
    assert "wsa verify" in refusal(authorisation=permission(), proof=old)
    assert "wsa verify" in refusal(authorisation=permission(), proof=future)
    assert "wsa verify" in refusal(authorisation=permission(), proof=other)
    assert "was not found" in refusal(authorisation=permission(), proof=current)


def test_a_bug_bounty_target_is_always_refused() -> None:
    proof = Proof.create("example.com", NOW)

    assert "bug bounty" in refusal(authorisation=permission("bug_bounty"), proof=proof).lower()


def test_this_computer_and_a_training_machine_need_no_token() -> None:
    training = Target(url=PUBLIC.url, host="10.10.11.5", port=443, is_training=True)
    local = Target.parse("http://localhost:3000")

    with ScopedClient(local) as client:
        require_control(client, local, None, None, NOW, no_records)
        require_control(client, training, permission("training"), None, NOW, no_records)


def write_permission(folder: Path, kind: str = "own_site") -> Path:
    path = folder / "authorisation.yaml"
    path.write_text(permission(kind).model_dump_json(), encoding="utf-8")
    return path


def test_the_command_explains_both_ways_and_keeps_the_same_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(verification, "find_token", lambda *_: None)
    proof_file = tmp_path / "proof.json"
    command = ["verify", "https://example.com", "--auth", str(write_permission(tmp_path))]
    command += ["--proof", str(proof_file)]

    first = CliRunner().invoke(app, command)
    token = Proof.model_validate_json(proof_file.read_text(encoding="utf-8")).token
    second = CliRunner().invoke(app, command)

    assert first.exit_code == 0
    assert first.output.count(token) == 1
    assert "https://example.com/.well-known/wsa-verification.txt" in first.output
    assert "_wsa-verification.example.com" in first.output
    assert second.exit_code == 1
    assert "was not found" in second.output
    assert token in second.output


def test_the_command_confirms_a_token_that_it_finds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(verification, "find_token", lambda *_: "DNS")
    proof_file = tmp_path / "proof.json"
    proof = Proof.create("example.com", datetime.now(UTC))
    proof_file.write_text(proof.model_dump_json(), encoding="utf-8")
    command = ["verify", "https://example.com", "--auth", str(write_permission(tmp_path))]

    done = CliRunner().invoke(app, [*command, "--proof", str(proof_file)])

    assert done.exit_code == 0
    assert "You control example.com" in done.output


@pytest.mark.parametrize(
    ("url", "kind", "code", "message"),
    [
        ("https://example.com", "bug_bounty", 2, "bug bounty"),
        ("https://other.example", "own_site", 2, "not in scope"),
        ("http://localhost:3000", "own_site", 0, "needs no"),
    ],
)
def test_the_command_creates_no_token_that_cannot_be_used(
    tmp_path: Path, url: str, kind: str, code: int, message: str
) -> None:
    proof_file = tmp_path / "proof.json"
    auth = str(write_permission(tmp_path, kind))

    done = CliRunner().invoke(app, ["verify", url, "--auth", auth, "--proof", str(proof_file)])

    assert done.exit_code == code
    assert message in done.output.lower()
    assert not proof_file.exists()


def test_the_command_never_overwrites_a_file_it_does_not_know(tmp_path: Path) -> None:
    notes = tmp_path / "notes.txt"
    notes.write_text("mine", encoding="utf-8")
    auth = str(write_permission(tmp_path))

    done = CliRunner().invoke(
        app, ["verify", "https://example.com", "--auth", auth, "--proof", str(notes)]
    )

    assert done.exit_code == 2
    assert notes.read_text(encoding="utf-8") == "mine"


def test_a_missing_dns_record_is_an_empty_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*args: object, **options: object) -> None:
        raise verification.dns.exception.Timeout

    monkeypatch.setattr(verification.dns.resolver, "resolve", fail)

    assert verification.read_txt_records("_wsa-verification.example.com") == []
