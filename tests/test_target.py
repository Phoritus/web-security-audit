import pytest

from wsa.scope import InvalidTarget, Target


@pytest.mark.parametrize(
    "text",
    [
        "example.com",
        "ftp://example.com",
        "https://",
        "https://user:secret@example.com",
        "https://example.com:99999",
        "",
    ],
)
def test_an_unusable_target_is_rejected(text: str) -> None:
    with pytest.raises(InvalidTarget) as error:
        Target.parse(text)
    assert "secret" not in str(error.value)


@pytest.mark.parametrize(
    ("text", "local"),
    [
        ("http://localhost:3000", True),
        ("http://127.0.0.1", True),
        ("http://127.8.8.8", True),
        ("http://[::1]:3000", True),
        ("https://example.com", False),
        ("http://192.168.1.1", False),
        ("http://localhost.example.com", False),
        ("http://localhost.", False),
        ("http://127.1", False),
    ],
)
def test_only_this_machine_counts_as_local(text: str, local: bool) -> None:
    assert Target.parse(text).is_local is local
