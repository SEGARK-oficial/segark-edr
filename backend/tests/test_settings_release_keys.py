"""OPENEDR_AGENT_RELEASE_PUBLIC_KEYS: the forms an operator writes in .env, and a clear error otherwise."""

import pytest
from pydantic import ValidationError

from openedr.settings import Settings

A = "c08bf11bcedfffd9cee34271ea458a9e6c0b8a19e5f7cd467e1361fc24f6c799"
B = "ab" * 32


@pytest.mark.parametrize(
    ("raw", "keys"),
    [
        (f'["{A}"]', [A]),
        (f"[{A}]", [A]),  # quotes forgotten: this stopped api and gateway before
        (A, [A]),
        (A.upper(), [A]),
        (f"{A},{B}", [A, B]),
        (f"{A} {B}", [A, B]),
        (f'["{A}", "{B}"]', [A, B]),
        ("[]", []),
        ("", []),
    ],
)
def test_release_keys_accept_the_forms_operators_write(monkeypatch, raw, keys):
    monkeypatch.setenv("OPENEDR_AGENT_RELEASE_PUBLIC_KEYS", raw)
    assert Settings().agent_release_public_keys == keys


@pytest.mark.parametrize("raw", ["not-a-key", f"[{A[:-1]}]", f'["{A}", 5]', '{"k": 1}'])
def test_release_keys_refuse_anything_else_with_a_clear_message(monkeypatch, raw):
    monkeypatch.setenv("OPENEDR_AGENT_RELEASE_PUBLIC_KEYS", raw)
    with pytest.raises(ValidationError) as exc:
        Settings()
    assert "agent_release_public_keys" in str(exc.value).lower() or "64 hex" in str(exc.value)
