"""Production takes the agent and the AV content from the SEGARK distribution server without configuration; the only
choices left to an operator are its beta tracks and ``off`` (isolated network). Other sources are for development."""

import pytest
from pydantic import ValidationError

from openedr.secret_policy import generate_secret
from openedr.settings import SEGARK_AGENT_INDEX_URL, SEGARK_CONTENT_INDEX_URL, SEGARK_RELEASE_PUBLIC_KEYS, Settings

AGENT = "OPENEDR_AGENT_RELEASE_INDEX_URL"
CONTENT = "OPENEDR_AGENT_RELEASE_CONTENT_INDEX_URL"


@pytest.fixture
def production(monkeypatch):
    monkeypatch.setenv("OPENEDR_ENVIRONMENT", "production")
    for name in (AGENT, CONTENT, "OPENEDR_AGENT_RELEASE_GITHUB_REPO"):
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


def settings() -> Settings:
    # Only the release fields matter here: strong store passwords so the secret checks of production pass.
    return Settings(
        database_url=f"postgresql+psycopg://o:{generate_secret(40)}@db/o",
        clickhouse_url="http://ch:8123",
        clickhouse_password=generate_secret(40),
    )


def test_production_uses_the_stable_tracks_when_nothing_is_set(production):
    s = settings()
    assert s.agent_release_index_url == SEGARK_AGENT_INDEX_URL
    assert s.agent_release_content_index_url == SEGARK_CONTENT_INDEX_URL


def test_an_empty_variable_is_the_same_as_unset(production):
    production.setenv(AGENT, "")  # docker compose passes `${VAR:-}` as ""
    production.setenv(CONTENT, " ")
    s = settings()
    assert (s.agent_release_index_url, s.agent_release_content_index_url) == (
        SEGARK_AGENT_INDEX_URL,
        SEGARK_CONTENT_INDEX_URL,
    )


def test_the_beta_tracks_can_be_chosen(production):
    production.setenv(AGENT, "https://dl.segark.com/v1/agent-beta/index.json")
    production.setenv(CONTENT, "https://dl.segark.com/v1/content-beta/index.json")
    s = settings()
    assert s.agent_release_index_url.endswith("/agent-beta/index.json")
    assert s.agent_release_content_index_url.endswith("/content-beta/index.json")


def test_off_turns_the_download_off_for_an_isolated_network(production):
    production.setenv(AGENT, "off")
    production.setenv(CONTENT, "OFF")
    s = settings()
    assert s.agent_release_index_url is None and s.agent_release_content_index_url is None


@pytest.mark.parametrize(
    "url",
    [
        "https://mirror.example.com/v1/agent-stable/index.json",
        "https://dl.segark.com.example.com/v1/agent-stable/index.json",
        "https://dl.segark.com:8443/v1/agent-stable/index.json",
        "https://dl.segark.com/v1/agent-nightly/index.json",
        "https://dl.segark.com/other/index.json",
    ],
)
def test_production_refuses_any_other_index(production, url):
    production.setenv(AGENT, url)
    with pytest.raises(ValidationError, match="SEGARK distribution track"):
        settings()


def test_production_refuses_the_github_source(production):
    production.setenv("OPENEDR_AGENT_RELEASE_GITHUB_REPO", "owner/repo")
    with pytest.raises(ValidationError, match="development and test only"):
        settings()


def test_tests_and_development_keep_no_default_and_any_index(monkeypatch):
    monkeypatch.setenv("OPENEDR_ENVIRONMENT", "development")
    monkeypatch.delenv(AGENT, raising=False)
    monkeypatch.delenv(CONTENT, raising=False)
    assert settings().agent_release_index_url is None
    monkeypatch.setenv(AGENT, "https://dist.segark.test/v1/agent-stable/index.json")
    assert settings().agent_release_index_url == "https://dist.segark.test/v1/agent-stable/index.json"


def test_production_trusts_the_segark_release_keys_when_none_is_set(production):
    production.setenv("OPENEDR_AGENT_RELEASE_PUBLIC_KEYS", "[]")  # the compose default
    assert settings().agent_release_public_keys == list(SEGARK_RELEASE_PUBLIC_KEYS)


def test_explicit_release_keys_replace_the_built_in_ones(production):
    production.setenv("OPENEDR_AGENT_RELEASE_PUBLIC_KEYS", "ab" * 32)
    assert settings().agent_release_public_keys == ["ab" * 32]


def test_tests_keep_no_release_key_by_default(monkeypatch):
    monkeypatch.setenv("OPENEDR_ENVIRONMENT", "test")
    monkeypatch.delenv("OPENEDR_AGENT_RELEASE_PUBLIC_KEYS", raising=False)
    assert settings().agent_release_public_keys == []
