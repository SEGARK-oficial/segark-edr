"""O que a plataforma sabe da extensão de navegador (0.7.0) e o que diz dela. Sem banco: roda com ``--noconftest``.

* Hosts e seletores do catálogo da extensão iguais aos da plataforma: o console não promete ler o que ela não lê.
* Batimento da 0.7.0 (``policy_stale``, ``heartbeatS``, ``policySince``) e o da 0.6.0, que segue aceito.
* Captura de conversa com exclusão por usuário que o navegador não reconhece: só metadado.
* Artefato que preserva o ``ExtensionSettings`` do cliente.
"""

import json
import plistlib
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from openedr import ai_conversation_policy as acp
from openedr import browser_data as bd
from openedr import browser_data_policy as bp
from openedr.http import ApiError

EXTENSION = Path(__file__).parents[2] / "extensions" / "navegador-ia"
CATALOG = json.loads((EXTENSION / "catalogo.json").read_text())
TENANT = uuid.UUID(int=1)
OTHER = "a" * 32


def test_the_platform_knows_where_the_extension_runs_and_what_it_reads():
    apps = CATALOG["apps"]
    assert {h for a in apps for h in a["hosts"]} == bp.EXTENSION_HOSTS
    assert len(apps) == bp.CATALOG_APPS
    assert sum("accountSelector" in a for a in apps) == bp.CATALOG_ACCOUNT_APPS
    assert sum("responseSelector" in a for a in apps) == bp.CATALOG_RESPONSE_APPS


def test_a_custom_app_outside_the_catalog_is_never_called_readable():
    app = {"hosts": ["chat.empresa.example"], "accountSelector": "#c", "responseSelector": "#r"}
    assert bp.custom_app_reach(app) == {"reads": "none", "account": False, "response": False}
    app["hosts"].append("time.chatgpt.com")
    assert bp.custom_app_reach(app) == {"reads": "some", "account": True, "response": True}
    assert bp.custom_app_reach({"hosts": ["claude.ai"]}) == {"reads": "all", "account": False, "response": False}
    assert not bp.host_readable("naochatgpt.com")


def _batch(event: dict[str, Any], version: str) -> dict[str, Any]:
    return {
        "schema": bp.EVENT_SCHEMA,
        "orgId": str(TENANT),
        "installId": "9b0c6a2e-1111-4c2d-8e0f-0123456789ab",
        "extension": {"id": "b" * 32, "version": version},
        "browser": {"name": "chrome", "version": "143.0.7499.4", "managed": True},
        "events": [event],
    }


def test_heartbeats_of_both_versions_are_accepted():
    old = {"kind": "heartbeat", "at": 1, "state": "policy_invalid", "reason": "policy.rules[0].decision: x"}
    e = bd.parse_batch(_batch(old, "0.6.0"))["events"][0]
    assert (e["reason"], e["heartbeat_s"], e["policy_since"]) == ("rules[0].decision", None, None)
    new = {
        "kind": "heartbeat",
        "at": 1,
        "state": "policy_stale",
        "reason": "conversationCapture.accounts[2].sha256",
        "heartbeatS": 3600,
        "policySince": 1_766_000_000_000,
    }
    e = bd.parse_batch(_batch(new, "0.7.0"))["events"][0]
    assert (e["reason"], e["heartbeat_s"]) == ("conversationCapture.accounts[2].sha256", 3600)
    assert bd.unpack_reason(bd.pack_reason(e["reason"], e["policy_since"]))[1].year == 2025
    bd.parse_batch(_batch({"kind": "heartbeat", "at": 1, "state": "unsupported_browser"}, "0.6.0"))
    for bad in ({"heartbeatS": 5}, {"heartbeatS": 10**6}, {"policySince": -1}, {"policySince": 10**15}):
        with pytest.raises(bd.BatchError):
            bd.parse_batch(_batch({**new, **bad}, "0.7.0"))


def test_reason_and_date_share_the_column_without_losing_either():
    assert bd.unpack_reason(None) == (None, None)
    assert bd.unpack_reason("rules[0].decision") == ("rules[0].decision", None)
    assert bd.unpack_reason(bd.pack_reason(None, 1000))[0] is None
    long = bd.pack_reason("x" * 128, bd.MAX_EPOCH_MS)
    assert len(long) <= 128


def test_a_stale_policy_still_covers_and_an_unsupported_browser_does_not():
    common = {"last_seen": 100, "now": 100, "heartbeat_s": 300, "managed": True, "browser": "edge", "version": "143.0"}
    assert bp.coverage_state(**common, reported="policy_stale", mode="enforce") == "policy_stale"
    assert "policy_stale" not in bp.NO_COVERAGE
    assert bp.coverage_state(**common, reported="unsupported_browser", mode="enforce") == "unsupported_browser"


def _capture(users: list[str], **kw: Any) -> dict[str, Any]:
    s = acp.validate({"mode": "full", "exclusions": [{"id": "x", "mode": "off", "users": users}]})
    return acp.for_extension(s, [], set(), "r", **kw)


def test_an_exclusion_the_browser_cannot_recognize_never_leaves_content_captured():
    assert _capture(["ana@empresa.example"])["mode"] == "metadata"
    assert _capture(["ana@empresa.example"], identifies=True)["mode"] == "full"
    assert _capture(["ana"], identifies=True) == {
        "rev": "r",
        "mode": "metadata",
        "maxContentBytes": 65536,
        "accounts": [],
    }
    assert acp.for_extension(acp.default(), [], set(), "r")["mode"] == "full"


def _artifact(fmt: str, **kw: Any) -> str:
    return bd.artifact(TENANT, {"rev": "r1"}, fmt, "https://edr.example", None, **kw)[2]


@pytest.fixture
def ext_id(monkeypatch) -> str:
    settings = SimpleNamespace(
        browser_extension_id="c" * 32,
        browser_extension_update_url=bd.CHROME_STORE_UPDATE,
        browser_extension_edge_update_url=bd.EDGE_STORE_UPDATE,
    )
    monkeypatch.setattr(bd, "get_settings", lambda: settings)
    return settings.browser_extension_id


def test_the_artifact_keeps_what_the_customer_already_has(ext_id):
    theirs = {"*": {"installation_mode": "blocked"}, OTHER: {"installation_mode": "allowed"}}
    doc = json.loads(_artifact("linux_json", existing=theirs))["ExtensionSettings"]
    assert doc["*"] == theirs["*"] and doc[OTHER] == theirs[OTHER]
    assert doc[ext_id]["installation_mode"] == "force_installed"
    plist = plistlib.loads(_artifact("mobileconfig", existing=theirs).encode())
    assert set(plist["PayloadContent"][0]["ExtensionSettings"]) == {"*", OTHER, ext_id}
    for fmt in ("chrome_reg", "edge_reg"):
        assert OTHER in _artifact(fmt, existing=theirs)
        alone = _artifact(fmt)  # sem saber o que existe, não escreve a política que substituiria a do cliente
        assert '"ExtensionSettings"=' not in alone and f'"{bd.FORCELIST_VALUE}"="{ext_id};https://' in alone
    for bad in ({"id-qualquer": {}}, {"*": "blocked"}, {"*": {"x": "y" * bd.MAX_SETTINGS_BYTES}}):
        with pytest.raises(ApiError):
            _artifact("linux_json", existing=bad)


def test_private_windows_are_closed_only_when_asked(ext_id):
    assert "Incognito" not in _artifact("linux_json") + _artifact("chrome_reg") + _artifact("mobileconfig")
    doc = json.loads(_artifact("linux_json", close_private=True))
    assert (doc["IncognitoModeAvailability"], doc["InPrivateModeAvailability"]) == (1, 1)
    assert doc["BrowserGuestModeEnabled"] is False
    edge = _artifact("edge_reg", close_private=True)
    assert '"InPrivateModeAvailability"=dword:00000001' in edge and '"BrowserGuestModeEnabled"=dword:00000000' in edge
    assert "Incognito" not in edge
