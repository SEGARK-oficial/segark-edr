"""MITRE ATT&CK Enterprise: the version the platform speaks and the normalization of the ids a mixed fleet sends.

The platform speaks ATT&CK Enterprise v20.1. ATT&CK v19 split Defense Evasion into Stealth (TA0005, same id) and
Defense Impairment (TA0112) and revoked techniques the agents cited until then: ``T1562.001`` (Disable or Modify Tools)
became ``T1685``, ``T1562.004`` became ``T1686``, ``T1070.001`` became ``T1685.005``, and so on. While the fleet moves
(agents built on v18.1 next to agents on v20.1), the same attack arrives under two ids.

So every id an agent sends is normalized ON THE WAY IN, where the platform stores it to aggregate, filter and count
(``Alert.mitre``: the alert queue's filter and facets, the dashboard, the SIEM export, the cases): :func:`canonical`
turns an id revoked since the base version into its v20.1 successor and leaves every other value as it came (an
active id, an id this table does not know, anything that is not an id). The ORIGINAL id stays where it was always
kept, as evidence: the data lake (``events``, ``ev_detection``, ``ev_av``: never rewritten), the alert's ``raw`` and,
when normalization changed anything, ``Alert.summary.mitre_received`` (the list as the agent sent it). A filter over
the data lake (stored as received) asks for every id that means the technique (:func:`equivalents`).

The table is ``data/attack_enterprise.json``, generated from MITRE's official STIX bundles by
``scripts/attack/build_attack_table.py`` (never edited by hand): the tactics and the active techniques of v20.1 with
their official names, and ``revogadas``, every technique active in v18.1 and revoked in v20.1 with the active technique
that replaced it (the bundle's ``revoked-by``). Deploy order: this platform BEFORE the agents that emit v20.1 (it
reads both); an older platform would store a v20.1 agent's ids next to the v18.1 ones, unmerged.
"""

import json
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

TABLE_FILE = Path(__file__).resolve().parent / "data" / "attack_enterprise.json"
TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
TACTIC_RE = re.compile(r"^TA\d{4}$")
# The agent's limit for one detection (docs/AGENT_FEEDS.md: up to 16 ids).
MAX_TECHNIQUES = 16

# The platform's own alerts about the agent stopped, killed, silenced or tampered with (formerly T1562.001, "Impair
# Defenses: Disable or Modify Tools", revoked by ATT&CK v19).
DISABLE_OR_MODIFY_TOOLS = "T1685"


def _load() -> dict[str, Any]:
    table = json.loads(TABLE_FILE.read_text(encoding="utf-8"))
    if table.get("formato") != 1 or table.get("dominio") != "enterprise-attack":
        raise ValueError(f"{TABLE_FILE.name}: not an ATT&CK Enterprise table (formato 1)")
    return table


_TABLE = _load()
VERSION: str = _TABLE["versao"]
BASE_VERSION: str = _TABLE["base"]["versao"]
TACTICS: dict[str, str] = {t["id"]: t["nome"] for t in _TABLE["taticas"]}
TECHNIQUES: dict[str, dict[str, Any]] = _TABLE["tecnicas"]
# Revoked id (active in the base version) -> its active successor in VERSION.
REVOKED: dict[str, str] = _TABLE["revogadas"]


def canonical(technique: str) -> str:
    """The v20.1 id of a technique id as received: the successor of an id revoked since v18.1 (``T1562.001`` ->
    ``T1685``); any other value unchanged, byte for byte (an active id, an unknown id, a value that is not an id)."""
    successor = REVOKED.get(technique.strip().upper()) if isinstance(technique, str) else None
    return successor if successor is not None else technique


def canonical_list(techniques: Iterable[str], limit: int = MAX_TECHNIQUES) -> list[str]:
    """Each id :func:`canonical`, in the order received, without repeats (``T1562`` and ``T1562.001`` are both
    ``T1685``), at most ``limit``."""
    out = list(dict.fromkeys(canonical(t) for t in techniques))
    return out[:limit]


def equivalents(technique: str) -> list[str]:
    """Every id that means ``technique`` in a mixed fleet: its canonical id first, then each id revoked into it
    (``T1685`` -> ``T1685``, ``T1562``, ``T1562.001``, ``T1562.006``). For filters over data kept as received."""
    target = canonical(technique)
    return [target, *sorted(old for old, new in REVOKED.items() if new == target and old != target)]


def name(technique: str) -> str | None:
    """The official v20.1 name of the technique (of its successor, for a revoked id), or None when unknown."""
    entry = TECHNIQUES.get(canonical(technique).strip().upper()) if isinstance(technique, str) else None
    return entry["nome"] if entry else None
