"""Windows scan exclusions: the console's mirror of the agent grammar (sensor_wire::scan_exclusions) and the
chunk split that keeps the antimalware chunk byte-identical for Linux agents."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from openedr.policy import types as T
from openedr.policy import windows_scan_exclusions as W
from openedr.policy.compiler import announced_kinds
from openedr.policy.schemas import PolicyContentError, normalise

# The agent's own test vectors (scan_exclusions.rs, grammar_is_strict_and_refuses_blinding_patterns).
ACCEPTED = [
    "C:\\Backups\\",
    "D:\\db\\data.mdf",
    "%ProgramData%\\Vendor\\cache\\*.tmp",
    "%programdata%\\Vendor\\",
    "*.vhdx",
    "C:\\pagefile.sys",
    "C:\\Users\\*\\AppData\\Local\\Vendor\\",
    "C:\\Users\\ana\\Projects\\build\\",
    "C:\\Program Files\\Vendor\\",
    "C:\\Windows\\Logs\\*.log",
    "C:\\Windows\\System32\\LogFiles\\",
    "C:\\Tools\\",
    "C:\\Tools\\agent.exe",
    "D:\\Builds\\*\\obj\\",
    "%ProgramFiles%\\Vendor\\bin\\",
    "backup-??.bak",
    "*.tar.gz",
]
REFUSED = [
    "C:\\",
    "c:\\windows\\",
    "C:\\Windows\\System32\\",
    "C:\\Program Files\\",
    "C:\\ProgramData\\",
    "C:\\Users\\",
    "%SystemDrive%\\Users\\",
    "%ProgramFiles%\\",
    "%ProgramFiles%\\*\\",
    "C:\\*\\",
    "*",
    "*.*",
    "*.exe",
    "*.PS1",
    "*.e?e",
    "\\\\server\\share\\",
    "\\\\?\\C:\\x",
    "C:\\a\\..\\b",
    "C:\\a\\.\\b",
    "C:/a",
    "C:\\a\\\\b",
    "%TEMP%\\x",
    "%USERPROFILE%\\x",
    "C:\\a**\\",
    "relative\\path",
    "",
    "%SystemRoot%\\System32\\",
    "%windir%\\SysWOW64\\",
    "%CommonProgramFiles%\\",
    "C:\\Win*\\System32\\",
    "C:\\*\\System32\\",
    "C:\\Windows\\*\\",
    "C:\\Users\\*\\",
    "C:\\Users\\?*\\AppData\\",
    "C:\\Users\\*\\AppData\\Local\\Temp\\",
    "C:\\Users\\Public\\",
    "C:\\ProgramData\\Microsoft\\",
    "D:\\Windows\\",
    "*e",
    "*xe",
    "*.e*",
    "*.",
    "abc*",
    "C:\\Windows\\System32\\*",
    "C:\\Windows\\System32\\*.exe",
    "C:\\*",
    "C:\\*.dll",
    "%SystemRoot%\\*e",
    "explorer.exe",
    "svchost.EXE",
    "evil.sys",
    # Found by the independent review of this PR (now in the agent's vectors too).
    "C:\\Users\\*\\AppData\\Local\\Temp\\*\\*.exe",
    "C:\\Windows\\System32\\wbem\\*.dll",
    "C:\\Windows\\Temp\\*\\",
    "C:\\Users\\*\\AppData\\Roaming\\*\\",
    "C:\\Users\\*\\Downloads\\*\\",
    "C:\\Users\\*\\AppData\\LocalLow\\*\\",
    "C:\\Users\\*\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\*",
    "C:\\Users\\ana\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\",
    "C:\\Windows\\System32\\Tasks\\",
    "C:\\Windows\\Tasks\\",
    "C:\\*\\*\\*\\*\\*\\*\\*\\*.exe",
    "C:\\Users\\ana\\",
    "C:\\Users\\Administrator\\",
    "C:\\Users\\ana\\AppData\\Local\\Temp\\",
    "C:\\Users\\ana\\Downloads\\",
    "C:\\Users\\*\\Projects\\*\\",
    "C:\\Tools\\*",
    "C:\\PROGRA~1\\",
    "PAYLOA~1.BIN",
    "pagefile.sys",
    "hiberfil.sys",
    "payload.py",
    "*.py",
    "*.reg",
    "*.iso",
    "*.docm",
    # Found by the semantic oracle (an accepted pattern must hide no sensitive location).
    "C:\\*\\explorer.exe",
    "C:\\Win*\\Logs\\",
    "C:\\Prog*\\Vendor\\",
    "C:\\Users\\*\\App*\\Local\\Vendor\\",
]


@pytest.mark.parametrize("pattern", ACCEPTED)
def test_the_agent_grammar_accepts(pattern):
    assert W.validate_pattern(pattern) == pattern


@pytest.mark.parametrize("pattern", REFUSED)
def test_the_agent_grammar_refuses(pattern):
    with pytest.raises(ValueError):
        W.validate_pattern(pattern)


def test_the_chunk_is_strict_bounded_and_sized_like_the_agent():
    good = {"v": 1, "on_demand": ["C:\\Backups\\", "*.vhdx"]}
    assert normalise("windows_scan_exclusions", good) == good
    assert normalise("windows_scan_exclusions", {"v": 1}) == {"v": 1, "on_demand": []}
    for bad in ({"v": 2, "on_demand": []}, {"v": 1, "on_demand": [], "extra": 1}, {"v": 1, "on_demand": ["*e"]}):
        with pytest.raises(PolicyContentError):
            normalise("windows_scan_exclusions", bad)
    with pytest.raises(PolicyContentError):
        normalise("windows_scan_exclusions", {"v": 1, "on_demand": ["*.vhdx"] * (W.MAX_PATTERNS + 1)})
    # JSON doubles every backslash: 256 valid patterns can exceed the agent's 160 KiB, refused here, never signed.
    deep = "C:\\" + "\\".join(["a"] * 254) + "\\"
    assert len(deep.encode()) <= W.MAX_PATTERN_LEN
    W.validate_pattern(deep)
    many = [deep] * W.MAX_PATTERNS
    with pytest.raises(PolicyContentError, match="bytes"):
        normalise("windows_scan_exclusions", {"v": 1, "on_demand": many})


def test_the_windows_list_is_its_own_chunk_and_never_reaches_the_antimalware_chunk():
    content = T.normalise_content(
        "threat_protection", {"antimalware": {"windows_on_demand_exclusions": ["C:\\Backups\\", "*.vhdx"]}}
    )
    assert content["antimalware"]["windows_on_demand_exclusions"] == ["C:\\Backups\\", "*.vhdx"]
    chunks = T.chunks_for("threat_protection", content)
    assert "windows_on_demand_exclusions" not in chunks["antimalware"]
    assert chunks["windows_scan_exclusions"] == {"v": 1, "on_demand": ["C:\\Backups\\", "*.vhdx"]}
    # The compiler re-normalises every chunk: the antimalware one must stay free of the Windows key.
    assert "windows_on_demand_exclusions" not in normalise("antimalware", chunks["antimalware"])
    # Same antimalware bytes as before the field existed (no hash churn for Linux agents).
    legacy = T.recommended("threat_protection")
    legacy["antimalware"].pop("windows_on_demand_exclusions")
    assert T.chunks_for("threat_protection", legacy)["antimalware"] == chunks["antimalware"]
    assert T.chunks_for("threat_protection", legacy)["windows_scan_exclusions"] == {"v": 1, "on_demand": []}


def test_blinding_windows_patterns_are_refused_with_the_field_name():
    with pytest.raises(PolicyContentError, match=r"windows_on_demand_exclusions.*protected"):
        T.normalise_content(
            "threat_protection", {"antimalware": {"windows_on_demand_exclusions": ["%SystemRoot%\\System32\\"]}}
        )
    with pytest.raises(PolicyContentError, match="windows_on_demand_exclusions"):
        T.normalise_content("threat_protection", {"antimalware": {"windows_on_demand_exclusions": "C:\\x\\"}})


def test_adding_a_windows_exclusion_is_a_risky_change():
    after = T.normalise_content("threat_protection", {"antimalware": {"windows_on_demand_exclusions": ["*.vhdx"]}})
    changes = T.risky_changes("threat_protection", None, after)
    assert [c["path"] for c in changes] == [["antimalware", "windows_on_demand_exclusions"]]
    assert T.risky_changes("threat_protection", after, T.recommended("threat_protection")) == []  # removing narrows


def _device(os: str, kinds: str):
    return SimpleNamespace(
        os=os, is_server=None, status_snapshot={"policy": {"chunkKinds": kinds}, "sensorHealth": {"x": 1}}
    )


def test_only_windows_agents_that_announce_it_get_the_chunk():
    kinds = "antimalware,windows_scan_exclusions"
    assert announced_kinds(_device("windows", kinds)) == ["antimalware", "windows_scan_exclusions"]
    assert announced_kinds(_device("linux", kinds)) == ["antimalware"]  # never to Linux, whatever it says
    assert announced_kinds(_device("windows", "antimalware")) == ["antimalware"]  # older Windows agent


def test_the_chunk_matches_what_the_agent_parses():
    blob = json.dumps(W.chunk(["C:\\Backups\\"]), sort_keys=True, separators=(",", ":"))
    assert blob == '{"on_demand":["C:\\\\Backups\\\\"],"v":1}'
