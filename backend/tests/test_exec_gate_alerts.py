"""The exec gate's detections (agent PR D, segark-edr-agent #225, docs/contratos/exec-elf-novo.md §6): policy signals
about a new ELF nobody knows, never confirmed malware; and a malicious exec denied only because of the gate, with no
remediation. Pure (no database)."""

from datetime import UTC, datetime

import pytest

from openedr.alerts import FeedRow, candidates

SHA = "cd" * 32  # synthetic


def _row(name: str, blocked: bool, rule_id: str = "", severity: str = "3") -> FeedRow:
    columns = {
        "alert_id": f"oa-{name}-{blocked}",
        "policy_id": "PROD-av-forwarding",
        "name": "AV Alert Forwarding",
        "severity": "info",
        "pid": "4242",
        "exe": "/usr/bin/bash",
        "target_path": "/opt/lab/novo",
        "details": f"detectionName={name} avFileType=1 avScanEventType=0 avSeverity={severity} "
        f"bloqueado={'true' if blocked else 'false'} sha256={SHA} id=oa-1 detectOnly=true",
        "threat_source": "rules",
        "threat_type": "suspicious",
        "rule_id": rule_id,
        "scan_type": "on_access_exec",
    }
    return FeedRow("detections", columns, columns["alert_id"], datetime(2026, 12, 9, 2, 24, tzinfo=UTC))


@pytest.mark.parametrize(
    ("name", "blocked", "rule_id", "severity", "title"),
    [
        (
            "ExecGate/NewUnknown-ELF",
            True,
            "exec_gate:new_unknown",
            "medium",
            "Portão de execução: ELF novo e desconhecido negado (modo estrito)",
        ),
        (
            "ExecGate/Unverified-ELF",
            True,
            "exec_gate:unverified",
            "medium",
            "Portão de execução: ELF novo negado: sem veredito no prazo (fail-closed)",
        ),
        (
            "ExecGate/Unverified-ELF",
            False,
            "exec_gate:unverified",
            "low",
            "Portão de execução: ELF novo executado sem veredito no prazo",
        ),
    ],
)
def test_exec_gate_detections_are_policy_signals(name, blocked, rule_id, severity, title):
    [alert] = candidates([_row(name, blocked, rule_id)])
    assert (alert["title"], alert["severity"]) == (title, severity)
    s = alert["summary"]
    assert (s["blocked"], s["detect_only"], s["detect_only_reason"]) == (
        "true" if blocked else "false",
        "true",
        "exec_gate",
    )
    assert s["sha256"] == SHA and s["rule_id"] == rule_id


def test_a_malicious_exec_denied_only_by_the_gate_says_no_remediation():
    [alert] = candidates([_row("Reputation/Malware", True, severity="5")])
    assert alert["title"] == "Malware: Reputation/Malware (exec negado, sem remediação)"
    assert alert["severity"] == "critical" and alert["summary"]["blocked"] == "true"
