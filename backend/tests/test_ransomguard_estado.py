"""Honest RansomGuard states (lab ubuntu24, Gunra Linux, 2026-12-09): ``result=contain`` is the agent's intent, never
"contido". Every transition of :func:`openedr.alerts.ransom_assess`, from the rows the agent sends, without a database
(the gateway path is in tests/test_ransomguard.py)."""

from datetime import UTC, datetime
from typing import Any

import pytest

from openedr.alerts import (
    RANSOM_KILL_POLICY,
    FeedRow,
    _apply_ransom_update,
    apply_kill_report,
    candidates,
    ransom_assess,
    response_outcome,
    response_report,
)

T0 = 1_765_246_000  # the detection
NAME = "OpenEDR.Ransom.Note"
# The incident: the kill list was the first 16 of the 50 writers of the test setup, all already gone.
SETUP_PIDS = list(range(10251, 10267))
INCIDENT_PROCESSES = "\n".join(f"{p}:{p * 10}:/usr/bin/bash" for p in SETUP_PIDS)


def av_row(event_id: str, kind: str, ts: int, **extra: str) -> FeedRow:
    result = {"ransomware_detected": "contain", "ransomware_extended": "contain", "ransomware_response": "done"}.get(
        kind, kind.removeprefix("ransomware_")
    )
    columns = {
        "event_id": event_id,
        "kind": kind,
        "threat_name": NAME,
        "threat_type": "ransomware",
        "path": "/srv/demo/docs/relatorio_1.docx",
        "result": result,
        "trigger": "ransomguard",
        "rg_detection_id": "41",
        "rg_group": "00000000000e55f0",
        "rg_mode": "block",
        "rg_algorithms": "note",
        "rg_processes": "700:7000:/tmp/locker",
        "rg_files": "/srv/demo/docs/relatorio_1.docx",
        "rg_files_total": "1",
        "rg_reason": "nota de resgate",
        **extra,
    }
    return FeedRow("av_events", columns, event_id, datetime.fromtimestamp(ts, UTC))


def kill_row(event_id: str, ts: int, details: str, pid: str = "700") -> FeedRow:
    """The sensor's kill report as agentd journals it (sensor_ingest.rs response_alert)."""
    columns = {
        "alert_id": event_id,
        "policy_id": RANSOM_KILL_POLICY,
        "name": f"Resposta ativa (enforce): {NAME}",
        "severity": "high",
        "pid": pid,
        "exe": "/tmp/locker",
        "details": details,
    }
    return FeedRow("detections", columns, event_id, datetime.fromtimestamp(ts, UTC))


def detected(**extra: str) -> dict[str, Any]:
    [alert] = candidates([av_row("d-1", "ransomware_detected", T0, **extra)])
    return alert


def update(rg: dict[str, Any], row: FeedRow) -> dict[str, Any]:
    out = _apply_ransom_update(rg, row.columns, row)
    out.pop("_change")
    out.update(ransom_assess(out))
    return out


def kill(rg: dict[str, Any], row: FeedRow) -> dict[str, Any]:
    [alert] = candidates([row])
    out = apply_kill_report(rg, alert["summary"]["response"], row.event_id, row.observed_at)
    out.update(ransom_assess(out))
    return out


ROLLBACK_OK = {
    "rg_rollback": "yes",
    "rg_killed": "1",
    "rg_restored": "2",
    "rg_removed": "1",
    "rg_conflicts": "0",
    "rg_unrecoverable": "0",
    "rg_restore_failed": "0",
    "rg_rollback_steps": "restore\t/srv/a.docx\tdone\ndelete_created\t/srv/LEIA.txt\tdone",
}


def test_a_requested_containment_is_detected_not_contained():
    alert = detected()
    rg = alert["summary"]["ransomware"]
    assert (rg["state"], rg["containment"], rg["recovery"]) == ("detected", "requested", "none")
    assert alert["title"] == f"Ransomware detectado: bloqueio pedido, contenção não confirmada: {NAME}"
    assert alert["severity"] == "high" and alert["summary"]["contained"] == "false"
    assert alert["summary"]["rg_requested"] == "true"
    audit = detected(result="audit")
    assert audit["summary"]["ransomware"]["state"] == "audit"
    assert audit["title"] == f"Ransomware detectado (só auditoria): {NAME}"


def test_the_incident_of_2026_12_09_is_a_failed_containment():
    """killed=0, the 16 targets gone, 50 "already exited", every rollback step skipped, the group still destroying
    system files afterwards: "contenção falhou", critical — never "contido / rolled_back"."""
    alert = detected(rg_processes=INCIDENT_PROCESSES)
    rg = alert["summary"]["ransomware"]
    refused = ",".join(f"{p}:gone" for p in SETUP_PIDS)
    report = kill_row(
        "k-1",
        T0,
        f"acao=kill-group modo=enforce mortos=[] auditados=[] recusados=[{refused}] truncado=false cap_kill=true",
        pid=str(SETUP_PIDS[0]),
    )
    [kill_alert] = candidates([report])
    assert kill_alert["severity"] == "critical"
    assert kill_alert["title"] == f"Resposta ativa falhou: nenhum processo encerrado ({NAME}) — 16 já tinham saído"
    assert kill_alert["summary"]["response_outcome"] == "failed"
    rg = kill(rg, report)
    assert (rg["state"], rg["severity"]) == ("containment_failed", "critical")
    assert any("16 processo(s)" in w for w in rg["why"])

    response = av_row(
        "r-1",
        "ransomware_response",
        T0 + 9,
        result="partial",
        rg_rollback="yes",
        rg_killed="0",
        rg_kill_failed="",
        rg_restored="0",
        rg_unrecoverable="0",
        rg_restore_failed="0",
        rg_warnings="50 processo(s) da detecção já tinham saído antes da resposta (não contam como mortos)",
        rg_rollback_steps="restore\t/srv/demo/docs/relatorio_1.docx\tskipped:origem não existe",
    )
    rg = update(rg, response)
    assert rg["responses"][-1]["gone"] == 50
    assert (rg["state"], rg["containment"], rg["recovery"]) == ("containment_failed", "failed", "irreversible")

    extended = av_row(
        "x-1",
        "ransomware_extended",
        T0 + 25,
        rg_processes="",
        pid="0",
        rg_files="/usr/lib/x86_64-linux-gnu/libc.so.6.ENCRT",
        rg_reason="depois da confirmação: 1 arquivo(s) de sistema destruído(s), sem cópia (o host pode precisar de "
        "restauração)",
    )
    rg = update(rg, extended)
    assert (rg["state"], rg["severity"], rg["system_destroyed"]) == ("containment_failed", "critical", 1)
    assert rg["gone"] == 50


def test_a_confirmed_kill_without_later_activity_is_contained_then_rolled_back():
    rg = detected()["summary"]["ransomware"]
    rg = kill(rg, kill_row("k-1", T0 + 1, "acao=kill-group modo=enforce mortos=[700] auditados=[] recusados=[]"))
    assert (rg["state"], rg["severity"], rg["killed_pids"]) == ("contained", "high", [700])
    rg = update(rg, av_row("r-1", "ransomware_response", T0 + 8, **ROLLBACK_OK))
    assert (rg["state"], rg["recovery"], rg["severity"]) == ("rolled_back", "rolled_back", "high")


def test_activity_after_the_kill_downgrades_to_failed_and_critical():
    rg = detected()["summary"]["ransomware"]
    rg = kill(rg, kill_row("k-1", T0 + 1, "acao=kill-group modo=enforce mortos=[700] auditados=[] recusados=[]"))
    rg = update(rg, av_row("r-1", "ransomware_response", T0 + 8, **ROLLBACK_OK))
    rg = update(rg, av_row("x-1", "ransomware_extended", T0 + 60, rg_processes="7470:74700:/opt/lab/locker"))
    assert (rg["state"], rg["containment"], rg["severity"]) == ("containment_failed", "failed", "critical")
    assert 7470 in rg["actor_pids"]
    # activity inside the grace of the kill is the kill itself
    rg2 = detected()["summary"]["ransomware"]
    rg2 = update(rg2, av_row("x-0", "ransomware_extended", T0 + 3))
    rg2 = kill(rg2, kill_row("k-1", T0 + 1, "acao=kill-group modo=enforce mortos=[700] auditados=[] recusados=[]"))
    assert rg2["state"] == "contained"


def test_the_order_of_arrival_does_not_change_the_verdict():
    rows = [
        ("kill", kill_row("k-1", T0 + 1, "acao=kill-group modo=enforce mortos=[700] auditados=[] recusados=[]")),
        ("update", av_row("x-1", "ransomware_extended", T0 + 30)),
        ("update", av_row("r-1", "ransomware_response", T0 + 8, **ROLLBACK_OK)),
    ]
    states = set()
    for order in (rows, rows[::-1], [rows[1], rows[0], rows[2]]):
        rg = detected()["summary"]["ransomware"]
        for how, row in order:
            rg = kill(rg, row) if how == "kill" else update(rg, row)
        states.add(rg["state"])
    assert states == {"containment_failed"}


@pytest.mark.parametrize(
    ("details", "state"),
    [
        ("acao=kill-group modo=enforce mortos=[700] auditados=[] recusados=[701:os_error(1)]", "containment_partial"),
        (
            "acao=kill-group modo=enforce mortos=[700] auditados=[] recusados=[701:gone] truncado=true",
            "containment_partial",
        ),
        ("acao=kill-group modo=enforce mortos=[700] auditados=[] recusados=[701:gone,702:reused]", "contained"),
        ("acao=kill-group modo=audit mortos=[] auditados=[700] recusados=[]", "containment_failed"),
    ],
    ids=["alive", "truncated", "gone-is-fine", "kill-not-allowed"],
)
def test_kill_reports(details, state):
    rg = kill(detected()["summary"]["ransomware"], kill_row("k-1", T0 + 1, details))
    assert rg["state"] == state
    assert rg["severity"] == ("high" if state == "contained" else "critical")


def test_the_on_access_response_alone_is_evidence_too():
    rg = detected()["summary"]["ransomware"]
    alive = av_row("r-1", "ransomware_response", T0 + 8, rg_killed="1", rg_kill_failed="701:vivo depois de 3000 ms")
    assert update(rg, alive)["state"] == "containment_partial"
    rg = update(rg, av_row("r-2", "ransomware_response", T0 + 8, rg_killed="1"))
    assert rg["state"] == "contained"


@pytest.mark.parametrize(
    ("columns", "state"),
    [
        ({**ROLLBACK_OK, "rg_unrecoverable": "1"}, "partially_rolled_back"),
        ({**ROLLBACK_OK, "rg_rollback_steps": "restore\t/srv/a\tconflict:/srv/a.ransom-1"}, "partially_rolled_back"),
        ({**ROLLBACK_OK, "rg_restored": "0", "rg_unrecoverable": "3"}, "irreversible"),
        ({**ROLLBACK_OK, "rg_restored": "0", "rg_rollback_steps": "restore\t/srv/a\tskipped:origem"}, "irreversible"),
        ({"rg_rollback": "yes", "rg_killed": "1", "rg_restored": "0"}, "contained"),  # nothing to restore
    ],
    ids=["unrecoverable", "conflict", "nothing-restored", "skipped", "nothing-to-restore"],
)
def test_recovery_states(columns, state):
    rg = kill(
        detected()["summary"]["ransomware"],
        kill_row("k-1", T0 + 1, "acao=kill-group modo=enforce mortos=[700] auditados=[] recusados=[]"),
    )
    rg = update(rg, av_row("r-1", "ransomware_response", T0 + 8, **columns))
    assert rg["state"] == state
    assert rg["severity"] == ("critical" if state == "irreversible" else "high")


def test_no_evidence_and_the_attack_goes_on_is_failed():
    rg = detected()["summary"]["ransomware"]
    assert update(rg, av_row("x-1", "ransomware_extended", T0 + 10))["state"] == "detected"
    assert update(rg, av_row("x-2", "ransomware_extended", T0 + 90))["state"] == "containment_failed"


def test_a_console_rollback_never_degrades_the_containment():
    """The console's ``RansomwareRollback`` runs with no processes (killed 0, nothing failed, no warning)."""
    rg = kill(
        detected()["summary"]["ransomware"],
        kill_row("k-1", T0 + 1, "acao=kill-group modo=enforce mortos=[700] auditados=[] recusados=[]"),
    )
    rg = update(rg, av_row("r-9", "ransomware_response", T0 + 600, **{**ROLLBACK_OK, "rg_killed": "0"}))
    assert rg["state"] == "rolled_back"


def test_suppressed_and_cleared():
    rg = detected()["summary"]["ransomware"]
    assert update(rg, av_row("s-1", "ransomware_suppressed", T0 + 5))["state"] == "suppressed"
    cleared = update(rg, av_row("c-1", "ransomware_cleared", T0 + 5))
    assert cleared["state"] == "detected" and cleared["lifecycle"] == "cleared"


def test_agent_pr_b_batches_actors_and_kernel_containment():
    """Agent PR B (#226): ``processes`` are the actors (the trigger first) and the event ``pid`` closed the trigger;
    the containment list goes in batches (``ransomware_extended`` "lista de contenção da detecção N: lote i/n"), which
    are more actors to contain, never activity; the kill report adds ``contidos_no_kernel=[…]`` and the refusal
    ``alive_after_kill``; the watch's ``OpenEDR.Ransom.Rekill`` is one more containment attempt."""
    actors = "10476:104760:/root/locker\n10480:104800:/root/locker"
    rg = detected(rg_processes=actors, pid="10476", pid_start_ticks="104760")["summary"]["ransomware"]
    assert rg["actor"] == {"pid": 10476, "start": 104760, "image": "/root/locker"}
    batch = av_row(
        "x-b2",
        "ransomware_extended",
        T0 + 2,
        threat_name="OpenEDR.Ransom.Extended",
        rg_processes="10490:104900:/root/locker",
        rg_reason="lista de contenção da detecção 41: lote 2/2",
        pid="10490",
    )
    rg = kill(
        rg, kill_row("k-1", T0 + 1, "acao=kill-group modo=enforce mortos=[10476,10480] contidos_no_kernel=[10476]")
    )
    rg = update(rg, batch)
    assert 10490 in rg["actor_pids"] and rg["containment_batches"] == 2
    assert rg.get("activity_count", 0) == 0 and rg.get("last_activity_at") is None, "a batch is not activity"
    assert rg["state"] == "contained" and rg["kernel_contained"] == [10476]
    # a process still there after the signal is alive: partial
    alive = kill(
        rg, kill_row("k-2", T0 + 3, "acao=kill-group modo=enforce mortos=[] recusados=[10490:alive_after_kill]")
    )
    assert alive["state"] == "containment_partial"
    # the watch kills it again (Rekill): contained again, nothing acted afterwards
    rekill = kill_row("k-3", T0 + 4, "acao=kill-group modo=enforce mortos=[10490] recusados=[]", pid="10490")
    rekill.columns.update(name="Resposta ativa (enforce): OpenEDR.Ransom.Rekill")
    [rekill_alert] = candidates([rekill])
    assert rekill_alert["summary"]["rule"] == "OpenEDR.Ransom.Rekill"
    assert kill(alive, rekill)["state"] == "contained"
    # destruction after the last kill is failure; a later batch never is
    assert update(rg, av_row("x-9", "ransomware_extended", T0 + 30))["state"] == "containment_failed"
    later_batch = av_row(
        "x-b3", "ransomware_extended", T0 + 60, rg_reason="lista de contenção da detecção 41: lote 3/3"
    )
    assert update(rg, later_batch)["state"] == "contained"


def test_older_agents_are_tolerated():
    # an older agent: no contidos_no_kernel, its processes may be bystanders, gone only from the warning
    report = response_report("acao=kill-group modo=enforce mortos=[1,2] auditados=[] recusados=[3:gone] truncado=false")
    assert (report["kernel_contained"], report["gone"], report["truncated"]) == ([], 1, False)
    assert response_report("acao=other modo=enforce mortos=[] recusados=[]")["truncated"] is None
    assert response_outcome(response_report("")) == "failed"
    assert response_report("mortos=[x,1] recusados=[a:b,2:<script>]")["refused"] == [{"pid": 2, "reason": "other"}]


def test_a_generic_active_response_with_nobody_killed_is_not_a_success():
    row = kill_row("k-9", T0, "acao=kill modo=enforce mortos=[] auditados=[] recusados=[812:gone]")
    row.columns.update(policy_id="RESPONSE:PROD-shell-reverso", name="Resposta ativa (enforce): PROD-shell-reverso")
    [alert] = candidates([row])
    assert alert["title"].startswith("Resposta ativa falhou: nenhum processo encerrado (PROD-shell-reverso)")
    assert alert["severity"] == "high"
    row.columns.update(details="acao=kill modo=enforce mortos=[812] auditados=[] recusados=[]")
    [ok] = candidates([row])
    assert ok["title"] == "Resposta ativa: 1 processo(s) encerrado(s) (PROD-shell-reverso)"
