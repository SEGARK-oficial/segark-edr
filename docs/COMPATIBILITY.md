# Compatibility: platform × agent

The platform follows the agent's contracts; the agent never changes for the platform. New contract
features (policy chunk kinds, action kinds, status elements) are sent only to agents that announce
them in their device status, so older agents keep working unchanged.

| Platform (this repository) | Agent | Verified by |
|---|---|---|
| `1.7.1` | agent `d2d9fb5` (the AI prevention change, `3.4.0-dev` line), signer `1.7.1` | `e2e/run.sh` with the real agent on every push to `main` |
| `1.7.0` | agent `3.4.0-dev.1042` (`c238a12`), signer `1.7.0` | `e2e/run.sh` with the real agent on every push to `main` |
| `1.6.0` | agent `3.3.0-dev.995` (`a2ef2de`), signer `1.6.0` | `e2e/run.sh` with the real agent on every push to `main` |
| `1.5.2` | agent `3.3.0-dev.990` (`804af9d`), signer `1.5.2` | `e2e/run.sh` with the real agent on every push to `main` |
| `1.5.1` | agent `3.3.0-dev.959` (`89adc9c`), signer `1.5.1` | `e2e/run.sh` with the real agent on every push to `main` |
| `1.5.0` | agent `3.3.0-dev.959` (`89adc9c`), signer `1.5.0` | `e2e/run.sh` with the real agent on every push to `main` |
| `1.4.0` | agent `3.3.0-dev.933` (`c49a689`), signer `1.4.0` | `e2e/run.sh` with the real agent on every push to `main` |
| `1.3.1` | agent `3.3.0-dev.901` (`fd32d6c`), signer `1.3.1` | `e2e/run.sh` with the real agent on every push to `main` |
| `1.3.0` | agent `3.3.0-dev.870` (`32e3fb2`), signer `1.3.0` | `e2e/run.sh` with the real agent on every push to `main` |
| `1.2.0` | agent `3.3.0-dev.870` (`32e3fb2`), signer `1.2.0` | `e2e/run.sh` with the real agent on every push to `main` |
| `1.1.0` | agent `3.3.0-dev.823` (`7cdeafb`), signer `1.1.0` | `e2e/run.sh` with the real agent on every push to `main` |
| `1.0.3` | agent `3.3.0-dev.747` (`2a8bec5`), signer `1.0.3` | `e2e/run.sh` with the real agent on every push to `main` |
| `1.0.2` | agent `3.3.0-dev.745` (`d09ad7c`), signer `1.0.2` | `e2e/run.sh` with the real agent on every push to `main` |
| `1.0.1` | agent `3.2.0-dev.574` (`d6fb7e9`), signer `1.0.1` | `e2e/run.sh` with the real agent on every push to `main` |
| `1.0.0` | agent `3.2.0-dev.574` (`d6fb7e9`), signer `1.0.0` | `e2e/run.sh` with the real agent on every push to `main` |
| `remediation/r3` | agentd 3.0.0 (`6d152ee`) | `e2e/run.sh` (real agentd, console, disaster recovery) |
| `remediation/r2` | `6d152ee` | `e2e/run.sh` (real agentd, disaster recovery) |

## Contracts and where they live in the platform

| Contract | Platform side |
|---|---|
| Enrollment, session, deregister, status (`cs:computerStatus`), commands, acks | `backend/openedr/gateway` |
| Telemetry feeds (batch envelope, zlib, `X-*` headers, dedupe by `batchId`); see `docs/AGENT_FEEDS.md` | `gateway/feeds.py`, `datalake/migrations` |
| Signed action envelopes (Ed25519) | signer image (`SIGNER_IMAGE`), `backend/openedr/actions.py` |
| Signed policy manifests and chunks | `backend/openedr/policy`, signer image |
| Cloud reputation lookup, hash blocklist, `av_reputation`/`av_blocklist`, detection origin | `gateway/reputation.py`, `openedr/reputation.py`, `api/routes_reputation.py`, `policy/{types,schemas,compiler}.py`, `alerts.py`; `docs/features/reputation.md` |
| Maintenance token, `self_protection`, `tls_pins`, `relaySpkiPins`, `<tlsPins>` | `api/routes_maintenance.py`, `policy/{types,schemas,compiler}.py`, `terminal.py`, `gateway/status_xml.py`, `device_health.py`; `docs/features/self-protection.md` |
| Crash reporting `<crashes …/>`; prevention acceptance `prevention.opt_in` | `gateway/status_xml.py`, `device_health.py`, `api/routes_devices.py`, `prevention.py`, `policy/types.py`; `docs/features/console.md` |
| RansomGuard chunk, `ransomware_*` events, rollback/release actions | `policy/{ransomguard,types,compiler}.py`, `gateway/app.py`, `alerts.py`, `api/routes_policies.py`; `docs/features/ransomguard.md` |
| Motor comportamental em sombra: chunk `behavior`, `av_events` `behavior_observation`, `behavior_chain`, `<behavior/>` (agent `docs/contratos/comportamental.md`) | `policy/{behavior,types,schemas,compiler}.py`, `behavior.py`, `gateway/{app,status_xml}.py`, `alerts.py`, `api/routes_behavior.py`, `datalake/migrations/0012`, signer (`sensor_wire::behavior`); `docs/features/motor-comportamental.md` |
| AI governance risk (`governance.risk`, `forbid_bypass`; announced by `aiGovernanceRisk`), changed tools, automatic locks (agent `docs/contratos/governanca-ativa.md` §15) | `ai_governance_policy.py`, `ai_governance_risk.py`, `ai_governance.py`, `api/routes_ai_governance.py`, `policy/compiler.py`, signer; `docs/features/governanca-ativa-ia.md` §2.2 |
| Windows application control enforced by the system (`appControlNative*`; agent `docs/contratos/controle-aplicativos.md` §4.4.1) | `app_control_native.py`, `policy/compiler.py`, `gateway/status_xml.py`; `docs/features/governanca-ativa-ia.md` §2.3 |
| Behavior policy v4, `contain_ai_instance`, action `contain-ai-instance` | `policy/{behavior,compiler}.py`, `alerts.py`, `api/routes_behavior_policy.py`, signer; `docs/features/motor-comportamental.md` §1.1.1 |
| Update catalog (`X-Content-Signature`) and packages | `backend/openedr/updates.py`, signer image |
| ATT&CK ids of the detections (`mitre`, `mitre_primary`): Enterprise v20.1, agents on v18.1 normalized at ingestion; `docs/AGENT_FEEDS.md` §5.1 | `attack.py` (+ `data/attack_enterprise.json`, `scripts/attack/build_attack_table.py`), `alerts.py`, `api/routes_alerts.py`, `search.py`, migration 0075, `web/src/lib/mitre.ts` |
| Configuration templates for the site bundle | `backend/tests/fixtures/agent/` (copied), `openedr/sitebundle.py` |

## ATT&CK v20.1: the platform before the agents

The agents move from ATT&CK v18.1 to v20.1 (v19 revoked `T1562.001`, `T1562.004`, `T1070.001`… in favour of
`T1685`, `T1686`, `T1685.005`…). Upgrade the **platform first**: it reads both versions and stores one technique per
attack (migration 0075 rewrites the alerts already stored, keeping the ids received in `summary.mitre_received`).
Then roll the agents out in any order and at any pace; a fleet that stays mixed is supported. An agent on v20.1
behind an older platform still works, but its alerts count `T1685` apart from the older agents' `T1562.001`.

## AI prevention: the platform and its signer before the agents

What each host receives follows what its agent announces in the status. A field the agent does not know would make it
refuse the whole policy, so the platform takes it out and shows the loss.

| Option | Announced by | Agent that does not announce it |
|---|---|---|
| `governance.risk`, `managed_config.<client>.forbid_bypass` | `aiGovernanceRisk` (1 or more) | same policy without them; delivery "sem as reações a risco" |
| whole `app_control` on Windows | `appControlNative="1"` | the capture choice only, byte for byte as before |
| behavior v4 (`contain_ai_instance`) | `4` in `behaviorPolicyVersions` | v3 without that action, listed per device |

A policy that uses none of them is compiled to the same bytes as in 1.7.0. The **signer** validates the chunks with the
agent contract it was built with: until it is rebuilt with a contract that has these fields, saving a policy that uses them
ends in a `failed` manifest and the hosts keep the previous one.

## Signer and agent versions

The signer image (`SIGNER_IMAGE`, `docs/OPERATIONS.md`) is built against a given agent contract
version. Deploy the signer before (or together with) an API that compiles a new chunk kind: an older
signer refuses a manifest with a chunk kind it does not know. The production Compose file pins both to
the same release.
