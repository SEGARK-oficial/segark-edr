# End-to-end test with the real agent

`e2e/run.sh` starts the whole platform (PostgreSQL, ClickHouse, migrate, signer, gateway, API, nginx)
from `deploy/docker-compose.yml` and runs `e2e/scenario.py`. The scenario runs the **unmodified**
SEGARK agent (`sensor-agentd`) in an unprivileged container: no `--privileged`, `--cap-drop ALL`,
`no-new-privileges`, user `sensor-spl`.

The agent is closed source: the real-agent scenario needs the agent test kit (agent image and sensor
stand-in), which is not part of the public repository. `e2e/run.sh ci-smoke` runs everything else (a
synthetic client, the console and disaster recovery) without it.

The agent's configuration is **not hand-written**. It comes from the agent's own
`agentd.example.json` and `updater.example.json` (`systemd/` of the pinned agent checkout, given by
`E2E_AGENT_TEMPLATES`; without it, the older copy in `backend/tests/fixtures/agent/`), plus the
site bundle the tenant administrator downloads from `GET /api/site-bundle`, applied with the bundle's
`apply-site.py`. The only test-only changes are listed in `CONTAINER_OVERLAY`/`CONTAINER_DELETE`:
short intervals, a one-query telemetry pack, no systemd/eBPF/isolation, response actions in agentd
itself (`response.mode = in_process`: no root responder), no sensor watchdog (`self_protection`
off: no sensor service to watch), and the sensor's control socket moved to the
shared run directory, where the sensor stand-in of the test kit answers for the sensor.

The pinned agent (`AGENT_REPO`/`AGENT_COMMIT` of the `e2e-agent` job in `ci-private.yml`) is the current
`SEGARK-oficial/segark-edr-agent`; the comment there says how to move the pin.

What the scenario proves, each with evidence in `e2e/.work/e2e-result-main.json` and `e2e-result-after-dr.json`:

| Check | Path exercised |
|---|---|
| site bundle download | tenant admin → API → signer-exported keyrings, CA, SPKI pins |
| agent dry-run | the agent accepts the config built from the bundle |
| enrollment + status | `/enroll` with a one-time token, session, `cs:computerStatus` |
| tenant isolation | another tenant's admin gets 404 for the device |
| signed policies | the tenant's four base policies → compiler → signer → `/devices/{id}/policy` → agent verifies, pushes the signed flags to the sensor's control channel (stand-in verifies the signature with the policy keyring) → `revApplied`; a tag-targeted data collection policy with custom scheduled queries → signed `telemetry_pack` → rows of its own query in the data lake; four eyes on an exclusion (R4-02: no approval by the publisher, a rejected version stays rejected); control channel down → verified but deferred, applied when it is back; archiving → back to the base policy |
| LiveQuery | action → signer envelope → poll → agent verifies and runs → ack → `action_result` feed |
| Live Response | a session from the console API → signed `LiveTerminal` → the agent's own `reverse_terminal` dials the relay through nginx's agent port (TLS pinned, ES256 JWT) → the operator's WebSocket on the console port runs `id; echo openedr-lr-ok` in the host shell; output, transcript, byte counters, `Cancel` and audit checked (docs/features/live-response.md) |
| Live Discover | two library queries (the agent's pack and a curated one with a typed variable) through `POST /api/live-discover/runs` on the real agent: per-host outcome, merged rows (the agent's own process), CSV export, another tenant gets 404 |
| isolation truthfulness | no isolation helper in the container → the action fails and the device stays `not_isolated` |
| four eyes | two admin accounts just provisioned by the same admin cannot approve each other (R4-01); `RunCommands` waits in `requested`, the requester cannot approve itself, an independent admin approves (the e2e shortens the independence window to 60 s; production: 24 h) |
| console MFA | every console login of the scenario passes TOTP (enrolment at first login, admin policy) |
| sensor control channel | the test kit's sensor stand-in answers `policy_query`/`policy_apply`, applied only when the signed document verifies and the inline flags are the signed ones |
| detections without eBPF | the test kit's sensor stand-in feeds the real agentd: bash → curl → nc reverse shell plus the sensor alert |
| alert and investigation | the alert reaches `/api/alerts` with its context; the rows are searchable by field; IOC lookup across DNS and TLS; process tree; related events |
| triage | assign, note, resolve; history and audit; another tenant sees none of it |
| data lake | rows per feed in ClickHouse for the device |
| agent-side status | no security rejections, no dead letters, same policy revision |
| disaster recovery | backup → `down -v` → empty stack → `restore.sh` → identical row counts, audit chain verified, tampered backup refused |
| agent continuity | after the restore the same agent (old state, no token) resumes its session, runs a new signed action, policy still in sync, and a new sensor alert flows through the restored views |
| key rotation | the reserve signing keys are promoted and a new reserve generated (`.env` + signer restart): new action envelopes and re-signed policy manifests carry the new key ids and the agent accepts them |
| console (Playwright) | `web/tests/e2e`: login with TOTP, devices, at least one alert row with its status on screen (resolved ones included), a search with results, audit |
| ingest load (`load`) | N synthetic devices at once through nginx: no row lost or duplicated, accept p95, time to searchable (docs/OPERATIONS.md "Service levels and capacity") |
| deregister | the agent's own `deregister` command retires the device |

## Not covered yet: the root responder

The e2e runs agentd alone, unprivileged, so it proves the in-agent response path, not the root
responder service of newer agents (docs/features/live-response.md "Privilege").

## Run

```sh
# agent image: from the agent test kit (private; tag must match)
AGENT_IMAGE=openedr/sensor-agentd-e2e:d6fb7e9aa7eb E2E_AGENT_TEMPLATES=<agent checkout>/systemd e2e/run.sh  # up + scenario + console + dr
e2e/run.sh load                                                  # ingest load against the running stack
e2e/run.sh ci-smoke                                              # no agent: smoke + console + dr (CI)
e2e/run.sh live-discover [--only-not-passed]                     # every Live Discover library query on the real agent (after scenario)
e2e/run.sh docs-screenshots DIR                                  # synthetic data + docs.segark.com screenshots (docs/docs-screenshots.md)
e2e/run.sh down                                                  # remove containers and volumes
```

`up`, `smoke` and `ci-smoke` use the supported mode, one company per stack. The full run (no argument)
starts the stack in the experimental multi-tenant mode (`E2E_MULTI_TENANT=true`) because the scenario
proves isolation between two tenants; to run `scenario` on its own, start it with
`E2E_MULTI_TENANT=true e2e/run.sh up`.

Ports are bound to 127.0.0.1 (agent 19080, console 19443 by default; `E2E_AGENT_PORT`,
`E2E_CONSOLE_PORT`, `E2E_EDGE_SUBNET` and `E2E_PROJECT` let several stacks run side by side;
`E2E_SKIP_BUILD=1` reuses `openedr/*:$OPENEDR_VERSION` images). Secrets, keys and certificates
are generated into `e2e/.work/` (git-ignored, mode 0700) and never printed.

## In CI

`ci.yml` runs `e2e/run.sh ci-smoke` (no agent). The real-agent run needs the private agent test kit
and runs only in SEGARK's private CI.
