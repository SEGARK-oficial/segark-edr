# What the agent offers and what the platform uses

Agent: SEGARK Linux `6d152ee` (contract authority); W3.7 rows: branch `p15-w37-cloud-release`, wire `37b99eb`. Evidence for every agent line is in the research
inventory (`agent_capabilities.md`, with file:line references) used for the platform UX round. "Yes"
means built and exercised by tests; "e2e" means also exercised against the real agent.

| Agent capability | Platform | Console | Notes |
|---|---|---|---|
| Signed payload install (`sensor-installer`, Ed25519 manifest) | Yes, e2e (thin installer, release upload with signature check); full installer with both payloads inside (tests, dash/ash) | Yes (Instalação: command, full installer, releases, links) | `rules.yaml` has no delivery path in the agent's release tooling (installer.md "Gaps"); SDD3 anchors are no longer needed for automatic updates. AV engine config, content keyring and initial content come in the payload (agent W1.7); the install status reads them from the active releases' file lists, and later content packs reach hosts through the per-arch update catalogs (updates.md) |
| Release pipeline output (`release.json` + `.sig`, per-arch payloads on GitHub Releases) | Yes, tests only (`release-sync` importer: signature, sha256, `verify_payload`, name/version; channels, N-1, pin, auto-promote) | Yes (channel/source badges, selection per arch, import status, "Sincronizar agora") | Not yet run against the agent's real releases: the CI workflow was being built in the same round (agent-releases.md §9) |
| Enrollment with token, group, tags; single-use install grant | Yes, e2e | Yes | |
| Session refresh, re-enroll, deregister | Yes, e2e | State shown | |
| computerStatus `sensorHealth`, `logSources`, `datafeed`, `policy`, `update` | Yes (health in 4 states, policy sync, update status per device) | Yes (health column, breakdown, "Atualização" card) | IPs/MACs, `isServer` and the release version since contract §12 (older agents send none); on-access status and isolation state stay local on the host |
| Telemetry feeds (process, file, network, DNS, account, security policy, container, user, syslog) | Yes, typed tables and IOC (syslog generic) | Yes (Data Lake search, process tree, timeline) | |
| `detections` and `av_events` → alerts | Yes, e2e | Yes (detections queue with facets, triage) | AV verdict and hash taken from `details` |
| `av_scans` | Stored, searchable | Search only | No scan-history view yet |
| Quarantine inventory | Derived from `av_events` (clean − restore − actions) | Yes (Live Response panel) | QuarantineDelete and auto-purge emit no event on the agent |
| LiveQuery (SQLite over 78 tables) | Yes, e2e (Live Discover runs on ≤ 500 devices) | Yes (library, editor, table browser, per-host results) | 10 000 rows / 8 MiB / 30 s per host; results over 128 KiB are dropped by the agent |
| Default query pack (109 queries) | Yes (Live Discover library, all validated on the real agent; scheduled queries) | Yes | |
| `telemetry_pack` policy chunk | Yes, e2e (custom scheduled queries) | Yes (scheduled-queries editor) | |
| `feature_flags`, `data_collection`, `antimalware`, `allowlists`, `isolation_exceptions` | Yes, e2e (policy types, base policies, first match) | Yes (form editor, "Não recomendado") | `feature_flags` withheld on hosts with no eBPF sensor configured (agentd would defer everything) |
| `sensor_rules` (rules.yaml) | No | No | The platform has no detection-rule catalog; the agent ships none in its payload |
| Cloud reputation lookup (W3.7, contract §7.3) | Yes (`POST /devices/{id}/reputation/lookup`: hash lists, fleet verdicts, suppression, TTLs; nginx zone `reputation`) | Yes (Reputação de arquivos: verdict lookup and history) | Agent side not released yet (W3.7 branch); not exercised against a real agent |
| `av_reputation` / `av_blocklist` chunks (W3.7, §7.4–§7.5) | Yes (section Reputação na nuvem; per-device blocklist minus `sha256_allow`, ≤ 10 000 / 1 MiB; signer re-vendored from `37b99eb`) | Yes (policy form; block/allow lists with four eyes for allow) | Sent only to agents announcing the kinds |
| Detection origin columns (§7.6) and silent detections | Yes (alert summary, `reputation` block, facet; ClickHouse `ev_detection`/`ev_av`; silent detections stored, never alerted) | Yes ("Origem da detecção", "Bloquear este hash", facet) | Older agents send no origin: fields stay empty |
| Isolation action (with exclusions) | Yes, e2e (honest state machine) | Yes | Needs `management_cidrs`, written by the thin installer |
| AV ScanNow / ThreatClear / QuarantineRestore / QuarantineDelete | Yes (validation aligned with the agent; four eyes for quarantine when the tenant requires a second administrator) | Yes | |
| LiveTerminal (reverse PTY over WSS) | Yes, e2e (relay, ES256 JWT, transcript, audit) | Yes (Live Response terminal) | Shell runs as root in `sensor-responder` (agent contract §13; unprivileged as `sensor-spl` without it), health check `responder`; no session outcome from the agent |
| Cancel | Yes | Yes | |
| RunCommands | Catalogued, shown unavailable (`no_command_catalog`) | Shown unavailable | The agent runs only names from the administrator's local allowlist (`run_commands`, off by default; as root with `sensor-responder`); the platform has no catalog of those names |
| UploadFile / UploadFolder / DownloadFile / UploadSafestoreFile | No | No | Needs a safe upload receiver (presigned storage) on the platform |
| Self-update, Ed25519 (contract §8: per-arch catalog + `/pkg` + promote + content hook) | Per-arch catalogs built from the release selection and the imported AV content packs, signed by the signer, served on the agent port; `<update>` of computerStatus stored per device (docs/features/updates.md) | Platform page (catalogs, content packs, keys); device "Atualização" card and "desatualizado" filter | Not run end to end on a real host yet; agents older than §8 need a manual upgrade first; the min_engine filter is not applied (the payload's engine format is not published) |
| Self-update, SDD3 (`/sus/catalog.json`) | Catalog and packages served | Platform page ("Canal SDD3") | Needs SDD3 trust anchors on the hosts; manual uploads only |
| Kill process, delete file, push policy now, force update | — | — | Not in the agent (no such actions) |
