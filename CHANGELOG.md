# Changelog

All notable changes to the SEGARK EDR platform are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.7.1] - 2026-12-25

**Upgrade the platform, with its signer, before the agents.** The signer has to be built against the agent contract that
knows `governance.risk`, `forbid_bypass` and the behavior policy v4: an older signer refuses a policy that uses them. The
upgrade runs the migration 0087 (PostgreSQL); the data lake does not change.

**Upgrade the platform before the browser extension.** Extension 0.7.0 sends `policy_stale`, `heartbeatS` and
`policySince` in the heartbeat; an older platform refuses the batch. Extension 0.6.0 is still accepted, but it refuses a
policy that uses the new `card` classifier.

### Added

- **AI governance reacts to risk.** The tool policy gains a "Risco" block, off by default and meant to start in audit:
  mark, hold or deny the sensitive calls that follow a possible prompt injection; the same for an MCP tool whose
  definition changed; and lock the session by itself for a set time. `managed_config.<client>.forbid_bypass` forbids the
  mode of Claude Code and Codex that skips permissions. Only agents that announce `aiGovernanceRisk` receive these
  options; the others keep the rest of the policy, and the delivery says so (`delivery[].risk`).
- Changed tools: `GET`/`POST /api/ai/governance/changed-tools` lists the definitions that wait for a person and approves
  the new one, with a note and, when the rule asks, a second operator.
- Automatic locks: `GET /api/ai/governance/auto-locks` and `POST /api/ai/governance/auto-locks/unlock-request`, released
  before the deadline by two operators like any other lock. New lock state `expired`.
- The coverage shows clients running without permission prompts, a hook that was removed and a managed configuration that
  was changed on the host (`bypass_mode`, `hook_removed`, `drift`), and alerts on the first two.
- The policy simulator takes `risk` and says when the call would lock the session (`auto_lock`).
- **Windows application control enforced by the system.** Agents that announce `appControlNative="1"` receive the whole
  `app_control` policy (v1 or v2) and keep the conversation capture choice. The device page and the coverage show the
  phase, how many items Windows does not apply and why; audit is never shown as blocking.
- **Behavior policy v4: end the AI agent.** The sequence rules of an AI instance can carry `contain_ai_instance`, off by
  default and simulated until the dry-run is left. Agents that read up to v3 receive the same policy without this action
  (`devices[].containment_dropped`). The alert follows the stages the agent reports: `ordered` is in progress, not a
  failure.
- Browser extension 0.7.0. It decides sends that used to leave without a decision or an event: Enter inside a form, a
  submit button that sends on click, editors in Shadow DOM and in frames of the app, file fields that never enter the
  page, pasted images and dropped text. One send is one decision, one warning and one event.
- Text files are classified whole, up to `maxFileBytes`, in UTF-8, UTF-16 and windows-1252. What does not fit is `size`.
- The `card` classifier (Luhn), the alphanumeric CNPJ, CPF with any separator and full-width digits, and one list of
  secrets for decisions and conversation capture (GitHub, GitLab, AWS, Google, Stripe, Hugging Face, Azure, URL
  passwords…).
- The browser coverage page shows the installations that refused the new policy and keep the last valid one
  (`policy_stale`), with the refused field and the date, and says in how many apps the account and the answer are read.
- `POST /api/ai/browser/artifact` accepts `existing_settings` (the `ExtensionSettings` the company already distributes,
  kept in the file) and `close_private` (turns off private windows and guest mode, where the extension does not run).
- **Connected licensing.** A new activation registers the installation with the license account, checks the returned
  bundle locally and sends signed endpoint counts at activation and every six hours. It can be turned off in the
  activation form, on the license page or, for isolated networks, with `OPENEDR_LICENSE_SYNC_ENABLED=false`. An
  installation that already has a license stays local after the upgrade until an administrator turns it on
  (`docs/licensing-contract-v2.md`).

### Changed

- The per-device state of the automatic response shows the dry-run the device reports, not the one of the policy.
- The Windows `.reg` files install the extension through `ExtensionInstallForcelist` unless `existing_settings` is given,
  so they no longer replace an existing `ExtensionSettings`.
- A policy pattern is accepted when its worst case is bounded, by analysis, with the same algorithm in the platform and in
  the extension. Some patterns accepted before are now refused, and some refused before (such as `(ab+)+`) are accepted.

### Fixed

- A page no longer stops at an error when the computer changes network (Wi-Fi, VPN, wake from sleep) while it loads: a
  read whose connection dropped before any answer is sent once more. Writes are never repeated.
- **Conversation capture with a per-user exclusion.** The browser cannot tell who the user is in the catalog apps, so an
  excluded user could have content captured. With an exclusion the browser cannot resolve, only metadata is captured, for
  everyone.
- An invalid policy no longer turns the extension off: the last valid one stays in force, network blocks included.
- The extension queue survives the end of the service worker and a network failure, sends one batch at a time, and a
  refused event no longer holds the others. The queue on disk never has conversation content.
- The heartbeat interval chosen in the artifact reaches the platform, so a long interval no longer shows as inactive.
- Text changed while the warning was open is evaluated again before it is sent.

### Known limits

- The injection signal is an estimate and can be wrong: audit before holding, denying or locking.
- Hooks, locks and the reactions to risk are Linux only. On Windows, the behavior response only simulates.

### Agent

The e2e runs the agent `d2d9fb5`, the first one that announces `aiGovernanceRisk`, `appControlNative` and the behavior
policy v4. Its Windows application control was not tested on real Windows yet: leave the `app_control` policy in audit
for the Windows hosts until then. Older agents keep working and receive the policies without the new options.

## [1.7.0] - 2026-12-23

**Upgrade the platform before the agents.** Agents newer than `3.4.0-dev.1042` may send `signals` in the conversation
events; a platform older than this one refuses events with a field it does not know, and they are lost. Do not go back
to 1.6.0 once those agents are in the field. The upgrade runs the migrations 0079 to 0086 (PostgreSQL) and the data lake
ones; take the backup of `docs/OPERATIONS.md` ("Upgrade") first.

### Added

- **AI governance.** What AI runs on the hosts, what was asked and answered, which tools it called, and what may run:
  - application control and tool rules in one signed policy, with the delivery state of each host
    (`docs/features/governanca-ativa-ia.md`);
  - AI conversations of coding agents and browser apps, with secrets masked, content behind its own permission and
    audited access (`docs/features/investigacao-conversas-ia.md`);
  - held calls for approval, a per-host lock and the containment of an AI instance;
  - coordinated response across the gateway, the endpoint and the identity, with two approvers
    (`docs/features/resposta-coordenada-ia.md`);
  - non-human identities and SaaS agents, read only (`docs/features/identidade-agentes-ia.md`), and the AI supply chain
    with an AI-BOM export (`docs/features/cadeia-suprimentos-ia.md`).
- The tool policy form installs the Claude Code and Codex hooks (Linux) and sets what happens when the decision service of
  the host stops. It warns when the document contradicts the mode.
- Browser extension 0.6.0: 38 AI web apps (11 before), including the new address of Microsoft Copilot. Browsers with the
  extension installed by hand ask for the new permissions; managed installs do not.
- The console and the API name the conversation clients Gemini CLI, Qwen Code, Copilot, Cline, Roo Code and Continue. The
  agent that reads them comes in a later agent release.
- AI governance overview: `GET /api/ai/overview` (what waits for a person, agents by risk with the reasons, coverage and
  changes; every number is the `total` of the list it opens, and `null` means "not measured") and
  `GET /api/ai/overview/hosts`. `GET /api/dashboard` gains `ai`. See `docs/features/visao-geral-ia.md`.
- `GET /api/ai/containments?state=` and `GET /api/ai/response-orders?open=true`, with the `total` of the filtered set.
- AI inventory: `GET /api/ai/assets` filters, sorts, counts and pages in the data lake (`sort`, `order`, `limit`,
  `offset`, `client`), with no ceiling on the number of assets; `GET /api/ai/changes` accepts `risk`.
- Held AI tool calls point to the conversation that asked for them (`conversation`), never to the argument values.
- AI conversations: `signals` from the agent (possible instruction injection in a tool result) become the
  `injection_signals` risk; the session list returns `total` and `counts`.
- Windows agents that announce `aiConversationPolicy="1"` receive the conversation capture policy (a reduced, signed
  `app_control`), and `GET /api/ai/conversations/capture` says on how many hosts the choice really applies.
- Containment of an AI instance follows what the agent announces, so Windows hosts are accepted; the lock, the hooks and
  the gateway are still Linux only.

### Changed

- The AI pages are now five destinations (overview, inventory, sessions, approvals and response, policies and coverage),
  with a form editor for the tool policy. The previous URLs keep working.
- Approving a `destructive` AI tool call requires a note (422 `note_required`), from each approver.
- The policy simulator reads command lines and paths like the agent (`ls; rm x` matches a rule for `rm `).

### Fixed

- The starter tool policy no longer denies high-risk calls in audit mode while the decision service is down.
- A valid JSON of the wrong shape shows what is wrong instead of taking the policy editor down.
- The platform's second mask now reaches the values inside JSON tool arguments (passwords in `export`, `DB_SENHA=`,
  `mysql -p`…). Events stored before are not rewritten: see §9 of `docs/features/investigacao-conversas-ia.md`.
- The AI governance coverage ignored the full state the agent sends after an install or a restart.
- `event_id` of a conversation event came out as the text of a Python bytes object.
- A containment receipt whose process list was cut no longer reads as confirmed.
- Queries: the error line reported by a run is no longer replaced by "SQL válido" when the background check of the same
  SQL answers later.
- The approval inbox counts deadlines on the server clock (`now`) and, when the list is cut, keeps the calls that expire
  first.

### Known limits

- The AI behavioral rules only observe. Approvals, locks and hooks are Linux only, and hooks are off by default.
- Possible prompt injection is flagged, not blocked.

### Agent

Agent `3.4.0-dev.1042` (`c238a12`) is the recommended agent and the one the e2e runs. Since `3.3.0-dev.995`:

- Application control and AI governance on Linux; inventory, conversations and containment of AI instances on Windows.
- Fewer false alerts at boot: the behavioral engine waits for the first self-protection decision.
- The rule catalog follows the agent update.

## [1.6.0] - 2026-12-19

### Changed

- Agent lifecycle notices leave the alert queue and go to the device's activity: the install window opened/closed
  (`SENSOR-INSTALL-WINDOW`) and a stop the platform confirmed as authorized, by a published agent update or a
  maintenance window signed in the console (`SENSOR-STOPPING` with `authorized=true`). They show up in the "Atividade
  do agente" card on the device's timeline tab, in `GET /api/devices/{id}/activity` and in the SIEM API
  (`GET /api/integrations/v1/device-activity`, same account and `alerts:read` scope). An agent update no longer
  leaves 7 alerts per Linux host. An unauthorized stop (critical), a stop authorized only by the host (medium), a stop
  at host shutdown (low), `SENSOR-DOWN`, `SENSOR-SILENCED`, every `SENSOR-TAMPER-*` and any notice with an invalid
  device signature keep alerting as before (migration 0078: existing notices are copied to the activity, the ones
  still `new` are resolved with the reason; nothing is deleted).
- **SIEM integrations:** `/api/integrations/v1/alerts` keeps its contract, but those two notices stop arriving there;
  the ones still `new` at the upgrade go out one last time as `resolved`. A collector that wants them reads
  `/api/integrations/v1/device-activity` (`docs/features/siem-integration.md`). The agent's raw line stays in the data
  lake's `detections` feed.

### Fixed

- Disk encryption: the console now says why a Windows system volume was left unencrypted by the boot-configuration
  guard. The fleet list (`GET /api/disk-encryption/devices`) passes each volume's `reason`, `blocked` and
  `boot_detail` (the agent's `bootDetail`: what its BCD read found, or the read's error); before, the volume carried
  only its state and the page showed "Desprotegido" with no reason. `boot_config_locate` and `boot_config_unknown`
  have readable labels on the Criptografia page and in the device's disk-encryption card (which also warns
  "Volume do sistema C: não cifrado" with the agent's read).
- Disk encryption: a system volume held by `boot_config_*` puts the host in attention (`reasons` of the fleet list) and
  makes the device's health `disk_encryption` check a warning (`disk_encryption_boot_config`, Python rule and SQL
  twin). Found on a Windows Server 2025 domain controller with agent `3.3.0-dev.981`, whose BCD read always failed
  (`OpenStore: 0x80041006`, fixed in the agent); `bootDetail` comes with the fixed agent.

### Agent

Agent `3.3.0-dev.995` (`a2ef2de`) is the recommended agent and the one the e2e runs. Since `3.3.0-dev.990`:

- `OEDR-LNX-0106` (catalog `2026.12.19.1`) watches the OpenSSH binaries by their absolute paths in every supported
  distribution (`ssh`, `sshd`, and `sshd-session`/`sshd-auth` in `/usr/lib/openssh`, `/usr/libexec/openssh`,
  `/usr/libexec/ssh`, `/usr/lib/ssh` and `/usr/local/libexec`) and replacing one with `mv` alerts. A socket, FIFO,
  device or directory with the same name (such as SSSD's `/var/lib/sss/pipes/ssh`) no longer alerts; before, any file
  named `ssh` or `sshd` in any directory did, and `sshd-session` was not watched.
- `RULE-LINUX-TIMESTOMP` looks only at system executables (`/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/libexec`)
  and shared libraries (including PAM modules): a log compressed by logrotate no longer alerts, and a path with `..`
  no longer escapes the check. No process is exempt by name.
- Disk encryption: the Windows BCD read works on every host (`OpenStore` with an empty allocated BSTR) and the status
  says why a system volume was held, which the console shows above.

## [1.5.2] - 2026-12-19

### Added

- Quarantine: "Restaurar e permitir" returns a false positive to its place and allows its SHA-256 on the device, on a
  device group or (administrators only) on the whole organization, with an optional expiry, a reason and an audit
  trail. The allow entry goes in the signed exclusion policy of every device in its scope and shows up on the
  Reputação page; the agent's vault rescan releases the file, so it does not come back to quarantine (migration 0077;
  Linux agents; the Windows agent does not apply the policy's hash allowlist to its scans yet, so the option is
  refused there and the plain restore stays).
- Alerts: a burst of the same rule on one device from the same parent process within 10 minutes is one alert with its
  count, first and last occurrence and targets. A more severe occurrence becomes its own alert; `SENSOR-*`, malware,
  ransomware and response alerts are never grouped, a closed alert never takes a new occurrence, and the raw events
  stay in the data lake.
- Alerts: `OEDR-LNX-0108` and `OEDR-LNX-0114` raised by the agent's own installer during an agent update the platform
  recorded (an "Atualizar agora" delivered, a published version confirmed, or a pending version without deferral)
  arrive informational and resolved, with the reason. Any other lineage, or no recorded update, keeps alerting.
- Detection exceptions can be narrowed by parent path, ancestor path and command-line pattern (`*` wildcards); the
  rule stays mandatory and very short prefixes are refused (migration 0076).

### Security

- Console build: Vite 7.3.8 (GHSA-p4f5-76q4-ffq7, remote code execution through a network-exposed development server;
  the production image never runs Vite) and `semver` 6.3.2 (GHSA-rfgr-cjwv-66j6, ReDoS), both development dependencies.
- Scheduled queries: the CTE scan of the read-only SQL check no longer backtracks quadratically on a comma, a name and a
  long run of blanks (CodeQL `py/polynomial-redos`; the SQL is capped at 4096 bytes).
- Agent release bundle upload: a refused archive answers a fixed message per code; the exception's text (with the
  member's name) goes only to the server log (CodeQL `py/stack-trace-exposure`).

### Agent

Agent `3.3.0-dev.990` (`804af9d`) is the recommended agent and the one the e2e runs. Since `3.3.0-dev.959`:

- Webshell family rules (WSO, C99, R57, B374k, IndoXploit) need the family's name and a webshell's capability
  (attacker input and execution in the same file, or an obfuscation chain that executes), never the name alone; a PHP
  file that only returns or assigns a literal array is data and never matches. A word list or dictionary that
  contains a family's name no longer goes to quarantine.
- `OEDR-LNX-0108` (catalog `2026.12.18.1`) decides by the verb (`stop`, `kill`, `disable`, `mask`, `restart`…) and
  covers more log and security services (`rsyslog`, `syslog-ng`, `systemd-journald`, `auditd`, `falco`, `osqueryd`,
  AppArmor and others) and `rc-service`/`rc-update`. Under a package manager only `disable`, `mask`, `off` and
  `remove` alert; the `needrestart` restart and `kill` with a signal that does not stop the service do not.
- New behavior rule `OEDR-BHV-0127` (high): a log or monitoring service stopped and not started again within 10
  minutes, whoever stopped it, including a malicious package's script.
- The agent's installer inside the trusted install window no longer raises `OEDR-LNX-0108`/`0114` during the agent's
  own update (`3.3.0-dev.981`); older agents are covered by the platform's update authorization above.
- Disk encryption: the Windows system volume is not armed while the BCD finds Windows by `locate`, and a Server without
  the `BitLocker` feature or a Home edition is not an error.

## [1.5.1] - 2026-12-18

### Added

- Disk encryption: the Windows agent's `encryption_blocked_by_boot_config` event (the system volume is left unarmed
  because the BCD `{default}` entry finds Windows by `locate`, or because the BCD could not be read) becomes a `medium`
  alert of the `disk_encryption` category; the fix (`bcdboot C:\Windows`, then the agent arms on the next cycle) is in
  its detail. It shows up only with an agent that sends the event (later than `3.3.0-dev.959`).

### Fixed

- Disk encryption on a Windows Server without the BitLocker feature (or on Windows Home) is no longer an error. The
  agent reports `capability="server_feature_missing"` (or `edition_unsupported`) and `state="not_supported"`; agents
  up to `3.3.0-dev.962` also sent the WMI HRESULT in `error` (`0x8004100e`, namespace not found), which put the host in
  attention and in the device health. Now that `error` is ignored for those two capabilities, and the device card
  explains the absence (install the `BitLocker` feature and restart, on a Server) instead of showing the HRESULT.
- Console: a degraded "Componentes e coleta do Windows" check tells the operator to run `sensor-health.exe` as
  administrator on the host (in `%ProgramFiles%\sensor-spl`) to see the affected component, instead of citing the
  former name of the tool; the "Atualizar agora" help no longer mentions an internal project milestone.

### Agent

Agent `3.3.0-dev.959` (`89adc9c`) stays the recommended agent and the one the e2e runs; this release needs no new
agent. The two disk encryption entries serve the Windows agents that come after it: the platform already accepts
their report of a Server without the `BitLocker` feature and their boot configuration event.

## [1.5.0] - 2026-12-17

### Changed

- ATT&CK Enterprise v20.1 (`docs/AGENT_FEEDS.md` §5.1): the platform normalizes the techniques of the detections at
  ingestion, so a fleet with agents on v18.1 and on v20.1 counts one technique per attack (`T1562.001` and `T1685` are
  both "Disable or Modify Tools" in the queue's filter and facet, the dashboard, the SIEM export). The id received
  stays in the data lake, in the alert's `raw` and in `summary.mitre_received`; migration 0075 brings the stored
  alerts to v20.1 the same way. The table is generated from MITRE's official STIX bundle
  (`scripts/attack/build_attack_table.py`). **Deploy this platform before the agents that emit v20.1.**
- The platform's own alerts about the agent stopped, silenced or tampered with cite `T1685` (was `T1562.001`).
- Data Lake search: a filter on a detection's `mitre` (or an observation's `mitre_primary`) by any id of a technique
  matches both generations.
- Console: techniques shown in v20.1 with their names (Stealth, Defense Impairment, `T1685`/`T1686`, the AI
  techniques); a former id shows its successor and the tooltip says what was received.
- Behavioural engine: the rule catalog of the shadow measurement is the agent's v20.1 matrix (239 rules, agent
  `0f1d7a2`); the promotion criteria are per rule and version, unchanged.
- Live Discover library and the scheduled-queries editor cite v20.1 ids.

### Added

- Content channel `behavior-rules` (the behavioural engine's rule pack, agent contract `comportamental.md` §2.1;
  `docs/features/content-rings.md` §1.2): imported from the content track, offered as `av_content_v4` to Linux
  catalogs only, through the content rings. Its `min_engine` has its own scale: the pack with measured weights
  (`weights.json`, `min_engine` 2) goes only to rings whose hosts all announce `<policy behaviorRulesAbi="2">`
  (absent = 1); the others get the newest pack they read, or nothing (they keep what they have). The device's update
  card says which pack its ring offers and why a newer one is held back.
- Behavioural engine status: `packWeights` (the pack's weights table) is stored and shown on the device's engine card.

### Fixed

- Behavioural chains with a `process_fork` step were dropped (the observation or alert stayed, without its chain):
  the vocabulary now has the agent's 28 step kinds, `os_event`, `mount` and `file_setattr` included.
- Host shutdown is no longer tampering (`docs/features/sensor-silenciado.md`): the agent's `SENSOR-STOPPING` with
  `host_shutdown=true` from each component becomes one LOW alert per shutdown (re-delivery does not duplicate), and the
  silence after an announced shutdown is a LOW "Host desligado". The shutdown is checked by the `boot_id` of the
  session's proof of possession: a new boot resolves it; the **same boot is a HIGH "Parada com desligamento forjado"**
  (e.g. `shutdown.target` started and cancelled to blind the sensor); no proof within TTL + 15 min is `unverified`
  (HIGH). A stop without the mark and the maintenance window are unchanged. Known limit: `systemctl soft-reboot`
  keeps the `boot_id` and reads as forged.

### Agent

Agent `3.3.0-dev.959` (`89adc9c`, PRs #240 to #250) is recommended with this release; it is the agent the e2e runs
(Linux only: this agent release has no Windows build):

- Behavioural engine with the ATT&CK Enterprise v20.1 matrix, the `behavior-rules` channel with measured weights
  (`packWeights`) and the step kinds `os_event`, `mount` and `file_setattr`. **Deploy this platform before the agents.**
- On-access (fanotify) in permission mode no longer hangs the host at shutdown: the marks are flushed and the queue
  drained before the group is closed, child processes never inherit the group, and a 10 s guard exits the daemon
  (proven on real kernels: Ubuntu 20.04 to 26.04, Debian 12, openSUSE 15.6, Oracle 9, Rocky 8).
- Coexistence with another blocking fanotify group: only a packaged neighbour (root executable registered in
  `dpkg`/`rpm`, e.g. fapolicyd) switches the on-access to notification (`fanotify_conflict`); an unknown one keeps the
  blocking and raises `fanotify_untrusted_blocking_group`. The host's recovery path (PID 1, `systemd-executor`,
  `sshd`, shells) is decided in the kernel (`pid1_path_not_kernel_decided` when it is not).
- Install false positives from the lab (self-protection, the first on-access start, the updater directory, SUSE/Fedora
  package managers, Windows liveness) and openSUSE/SLES without the `adm` group. Host shutdown tampering is the
  platform's part (above).

## [1.4.0] - 2026-12-13

### Added

- Network blocking by IOC (agent contract `docs/contratos/bloqueio-rede.md`; `docs/features/bloqueio-de-rede.md`): new
  policy type "Bloqueio de rede" (`network_block`, migration 0074) with addresses and domains to block, networks that
  are never blocked and the limits of the blocks the detections ask for. Off by default. The signed chunk reaches only
  agents that announce `network_block`; the signer vendors the agent's `sensor_wire` from its `main` (`c49a689`) and validates it
  with the agent's parser. Optional list "Bloquear resolvedores DoH públicos" (Cloudflare, Google, Quad9, AdGuard,
  OpenDNS).
- Device page: the network block status of the host (`<networkBlock>`, recent blocks) and a health warning when the
  policy is refused or stale.
- Response action "Bloquear IP" / "Desbloquear IP" (`ISOLATION/NetworkBlock`, responder role, like host isolation),
  offered only when the host's agent announces it and its policy is on; audit mode is shown as audit.
- Response alerts of the network actions (`block-remote-ip`, `isolate-host`, `isolate-process-network`) say what was
  blocked or isolated, or why not, instead of "no process killed".
- Threat protection policy: the flags of the rules' network responses, off by default, like the container isolation
  ones: `response.network_block_enabled` / `response.process_isolation_enabled` (audit: what would be blocked or
  isolated) and `response.network_block_enforce` / `response.process_isolation_enforce` (prevention, need the
  prevention acceptance). They act only on rules that declare `block-remote-ip` / `isolate-process-network`.
- Platform alert when a host's network block enters an error or goes stale (category "Bloqueio de rede"), like the
  firewall's.

### Fixed

- Device page, host controls: a numeric `updatedAt`/`countersSince` (device control, firewall, disk encryption) showed
  a year near 58000 (seconds multiplied by 1000 twice).

### Agent

Agent `3.3.0-dev.933` (`c49a689`, PRs #236 to #239) is recommended with this release; it is the agent the e2e runs:

- Network blocking by IOC on Linux (own nftables table, sets with timeout, guarantees for the agent channel,
  DHCP/NDP, DNS and the host's addresses) and on Windows (user-mode WFP), from the signed `network_block` chunk.
- Network responses of detection rules: `block-remote-ip`, `isolate-host` (automatic host isolation, opt-in) and, on
  Linux, `isolate-process-network` (eBPF firewall per cgroup).
- Blocked domains become blocked IPs: Linux reads the DNS answers in the kernel (UDP and TCP) and the TLS SNI (only
  for IPs without recent DNS provenance for another name); Windows reacts to the DNS client in under 1.5 s.
- The console action `NetworkBlock` ("Bloquear IP"/"Desbloquear IP") and `consoleActions` in `<networkBlock>`.
- Old kernels proven in a VM: Rocky 8 (4.18) works, with process isolation surviving an agent restart; Ubuntu 20.04
  (5.4) has no per-process isolation and says so in the sensor health.

## [1.3.1] - 2026-12-11

### Fixed

- Device health: "Linhas de log descartadas" (`log_sources_dropped`) is judged per status, like the sensor's drops:
  the gateway keeps what each status added (`logSourcesWindow`). The agent's counter is a total since its log reader
  started, so one burst at boot (790 syslog lines dropped by the rate limit) kept the host yellow until the agent
  restarted. The device page shows the new "Linhas descartadas desde o status anterior".
- Installer: the agent's `agentd.json` lets it read the login history of Debian 13 and Ubuntu 25.04 or later
  (`/var/lib/wtmpdb`); before, those hosts collected no login history.

### Agent

Fixed in agent `3.3.0-dev.901` (recommended with this release):

- Policy: a failed policy check at boot (the platform still starting) no longer leaves "Erro na política"
  (`policy_error`) on until the next policy change; the next answered check clears it.
- Login collection per distribution: Oracle Linux, RHEL, Rocky, Alma and Fedora (`/var/log/secure` readable only by
  root) now collect logins through the journal, like hosts with journald only; Debian and Ubuntu with rsyslog keep
  reading `auth.log`. Before, the RHEL family collected no SSH login and showed "Fontes de log com falha".
- "Fontes de log com falha" no longer counts the wtmpdb source on hosts that do not have it (every Ubuntu 24.04 and
  RHEL-family host).
- File detections show the full path on every file system (`/run/sshd`, not `/sshd`): the sensor reads the host's
  mount table, not its own sandboxed one. Rules over paths outside the root file system (`/run`, `/boot`, a
  separate `/home`, `/tmp` on tmpfs) now see the real path.
- `OEDR-LNX-0106` ("Binário do cliente ou servidor SSH alterado") ignores directories: systemd creating `/run/sshd`
  on every SSH connection of a socket-activated `ssh.service` (Ubuntu) raised it.

## [1.3.0] - 2026-12-10

### Added

- "USB e periféricos" ([docs/features/politicas-de-controle.md](docs/features/politicas-de-controle.md) §3.1): the
  peripherals the hosts saw (Windows and Linux device control events), with totals that filter the list, the events,
  and "Definir acesso" (allow, read-only or block; this unit by serial or the whole model; an optional expiry), which
  writes the exception into the device_control policy in force on the host as a new published version (the second
  administrator's approval applies; a pending draft blocks it). `GET /api/device-control/devices` and `/events`.
- "Criptografia": the fleet's disk encryption, with totals counted by the same predicates as the list
  (`GET /api/disk-encryption/devices`), the recovery password found by its key ID across every device and revealed
  there (MFA and reason, audited), and a link to the audit trail of the reveals (`/audit?action=…` opens filtered).
- The device overview shows "Proteção do host" (disk encryption, USB, firewall); the host controls tab lists the
  peripherals seen on the host with "Definir acesso".

### Changed

- Policies: one list per device type in the menu (Políticas › Estações de trabalho and Servidores, like the
  endpoint/server split elsewhere); old `/policies` addresses redirect. Device groups have their own entry
  (Endpoints › Grupos) and the policy settings their own page.
- Policy editor: a tab per system (Windows | Linux, opening on the one with more hosts; shared settings show in both),
  a section index, help on demand ("?"), only the labels that ask for attention ("Fora do recomendado", "Requer
  aprovação"), agent-version notes grouped per section, no card inside a card. The threat protection editor went from
  about 4,000 to 900 words on screen.
- Agent-version notes checked against the agent repository: notes about capabilities every supported agent has were
  removed; the remaining ones name the agent version required or say the agent does not apply the setting yet. No
  internal milestones, commits or wire names in the console.
- Device page: tabs by task (Visão geral, Detecções, Atividade, Usuários, Proteção, Resposta, Diagnóstico,
  Administração; Contêineres on container hosts), each part keeping its `?tab=` address.
- USB policy exceptions: a list with a dialog to add or edit (no horizontal scrolling).

### Fixed

- USB inventory read like the real agent events: a Windows arrival (`connected`) is not a decision; a block the agent
  could not apply is `not_enforced` ("Não imposto", with the reason), not audit; a Linux event's time is the agent's
  `event_ts`; Windows Bluetooth devices no longer share keys with USB VIDs.
- `security_policy_events` without `eid` (Windows device control and disk encryption) get a natural key from the
  journal (`win_subject`, `journal_seq`, time): a re-sent batch no longer duplicates events.
- Accessibility: list semantics of the policy form errors and colour contrast of the new navigation (axe: no
  violations on the policy, device, USB and encryption screens, light and dark).

### Build

- Signer image `ghcr.io/segark-oficial/segark-edr-signer:1.3.0` (`linux/amd64` and `linux/arm64`), no contract change.
- Verified with agent `3.3.0-dev.870` (`docs/COMPATIBILITY.md`); no agent change is required.

## [1.2.0] - 2026-12-09

### Fixed

- Ransomware "contido" only with a confirmed kill ([docs/features/ransomguard.md](docs/features/ransomguard.md) §2.1):
  `result=contain` is the agent's request; the alert's state (detected, containment failed/partial, contained, rolled
  back, partially rolled back, irreversible) is assessed from the sensor's kill report, the on-access response and the
  group's activity afterwards, with the reasons. Failed or partial containment and irreversible damage are critical, and
  an active response that killed nobody is "Resposta ativa falhou". The sensor out (or restarting) while a ransomware or
  tamper incident is open is a critical alert at once, in the incident's case (§2.2).

### Changed

- Linux ELF ML in block by default ([docs/features/policies.md](docs/features/policies.md), "ELF ML in block"): the
  policy offers `block` for ELF (never for PE) and recommends it; the agent receives `block` only with the policy's
  prevention acceptance (`alert` without it) and denies the exec only in a measured block band of the signed model (the
  model published today has none: it alerts). Migration `0073` publishes, audited, a new version of the base threat
  protection policies still at the former default (ML off); customized policies and an administrator's choice are left
  as they are. The device's effective policy says what the agent receives.

### Added

- Exec of a new ELF waits for a verdict (agent PR D, `antimalware.exec_gate`, [docs/features/policies.md](docs/features/policies.md)):
  recommended `auto` (not sent: with the prevention acceptance a new ELF some source condemns is denied), a strict mode
  for hardened servers (`block_unknown_new`, cloud lookup required) and fail-closed as a second explicit acceptance;
  sent only to agents that announce `<policy execGate="1">`. The gate's detections are prevention signals
  ("Portão de execução: …"), not malware.
- Prevention before execution from the SEGARK global feed ([docs/features/reputation.md](docs/features/reputation.md)):
  with "Aplicar a inteligência da SEGARK na prevenção" on, the feed's `malware` entries also go in the devices'
  `av_blocklist` (after the tenant's own entries; the tenant's allow entries and `sha256_allow` are the exceptions;
  provenance in the device's effective policy). The feed service recompiles the tenants when what the feed blocks
  changes. The process to publish a known threat is documented; no hash ships with the platform.

### Build

- Signer image `ghcr.io/segark-oficial/segark-edr-signer:1.2.0` (`linux/amd64` and `linux/arm64`).
- Verified with agent `3.3.0-dev.870` (`docs/COMPATIBILITY.md`), the release with the containment, fail-closed policy
  and exec-gate changes the platform reads (the platform stays compatible with older agents: the new fields are read
  when present and `exec_gate` is sent only to agents that announce it).

## [1.1.0] - 2026-12-08

### Added

- Golden images (Linux): [docs/features/golden-image.md](docs/features/golden-image.md) (operator guide on docs.segark.com). The agent's
  `prepare-image` seals the image, the image never enrolls (not even when booted for maintenance) and each copy
  enrolls on first boot as a new device. The page says which credential to leave on the image (an enrollment token,
  never the install link's single-use grant) and the limits (non-persistent VDI, Windows).
- Control policies (backend), [docs/features/politicas-de-controle.md](docs/features/politicas-de-controle.md): three
  new policy types, `device_control` (removable storage, Bluetooth, printers and the other device categories, with
  exceptions), `firewall` (the native firewall's rules and defaults) and `disk_encryption` (BitLocker on Windows,
  LUKS posture on Linux), each signed as the agent's chunk of the same name. Agents that do not announce the v2 of
  `device_control`/`disk_encryption` get the v1, and the policy list and impact count the devices that lose
  something with it. The hosts report each control in their status (health warnings when off, failing or stale).
  Device-control requests, blocks and read-only denials and the disk-encryption tamper events become alerts (new
  source `policy`, categories `device_control`, `disk_encryption`, `firewall`; blocks deduplicated per device and
  hour, never opening a case); every event stays searchable in the data lake (ClickHouse migration `0018`).
  Migrations `0070` to `0072`.
- BitLocker recovery-password escrow: the Windows agent stores each recovery password on the platform before it
  encrypts a volume (`POST /devices/{id}/recovery-keys`), encrypted per tenant under `OPENEDR_RECOVERY_KEK` (new
  secret from `openedr gen-secrets`, gateway and API; unset, the escrow answers 503). Responders list them (and
  search by the 8-character key ID of the Windows recovery screen); an administrator with MFA, a fresh code and a
  reason reveals one, audited, and the platform queues the signed `RotateRecoveryKey` action. New Windows actions
  `RotateRecoveryKey`, `ResumeProtection` and `ResetStartupPin`.

### Build

- Signer image `ghcr.io/segark-oficial/segark-edr-signer:1.1.0` (`linux/amd64` and `linux/arm64`): signs the agent's
  `device_control`, `firewall_rules` and `disk_encryption` chunks and the BitLocker actions; it must be running before
  the platform sends them.
- Verified with agent `3.3.0-dev.823` (`docs/COMPATIBILITY.md`).

## [1.0.3] - 2026-12-05

### Changed

- The same rule on the processes of one chain (`bash` → `sudo` → `sh`) is one alert: the descendants' alerts become
  occurrences of the first one (×N in the list), named in "Também na mesma cadeia de processos". The kernel's denial
  (`SENSOR-TAMPER-BLOCKED`), malware and ransomware alerts stay one per event. In the lab, one blocked write to
  `/etc/ld.so.preload` went from 7 alerts to 3.
- Automatic cases: a detection from a known login session other than the case's never joins it by time proximity
  (it is another actor, and opens its own case when high or critical), and a detection joined by proximity only no
  longer teaches the case its process and session keys (migration `0069`).
- A case's detections open beside the case (from the "Detecções" tab and from the timeline), with previous/next
  and Esc, instead of leaving the case for each one. Ctrl/⌘-click still opens the detection's own page.

### Fixed

- A VM reset to a snapshot (or a disk restored from a backup) lost its agent for good: it came back with a session
  credential that rotation had already retired, got 401 and needed a new registration. It now gets a fresh session
  when it proves the device key on the same hardware and the newest credential has been unused for 10 minutes
  (`OPENEDR_IDENTITY_ROLLBACK_QUIET_S`). Each recovery raises a low-severity alert, "Dispositivo voltou a um estado
  anterior".
- A console tab left open across an upgrade broke the first page it lazy-loaded: the server answered the removed
  chunk with the console's page instead of 404, so the Live Response terminal never connected (the session was
  created and closed two minutes later with "operator did not connect"). Removed chunks now answer 404, the page
  itself is revalidated on every load, and the console reloads itself once to pick up the new version.
- Four ready-made data lake searches (generic process search on Linux and Windows, rare binaries, rare DNS
  domains) opened on "Não foi possível abrir esta página": their numeric default (`1000`, `2`, `1`) reached the
  console as a number. The API now sends every variable default as text and the console accepts either.

### Build

- Signer image `ghcr.io/segark-oficial/segark-edr-signer:1.0.3` (`linux/amd64` and `linux/arm64`).
- Verified with agent `3.3.0-dev.747` (`docs/COMPATIBILITY.md`).

## [1.0.2] - 2026-12-05

### Added

- Automatic cases: a high or critical detection opens a case. Later detections of the same attack join it when they
  share something with it:
  - the process or its lineage (host roots such as `init`, the SSH listener and `systemd` never count);
  - the login session;
  - an executable outside the system directories, or its hash;
  - a public remote address;
  - the agent's own alert group.

  A detection with no shared key joins an automatic case of the same device opened in the previous 30 minutes. Every
  link records its reason in the case timeline, and a detection an analyst removes never comes back. A case an
  analyst opens learns the keys of the detections linked to it. Operational signals (install window, authorized
  stop, silenced sensor) never open a case on their own. Set `OPENEDR_AUTO_CASES_ENABLED=false` to turn this off.
  See `docs/features/casos-automaticos.md`.
- Root cause on every detection and case (`GET /api/alerts/{id}/origin`, `GET /api/cases/{id}/origin` and the
  "Causa raiz" card in the console). It shows:
  - how the attacker got in: the SSH login with its address and the brute-force failures before it, or the
    scheduler;
  - who wrote the executable, and how: uploaded over SSH, downloaded, or created locally;
  - downloads that name the executable;
  - the ordered chain up to the detection;
  - what could not be known.
- Threat protection policy: **Proteção do /etc/ld.so.preload** (`self_protection.preload_guard`: off, audit or
  enforce; recommended: enforce). Only agents that announce `policySchema` 3 receive it.

### Changed

- Agent tamper alerts:
  - every operation the agent reports is named (create, mount, prctl, bpf, ptrace, setrlimit and others);
  - a denied write to `/etc/ld.so.preload` reads "Pré-carregamento de biblioteca bloqueado";
  - a write let through for a package manager is a low-severity "Exceção da autoproteção usada";
  - a library injected into the agent's own process is a high-severity rootkit alert;
  - the denial shows the command line and the parent executable.
- The gateway-reached-through-cached-address signal (`SENSOR-GATEWAY-DNS-FALLBACK`) is listed under "Adulteração do
  agente".

### Fixed

- A ransomware attack that continues after its alert was deleted opens a new alert instead of being kept only in the
  data lake.
- `openedr-signer --version` reports the release version (it printed `0.1.0`); `signer-image` refuses to publish a
  version that differs from the crate.

### Contributing

- Contributions are accepted under the [Contributor License Agreement](CLA.md), signed once through the CLA bot on the
  first pull request; it replaces the DCO sign-off.

### Build

- Signer image `ghcr.io/segark-oficial/segark-edr-signer:1.0.2` (`linux/amd64` and `linux/arm64`).

## [1.0.1] - 2026-12-03

### Documentation

- The administrator guide at [docs.segark.com/edr](https://docs.segark.com/en/edr) (English, Portuguese,
  Spanish) is linked from the README, `docs/OPERATIONS.md`, CONTRIBUTING and the issue templates; the README
  also links the product page at [segark.com/edr](https://www.segark.com/en/edr).
- Corrected: detection content rollback is proposed by the platform and confirmed by an administrator, not automatic.
- Quick start: the gateway URL and certificate pins to copy into `.env`, and the authenticator enrolment
  required at first access.
- `docs/OPERATIONS.md`: running the agent port on 443, and what to do when changing the port of an existing
  installation.

- `docs/OPERATIONS.md`: upgrade procedure, isolated network (release bundles) and certificate renewal.

### Changed

- Production installations take the agent and detection content from the SEGARK distribution server
  (`dl.segark.com`, stable tracks) and trust the SEGARK release keys without any setting: the release index URLs
  accept only unset, the beta tracks or `off`, and the GitHub release source is for development only. The
  `.env.example` no longer lists these sources or the license sign-up URL.

### Build

- Release images for `linux/amd64` and `linux/arm64` (backend, console and signer
  `ghcr.io/segark-oficial/segark-edr-signer:1.0.1`). The 1.0.0 signer image is `linux/amd64` only.

### Fixed

- Quick start: `gen-keys` output is saved to a file so the "KEEP OFFLINE" reserve seeds are not lost; `.env`
  lines are edited instead of duplicated; `OPENEDR_NGINX_USER` lets nginx read the server key on Linux.
- Development dependencies with known vulnerabilities: vitest 4.1.12, eslint 10.16.0, typescript-eslint
  8.74.0, cross-spawn 7.1.2, filelock 4.3.2 (test tooling only, not in the runtime images).
- Backend tests run in the public source tree, which has no signer source; two console tests no longer
  depend on timing.

## [1.0.0] - 2026-12-03

First public release of the SEGARK EDR platform source, under the Elastic License 2.0.

### Platform

- Self-hosted stack on Docker Compose: agent gateway, management API, console, signer, PostgreSQL and
  ClickHouse; one stack per company, with optional external databases, high-availability and observability
  overlays.
- Signed control plane: Ed25519 action envelopes, policy manifests and per-architecture update catalogs,
  signed by an isolated signer (`ghcr.io/segark-oficial/segark-edr-signer:1.0.0`, built with provenance and
  SBOM) that holds the only private keys.
- Durable telemetry ingest into ClickHouse, acknowledged to the agent only after it is written, with a tenant
  row policy on every read.
- Backup and restore tested end to end (disaster recovery in the CI), rollouts by digest with automatic
  restore of the previous images.

### Detection and response

- Alerts with full context, triage in three actions, cases, detection exceptions with a reason, logical
  deletion with restore and 90-day retention.
- Behavioural engine with a shadow mode that measures each rule on the fleet before it alerts.
- RansomGuard: ransomware detection, rollback and release.
- File reputation: hash lists, cloud lookup and blocklists, with the origin of each detection.
- Incident story: multi-level process trees with files, network and DNS per process, prevalence and evidence
  integrity; detailed processes (account, group, integrity level, hash).
- Live Response (remote shell), remote response (kill, delete, file collection), quarantine and restore,
  host and container network isolation; optional approval by a second administrator for sensitive actions.
- Silenced-sensor (dead-man's switch) and tamper alerts, self-protection with uninstall token and TLS/SPKI
  pinning, device identity with proof of possession and clone detection.

### Hunting

- Data lake searches: ready-made catalog, saved searches, `cidr` operator.
- SQL hunting over stable views with typed `$$variables$$`, asynchronous execution and a unified library.
- Live Discover queries on live endpoints.

### Fleet

- One-line installer for Linux and Windows (MSI), agent releases with channels, release rings and
  controlled downgrade, fleet update view, AV content rings with kill-switch and a rollback signal that pauses the track for an administrator to decide.
- Policies for servers and workstations with device groups, versioned publishing and desired vs. applied
  state per device; Windows Server file integrity monitoring.
- Inventory of containers, images, processes and logged-in users.

### Integrations and licensing

- Versioned REST API `/api/v1` for SOAR and SIEM with service accounts, scopes and rate limits.
- SEGARK license key with seats and usage reports; free tier up to 50 endpoints.

[1.5.2]: https://github.com/SEGARK-oficial/segark-edr/releases/tag/v1.5.2
[1.5.1]: https://github.com/SEGARK-oficial/segark-edr/releases/tag/v1.5.1
[1.5.0]: https://github.com/SEGARK-oficial/segark-edr/releases/tag/v1.5.0
[1.4.0]: https://github.com/SEGARK-oficial/segark-edr/releases/tag/v1.4.0
[1.3.1]: https://github.com/SEGARK-oficial/segark-edr/releases/tag/v1.3.1
[1.3.0]: https://github.com/SEGARK-oficial/segark-edr/releases/tag/v1.3.0
[1.2.0]: https://github.com/SEGARK-oficial/segark-edr/releases/tag/v1.2.0
[1.1.0]: https://github.com/SEGARK-oficial/segark-edr/releases/tag/v1.1.0
[1.0.3]: https://github.com/SEGARK-oficial/segark-edr/releases/tag/v1.0.3
[1.0.2]: https://github.com/SEGARK-oficial/segark-edr/releases/tag/v1.0.2
[1.0.1]: https://github.com/SEGARK-oficial/segark-edr/releases/tag/v1.0.1
[1.0.0]: https://github.com/SEGARK-oficial/segark-edr/releases/tag/v1.0.0
