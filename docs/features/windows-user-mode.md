# Windows user-mode increment — updated 03/11/2026

Companion implementation: agent branch `codex/windows-user-mode`, based on `65a584ff`.
Agent runbooks: `docs/WINDOWS_HOSTED_QUALIFICATION.md` and `docs/WINDOWS_USER_MODE_2026-11-02.md`; historical native evidence:
`docs/evidencias/windows-user-mode-2026-11-02/qualification.json` in that repository.

- **Actions:** `CORE/KillProcess`, `CORE/DeleteFile`, `CORE/UploadFile`, `CORE/DownloadFile` need an authenticated device status
  with `capabilities.schema=1,responseV1=true`; terminal requires `liveTerminal=true`. An empty/old status
  cannot enable them. Platform-only catalog metadata lists Windows support; per-device catalogs apply gates.
- **Identity:** Windows startTime is creation FILETIME, accepted as decimal text to preserve its digits in
  JavaScript. The signer keeps the exact signed representation; Linux continues using an integer start_ticks.
  Windows refuses tree and bootId. `dryRun` is explicit in console submissions, on by default.
- **Files:** local DOS paths, no UNC/device namespace/ADS/ambiguous aliases, no protected trees. Delete needs
  SHA-256; native handles pin the file and its parents through mutation. Upload uses the existing single-use
  transfer endpoint and 64 MiB ceiling. `DownloadFile` supports console staging with tenant/device/operator binding, quotas and a server-calculated hash/size. The enrolled gateway serves the expiring single-use URL; publication never overwrites or executes. See [file staging](remote-response.md#file-delivery).
- **Content:** the selected Windows release must publish engine ABI 2 to receive YARA. The existing SAVC
  signature, sequence floors and worker validation remain authoritative. Existing authorial rule packages with
  nested paths and attribution files can be delivered to ABI 2; ABI 1 cannot receive them.
- **Enrollment:** the product default adds LiveTerminal to the app ids; explicit/custom lists remain explicit.
  Old agents accept the additive subscription but do not advertise/execute terminal capability.
- **Maintenance:** administrator + fresh MFA/TOTP can issue a device-bound maintenance token to Windows advertising `tamperPasswordReset=true`. The host CLI consumes it before replacing the Argon2id verifier, with the new password on stdin. This is password recovery; the Linux uninstall-token policy is not enforced on Windows. See [self-protection](self-protection.md).
- **Behavior:** eight detect-only local Windows rules publish Detections to the existing ingestion path. They include AMSI reflection, generic comsvcs dump, shadow deletion, Security Log clearing, Windows Defender disabling, remote mshta, rundll32/mshtml and PowerShell download/evaluation. Complete ScriptBlocks only; bounded reconstruction and monotonic alert budgets. No new database alert rules or prevention claim.

Deploy migration **0038** (it follows 0034–0037 of the same release) and signer/API/gateway/console first, then a signed Windows release on a test ring.
The API needs write access to the shared collected-files volume for staging. Nothing has been deployed.
Backend CI at 937ddf7f passed (including signer-db); local full backend validation passed 1367 tests with
94.32% coverage, followed by 113 focused tests including the real signer after the maintenance changes.
Console CI passed; staging and capability gates have dedicated contract/security tests.

GitHub-hosted Server 2022/2025 x64 run native MSVC Windows/core tests as SYSTEM. The 40386f01 revision
passed 836 tests on Server 2025 and the native Server 2022 suite. Integration is still being debugged:
an ETW smoke passed, but scanner cleanup hit the outer deadline. Later agent revisions bound each case
and preserve results incrementally. These are not MSI lifecycle or release approvals. Win10/11 x64,
Server 2019/Core, sustained load, effectiveness/FP, a production Windows feed, and a native Windows session
against this platform gateway remain separate gates. Backend tests with a real signer are not that session.

Self-protection is not at reference parity: service DACLs and a configured uninstall password
protect normal SCM/MSI operations, but do not resist ownership takeover, SYSTEM or offline access.
Driver production gates are explicitly tracked in the companion agent runbook: file on-access
remains disarmed; real Ob/Cm and WFP exist in the laboratory; RansomGuard/disk protection are not
qualified; Microsoft altitude assignments and ELAM/PPL are not delivered. Existing laboratory
Verifier evidence must not be interpreted as production qualification of this increment.
