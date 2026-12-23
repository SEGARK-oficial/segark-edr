# Windows agent on the platform (contracts C1, C2, C4)

The SEGARK Windows agent talks to the same gateway as the Linux
sensor. This page is the platform side of the contract between the two (W5). Everything Linux is unchanged:
values, rows, routes (`/sus/agent/<arch>/…`, `/install/<secret>.sh`, `/install/payload/<grant>/<sha>.tar.gz`)
and the install script.

## 1. Platform of a device (C4)

* `device.os` (`linux` | `windows`, default `linux`), `device.os_version`, `device.is_server` (migration 0026).
* `POST /enroll` takes optional `os`, `os_version`, `is_server` (an agent that sends no `os` is a Linux sensor;
  any other value than `linux`/`windows` is a 400).
* `POST /status` keeps them current: `operatingSystem` containing "Windows" makes the device `windows`
  (anything else `linux`); `<isServer>` and `<osVersion>` update the columns only when present;
  `<osProductType>` is kept in the status snapshot.
* The console API returns `os`, `os_version`, `is_server`; `GET /api/devices?platform=windows` filters and
  `GET /api/devices/facets` has a `platform` facet.
* Feeds, commands, sessions and the policy channel are the same as Linux: nothing in the gateway depends on
  the platform.

## 2. Response actions per platform (C4)

The user-mode increment of 2026-11-02 adds capability-gated `CORE/KillProcess`, `CORE/DeleteFile`,
`CORE/UploadFile`, `CORE/DownloadFile` (`responseV1=true`) and `LiveTerminal/LiveTerminal` (`liveTerminal=true`). Actual device
requests require authenticated status `schema=1`; older agents remain refused. Kill uses a FILETIME creation
identity (decimal text preserves precision in the console); deletion always requires SHA-256; transfers are
limited to 64 MiB and the enrolled gateway; terminal uses ConPTY after the relay's authentication ack. The
signer and host independently validate the new payload forms. DownloadFile is API-only: an expiring URL on the enrolled gateway, pinned hash and no overwrite/execution; console staging is pending.
See [Windows user-mode delivery](windows-user-mode.md) for rollout and qualification limits.

The previous baseline runs `ISOLATION/Isolation` (Windows Defender Firewall), `CORE/RunCommands` and
`CORE/Cancel` (`actions.WINDOWS_KINDS`). Everything else is refused before it is queued:

* `POST /api/devices/{id}/actions` → 400 `unsupported_on_windows`;
* `POST /api/devices/bulk-actions` skips Windows devices (`reason: unsupported_on_windows`);
* `POST /api/devices/{id}/terminal-sessions` (Live Response) → 400 `unsupported_on_windows` without `liveTerminal=true`;
* a Live Discover run skips active Windows devices (`unsupported` in the preview and the audit).

`GET /api/response-actions?os=windows` lists only what that platform runs; every entry carries `platforms`.
The console asks for the device's platform.

**Cancellation ack.** agentd and the Windows cloud agent ack an action they cancelled (a signed `CORE/Cancel`,
or the agent shutting down before it ran) as `{"status":"skipped","code":125}` (agent `ack_summary`). The gateway
records that as **`cancelled`** (terminal, like every other end state; an isolation that never got confirmed goes
back to its previous state, as for a rejection), with `agent_status`/`code` in the result. Any other `skipped`
(no code, another code, a non-integer code) stays `rejected` (before 2026-10-25 every `skipped` was). The
`CORE/Cancel` action itself is acked `succeeded`. Linux and Windows alike (`actions.ACK_CANCELLED_CODE`).

## 3. Releases (C1)

The release *target* is the `arch` column: `x86_64`, `aarch64` (Linux, `agent_release.ARCHES`, used by every
Linux path) and `windows-x86_64` (`WINDOWS_TARGETS`). The CHECKs of `agent_release`,
`agent_release_selection`, `release_ring_state` and the SUS catalog scope admit it.

* **Windows payload** `payload-<v>-windows-x86_64.tar.gz`: the same format and checks as Linux
  (`agent_release.verify_payload`: signature first, schema, safe paths, no links, sizes, hashes, limits). Its
  binaries are all `arch: windows-x86_64`; its files may only be `bin/*.exe`, `drivers/*`, `share/*`; it must
  carry `bin/sscm.exe` (stored as `installer_sha256`) and the cloud agent, `bin/sensor-agentd.exe` (payloads published before the agent's 2026-11-19 rename carry `bin/myproj_cloud.exe`; both are accepted); `mode` is `windows`.
  Hosts do not install from it (they install from the MSI): it is kept for the future Windows updates.
* **MSI** `OpenEDRAgent-<v>-windows-x86_64.msi` (`kind: windows_msi`, C2): attached to the Windows release of
  the same version, stored as `<sha256>.msi`. Its integrity comes from the vendor-signed `release.json`
  (sha256/size) or from a platform administrator's upload; the platform only checks it is an OLE compound file
  of at most 256 MiB (`agent_release.check_msi`). Authenticode is checked by Windows.
* **release-sync**: Windows entries are imported like the Linux ones and refused one by one (a broken Windows
  entry never stops the Linux payloads of the same release). Every asset is keyed by its signed SHA-256 and
  (version, target), so when the agent's CI attaches the Windows assets later and re-signs `release.json`, the
  next run skips the Linux payloads and imports the Windows ones. `counts.msi_imported` appears once an MSI was
  imported.
* **Uploads**: `POST /api/agent-releases` accepts a Windows payload; `POST /api/agent-releases/{id}/msi` its
  MSI (platform administrators; once per release, the same bytes again are a no-op).
* **Selection and SUS**: Windows has its own release rings and signed catalogs at
  `/sus/agent/windows-x86_64[/<ring>]/catalog.json`. They list vendor-attested MSIs and compatible
  `av_content` packages; Linux payloads never enter the Windows catalog. Unsigned/pending catalogs
  are unavailable. MSI delivery requires the vendor proof; SAVC blobs keep the existing public,
  content-addressed download contract and immediate withdrawal check.
* **Windows AV content (agent PR #56, Onda 2B)**: select the newest compatible sequence per channel
  and engine ABI. Windows ABI defaults to 1 when the selected release does not report one. Supported
  package contents: flat `.ide`/`.vdb` signature catalogs, `.tsv` hash tables, `filerep.dat` /
  `signerrep.json` reputation, and `model.dat`. Windows packages are limited to 64 MiB and 32 files.
  Windows releases that publish `engine_abi: 2` also accept authenticated `.yar`/`.yara` sources and
  NOTICE-feeds.txt (including relative subfolders) in the restricted scanner worker. ABI 1 stays gated.
  The delivery filter uses the selected release ABI; native VDL catalogs cannot displace Linux signature rules.
  The platform filters delivery by header, not by `arch:any` alone. The host independently verifies
  SAVC with the vendor content public root, file hashes, sequence floors and sandbox parsers before
  activation. Catalog signing never replaces content signing. No database migration or new signing
  secret is introduced. This delivery support does not establish production AV detection coverage.

## 4. Installation: generic MSI + the link's secret (C2, revised 2026-10-25)

The administrator creates an install link as for Linux. The answer (shown once) has, next to the Linux
`url`/`commands`, `windows.msiexec` and `windows.powershell`:

```
msiexec /i OpenEDRAgent-<v>-windows-x86_64.msi OPENEDR_SERVER=https://host[:port] OPENEDR_PIN=<primary SPKI pin>
        OPENEDR_TOKEN=<the link's secret> /qn /l*v openedr-install.log
```

The same line goes into GPO or Intune. The MSI is downloaded from the console
(`GET /api/agent-releases/windows-msi`, tenant administrators, audited `agent_release.msi_download`); it is the
same file for every tenant and carries no credential.

The MSI's `openedr-setup.exe provision` (SYSTEM custom action) then claims its provision document:

`POST /install/windows/claim` (gateway, anonymous; nginx: POST only, 16 KiB body, the `install` rate limit;
the body is never logged)

```json
{"token":"<link secret>","hostname":"…","machine_id":"…","os_version":"…","is_server":false,"arch":"x86_64","msi_version":"…"}
```

* the link must be usable exactly like for `GET /install/<secret>.sh`; any other case is the same 404 as an
  unknown path (audited with the reason);
* one use of the link is taken under its row lock (concurrent claims never pass `max_uses`), a single-use
  install grant is minted (valid until the link or its token expires), the claim is audited
  `install_link.windows_claim` (host name, OS version, MSI version; never the secrets);
* the answer is `{"provision":"<base64>","sig":"<128 hex>","key_id":"<16 hex>","public_key_hex":"<64 hex>"}`,
  `Cache-Control: no-store`.

The `provision` document (`windows_install.build_document`):
`{"v":1,"gateway_url","ca_pem","spki_pins","tenant","link_name","grant_id","grant_token","expires_at",
"generated_at","ring","keyrings":{"actions","policy","sus"},"app_ids":["CORE","ISOLATION","LiveQuery","AV","LiveTerminal"],"agent_overlay":null}`
(no `release`: the binaries are in the MSI). The setup writes it to the agent's data directory (C3); the cloud
agent enrolls with `grant_token` (`POST /enroll`, with `os: windows`).

### Signing: the install-provision key

The document is signed by the **signer** (the platform never holds a private key), with its own purpose,
`install_provision`: `OPENEDR_SIGNER_INSTALL_PROVISION_KEY` (64-hex seed) and an optional reserve
`OPENEDR_SIGNER_INSTALL_PROVISION_NEXT_PUBLIC_KEY`, printed by `openedr-signer gen-keys` with the other keys
(the reserve seed on a `# KEEP OFFLINE` line). The key id is the first 16 hex of SHA-256 of the public key.
`openedr-signer export-keyrings` writes `install-provision-keys.json` and lists the key in
`signer-keys.json`; the console shows it (install page, Windows; Plataforma › Chaves, with the same offline
backup acknowledgement as the other keys). Its public key may be pinned in the agent build
(`OPENEDR_INSTALL_PROVISION_PUBLIC_KEYS`).

Flow: the gateway writes a `pending` `install_provision` row with the exact document bytes and wakes the
signer (`pg_notify openedr_sign`); the signer checks the shape and that the grant can still enroll
(`install_provision_grant_ok`, SECURITY DEFINER, executable by `openedr_signer` only), signs the bytes and
writes back the signature, key id and public key. The gateway verifies the signature itself, with a key the
exported keyring lists, answers and erases the bytes (they hold the grant secret). If the signer does not sign
within `SIGN_TIMEOUT_S` (10 s), refuses, or signs with a key the keyring does not list, the claim answers 503
with `Retry-After: 30`, the use is given back and the grant is expired at once (the setup exits 20 and the MSI
rolls back). Without the key configured, every claim answers 503 and the install page says so.

**A claim that fails after it took the use** (e2e finding, 2026-10-25) is undone exactly like a signer timeout,
whatever failed (a database error while waiting, building the answer, a dead thread): the use is given back, the
grant expires at once, the row's `payload` (the document with `grant_token`) is erased and the row is `failed`
(`error` `api_timeout`, the signer's refusal code, `signature_invalid` or `api_error`); the claim is audited
`denied` with the `reason` (`signer_timeout`, `grant_invalid`, `signature_invalid`, `internal_error`, …) and
answers 503 + `Retry-After`. The body is the generic `installer_unavailable` error and the log carries only the
exception's *type* (`openedr.windows_install`), never its text or traceback (they could quote SQL parameters).
A row is `signed` only when its document was handed out.

* **Locks.** The claim's last transaction locks grant → link → `install_provision`, the order of `POST /enroll`
  (grant → link → enrollment token) with the Windows row last. The signer locks only `install_provision`
  (`FOR UPDATE SKIP LOCKED`); revocations lock only the link or the token: no cycle.
* **Idempotent.** `payload IS NOT NULL` means "this claim is not finished": every ending (answer, give-back,
  sweep) erases it in the same transaction, and a give-back only happens while it is there, so a use is never
  given back twice.
* **A late signer.** It signs only `pending` rows that still hold their bytes (`PROVISION_SELECT`) and writes
  `signed` only `WHERE status = 'pending'`: after a give-back it finds nothing to sign. A signature that lands
  while the claim is closing (the signer held the row lock past the deadline) is waited for and handed out.
* **Nobody finished it** (the gateway died between the request and the answer, or the give-back itself failed):
  the API's periodic maintenance (`windows_install.sweep_abandoned`, every 30 s) gives back rows that still hold
  their document `ABANDONED_AFTER_S` (60 s) after they were written, audited `denied` / `abandoned` by `system`.

Each claim holds one gateway worker thread while it waits (at most 10 s); the anonymous route is limited by
nginx's `install` zone (60/min per address, burst 120).

## 5. Console

Install page: a Linux / Windows selector. Windows shows the selected release and its MSI, the "Baixar MSI"
button, the install-provision public key (copy button for the CI variable), the Windows gaps, and the link
form that reveals the `msiexec` line once (with the PowerShell variant and the GPO/Intune note). Versions:
Windows rows show whether they have an MSI, and platform administrators can upload it. Device response
actions follow the device's platform.

## 5a. Host clock (device health `clock`)

The agent refuses a signed action whose `issued_at` is more than 120 s in its future (`max_clock_skew_secs`,
agentd `actions.auth_max_clock_skew_secs`) and one that reaches it more than 120 s after its `expires_at`; the
signer gives an envelope at most 900 s of life. On every `POST /status` the gateway compares `<meta timestamp>`
(written by the agent when it sends, Linux and Windows) with the moment the status arrived and keeps the
difference (host minus platform, in s) as `platformClock` `{"skewSeconds"}` in the snapshot (a platform-owned
key: an agent element with that name is ignored). The device health has a `clock` check:

| difference | state | code | console text |
|---|---|---|---|
| within ±120 s | ok | `clock_ok` | Relógio do host acertado com o do servidor |
| behind by more than 120 s | **bad** | `clock_behind` | Relógio do host atrasado *N* s: ações assinadas serão recusadas |
| ahead by 121–1020 s | warning | `clock_ahead` | Relógio do host adiantado *N* s: ações assinadas que chegarem com menos de *N*−120 s de validade serão recusadas |
| ahead by more than 1020 s | **bad** | `clock_ahead_refused` | Relógio do host adiantado *N* s: ações assinadas serão recusadas |
| no readable timestamp, or a status from before this check | off | `clock_unreported` | — |

The device page shows the check with the difference, and the action launcher shows a notice (never a block).
The error is the network time of one request (one-second resolution); a status re-sent late reads as "behind"
until the next one. The Windows agent also reports its own measurement, `<clock skewSeconds="N"/>` (host minus
server, s): it is kept in the snapshot and shown next to the gateway's (metric `agentClockSkewSeconds`,
"Diferença medida pelo próprio agente"), and it never changes the verdict.

## 5b. Sensor check on Windows

The Windows agent has no eBPF sensor and sends no `<sensorHealth>` (yet). For a `windows` device that absence is
`off` / `sensor_not_applicable` ("Não se aplica a este sistema"), never the Linux `sensor_off` warning (Python and
SQL twin). A Linux device without `<sensorHealth>` is still `sensor_off`; a Windows device that one day sends
`<sensorHealth>` is judged by the same rules as Linux.

## 5c. Policy: received, not imposed

The Windows agent reports `<policy … enforcedKinds="" storedKinds="…">` (additive attributes): the chunk kinds it
**imposes** (none yet) and the ones it verified and persisted. On Windows `revApplied` means "verified and
persisted", not "imposed". So (`device_health.policy_enforcement`; a Windows device that sends no `enforcedKinds`,
an older build, imposes nothing; agentd never sends it and Linux is unchanged):

* `GET /api/devices/{id}/effective-policies` and `GET /api/devices/{id}/policy` carry `sync_state`
  (`in_sync` | `pending` | `received_not_enforced`) and `enforcement` `{enforced_kinds, stored_kinds,
  not_enforced}` (null for Linux). With the signed revision reported but a manifest kind not in `enforcedKinds`,
  the state is `received_not_enforced` and `in_sync` is **false**; each policy type does the same for its own
  kinds (`types[].sync_state`, `types[].not_enforced`).
* Health check `policy`: `off` / `policy_not_enforced` ("Política recebida e verificada, mas não imposta neste
  sistema"), with `enforcedKinds`, `storedKinds`, `notEnforcedKinds`; informative, it never degrades the device
  (so the SQL twin is unchanged; `hasError` is still bad). It is `policy_applied` only when `enforcedKinds` covers
  `storedKinds`.
* Console: "Recebida, não imposta neste sistema" instead of "Em sincronia", and "Não imposta" per type.

The exception is the AI conversation capture: an agent that announces `<policy aiConversationPolicy="1">` receives a
reduced, signed `app_control` with that section only and obeys it. The older Windows agent captures with the default
(`full`) whatever the organization chose; the console counts those hosts
(`docs/features/investigacao-conversas-ia.md` §5). `GET /api/devices/{id}/ai` says how a host reports its AI assets in
`inventory_mode`: `continuous`, `on_demand` (Windows: a live query, no timeline) or null.

## 6. Not done here

* The setup, the MSI and the cloud agent themselves (agent fronts W1/W3/W4).

## Onda 1 — revogação após a instalação

A [denylist cumulativa de chaves de fornecedor](vendor-revocations.md) usa política assinada,
capacidade explícita do cliente, MFA e auditoria por tenant. O MSI preparado é revalidado no
updater antes da execução; o canal não acrescenta raízes de confiança. Homologação com o
gateway de produção continua pendente.

## Onda 2C — quarentena Windows

A instalação nova inclui `AV`; o agente migra as listas que eram os padrões antigos do produto.
`AV/QuarantineRestore` e `AV/QuarantineDelete` exigem status autenticado com
`<capabilities schema="1" quarantine="true"/>`, papel de resposta e aprovação por outro administrador.
O signer valida o payload e a aprovação independentemente. Agentes antigos continuam recusados.
O payload é `{quarantineId}`; o Windows exige id de 32 hex e recusa campos/caminhos adicionais.

A opção de proteção `windows.quarantine.auto` habilita a captura assíncrona de malware nomeado após
nova análise e conferência de identidade/hash. Desligada por padrão; ausência significa false.
Políticas antigas conservam seu JSON na normalização. Não há migração de banco e não depende da
migração de revogação de fornecedor da PR #18. A mudança da opção passa pela aprovação de política.
Linux não consome essa flag; o portão de arquivos Windows permanece desarmado.

O cofre do agente vincula amostras automáticas ao tenant/dispositivo, protege a chave com DPAPI e
preserva os dados durante upgrade/uninstall. Outro enrollment não pode restaurar/excluir objetos
antigos remotamente. Amostras locais sem vínculo são recuperadas pela CLI elevada. `av_events`
confirma a captura/remediação com id estável; hint, timeout, erro e copy_only não significam limpeza.
Captura sem evidência nova produz auditoria `remediation_deferred`, sem fabricar alerta de malware.

Implementação e evidências do agente: a versão correspondente do agente.
Não qualifica AV de produção, Onda 2 inteira, AMSI ou Driver Verifier.

## Onda 2D — varredura sob demanda no Windows

A ação `AV/ScanNow` usa o **mesmo contrato do Linux** (`{name?, paths?}`). Para Windows, ela só é
oferecida e enfileirada quando o agente anuncia `<capabilities schema="1" … scan="true"/>`. Agentes
antigos continuam recusados com `unsupported_on_windows`.
- **Tipo de varredura:** sem `paths`, o agente faz a varredura completa (discos fixos). Um `name`
  iniciado por `quick`/`rapida` pede a rápida.
- **`paths`:** são caminhos POSIX. Em dispositivo Windows, a plataforma os recusa na criação
  (individual e em lote), e o console não mostra o campo.
- **Resposta e eventos:** o agente responde `{scanId}` ao iniciar e publica nos feeds que já existem:
  - `av_scans`: `scan_start` e `scan_complete` (`files_scanned`, `threats`, `errors`, `duration_s`,
    `result`), com `correlation_id` = id da ação;
  - `av_events`: uma linha por detecção (`trigger=scan`, `result=reported`).

Contrato do agente SEGARK.

### Memória dos processos e setores de boot

O agente, a partir da versão correspondente, varre com o mesmo
motor e conteúdo dos arquivos, as regiões executáveis da memória dos processos e os setores iniciais de cada
disco físico (MBR ou MBR protetor e cabeçalho GPT, VBRs). Só com pedido explícito:
- **Ação:** `AV/ScanNow` aceita `memory` e `boot` (booleanos opcionais; `false` sai do payload, que fica
  idêntico ao antigo).
- **Agenda:** `antimalware.scheduled.scan_memory` / `scan_boot` na política de proteção contra ameaças
  (desligados por padrão; no console, só com o ícone do Windows).
- **Portão por capacidade:** os agentes anteriores recusam campos desconhecidos (`deny_unknown_fields`), então
  a plataforma só manda cada membro ao agente Windows que anuncia `scanMemory="true"` / `scanBoot="true"` em
  `<capabilities schema="1">` (ausente = não suporta, como `isolationExpiry`):
  - a ação com o membro para quem não o anuncia, ou para o Linux, é recusada com `400 scan_option_unsupported`
    (em lote, o dispositivo é pulado com esse motivo), e o console só mostra a caixa quando há anúncio;
  - o chunk `antimalware` compartilhado nunca leva os membros; o compilador monta, por dispositivo, um chunk
    com `"scan_memory": true` / `"scan_boot": true` só para o Windows que anuncia o atributo e cuja política
    os liga (`compiler.scan_options_ref`), e recompila no relatório em que o anúncio muda;
  - o assinador valida com o `antimalware.rs` vendorizado da PR #137 (os dois campos opcionais).
- **Detecções:** a linha de `av_events` de memória traz `target_kind=process`, `target_path` = o executável,
  `pid` = o processo varrido, `scan_type=memory` e `region` (endereço); a de boot, `target_kind=boot`,
  `target_path` = `\\.\PhysicalDriveN`, `scan_type=boot` e `region` (`mbr`, `vbr<N>@<lba>`). O Data Lake guarda
  `region` em `ev_av` (ClickHouse 0011; `pid`, `scan_type` e `target_kind` já tinham coluna) e a busca a expõe.
  O alerta se chama "Malware na memória de um processo" / "Malware no setor de boot" (crítico: nada é
  removido nem encerrado); a lista mostra "Memória do processo `<pid>` `<exe>` região `<x>`" ou "Setor de boot
  `<disco>` (`<região>`)", e o detalhe mostra o cartão "Alvo" com o PID varrido e a região.

### Exclusões da varredura (Windows)

A política de proteção contra ameaças tem, na seção "Varredura sob demanda", o campo
`antimalware.windows_on_demand_exclusions` (tipo `windows_path_list`, até 256 padrões). Ele vale para as
varreduras sob demanda e agendadas do agente Windows.
- **Entrega:**
  - o campo sai do chunk `antimalware`, que segue idêntico para o Linux (parser estrito), e vira o chunk
    próprio `windows_scan_exclusions` (`{"v":1,"on_demand":[...]}`);
  - o chunk só vai a dispositivos `os=windows` que o anunciam (`WINDOWS_ONLY_KINDS` no compilador);
  - um Linux que o anuncie não o recebe e não o vê como "não anunciado".
- **Validação em três pontos, com a mesma gramática:**
  - a API, em `openedr/policy/windows_scan_exclusions.py`, espelho linha a linha do Rust, conferido com
    320 000 padrões gerados contra o validador do agente (zero divergências);
  - o assinador (`sensor_wire::scan_exclusions` vendorizado);
  - o agente e o coordenador de varredura.

  O console faz só uma checagem prévia de forma.
- **O que é recusado:**
  - árvores protegidas e seus ancestrais, também por variável ou curinga (`%SystemRoot%\System32\`,
    `C:\Win*\System32\`, `C:\Users\*\`), incluindo `Tasks`, a pasta Inicializar e **cada perfil**,
    nomeado ou não (`C:\Users\ana\`, `C:\Users\ana\Downloads\`);
  - curinga no lugar do nome de uma árvore protegida (`C:\*\explorer.exe`) ou em nível de diretório
    dentro dela (`C:\Windows\Temp\*\`, `C:\Users\*\AppData\Roaming\*\`);
  - curingas de nome, em qualquer lugar, sem extensão literal que não seja executável, script, macro ou
    pacote (`*`, `*e`, `*.exe`, `*.py`, `C:\Tools\*`);
  - nomes de executável válidos em qualquer pasta (`explorer.exe`, `pagefile.sys`) e nomes curtos 8.3.
- **Oráculo:** cada padrão aceito numa amostra de 320 000 gerados foi compilado no `Matcher` real e
  confrontado com 25 locais sensíveis (System32, Tasks, Temp, Inicializar, Downloads...). Nenhum foi
  escondido, exceto pela exclusão deliberada de um único arquivo pelo caminho literal completo.
- **Tamanho:** o JSON canônico não passa de 160 KiB, já que barras invertidas dobram no JSON.
- **Risco:** incluir um padrão é mudança arriscada e exige aprovação de outro administrador.
- Exclusões valem só para a varredura sob demanda; o tempo real e a reputação continuam valendo para o
  que for executado. Questões de segurança seguem o processo de *security advisory* em `docs/SECURITY.md`.
- **Ordem de implantação:** assinador antes (ou junto) da API. Uma API que compila
  `windows_scan_exclusions` diante de um assinador antigo faz o assinador recusar o manifesto inteiro
  ("unsupported chunk kind") dos Windows que anunciam o kind. O `docker-compose` de produção sobe os
  dois da mesma versão; num deploy separado, atualize o assinador primeiro.
- **"Varrer agora" no console:** o painel pede o catálogo com `?device_id=`, então um Windows que não
  anuncia `scan="true"` não vê a ação (que a API recusaria).

Integridade de arquivos e do registro em servidores Windows (tipo `file_integrity`, chunk `fim`, feed `fim_events`): [windows-fim.md](windows-fim.md).
