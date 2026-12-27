"""Typed configuration. Every value comes from the environment (``OPENEDR_*``); nothing secret has a
default. ``get_settings()`` validates secrets once per process and fails closed."""

import json
import re
from functools import lru_cache
from ipaddress import ip_network
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, ValidationInfo, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from openedr.secret_policy import WeakSecretError, check_secret, password_from_url

#: The SEGARK distribution server: a production installation takes the agent and the AV content from its stable tracks,
#: authenticated with the license stored in the console. Built in, not configuration (docs/features/agent-releases.md).
SEGARK_DIST_HOST = "dl.segark.com"
SEGARK_AGENT_INDEX_URL = f"https://{SEGARK_DIST_HOST}/v1/agent-stable/index.json"
SEGARK_CONTENT_INDEX_URL = f"https://{SEGARK_DIST_HOST}/v1/content-stable/index.json"
#: A distribution-server track: the only index a production installation accepts (``off``: none, isolated network).
#: The SEGARK agent release keys (Ed25519, 64 hex): the root of trust of every agent and content release a production
#: installation imports, as in the agent's release/release-keyring.json: the release key and its offline reserve.
#: Later keys arrive through the signed rotation chain and keyring of each release (release-key-rotation.md).
SEGARK_RELEASE_PUBLIC_KEYS = (
    "a95d4be73ddd7f535f5dcaa96081cdb9b5b80d826b66f6f8e8794b522fd684e3",
    "51552636c0e628b1cb426cc43407428be943bd39a711430351ee278108506e7d",
)
_SEGARK_TRACK_PATH = re.compile(r"/v1/(agent|content)-(stable|beta)/index\.json")


class Settings(BaseSettings):
    # hide_input_in_errors: a refused value (a key, a password) is never echoed in the startup error.
    model_config = SettingsConfigDict(env_prefix="OPENEDR_", env_file=None, extra="ignore", hide_input_in_errors=True)

    environment: Literal["production", "staging", "development", "test"] = "production"
    log_level: str = "INFO"

    # --- stores -------------------------------------------------------------------------
    database_url: str = Field(..., description="postgresql+psycopg://user:pass@host:5432/db")
    db_pool_size: int = 10
    db_max_overflow: int = 10
    db_statement_timeout_ms: int = 15000

    clickhouse_url: str = Field(..., description="http://host:8123")
    clickhouse_user: str = "openedr"
    clickhouse_password: str = Field(...)
    clickhouse_database: str = "openedr"
    clickhouse_connect_timeout_s: float = 5.0
    # False only for a process that never touches the data lake (the Live Response relay): it then gets
    # no ClickHouse credential at all (OPENEDR_CLICKHOUSE_PASSWORD empty).
    clickhouse_required: bool = True
    clickhouse_send_receive_timeout_s: float = 30.0
    # Hunting with SQL (openedr/hunt.py) runs as the tenant's pinned hunter (OPENEDR_CLICKHOUSE_USER = the reader
    # login). With owner credentials it answers 503 unless this is set: for the test suite and a lab only, never in
    # production (the analyst's SQL would then run with the owner's privileges, the validator its only barrier).
    hunt_owner_fallback: bool = False

    # --- management API -----------------------------------------------------------------
    console_jwt_secret: str | None = None
    mfa_key: str | None = None  # OPENEDR_MFA_KEY: encrypts TOTP secrets at rest (API only)
    # OPENEDR_RECOVERY_KEK: a chave da instalação (32 bytes em base64) que cifra a chave de dados de cada tenant da
    # guarda das senhas de recuperação do BitLocker (openedr/recovery_keys.py). Gateway e API. Sem ela, a guarda
    # responde 503 (o agente tenta de novo e não cifra sem guarda confirmada).
    recovery_kek: SecretStr | None = None
    # OPENEDR_REVOCATION_AUTHZ_KEY: Ed25519 seed (64 hex) that signs each supplier-key revocation the API
    # creates; the signer verifies with the public key (revocation_authz.py). Unset: revocations answer 503.
    revocation_authz_key: SecretStr | None = None
    console_access_ttl_s: int = 900
    console_refresh_ttl_s: int = 12 * 3600
    console_jwt_issuer: str = "openedr-management-api"
    console_jwt_audience: str = "openedr-console"
    login_max_failures: int = 5  # per (username, client address) within the window
    login_lockout_s: int = 900
    # Four eyes: an account stays under the control of whoever created it or issued its credential until
    # it has set its own password and second factor and this long has passed (R4-01).
    four_eyes_independence_s: int = Field(default=86400, ge=0, le=30 * 86400)
    login_user_max_failures: int = 50  # per username from any address: blunts distributed guessing
    login_window_s: int = 900
    action_default_ttl_s: int = 900  # the agent refuses envelopes that live longer than 900 s

    # --- agent-gateway ------------------------------------------------------------------
    agent_session_ttl_s: int = 3600
    # A bearer that expired while the host was off can still be refreshed if it is the
    # current generation of an active device (contract §1.1, daemon refresh on boot).
    agent_session_refresh_grace_s: int = 30 * 24 * 3600
    # Device identity (agent contract identidade-dispositivo.md): the proof of possession of a session refresh
    # must be this close to the server clock (the agent signs with the server clock from the ``Date`` header).
    agent_pop_window_s: int = Field(300, ge=30, le=3600)
    # Who may download agent packages from the gateway's anonymous-looking /pkg routes (openedr/pkg_access.py):
    # ``strict`` (default) = a device session bearer, an unexpired install grant, or a source address of a device of
    # an enabled tenant seen within ``pkg_known_host_days``; ``open`` = the legacy behavior (anyone), a rollback.
    pkg_access: Literal["strict", "open"] = "strict"
    pkg_known_host_days: int = Field(30, ge=1, le=365)
    # Refused package requests one source address may make per minute before it gets 429 (and the audit stops).
    pkg_denied_per_minute: int = Field(20, ge=1, le=10000)
    # Two fingerprints of one device seen alternating within this window = two live copies (clone).
    identity_clone_window_s: int = Field(86400, ge=600, le=30 * 86400)
    # A host restored from a snapshot/backup presents an older bearer of its own with a valid proof and the baseline
    # fingerprint: it gets a fresh session when nobody has used the newest one for this long (0 = never, the 401).
    identity_rollback_quiet_s: int = Field(600, ge=0, le=7 * 86400)
    agent_status_interval_s: int = 900  # agentd default (`intervals.status_secs`)
    agent_presence_factor: float = 2.5
    # Contract §10.3: "present" (Live Response) = push stream open or a command poll this recent. The agent
    # polls every 120 s ±10 % even with the push channel connected; the push stream refreshes it too.
    command_presence_window_s: int = Field(300, ge=60, le=3600)
    # Push channel (agent contract §9, docs/features/push.md): GET /devices/{id}/push, a Server-Sent Events
    # stream that only says "wake up". Off: the route answers 404 and the agent stops trying for 6 h (it
    # keeps polling every 120 s).
    push_enabled: bool = True
    push_ping_interval_s: float = Field(30, ge=0.05, le=60)  # the agent declares the stream dead after 90 s
    # Streams one gateway worker holds; the next one gets 503 + Retry-After: 120 (the agent keeps polling).
    # Sized with nginx (docs/features/push.md "Sizing"): each stream holds two nginx connections, and the
    # streams may take at most 40 % of ONE nginx worker's worker_connections (8192): 4 gateway workers x 400
    # streams x 2 = 3200 connections = 39 %. Raise both together.
    push_max_streams_per_worker: int = Field(400, ge=1, le=100_000)
    # Open streams of one tenant over every worker and replica (counted in device_presence); the next one gets
    # 503 + Retry-After: 120. The default is the whole default ceiling (4 x 400): a single-tenant stack is
    # bounded by it even with several gateway replicas (deploy/ha); lower it per tenant in a multi-tenant one.
    push_max_streams_per_tenant: int = Field(1600, ge=1, le=1_000_000)
    # How often a worker re-checks its streams (device still active, credential still usable) and refreshes
    # their presence (device_presence.stream_seen_at). Capped at a third of the presence window.
    push_sweep_interval_s: float = Field(60, ge=0.05, le=300)
    # A new stream replaces the device's open one only once that one is this old (and the device's stream was
    # replaced fewer than push.REPLACE_MAX times in push.REPLACE_WINDOW_S): two machines sharing one
    # credential must not take the stream from each other in a loop. An agent reconnects 120-240 s after a
    # drop, so a real reconnection always finds its old stream older than this.
    push_replace_min_age_s: float = Field(60, ge=0, le=900)
    # Sensor silenced (docs/features/sensor-silenciado.md, openedr/silence.py): an active device quiet for longer
    # than this raises SENSOR-SILENCED (servers: high; workstations/laptops, where sleep is normal: the
    # workstation severity). Per-tenant overrides live in the tenant row (PUT /api/settings/sensor-silence).
    silence_job_enabled: bool = True  # off only in the test suite (tests/test.env), which drives the job itself
    # Casos automáticos (openedr/auto_cases.py): a ingestão agrupa os alertas correlacionados em casos. Off só na
    # suíte de testes (tests/test.env), que liga onde exercita a correlação.
    auto_cases_enabled: bool = True
    # Conectores de identidade e agentes de IA (openedr/ai_identity/sync.py, docs/features/identidade-agentes-ia.md): a
    # manutenção da API sincroniza os que venceram o intervalo. Off só na suíte de testes, que sincroniza à mão.
    ai_connector_sync_enabled: bool = True
    # Resposta coordenada de IA, fase 3C (openedr/ai_response.py, docs/features/resposta-coordenada-ia.md): a camada
    # "Identidade e SaaS" (suspender a identidade dedicada, revogar uma concessão) só executa com esta opção ligada, e
    # só com conector SIMULADO; o provedor real (Microsoft Graph) fica desligado até a prova em tenant de homologação.
    # Desligada, a credencial ``response`` e a camada continuam recusadas (``409 response_not_enabled``).
    ai_identity_response_enabled: bool = False
    silence_server_after_s: int = Field(600, ge=120, le=604800)
    silence_workstation_after_s: int = Field(3600, ge=120, le=604800)
    silence_workstation_severity: str = Field("medium", pattern="^(critical|high|medium|low)$")
    # A device already quiet for longer than this when the job first looks at it is not alerted (it is already
    # "offline_long" in health): deploying the feature never floods the console with old silences.
    silence_max_age_s: int = Field(7 * 86400, ge=3600, le=90 * 86400)
    # After the device talks again, how long the job waits for the alerts it journaled while silent (the
    # last-gasp SENSOR-STOPPING, tamper alerts) before it writes the outcome and, with nothing suspicious,
    # resolves the alert.
    silence_return_grace_s: int = Field(300, ge=0, le=3600)
    feed_max_body_bytes: int = 4 * 1024 * 1024
    feed_max_uncompressed_bytes: int = 4 * 1024 * 1024  # contract seals batches at 2.9 MB
    feed_max_items: int = 10000
    status_max_body_bytes: int = 1024 * 1024
    feed_retry_after_s: int = 30
    feed_ledger_retention_s: int = 15 * 86400  # > agent queue TTL (14 days)
    # Time budget of one feed batch (docs/ARCHITECTURE.md, "Time budget"). The agent gives up a blocking read after
    # 30 s (crates/core/11_tls_transport) and nginx after `proxy_read_timeout` (60 s on /devices/): the gateway must
    # answer before both, or ClickHouse keeps writing a batch the agent will send again (the "ghost write" of
    # 2026-11-26: client 30 s, server wait 120 s). One ClickHouse insert attempt is cut at `feed_insert_timeout_s`;
    # the internal retry runs only while the whole batch still fits `feed_time_budget_s`.
    feed_insert_timeout_s: float = Field(10.0, ge=1.0, le=60.0)
    feed_time_budget_s: float = Field(25.0, ge=2.0, le=120.0)
    # A batch that keeps failing for a reason that is not a storage outage (a statement timeout on its alert rows, a
    # view that rejects one of its values) is quarantined after this many attempts with a 2xx, so the agent's queue
    # moves on (a batch failing deterministically, for its own content, is quarantined at the first attempt). A
    # storage outage is never counted: it stays a 503 and the agent keeps the batch.
    feed_poison_max_attempts: int = Field(5, ge=1, le=100)
    # Brake: batches of this many devices quarantined within the window mean a fleet-wide fault (a bad deploy, a broken
    # view), not poisoned batches: the gateway then answers 503 instead of quarantining (agents keep their batches).
    feed_quarantine_brake_devices: int = Field(5, ge=1, le=100000)
    feed_quarantine_brake_window_s: int = Field(600, ge=60, le=86400)
    # Quarantined batches (body included, for a replay) are kept this long.
    feed_quarantine_retention_s: int = Field(30 * 86400, ge=86400, le=365 * 86400)
    # Logical delete (openedr/deletion.py, docs/features/exclusao.md): a deleted detection, case or device stays
    # restorable this many days, then the API's maintenance loop removes it for good (purge).
    deleted_retention_days: int = Field(90, ge=1, le=365)
    # Deployment model: one stack per company (the tenant created by `bootstrap`). Hosting several
    # companies in one stack is experimental and off unless enabled here.
    multi_tenant: bool = False
    audit_anchor_interval_s: int = 60  # how often the audit head is anchored (API log + gateway -> ClickHouse)
    # A refresh token rotated less than this ago answers 409 (retry) instead of revoking the session.
    console_refresh_grace_s: int = 10

    # --- cloud reputation (docs/features/reputation.md, agent contract §7.3) --------------
    # Off: POST /devices/{id}/reputation/lookup answers 404 (the agent suspends lookups for 15 min).
    reputation_enabled: bool = True
    reputation_ttl_s: int = Field(default=300, ge=0, le=86400)  # verdicts from the hash lists and the fleet
    reputation_unknown_ttl_s: int = Field(default=300, ge=0, le=86400)  # "no opinion" answers
    # Hashes the engine already detected as malware/PUA in this tenant's alerts answer as known (5/25).
    reputation_fleet_verdicts: bool = True
    # ...but only when at least this many distinct devices of the tenant reported the detection (malware
    # needs that many malware reports): one rogue or compromised host cannot condemn a file fleet-wide.
    reputation_fleet_min_devices: int = Field(default=2, ge=1, le=1000)
    reputation_max_body_bytes: int = Field(default=64 * 1024, ge=4096, le=1024 * 1024)

    # --- intelligence sharing with SEGARK (docs/features/intel-sharing.md, contract K7) -----
    # Master switch of this installation. Off (default): the console shows the terms but nothing can be
    # accepted, the exporter idles and the reputation lookup never consults the global intel.
    intel_enabled: bool = False
    intel_url: str | None = None  # the private `intel` service, e.g. https://intel.example.internal
    # The customer's license (EdDSA JWT issued by the billing-plane): authenticates every call.
    intel_license_token: SecretStr | None = None
    # Pseudonymizes the tenant id (HMAC-SHA256) before anything leaves: the intel never sees the uuid.
    intel_tenant_hmac_key: SecretStr | None = None
    # Ed25519 seed (64 hex) of this installation: signs every batch (`openedr gen-secrets`).
    intel_signing_key: SecretStr | None = None
    intel_export_interval_s: int = Field(default=900, ge=60, le=86400)
    intel_http_timeout_s: float = Field(default=20.0, ge=1.0, le=300.0)
    intel_records_per_batch: int = Field(default=500, ge=1, le=1000)
    # Samples (level 2 and 3) never above 32 MiB (contract K7); lower it to send less.
    intel_max_sample_bytes: int = Field(default=32 * 1024 * 1024, ge=1024, le=32 * 1024 * 1024)
    # How long a global verdict stays cached (the hot path only reads the cache; the exporter fills it).
    intel_reputation_cache_ttl_s: int = Field(default=3600, ge=60, le=7 * 86400)
    intel_reputation_fetch_per_cycle: int = Field(default=500, ge=1, le=10000)
    # SEGARK Labs phase 1 (segark-labs docs/contratos/fase1.md), C2: the exporter asks the agent for the file of a new
    # antimalware alert (UploadSafestoreFile from the quarantine, else UploadFile with the path and expectedSha256),
    # for a tenant at level >= 2 and a device that announces sample_collect. Off by default: the level 2 terms of
    # 2026-11-02 speak of files ALREADY on the platform; turn it on with the terms that cover the collection.
    intel_auto_collect_enabled: bool = False
    intel_auto_collect_per_hour: int = Field(default=20, ge=0, le=1000)  # per tenant, rolling hour
    intel_auto_collect_per_device_hour: int = Field(default=5, ge=0, le=100)  # per device, rolling hour
    # An alert is "new" for the collection this long after it was raised (and never before the consent).
    intel_auto_collect_window_s: int = Field(default=86400, ge=600, le=7 * 86400)
    # C6: devices that saw a hash before the intel condemned it, per tenant and hash (retrospective alerts).
    intel_retro_max_devices: int = Field(default=500, ge=1, le=10000)
    # A sample's hash is re-fetched from the intel after its cached verdict expires for this many days, so a late
    # verdict of the Labs reaches the platform (and C6) even when no agent looks the hash up again. 0 = never.
    intel_reputation_watch_days: int = Field(default=30, ge=0, le=365)

    # --- SEGARK global reputation feed (segark-labs docs/contratos/fase2.md C7/C10; openedr/intel/feed.py) ----
    # Off: the lookup ignores the feed and the intel-feed service idles. Independent of OPENEDR_INTEL_ENABLED (modes
    # B and C: an installation that shares nothing still applies the feed).
    intel_feed_enabled: bool = True
    # Base URL of the distribution server (``…/v1/intel-feed/<ring>/…`` below it). Unset: the origin (and path prefix)
    # of a configured distribution-server release track (OPENEDR_AGENT_RELEASE_INDEX_URL or _CONTENT_INDEX_URL).
    # None of them: no download (mode C, ``openedr intel import``).
    intel_feed_url: str | None = None
    # The ring this installation follows; each ring has its own sequence.
    intel_feed_ring: Literal["internal", "pilot", "stable"] = "stable"
    intel_feed_interval_s: int = Field(default=300, ge=60, le=86400)
    # Trusted Ed25519 keys of the feed (64 hex each, several for a rotation). Unset: the keys built into the code
    # (openedr.intel.feed.DEFAULT_PUBKEYS); set (even to []): exactly these.
    intel_feed_pubkeys: Annotated[list[str] | None, NoDecode] = None

    # --- SEGARK license (openedr/licensing.py; console Administração › Licença) ----------
    # Extra trusted public keys of the license issuer (the billing-plane), on top of the built-in one: a JSON
    # object {"<kid>": "<Ed25519 public key PEM>"}. A kid listed here replaces the built-in key of the same kid.
    license_public_keys: Annotated[dict[str, str], NoDecode] = Field(default_factory=dict)
    # Or a directory of ``<kid>.pem`` public keys (read at each verification: rotation without a restart).
    license_keyring_dir: str | None = None
    # Trusted public keys of the MAINTENANCE credential (contract §4; kid prefix ``segark-maint-``), a JSON object
    # {"<kid>": "<PEM>"}, or a directory of ``<kid>.pem``. Separate from the license keys: a license verifier never
    # accepts a maintenance token. Keys can also arrive in a verified bundle (contract §5), maintenance purpose only.
    maintenance_public_keys: Annotated[dict[str, str], NoDecode] = Field(default_factory=dict)
    maintenance_keyring_dir: str | None = None
    # A direct (multi-use) token or a spent install grant retried by the same host after a lost answer supersedes
    # the identity of the earlier attempt one for one, only while that identity never authenticated and was
    # created at most this long ago (docs/features/license-seats.md, "retry after commit").
    enroll_retry_window_s: int = Field(600, ge=30, le=3600)
    # Where an installation without a license is sent to get the free one (50 endpoints) after signing up.
    # Operator override for isolated networks. A new activation can also opt out in the console.
    license_sync_enabled: bool = True
    license_signup_url: str = "https://www.segark.com/pt-br/signup"

    # --- investigação de conversas com IA (openedr/ai_conversations.py, docs/features/investigacao-conversas-ia.md) ---
    # governance.conversation_capture só vai ao agente que a anuncia (aiConversationCapture="1") e quando o assinador
    # valida o app_control com o parser do agente que a conhece (signer/vendor, revendorizado do agente das conversas).
    # Ligado: o vendor atual conhece a seção. Desligar é um interruptor de emergência: a seção deixa de ir e o agente
    # que a anuncia volta ao padrão dele (full), sem as reduções da política.
    conversation_capture_signed: bool = True
    # O laço do gateway que executa a exclusão por titular e a redução da retenção no armazenamento de conteúdo.
    conversation_jobs_enabled: bool = True
    conversation_jobs_interval_s: int = Field(60, ge=5, le=3600)
    # --- extensão de navegador gerenciada (governança de IA, fase 4A; openedr/browser_data.py) ------
    # Id fixo pelo `key` do manifesto (extensions/navegador-ia/manifest.json); a versão de loja tem o id da loja.
    browser_extension_id: str = Field("mknglbhhkjgmpiimamcjljnhpdcjpgho", pattern=r"^[a-p]{32}$")
    # Outros ids aceitos na ingestão (CORS), além do de cima: a variante de laboratório, uma versão de loja.
    browser_extension_allowed_ids: list[str] = Field(default_factory=list)
    browser_extension_update_url: str = "https://clients2.google.com/service/update2/crx"
    browser_extension_edge_update_url: str = "https://edge.microsoft.com/extensionwebstorebase/v1/crx"
    # O `report.url` dos artefatos: a origem pública do gateway, que recebe /api/ext/browser/events. Sem ela,
    # `public_gateway_url`; sem as duas, a origem do pedido (só serve no laboratório).
    browser_events_url: str | None = None

    # --- site bundle (what agents need to reach this platform) ---------------------------
    public_gateway_url: str | None = None  # e.g. https://edr.example.com:9080
    site_ca_cert_path: str = "/etc/openedr/tls/ca.crt"
    spki_pins: list[str] = Field(default_factory=list)  # primary + reserve (deploy/pki/gen-server-cert.sh)
    # Agent contract §17.1: before this Unix time the agents only ADD the pins of the ``tls_pins`` chunk (the
    # site pins above); from it on, after a full handshake with one of them, they drop the others. 0 = now.
    tls_pins_not_before: int = Field(default=0, ge=0)
    keyrings_dir: str = "/var/lib/openedr/keyrings"  # public keyrings exported by the signer

    # --- Live Response terminal (docs/features/live-response.md) -------------------------
    # ES256 pair from `openedr gen-secrets`: the private key signs the per-session agent JWT and the
    # operator ticket (API only); the relay verifies with the public key. Unset = Live Response off.
    terminal_jwt_key: str | None = None
    terminal_jwt_public_key: str | None = None
    terminal_token_ttl_s: int = Field(300, ge=60, le=300)  # the agent refuses more than 300 s
    terminal_ticket_ttl_s: int = Field(60, ge=10, le=300)
    terminal_max_session_s: int = Field(3600, ge=60, le=14400)  # agentd terminal.max_duration_secs
    terminal_idle_timeout_s: int = Field(900, ge=60, le=900)  # the agent also ends at 15 min idle
    terminal_max_per_device: int = Field(2, ge=1, le=8)  # agentd terminal.max_concurrent
    terminal_transcript_max_bytes: int = Field(64 * 1024 * 1024, ge=1024 * 1024)

    # --- files collected by response actions (docs/features/remote-response.md) -----------
    # The gateway writes what agents upload (UploadFile/UploadFolder/UploadSafestoreFile/CollectDiagnostics)
    # here and the API serves it to the console: both mount the same volume.
    collected_files_dir: str = "/data/collected"
    # Per upload; the agent's own default ceiling is 64 MiB (files.max_upload_bytes) and nginx allows 64 MiB.
    collected_file_max_bytes: int = Field(default=64 * 1024 * 1024, ge=1024 * 1024, le=512 * 1024 * 1024)
    # Validity of the single-use upload URL (the agent refuses more than files.url_max_lifetime_secs).
    file_transfer_ttl_s: int = Field(default=900, ge=60, le=900)
    staged_file_tenant_quota_bytes: int = Field(default=1024 * 1024 * 1024, ge=64 * 1024 * 1024)
    staged_file_total_quota_bytes: int = Field(default=4 * 1024 * 1024 * 1024, ge=64 * 1024 * 1024)

    # --- update channel -----------------------------------------------------------------
    package_dir: str = "/data/packages"
    max_package_bytes: int = 1024 * 1024 * 1024

    # --- thin installer (docs/features/installer.md) --------------------------------------
    # Ed25519 public keys (64 hex) of the agent release signer (agent release/sign.sh). An uploaded
    # payload must verify with one of them; the install script passes that key to sensor-installer.
    # NoDecode: the raw environment string reaches _release_keys, which accepts a JSON list, or the keys
    # separated by commas or spaces (a bare `[c08b...]` without quotes used to stop api and gateway).
    agent_release_public_keys: Annotated[list[str], NoDecode] = Field(default_factory=list)
    max_agent_release_bytes: int = 600 * 1024 * 1024  # sensor-installer refuses > 512 MiB of files
    # isolation.json `management_cidrs` (what an isolated host still reaches). Empty: the install
    # script resolves the gateway host name on the host and pins those addresses.
    isolation_management_cidrs: list[str] = Field(default_factory=list)
    # PEM with the X.509 anchors of the SDD3 update packages (updater `trust_anchors_pem`). Without it
    # the installed sensor-updater cannot verify packages (gap reported by /api/install/status).
    update_trust_anchors_path: str | None = None

    # --- agent release importer (docs/features/agent-releases.md) -------------------------
    # Read by the release-sync service only (python -m openedr.release_sync); the source token is
    # passed to that container and to no other. One source: GitHub Releases OR an HTTPS index.
    agent_release_github_repo: str | None = None  # owner/repo of the agent's CI releases
    agent_release_github_token: str | None = None  # fine-grained, this repository only, Contents: read
    agent_release_github_api_url: str = "https://api.github.com"  # GitHub Enterprise: https://host/api/v3
    agent_release_index_url: str | None = None  # https: JSON list of release.json URLs
    # Optional Bearer for a THIRD-PARTY index host only: ignored for the SEGARK distribution server's tracks, which take
    # the license stored in the console (licensing.import_authorization, index_token_warning).
    agent_release_index_token: str | None = None
    # Second HTTPS index on the same kind of server: the AV content track (content-stable|content-beta of the
    # distribution server, contracts K1/K3). Same Bearer rule (a dist track: the stored license), sent to its own
    # origin only; only the
    # av_content assets of its release.json files are imported (K3), and it never changes release-key trust.
    agent_release_content_index_url: str | None = None
    # Refuse an HTTPS index without a signed timestamp.json (TUF timestamp, the agent's
    # release/make_track_timestamp.sh). A timestamp an index serves is always checked. Unset (default): mandatory
    # for the distribution server's tracks (.../v1/<agent|content>-<stable|beta>/index.json), optional otherwise.
    agent_release_require_timestamp: bool | None = None
    agent_release_sync_interval_s: int = Field(3600, ge=300, le=86400)
    # Default of the per-arch selection's auto_promote: imported releases become install candidates
    # without a manual promotion. Also read by the API (selection defaults).
    agent_release_auto_promote: bool = True
    agent_release_keep: int = Field(5, ge=2, le=100)  # imported releases kept per arch and channel
    # Total time one payload download may take (the lease is renewed meanwhile); past it the asset
    # counts as failed and is retried on the next run.
    agent_release_download_timeout_s: int = Field(1800, ge=60, le=86400)
    # AV content packs (.savc) imported from the same releases (docs/features/updates.md): how many
    # are kept per content channel; the newest one of each channel is in the per-arch update catalogs.
    av_content_keep: int = Field(5, ge=2, le=100)
    # K3 content rings (openedr/content_rings.py, docs/features/content-rings.md): a pack moves to the next release
    # ring after this soak in the previous one, when at most this % of that ring's hosts on it detected one of its
    # new rules and none refused it. ``content_rings_auto`` false: a platform administrator promotes. Detections are
    # counted per tenant, only on hosts that run the pack, each tenant capped (content_rollback_min_tenants).
    content_rings_auto: bool = True
    content_ring_soak_hours: int = Field(24, ge=0, le=720)
    content_ring_max_detect_pct: float = Field(2.0, ge=0, le=100)
    # Rollback signal: a NEW rule of a slot's newest pack (imported less than ``content_rollback_max_age_h`` ago)
    # detected, within ``content_rollback_window_s``, on more than ``content_rollback_pct`` % (and at least
    # ``content_rollback_min_devices``) of the hosts that run the pack, from at least ``content_rollback_min_tenants``
    # distinct tenants (or every tenant that runs it, when fewer), each tenant weighing at most about 1/K of the
    # threshold: the slot's track is PAUSED and a platform administrator confirms (withdraw + suppress) or dismisses.
    content_rollback_enabled: bool = True
    content_rollback_pct: float = Field(10.0, gt=0, le=100)
    content_rollback_window_s: int = Field(3600, ge=300, le=86400)
    content_rollback_min_devices: int = Field(3, ge=1, le=100000)
    content_rollback_min_tenants: int = Field(3, ge=1, le=1000)
    content_rollback_max_age_h: int = Field(72, ge=1, le=720)
    content_rollback_interval_s: int = Field(300, ge=30, le=86400)

    # --- network trust ------------------------------------------------------------------
    trusted_proxies: list[str] = Field(default_factory=lambda: ["127.0.0.1/32", "::1/128"])
    # The edge's own networks (the nginx/docker subnet) when they are not in trusted_proxies: an address in them is
    # never a device's address (openedr/gateway/pkg_access.py trusted_source). Fails closed on a proxy misconfiguration.
    pkg_edge_networks: list[str] = Field(default_factory=list)

    @field_validator("clickhouse_database")
    @classmethod
    def _identifier(cls, value: str) -> str:
        # The name is interpolated into DDL (CREATE DATABASE/TABLE), so it must be a plain identifier.
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", value):
            raise ValueError("clickhouse_database must be a plain identifier")
        return value

    @field_validator("agent_release_public_keys", mode="before")
    @classmethod
    def _release_keys(cls, value: object) -> list[str]:
        if isinstance(value, str):
            text = value.strip()
            try:
                parsed = json.loads(text) if text.startswith("[") else None
            except ValueError:
                parsed = None  # e.g. [c08b...] without quotes: read it as a plain list below
            value = parsed if isinstance(parsed, list) else [k for k in re.split(r"[\s,]+", text.strip("[]")) if k]
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise ValueError("agent_release_public_keys: a list of Ed25519 public keys (64 hex characters)")
        keys = [v.strip().strip("\"'").lower() for v in value]
        bad = [k for k in keys if not re.fullmatch(r"[0-9a-f]{64}", k)]
        if bad:
            raise ValueError(
                "OPENEDR_AGENT_RELEASE_PUBLIC_KEYS: each key must be 64 hex characters (agent release-key.pub.hex);"
                f' got {len(bad)} invalid value(s). Accepted forms: ["<hex>"], <hex>, or <hex>,<hex>'
            )
        return keys

    @field_validator("intel_feed_pubkeys", mode="before")
    @classmethod
    def _intel_feed_pubkeys(cls, value: object) -> list[str] | None:
        if value is None or (isinstance(value, str) and not value.strip()):
            return None  # compose passes an unset variable as "": the built-in keys apply
        if isinstance(value, str):
            text = value.strip()
            try:
                parsed = json.loads(text) if text.startswith("[") else None
            except ValueError:
                parsed = None
            value = parsed if isinstance(parsed, list) else [k for k in re.split(r"[\s,]+", text.strip("[]")) if k]
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise ValueError("intel_feed_pubkeys: a list of Ed25519 public keys (64 hex characters)")
        keys = [v.strip().strip("\"'").lower() for v in value]
        if any(not re.fullmatch(r"[0-9a-f]{64}", k) for k in keys):
            raise ValueError("OPENEDR_INTEL_FEED_PUBKEYS: each key must be 64 hex characters (pubkey intel-feed)")
        return list(dict.fromkeys(keys))

    @field_validator("intel_feed_url", mode="before")
    @classmethod
    def _intel_feed_url(cls, value: object) -> object:
        if value is None or (isinstance(value, str) and not value.strip()):
            return None
        if not isinstance(value, str):
            raise ValueError("intel_feed_url must be an https:// URL")
        parts = urlsplit(value.strip())
        if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.query:
            raise ValueError("OPENEDR_INTEL_FEED_URL must be an https:// URL without credentials or query")
        return value.strip().rstrip("/")

    @field_validator(
        "agent_release_github_repo",
        "agent_release_github_token",
        "agent_release_index_url",
        "agent_release_index_token",
        "agent_release_content_index_url",
        "agent_release_require_timestamp",
        mode="before",
    )
    @classmethod
    def _empty_is_unset(cls, value: object) -> object:
        # docker compose passes unset variables as "" (`${VAR:-}`).
        return None if isinstance(value, str) and not value.strip() else value

    @field_validator("agent_release_github_repo")
    @classmethod
    def _github_repo(cls, value: str | None) -> str | None:
        if value is not None and not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}", value):
            raise ValueError("agent_release_github_repo must be owner/repo")
        return value

    @field_validator("agent_release_github_api_url", mode="before")
    @classmethod
    def _github_api_url(cls, value: object) -> object:
        if value is None or (isinstance(value, str) and not value.strip()):
            return "https://api.github.com"
        url_re = r"https://[A-Za-z0-9.-]+(?::\d{1,5})?(?:/[A-Za-z0-9._/-]*)?"
        if not isinstance(value, str) or not re.fullmatch(url_re, value):
            raise ValueError("agent_release_github_api_url must be an https:// URL")
        return value.rstrip("/")

    @field_validator("agent_release_index_url", "agent_release_content_index_url")
    @classmethod
    def _index_url(cls, value: str | None, info: ValidationInfo) -> str | None:
        if value is not None and value.strip().lower() == "off":
            return "off"
        if value is not None:
            parts = urlsplit(value)
            if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
                raise ValueError(f"{info.field_name} must be an https:// URL without credentials")
        return value

    @field_validator("isolation_management_cidrs")
    @classmethod
    def _management_cidrs(cls, value: list[str]) -> list[str]:
        for cidr in value:
            ip_network(cidr, strict=True)
        return value

    @field_validator("revocation_authz_key", mode="before")
    @classmethod
    def _revocation_authz_key(cls, value: object) -> str | None:
        # Fail closed at startup on a malformed key instead of on the first revocation.
        if isinstance(value, SecretStr):
            value = value.get_secret_value()
        if value:
            from openedr import revocation_authz

            return revocation_authz.check_key(str(value).strip())
        return None

    @field_validator("intel_url", mode="before")
    @classmethod
    def _intel_url(cls, value: object) -> object:
        if value is None or (isinstance(value, str) and not value.strip()):
            return None
        if not isinstance(value, str):
            raise ValueError("intel_url must be a URL")
        parts = urlsplit(value.strip())
        if parts.scheme not in ("https", "http") or not parts.hostname or parts.username or parts.password:
            raise ValueError("intel_url must be an https:// URL without credentials")
        return value.strip().rstrip("/")

    @field_validator("intel_signing_key", mode="before")
    @classmethod
    def _intel_signing_key(cls, value: object) -> str | None:
        if isinstance(value, SecretStr):
            value = value.get_secret_value()
        if value:
            from openedr import revocation_authz

            return revocation_authz.check_key(str(value).strip())  # same Ed25519 seed format
        return None

    @field_validator("license_public_keys", mode="before")
    @classmethod
    def _license_public_keys(cls, value: object) -> dict[str, str]:
        if value is None or (isinstance(value, str) and not value.strip()):
            return {}
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except ValueError as exc:
                raise ValueError('OPENEDR_LICENSE_PUBLIC_KEYS: a JSON object {"<kid>": "<PEM>"}') from exc
        if not isinstance(value, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in value.items()):
            raise ValueError('OPENEDR_LICENSE_PUBLIC_KEYS: a JSON object {"<kid>": "<PEM>"}')
        from openedr import licensing

        for kid, pem in value.items():
            licensing.check_public_key(kid, pem)  # fail closed at startup on a bad key
        return dict(value)

    @field_validator("maintenance_public_keys", mode="before")
    @classmethod
    def _maintenance_public_keys(cls, value: object) -> dict[str, str]:
        if value is None or (isinstance(value, str) and not value.strip()):
            return {}
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except ValueError as exc:
                raise ValueError('OPENEDR_MAINTENANCE_PUBLIC_KEYS: a JSON object {"<kid>": "<PEM>"}') from exc
        if not isinstance(value, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in value.items()):
            raise ValueError('OPENEDR_MAINTENANCE_PUBLIC_KEYS: a JSON object {"<kid>": "<PEM>"}')
        from openedr import licensing

        for kid, pem in value.items():
            licensing.check_public_key(kid, pem)
            if not kid.startswith(licensing.MAINTENANCE_KID_PREFIX):
                raise ValueError(
                    f"OPENEDR_MAINTENANCE_PUBLIC_KEYS: kid must start with {licensing.MAINTENANCE_KID_PREFIX}"
                )
        return dict(value)

    @field_validator("license_keyring_dir", "maintenance_keyring_dir", mode="before")
    @classmethod
    def _license_keyring_dir(cls, value: object) -> object:
        return None if isinstance(value, str) and not value.strip() else value

    @field_validator("intel_license_token", "intel_tenant_hmac_key", mode="before")
    @classmethod
    def _intel_empty(cls, value: object) -> object:
        return None if isinstance(value, str) and not value.strip() else value

    @field_validator("terminal_jwt_key", "terminal_jwt_public_key")
    @classmethod
    def _terminal_key(cls, value: str | None, info: ValidationInfo) -> str | None:
        # Fail closed at startup on a malformed key instead of on the first session.
        if value:
            from openedr import terminal

            if info.field_name == "terminal_jwt_key":
                terminal.load_private_key(value)
            else:
                terminal.load_public_key(value)
        return value or None

    @field_validator("license_signup_url")
    @classmethod
    def _signup_url(cls, value: str) -> str:
        value = value.strip()
        if urlsplit(value).scheme != "https" or not urlsplit(value).hostname:
            raise ValueError("OPENEDR_LICENSE_SIGNUP_URL must be an https URL")
        return value

    @field_validator("trusted_proxies", "pkg_edge_networks")
    @classmethod
    def _valid_cidrs(cls, value: list[str]) -> list[str]:
        for cidr in value:
            ip_network(cidr, strict=False)
        return value

    @model_validator(mode="after")
    def _check_store_secrets(self) -> "Settings":
        relaxed = self.environment == "test"
        pg_password = password_from_url(self.database_url)
        if not relaxed:
            check_secret("database password (OPENEDR_DATABASE_URL)", pg_password, min_length=24)
            if self.clickhouse_required:
                check_secret("OPENEDR_CLICKHOUSE_PASSWORD", self.clickhouse_password, min_length=24)
        elif not pg_password or (self.clickhouse_required and not self.clickhouse_password):
            raise WeakSecretError("store passwords are required even in tests")
        return self

    @model_validator(mode="after")
    def _segark_distribution(self) -> "Settings":
        # Production and staging take the agent and the AV content from the SEGARK distribution server, without any
        # configuration: unset means its stable tracks. The only choices left are its beta tracks and ``off`` (an
        # isolated network that imports release bundles, ``openedr release-bundle``). Other sources (GitHub releases,
        # another index) exist for development and tests.
        if self.environment in ("production", "staging"):
            if not self.agent_release_public_keys:  # unset, or the compose default "[]": the SEGARK keys
                self.agent_release_public_keys = list(SEGARK_RELEASE_PUBLIC_KEYS)
            if self.agent_release_github_repo:
                raise ValueError(
                    "OPENEDR_AGENT_RELEASE_GITHUB_REPO is for development and test only: production takes the agent "
                    "from the SEGARK distribution server (leave it unset)"
                )
            if self.agent_release_index_url is None:
                self.agent_release_index_url = SEGARK_AGENT_INDEX_URL
            if self.agent_release_content_index_url is None:
                self.agent_release_content_index_url = SEGARK_CONTENT_INDEX_URL
            for name in ("agent_release_index_url", "agent_release_content_index_url"):
                url = getattr(self, name)
                if url == "off":
                    continue
                parts = urlsplit(url)
                if parts.hostname != SEGARK_DIST_HOST or parts.port or not _SEGARK_TRACK_PATH.fullmatch(parts.path):
                    raise ValueError(
                        f"OPENEDR_{name.upper()} must be unset, off, or a SEGARK distribution track "
                        f"(https://{SEGARK_DIST_HOST}/v1/<agent|content>-<stable|beta>/index.json)"
                    )
        for name in ("agent_release_index_url", "agent_release_content_index_url"):
            if getattr(self, name) == "off":
                setattr(self, name, None)
        return self

    @model_validator(mode="after")
    def _one_release_source(self) -> "Settings":
        # The content track (K3) is content-only and may sit next to either agent source, or alone.
        if self.agent_release_github_repo and self.agent_release_index_url:
            raise ValueError(
                "configure one agent release source: OPENEDR_AGENT_RELEASE_GITHUB_REPO or "
                "OPENEDR_AGENT_RELEASE_INDEX_URL (OPENEDR_AGENT_RELEASE_CONTENT_INDEX_URL may go with either)"
            )
        return self

    @model_validator(mode="after")
    def _intel_transport(self) -> "Settings":
        # Plain http only for a local intel in tests or development; production sends batches over TLS.
        if self.intel_url and self.intel_url.startswith("http://") and self.environment not in ("test", "development"):
            raise ValueError("intel_url must be https:// outside test/development")
        return self

    def intel_missing(self) -> list[str]:
        """What the intel sharing still needs (empty = configured). Names only, never values."""
        missing = []
        if not self.intel_enabled:
            missing.append("OPENEDR_INTEL_ENABLED")
        if not self.intel_url:
            missing.append("OPENEDR_INTEL_URL")
        if not self.intel_license_token:
            missing.append("OPENEDR_INTEL_LICENSE_TOKEN")
        key = self.intel_tenant_hmac_key.get_secret_value() if self.intel_tenant_hmac_key else ""
        if len(key) < 32:
            missing.append("OPENEDR_INTEL_TENANT_HMAC_KEY")
        if not self.intel_signing_key:
            missing.append("OPENEDR_INTEL_SIGNING_KEY")
        return missing

    @property
    def presence_timeout_s(self) -> int:
        return int(self.agent_status_interval_s * self.agent_presence_factor)

    def require_console_secret(self) -> str:
        """The management API calls this at startup; the gateway never needs it."""
        return check_secret("OPENEDR_CONSOLE_JWT_SECRET", self.console_jwt_secret, min_length=48)

    def revocation_authz_secret(self) -> str | None:
        """The seed that authorizes supplier-key revocations (a SecretStr, so a settings repr never shows it)."""
        return self.revocation_authz_key.get_secret_value() if self.revocation_authz_key else None

    def require_mfa_key(self) -> str:
        return check_secret("OPENEDR_MFA_KEY", self.mfa_key, min_length=32)

    def require_github_token(self) -> str:
        """The release importer's GitHub token (checked at use; never logged)."""
        return check_secret("OPENEDR_AGENT_RELEASE_GITHUB_TOKEN", self.agent_release_github_token, min_length=20)

    def index_token(self) -> str | None:
        if self.agent_release_index_token is None:
            return None
        return check_secret("OPENEDR_AGENT_RELEASE_INDEX_TOKEN", self.agent_release_index_token, min_length=20)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
