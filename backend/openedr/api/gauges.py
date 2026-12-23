"""Gauges only the management API computes (its maintenance loop). Kept out of ``openedr.metrics`` so
the gateway, which imports that module, does not export them as a constant 0 (that would hide a
stale anchor or a stuck signer)."""

from prometheus_client import Gauge

from openedr.metrics import REGISTRY

# Signer and audit health, computed by the management API's maintenance loop (every 30 s).
SIGNER_PENDING_ACTIONS = Gauge(
    "openedr_signer_pending_actions", "Queued actions still without a signed envelope", registry=REGISTRY
)
SIGNER_PENDING_MANIFESTS = Gauge(
    "openedr_signer_pending_manifests", "Device policy manifests waiting for the signer", registry=REGISTRY
)
SIGNER_OLDEST_PENDING = Gauge(
    "openedr_signer_oldest_pending_seconds",
    "Age of the oldest item waiting for the signer (0 = none)",
    registry=REGISTRY,
    multiprocess_mode="mostrecent",
)
AUDIT_ANCHOR_AGE = Gauge(
    "openedr_audit_anchor_age_seconds",
    "Seconds since this API process last logged an audit anchor",
    registry=REGISTRY,
    multiprocess_mode="mostrecent",
)

# Intel sharing (contract K7): what the exporter has not delivered yet, computed by the same loop.
INTEL_EXPORTS_WAITING = Gauge(
    "openedr_intel_exports_waiting",
    "Signed intel batches not delivered yet",
    ["state"],
    registry=REGISTRY,
    multiprocess_mode="mostrecent",
)
INTEL_EXPORT_OLDEST = Gauge(
    "openedr_intel_export_oldest_seconds",
    "Age of the oldest undelivered intel batch (0 = none)",
    registry=REGISTRY,
    multiprocess_mode="mostrecent",
)
INTEL_ERASURES_OPEN = Gauge(
    "openedr_intel_erasures_open",
    "Revoked tenants whose erasure at the intel is not confirmed",
    registry=REGISTRY,
    multiprocess_mode="mostrecent",
)
INTEL_REPUTATION_PENDING = Gauge(
    "openedr_intel_reputation_pending",
    "Hashes waiting for a global verdict",
    registry=REGISTRY,
    multiprocess_mode="mostrecent",
)

# SEGARK global reputation feed (SEGARK Labs phase 2, C10): the package applied and the last check. -1 = none applied.
INTEL_FEED = Gauge(
    "openedr_intel_feed",
    "SEGARK global feed: seq applied, age_seconds (since issued_at), suspended, expired (last manifest past its "
    "validity: alert only), entries (active), error (last check failed or refused a package)",
    ["what"],
    registry=REGISTRY,
    multiprocess_mode="mostrecent",
)

# Conectores de identidade e agentes de IA (fase 3B, docs/features/identidade-agentes-ia.md §9.1): quantos conectores
# habilitados há em cada saúde (ok, degraded, no_permission, delayed, never) e a idade da leitura completa mais antiga.
AI_CONNECTORS = Gauge(
    "openedr_ai_connectors",
    "Enabled AI identity connectors by health (ok, degraded, no_permission, delayed, never)",
    ["status"],
    registry=REGISTRY,
    multiprocess_mode="mostrecent",
)
AI_CONNECTOR_OLDEST_SUCCESS = Gauge(
    "openedr_ai_connector_oldest_success_seconds",
    "Age of the oldest last complete read among the enabled AI identity connectors (since creation when it never "
    "succeeded; 0 = no connector)",
    registry=REGISTRY,
    multiprocess_mode="mostrecent",
)
