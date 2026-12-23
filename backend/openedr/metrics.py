"""Prometheus metrics. Exposed on each app's ``/metrics`` route, which nginx never publishes.

The gateway and the API run several uvicorn workers per container. With ``PROMETHEUS_MULTIPROC_DIR``
set (compose: a directory on the /tmp tmpfs, empty at every container start) every worker writes its
values to files there and ``/metrics`` adds them up (``openedr.http.metrics_response``), so a scrape
sees the whole container instead of one random worker. Gauges keep the most recently written value.
"""

import os

from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram

MULTIPROC_DIR = os.environ.get("PROMETHEUS_MULTIPROC_DIR") or None
if MULTIPROC_DIR:
    os.makedirs(MULTIPROC_DIR, exist_ok=True)

REGISTRY = CollectorRegistry(auto_describe=True)

HTTP_REQUESTS = Counter(
    "openedr_http_requests_total", "HTTP requests", ["app", "route", "method", "status"], registry=REGISTRY
)
HTTP_LATENCY = Histogram("openedr_http_request_seconds", "HTTP request latency", ["app", "route"], registry=REGISTRY)

ENROLL = Counter("openedr_gateway_enroll_total", "Enrollment attempts", ["result"], registry=REGISTRY)
# Seat admission (openedr/seats.py). Bounded labels only: no tenant, device, host or token ever appears here.
SEAT_DECISIONS = Counter(
    "openedr_seat_decisions_total",
    "Seat-admission decisions (path: enroll|preflight_linux|preflight_windows|unblock; mode: observe|enforce; "
    "decision: admitted|replaced|would_refuse|refused; reason: ok|replacement|seat_limit|license_required|unavailable)",
    ["path", "mode", "decision", "reason"],
    registry=REGISTRY,
)
SESSION_REFRESH = Counter(
    "openedr_gateway_session_refresh_total", "Session refresh attempts", ["mode", "result"], registry=REGISTRY
)
AGENT_AUTH_FAIL = Counter(
    "openedr_gateway_auth_failures_total", "Rejected agent credentials", ["reason"], registry=REGISTRY
)
FEED_BATCHES = Counter("openedr_gateway_feed_batches_total", "Feed batches", ["result"], registry=REGISTRY)
FEED_ROWS = Counter("openedr_gateway_feed_rows_total", "Rows persisted", ["feed"], registry=REGISTRY)
# Investigação de conversas com IA: eventos do agente recusados pelo esquema estrito, pelo campo que recusou.
CONVERSATION_REJECTED = Counter(
    "openedr_gateway_conversation_rejected_total", "AI conversation events rejected", ["field"], registry=REGISTRY
)
FEED_BATCH_ID_REUSE = Counter(
    "openedr_gateway_feed_batch_id_reuse_total",
    "Same (device, batchId) with a different body (agent WAL reset)",
    registry=REGISTRY,
)
ALERTS_CREATED = Counter(
    "openedr_gateway_alerts_created_total",
    "Alerts created from detections/av_events rows (redeliveries are not counted)",
    registry=REGISTRY,
)
FEED_CLOCK_SKEW = Counter(
    "openedr_gateway_feed_clock_skew_rows_total",
    "Rows whose agent timestamp was outside [received-15d, received+1d] (stored at receive time, flagged)",
    registry=REGISTRY,
)
FEED_INSERT_SECONDS = Histogram(
    "openedr_gateway_feed_insert_seconds", "Durable ClickHouse insert latency", registry=REGISTRY
)
# Motor comportamental (agent contract comportamental.md §3.3): observations stored without their chain.
BEHAVIOR_CHAINS_REJECTED = Counter(
    "openedr_gateway_behavior_chains_rejected_total",
    "behavior_observation rows whose behavior_chain was invalid (the row is kept without the chain)",
    registry=REGISTRY,
)
STATUS_REPORTS = Counter("openedr_gateway_status_total", "Status reports", ["result"], registry=REGISTRY)
# Cloud reputation lookups (no per-lookup audit: these counters are the record).
REPUTATION_LOOKUPS = Counter(
    "openedr_gateway_reputation_lookups_total", "Reputation lookup requests", ["result"], registry=REGISTRY
)
REPUTATION_VERDICTS = Counter(
    "openedr_gateway_reputation_verdicts_total",
    "Reputation verdicts answered, per source (hash_list, intel_feed, fleet, intel, none) and status",
    ["source", "status"],
    registry=REGISTRY,
)
# SEGARK global feed (C10): a hash of the feed answered in prevention (10/25) or as an alert only (40).
REPUTATION_INTEL_FEED = Counter(
    "openedr_gateway_reputation_intel_feed_total",
    "Lookup answers from the SEGARK global feed, per mode (prevention, alert)",
    ["mode"],
    registry=REGISTRY,
)

# Push channel (agent contract §9, docs/features/push.md).
PUSH_STREAMS = Gauge(
    "openedr_push_streams",
    "Open push (SSE) streams",
    registry=REGISTRY,
    multiprocess_mode="livesum",  # the sum over the live workers of this container
)
DEVICE_WAKE = Counter(
    "openedr_device_wake_total",
    "Wake notifications seen by a gateway worker (openedr_device_wake): delivered to a stream it holds, "
    "no_stream on this worker (every worker sees every wake), invalid payload",
    ["what", "result"],
    registry=REGISTRY,
)
ACTION_DELIVERY = Histogram(
    "openedr_action_delivery_seconds",
    "First delivery of an action to its agent: delivered_at - coalesce(approved_at, created_at)",
    ["app"],
    buckets=(0.25, 0.5, 1, 2, 3, 5, 10, 20, 30, 60, 90, 120, 130, 180, 300, 600, 900),
    registry=REGISTRY,
)

LOGINS = Counter("openedr_api_logins_total", "Console logins", ["result"], registry=REGISTRY)
ACTION_TRANSITIONS = Counter(
    "openedr_action_transitions_total", "Action state transitions", ["to_state"], registry=REGISTRY
)
DEPENDENCY_UP = Gauge(
    "openedr_dependency_up",
    "Last readiness probe result",
    ["dependency"],
    registry=REGISTRY,
    multiprocess_mode="mostrecent",
)
