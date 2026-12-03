# Push channel: wake the agent now (W4.4)

Agent contract §9. Without it an agent learns about a new response action, a Live Response session or a
new policy at its next command poll: every 120 s ±10 %, so up to ~130 s after the operator clicked. With
it, the agent keeps one Server-Sent Events stream open to the gateway and the platform tells it "fetch now"
the moment there is something to fetch: target p95 < 2 s from the signature to the delivery of an action,
< 3 s from the creation of a Live Response session to the agent on the relay.

**The push never carries a command.** It is a hint, like the reference's wake-up: `wake commands` only makes
the agent run the signed `GET …/commands/…` it always runs, and `wake policy` its policy sync. Everything
the agent executes still comes signed by the signer and verified by the agent. The 120 s poll goes on with
the stream connected (as in the reference), so a lost wake costs latency, never an action.

## Flow

```
console ──▶ API: action queued ──NOTIFY openedr_sign──▶ signer signs the envelope
signer: UPDATE action SET envelope … ; SELECT pg_notify('openedr_device_wake', '<device_id>:commands')
        (same transaction: the notification leaves only when the envelope is committed and readable)
PostgreSQL ──▶ every gateway worker (one LISTEN connection each) ──▶ the worker holding the device's stream
gateway ──event: wake / data: {"what":"commands"}──▶ agentd ──GET /devices/<id>/commands/applications/…──▶
gateway delivers the signed envelope (as always)
```

## The stream

`GET /devices/{device_id}/push` with `Authorization: Bearer <session bearer>` and
`Accept: text/event-stream`, on the agent port (nginx `:8443`).

| Answer | When |
|---|---|
| `200`, `Content-Type: text/event-stream`, `Cache-Control: no-store`, `X-Accel-Buffering: no` | the stream; it stays open |
| `401` | missing, unknown, expired or revoked bearer, or a bearer of another device: refresh and reconnect |
| `403 device_blocked` | an operator blocked the device |
| `410` `{"code":"device_superseded"\|"device_removed"\|"device_revoked"}` + `Retry-After: 86400` | the device is gone (contract §10, the same answer as every agent route) |
| `503 push_unavailable` + `Retry-After: 120` | this gateway worker already holds `OPENEDR_PUSH_MAX_STREAMS_PER_WORKER` streams, the tenant already has `OPENEDR_PUSH_MAX_STREAMS_PER_TENANT` open streams, or (from nginx) the address already holds 800; the agent keeps polling and retries later |
| `503 push_unavailable` + `Retry-After: <s>` | the device already has an open stream that may not be replaced yet: it opened less than `OPENEDR_PUSH_REPLACE_MIN_AGE_S` (60 s) ago (`Retry-After` = what is left), or the device's stream was already replaced 3 times in the last 10 minutes (`Retry-After` = until the window ends); the open stream stays |
| `404` | push turned off (`OPENEDR_PUSH_ENABLED=false`): the agent stops trying for 6 h and keeps polling |

Events (UTF-8 lines, each event well under the agent's 4 KiB limit):

```
event: ping
data:

event: wake
data: {"what":"commands"}

event: wake
data: {"what":"policy"}

```

* `ping` right after the headers (nginx forwards them at once and the agent's 90 s silence timer starts)
  and then every `OPENEDR_PUSH_PING_INTERVAL_S` (30 s).
* `wake` as notifications arrive. Wakes of the same kind that arrive together are folded into one.
* A stream that opens while signed commands already wait for the device (they were signed while it had no
  stream, so their wake reached nobody) starts with `ping` + `wake commands`. That check runs after the
  stream is registered: a command signed meanwhile wakes it through the bus instead.
* The agent ignores any other event and any other `what` (contract §9), so new kinds can be added later.

## Who sends a wake

| Payload on `openedr_device_wake` | Sent by | When |
|---|---|---|
| `<device_id>:commands` | the signer (`signer/src/db.rs`) | right after it stores a signed action envelope, in the same transaction (PostgreSQL delivers a notification only at commit, and folds identical ones of a transaction) |
| `<device_id>:policy` | the signer | right after it stores a signed manifest whose content is **new for the device**: the hash in the `rev` it signed last (`"{seq}-{first 12 characters of desired_hash}"`) differs from the requested `desired_hash` |

Why the policy wake leaves the signer and not the API's publication or assignment: the gateway only serves a
`signed` manifest (a `pending` one answers `res=Same`), so a wake sent when the policy is published would
reach the agent before there is anything new to fetch. The signer is the only point that knows the new
manifest is readable, for every cause of new content (publication, assignment, a hash blocked, an exclusion,
a chunk kind the agent started to announce). A re-signature (the manifest is about to expire, or the policy
key rotated) keeps the content and wakes nobody: the agent's regular policy sync picks it up, and a key
rotation does not wake the whole fleet at once.

The payload is `<canonical lowercase device id>:<what>`; the gateway drops anything else (longer than
128 bytes, another spelling of the id, a `what` it does not know) and counts it as `invalid`.

## Inside the gateway

Each uvicorn worker (4 per gateway container by default) has a `PushHub` (`backend/openedr/gateway/push.py`):

* **One stream per device, decided by PostgreSQL.** Opening a stream claims it in the device's
  `device_presence` row, under that row's lock (`push.claim`): `stream_id` = `<opened µs>.<stream id>`, the
  opening time taken from the database's `clock_timestamp()`, never from the clock of the gateway host that
  accepted the connection (replicas on several hosts would order streams by their own clocks). The new
  stream closes the previous one: on the same worker directly, on another worker through the internal
  channel `openedr_push_stream` (`<device_id>:<stream_id>`, sent in the claiming transaction, so at commit;
  a worker closes its stream only for a newer one, so a late notification never closes the stream that
  replaced it), and at the latest at the next sweep, which closes a stream that is no longer the row's
  `stream_id` (a notification missed while a LISTEN connection was down). The agent sees the old stream
  end (it was already dead for the agent: that is why it reconnected). A stream that ends clears
  `stream_id` if it still names it.
* **No replacement loop.** Two machines that share one credential (a clone made with the agent's
  credentials) would take the stream from each other forever. So a new stream replaces the open one only
  when that one is at least `OPENEDR_PUSH_REPLACE_MIN_AGE_S` (60 s) old, and at most 3 times per device in
  10 minutes (`push.REPLACE_MAX`, `push.REPLACE_WINDOW_S`); otherwise `503` + `Retry-After` and the open
  stream stays (the other machine keeps polling every 120 s). A real reconnection never hits either limit:
  the agent reconnects 120–240 s after a drop. The loop also ends by itself at the next bearer rotation
  (≤ 1 h): only one of the two machines can refresh the shared credential.
* **Ceilings** (all answer `503` + `Retry-After: 120`; sizing below):
  * per worker: `OPENEDR_PUSH_MAX_STREAMS_PER_WORKER` (400), in memory;
  * per tenant: `OPENEDR_PUSH_MAX_STREAMS_PER_TENANT` (1600), the tenant's other open streams in
    `device_presence` (every worker and replica), checked when a stream is claimed (a replacement of the
    device's own stream does not count; opens that race may pass it by a few); a stream whose worker died
    stops counting once its `stream_seen_at` leaves the presence window;
  * per address, in nginx: `limit_conn push_conn 800`.
* **One LISTEN connection** per worker on `openedr_device_wake` and `openedr_push_stream`, with TCP
  keepalives and a `SELECT 1` after a minute without notifications; reconnected with backoff (1 s to 30 s).
  While it is down, wakes are lost and the agents fall back to their 120 s poll; when it is back, every
  stream of the worker gets `wake commands` and `wake policy` (spread over 5 s, `result="resync"` in
  `openedr_device_wake_total`), so what was signed meanwhile is fetched at once (an agent with nothing new
  gets 304/`Same`). It is one more PostgreSQL connection per gateway worker.
* **The wait holds no thread and no database connection**: a waiting stream is an `asyncio.Event` and a
  timer. The database is used only briefly in the threadpool: authentication and presence when the stream
  opens, and the sweep.
* **The sweep** (every `OPENEDR_PUSH_SWEEP_INTERVAL_S`, 60 s, at most a third of the presence window), one
  query for all the worker's streams:
  * refreshes `device_presence.stream_seen_at` of the devices with an open stream (presence, below) in **one**
    `UPDATE` per worker and cycle, and only for the rows older than half the presence window (150 s): the
    wide `device` row (status snapshot JSONB) is never rewritten by it and never waits on the status
    report's row lock;
  * closes the stream of a device that is no longer `active` (superseded, deregistered, revoked, blocked) or
    whose tenant was disabled, of a stream whose session was revoked for another reason than the agent's own
    bearer rotation, and of a device with no usable session left (an operator revoked its credentials). The
    agent reconnects and gets the same 401/403/410 as every route. The agent's hourly bearer refresh does not
    close the stream.
* **Shutdown:** the gateway runs with `--timeout-graceful-shutdown 5` (`deploy/docker-compose.yml`): on stop
  or restart the open streams are closed after 5 s instead of holding the container until Docker's
  SIGKILL. The agents reconnect after their backoff (120 s + U[0, 120 s]) and poll meanwhile.

## Presence and Live Response

Opening the stream marks `device_presence.stream_seen_at`, and the sweep keeps it fresh while the stream is
open (never older than 210 s with the defaults), so a device with a push stream is **present** for Live
Response (`docs/features/live-response.md`, "Presence") even between polls. The API process cannot see the
gateway's streams; this table is how it knows. `device_presence` (migration 0020) is a narrow table, one
row per device: `polled_at` (written by the command poll), `stream_id`, `stream_opened_at`,
`stream_seen_at` and the replacement budget of the push stream; `fillfactor` 70 keeps the timestamp
updates HOT. Caveat: a host that vanishes without closing its TCP connection keeps its stream (and its presence)
until the kernel gives up retransmitting the pings (minutes); the agent's own poll keeps a live agent present
in any case.

## nginx

`deploy/nginx/nginx.conf`, nested under `location ^~ /devices/` (whose `^~` stops the regex search at the
server level):

```nginx
location ~ "^/devices/[0-9a-f-]{36}/push$" {
    limit_except GET { deny all; }
    limit_req zone=push burst=5 nodelay;          # per device + address, 2 r/m
    limit_req zone=agent burst=4000 nodelay;      # the address ceiling
    limit_conn push_conn 800;                     # open streams per address
    limit_conn_status 503;
    error_page 503 = @push_full;                  # 503 + Retry-After: 120 (nginx's own 503 only)
    proxy_set_header …;                           # the server's headers, repeated (a location with its own
                                                  # proxy_set_header inherits none)
    proxy_buffering off;
    proxy_cache off;
    proxy_read_timeout 120s;                      # pings every 30 s
    proxy_pass http://gateway;
}
```

The stream has its own `limit_req`, so it does not spend the device's `per_device` budget (feeds, status,
polls) and vice versa. An agent opens at most one stream every 120–240 s, plus one right after a `401` and
its bearer refresh.

## Sizing

Each open stream holds two nginx connections (agent and gateway) for as long as it lasts, plus one
coroutine in a gateway worker. The defaults keep the push streams of the whole stack at **≤ 40 % of one
nginx worker's connection budget**, so the agents' ordinary requests (feeds, status, polls, installs, the
console) always find room:

| | Default | |
|---|---|---|
| nginx `worker_connections` | 8192 | per nginx worker; budget counted on ONE worker (the container has one CPU and nginx does not spread connections evenly over its workers) |
| nginx `worker_rlimit_nofile` | 16384 | two descriptors per connection of margin; the compose file gives the container `nofile` 16384/65536 |
| gateway workers × `OPENEDR_PUSH_MAX_STREAMS_PER_WORKER` | 4 × 400 = 1600 streams | 3200 nginx connections = 39 % of 8192 |
| `OPENEDR_PUSH_MAX_STREAMS_PER_TENANT` | 1600 | the same total, counted over every worker and replica: with `deploy/ha` (2 gateway replicas) a single-tenant stack still stops at 1600 |
| nginx `limit_conn push_conn` per address | 800 | half of the total: a fleet behind one NAT shares an address |

A fleet larger than the ceiling is not broken: the hosts without a stream poll every 120 s (≤ 130 s to an
action instead of < 2 s) and retry the stream after `Retry-After`. To push to more hosts, raise
`worker_connections`/`worker_rlimit_nofile`, the per-worker and per-tenant ceilings and `limit_conn`
together (keep `2 × streams ≤ 0.4 × worker_connections`), and the nginx memory limit (256 MiB: about 3.5 MiB
of connection structures per nginx worker at 8192, plus the buffers of the open streams).
`backend/tests/test_push.py::test_the_default_ceilings_fit_the_nginx_budget` checks the defaults against
`deploy/nginx/nginx.conf` and the compose file.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `OPENEDR_PUSH_ENABLED` | `true` | `false`: `404` on the route; the agent turns its push client off for 6 h and polls |
| `OPENEDR_PUSH_PING_INTERVAL_S` | `30` | ping period (the agent declares the stream dead after 90 s of silence) |
| `OPENEDR_PUSH_MAX_STREAMS_PER_WORKER` | `400` | streams per gateway worker before `503` (sizing above) |
| `OPENEDR_PUSH_MAX_STREAMS_PER_TENANT` | `1600` | open streams per tenant over every worker and replica before `503` |
| `OPENEDR_PUSH_SWEEP_INTERVAL_S` | `60` | presence refresh and credential re-check of open streams |
| `OPENEDR_PUSH_REPLACE_MIN_AGE_S` | `60` | how old a device's open stream must be before a new one may replace it |

## Metrics (Prometheus, gateway `/metrics`)

| Metric | Meaning |
|---|---|
| `openedr_push_streams` | open streams (sum over the live workers of the container) |
| `openedr_device_wake_total{what,result}` | wakes seen by a worker: `delivered` (it held the device's stream), `no_stream` (it did not: **every worker sees every wake**, so with 4 workers a delivered wake also counts 3 `no_stream`), `invalid` (`what="unknown"`: a payload that is not ours), `on_open` (`wake commands` sent when a stream opened with commands already waiting), `resync` (sent to every stream of a worker whose LISTEN connection came back) |
| `openedr_action_delivery_seconds{app}` | first delivery of an action: `delivered_at − coalesce(approved_at, created_at)` (`app` = the catalog's app id, `other` otherwise). Its p95 is the acceptance figure: < 2 s with push, ≤ 130 s without |

## Tests

`backend/tests/test_push.py` runs the gateway under a real uvicorn server: authentication and 410, pings,
wakes from a `pg_notify` sent as the `openedr_signer` role (hostile payloads ignored), the wake on open, one
stream per device (same worker and another), the per-worker ceiling, presence kept by the sweep, bearer
rotation vs revocation, no database connection nor thread held while waiting, graceful shutdown, and push
turned off. `signer/tests/db_integration.rs` checks the signer's wakes against PostgreSQL.
