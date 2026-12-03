# Device identity: proof of possession and clone verdict (agent package D)

Agent contract: the SEGARK agent's device-identity contract (the source of truth for
the message formats and the fingerprint vector). Code: `backend/openedr/device_identity.py`, the session route in
`backend/openedr/gateway/app.py`, migration `0032_device_identity`.

## What the agent sends

- **Enrollment** (`POST /enroll`): `device_public_key` (Ed25519, 64 hex), `fingerprint` (32 hex) and
  `fingerprint_components` (`machine_id`, `product_uuid`, `macs`: one 32-hex hash each; an unreadable component is
  absent, and `product_uuid` usually is, since the agent runs unprivileged). Stored in `device_identity`
  (`key_source = enroll`). Agents without the identity send none of them and stay legacy.
- **Session refresh** (`POST /devices/{id}/session`): `pop` v2 = `{v, public_key, ts, nonce, boot_id,
  fingerprint, components, fingerprint_changed, sig}`, `sig` over
  `agent-sensor/session-pop/v2\n{device_id}\n{public_key}\n{ts}\n{nonce}\n{boot_id}\n{fingerprint}`. The server
  recomputes `fingerprint` from `components`, so they are signed too. The v1 proof of the agent of 2026-11-01
  (no key, no components) still verifies against a key registered at enrollment, without a clone verdict.

## Checks of a refresh

Only after the credential passed (bearer, retry of a lost response, or token re-authentication):

| check | refusal |
|---|---|
| a registered key and no `pop` | `401 pop_required` |
| `public_key` other than the registered one | `401 pop_key_mismatch` + alert `device.identity_key_mismatch` |
| bad signature, or components that do not hash to `fingerprint` | `401 pop_invalid` |
| `ts` more than `OPENEDR_AGENT_POP_WINDOW_S` (300 s) from the server clock | `401 pop_clock` (with `Date`) |
| `nonce` already accepted (kept in `device_pop_nonce` for twice the window) | `401 pop_replay` |

A refusal never rotates the session, is audited (`device.session_pop_refused`) and shows on the device page
(`last_pop_failure`). The agent retries `pop_clock`/`pop_replay` with a new proof on the server clock and treats
the others as "re-enrollment needed" (an operator reset or a new token recovers it). A stranger (no valid
credential of the device) still gets the uniform `401 unauthorized`.

**Legacy devices** (no key registered) refresh without proof, as before. Their first valid v2 proof registers
the key and the baseline (`key_source = late`, trust on first use); from then on the proof is required.

## Clone verdict

Against the baseline, a fingerprint **differs** when `machine_id` or `product_uuid`, present on both sides,
changed, or when both MAC sets are non-empty and disjoint (a NIC added or removed keeps one in common). Absent
components never count.

- **First difference** → `fingerprint_changed`, alert `device.identity_changed`, the refresh succeeds (a hardware
  swap must never cut a host off).
- **Both alive**: the baseline and the different fingerprint seen alternating within
  `OPENEDR_IDENTITY_CLONE_WINDOW_S` (24 h) → `cloned`, alert `device.identity_cloned` (audited). The copy (the
  different fingerprint) gets `410 {"code": "cloned"}` on every refresh; the agent confirms it a minute later,
  discards its key and needs a new token. The device stays `active` for the original. `cloned` is not a device
  state, so it is not in `GONE_CODES` (state → code); `AGENT_GONE_CODES` lists every 410 code.
- **A copy took the session**: copies share the bearer, so the one that refreshes first rotates it. A refused
  credential that is a historical one of the device, with a valid proof, is still judged: a different fingerprint
  while the baseline was seen recently is the copy (`410 cloned`); the baseline while a different fingerprint was
  seen recently is the original, which gets a fresh session (`device.session_identity_recovery`, every other
  session revoked) so the copy gets the 410 on its next refresh.

Limit: a golden image copied after enrollment carries the key, so only the fingerprints tell the copies apart,
and whoever holds the key can forge them. The verdict catches accidental clones; it is not a security boundary.
A hardware swap followed by a revert within the window looks like two copies (rebaseline after it).

## Console

The device page ("Geral") has the **Identidade do dispositivo** card: proof of possession on or off, key prefix
and source, last valid proof, baseline components, the verdict, the last refusal. The header shows `clone` or
`impressão digital mudou`. Admins:

- **Aceitar nova impressão digital** (`POST /api/devices/{id}/identity {"action": "rebaseline", reason}`): the last
  different fingerprint becomes the baseline (old and new MACs together), state `ok`;
- **Redefinir identidade** (`{"action": "reset", reason}`): forget the key and the baseline; the next valid proof
  registers whatever key comes (a host that lost its key; there is no automatic rotation).

## Settings

| variable | default | |
|---|---|---|
| `OPENEDR_AGENT_POP_WINDOW_S` | 300 | clock window of the proof (30–3600) |
| `OPENEDR_IDENTITY_CLONE_WINDOW_S` | 86400 | "both alive" window (600 s–30 d) |
