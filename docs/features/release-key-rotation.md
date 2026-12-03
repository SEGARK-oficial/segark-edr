# Release key: rotation and revocation (runbook for the owner)

The vendor release key (Ed25519) signs every agent payload manifest and every `release.json`. This page says
how to replace it (rotation, key **A** → key **B**) and how to stop trusting a key (revocation) without
breaking the hosts already installed nor the platforms that import the releases. The agent side of the
contract is `docs/contratos/release-canais-e-pacotes.md` and `docs/RELEASE.md` in the agent repository.

## 1. What carries trust

| Piece | Format | Who reads it |
|---|---|---|
| **Root** | `OPENEDR_AGENT_RELEASE_PUBLIC_KEYS` (platform) and the key a host got at its first install (`/etc/sensor-spl/release-key.pub`) | Platform importer and uploads; host `sensor-installer` |
| **Rotation link** `release-key-chain.json` | `{"v":1,"links":[{"from":"<A hex>","to":"<B hex>","sig":"<128 hex>"}]}`; `sig` = Ed25519 of A over the ASCII bytes `"openedr-release-key-link/1\n" + A + "\n" + B + "\n"` | Release asset (`kind: release_key_chain`) and payload file `share/release-key-chain.json` |
| **Keyring** `release-keyring.json` | `{"v":1,"keys":[…],"revoked":[…]}`, at most 32 of each | Release asset (`kind: release_keyring`) and payload file `share/release-keyring.json` |

A link is self-authenticating: if A is trusted (and not revoked) and the signature verifies, B becomes trusted.
That is why a platform or a host that only knows A can still accept a release signed by B: it reads the chain
first, then verifies. A keyring, on the other hand, counts only inside something already verified (the
`release.json` that lists it, the payload that carries it). A revocation never goes away and beats the roots of
the environment too.

On the platform the result lives in the `agent_release_key` table: trusted set = (environment roots + learned
keys) − revoked keys. Every change is audited as `agent_release.key_trust`.

## 2. Rotation, step by step

Do it with time: the hosts move on their own update cycle (6 h timer plus the ring gates).

1. **Generate B** offline or in the HSM. Keep the offline backup as for A. Note B's public key (64 hex):
   `openssl pkey -in B.pem -pubout -outform DER | tail -c 32 | od -An -v -tx1 | tr -d ' \n'`.
2. **Create the link A → B** with A (the only step that needs A's private key besides the CI):
   `RELEASE_SIGNING_KEY=A.pem release/key_link.sh --to-hex <B> --out release/release-key-chain.json` in the
   agent repository (or, with A in the HSM, `RELEASE_SIGNER_CMD=… RELEASE_PUBLIC_KEY_HEX=<A>` instead of the
   file). Check it with `release/key_link.sh --check release/release-key-chain.json --signer-hex <B>`: the
   platform's importer and `sensor-installer` both ignore a link whose signature does not verify.
3. **Transition release, signed by A.** Publish one release (any normal version) with
   `sign.sh --release-key-chain release-key-chain.json --release-keyring keyring-AB.json`, where
   `keyring-AB.json` is `{"v":1,"keys":["<A>","<B>"],"revoked":[]}`. In the CI: commit
   `release/release-keyring.json` (that content) and `release/release-key-chain.json` to the agent repository;
   `release.yml` passes them to `ci_release.sh` (`RELEASE_KEYRING_FILE`, `RELEASE_KEY_CHAIN_FILE`), which puts
   them in every payload and as release assets. The platform imports it as usual and learns B by the chain
   (`GET /api/agent-releases/sync` → `release_keys`: B `trusted`, `via: chain`, `learned_from: A`).
4. **Wait for the fleet.** In the console, the device list / update status shows the agent version per
   device. Wait until every host you care about runs the transition release (or a later one signed by A):
   from then on its `/etc/sensor-spl/release-key.pub` holds A and B.
5. **Platform environment.** Add B to `OPENEDR_AGENT_RELEASE_PUBLIC_KEYS` on every platform installation
   (it is a JSON list) and redeploy. This is belt and braces: the importer already learned B in step 3, but a
   fresh platform database must not depend on still finding the transition release at the source.
6. **Switch the CI** to B: `vars.AGENT_RELEASE_SIGNER_CMD` (external signer) or, in the legacy mode, the
   secret `AGENT_RELEASE_SIGNING_KEY`; and `vars.AGENT_RELEASE_PUBLIC_KEY_HEX` = B.
7. **Revoking release, signed by B.** The next release is signed by B and carries the same chain plus
   `{"v":1,"keys":["<B>"],"revoked":["<A>"]}` (commit it as `release/release-keyring.json`). `sign.sh` refuses a keyring that revokes the key signing it,
   and the platform refuses such a release too: the revocation must always be signed by the NEW key. When the
   platform imports it, A becomes `revoked`: releases A signed are refused from then on, and the releases A
   signed that the platform still stores are withdrawn (`agent_release.withdraw`, `reason: release_key_revoked`),
   so the selection moves to the newest release B signed. Hosts merge the keyring and refuse A too.
8. **Remove A** from `OPENEDR_AGENT_RELEASE_PUBLIC_KEYS` once nothing you keep (pinned releases, uploads)
   depends on it. The revocation stays in the database either way.

Plain revocation (no new key, e.g. a second key that leaked) is step 7 alone: a release signed by a good key
whose keyring lists the bad key in `revoked`. Revoke also every key the bad key vouched for (the console shows
`learned_from`): revoking a key does not cascade.

## 3. What happens to whoever skipped a step

| Who | Situation | Result |
|---|---|---|
| Platform that never imported the transition release | Sees only the B-signed release (step 7) | Accepted: it reads `release-key-chain.json` by name, learns B from A, applies the revocation of A. |
| Platform whose environment has B but never saw a chain | Any release signed by B | Accepted (B is a root). |
| Host on a 2026-11-01+ installer, skipped step 3 | Gets the B-signed payload | Accepted: the payload carries `share/release-key-chain.json`, the installer follows the link from A. |
| Host on an older installer (no chain support), skipped step 3 | Gets the B-signed payload | **Refused** (`promote_signature`): it only knows A. Fix: install the transition release by hand (`sensor-installer install --force` with that payload, or keep it selected for that ring until the host takes it), then the B releases flow. |
| Fresh install with an old installer binary or an old payload | Operator passes A as `--manifest-key` | The host accepts what A signed, including after A was revoked: a new install does not know the revocation. The platform no longer offers releases signed by a revoked key (they are withdrawn and imports are refused), so use the platform's install links; never install an old payload you kept elsewhere. |

## 4. Checking the state

- `GET /api/agent-releases/sync` (platform admin): `release_keys.trusted` (how many keys verify releases today)
  and `release_keys.keys[]` with `key`, `fingerprint`, `status` (`trusted`/`revoked`), `root` (from the
  environment), `via` (`environment`, `chain`, `keyring`), `learned_from`, `release_version`, `at`, `revoked_at`.
- Audit: `agent_release.key_trust` (a key learned or revoked, with the release that brought it),
  `agent_release.withdraw` with `reason: release_key_revoked`, and `agent_release.import` denied with
  "signed by the revoked release key …".

## 5. Limits

- One good signature suffices to revoke: there is no threshold. Whoever holds a trusted key can revoke the
  others. The ordering rule is "ascending signed version, the newest keyring has the last word", so a stolen key
  is contained by publishing, with the good key, a release with a HIGHER version that revokes it.
- A revocation reaches a host only through a payload it installs; a host that never updates keeps trusting
  the revoked key (the platform, however, stops offering anything that key signed).
