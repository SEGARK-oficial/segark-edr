"""Release-key rotation, revocation, beta->stable promotion and the GPL source of the agent releases
(openedr/release_keys.py, openedr/release_sync.py; docs/features/release-key-rotation.md), against the fake GitHub
of test_release_sync.py and keys signed exactly like the agent's ``release/key_link.sh`` and ``sign.sh``."""

import hashlib
import json
from typing import Any

from sqlalchemy import select

from openedr import release_keys, release_sync
from openedr.db import session_scope
from openedr.models import AgentReleaseGplSource, AgentReleaseKey
from tests.conftest import auth, login, make_tenant, make_user
from tests.release_helpers import new_key, sha256_hex
from tests.test_release_sync import REPO, audits, ci_release, gh, rows, sync

assert gh  # the fixture, imported for this module


def link(sk: Any, src: str, dst: str) -> dict[str, str]:
    return {"from": src, "to": dst, "sig": sk.sign(release_keys.link_message(src, dst)).hex()}


def chain_doc(*links: dict[str, str]) -> bytes:
    return (json.dumps({"v": 1, "links": list(links)}, sort_keys=True) + "\n").encode()


def keyring_doc(keys: list[str], revoked: list[str] | None = None) -> bytes:
    return (json.dumps({"v": 1, "keys": keys, "revoked": revoked or []}) + "\n").encode()


def any_asset(name: str, kind: str, data: bytes) -> dict[str, Any]:
    return {"name": name, "arch": "any", "kind": kind, "sha256": sha256_hex(data), "size": len(data)}


def release(
    site: dict[str, Any],
    version: str,
    sk: Any,
    *,
    chain: bytes | None = None,
    list_chain: bool = True,
    keyring: bytes | None = None,
    gpl: bytes | None = None,
    gpl_listed: bytes | None = None,
    channel: str = "stable",
) -> dict[str, bytes]:
    """A CI release signed by ``sk`` (release.json and payloads), with the trust and GPL assets of the contract."""
    extra: list[dict[str, Any]] = []
    blobs: dict[str, bytes] = {}
    if chain is not None:
        blobs[release_keys.CHAIN_NAME] = chain
        if list_chain:
            extra.append(any_asset(release_keys.CHAIN_NAME, release_keys.CHAIN_KIND, chain))
    if keyring is not None:
        blobs[release_keys.KEYRING_NAME] = keyring
        extra.append(any_asset(release_keys.KEYRING_NAME, release_keys.KEYRING_KIND, keyring))
    if gpl is not None:
        name = f"ebpf-gpl-sources-{version}.tar.gz"
        blobs[name] = gpl
        extra.append(any_asset(name, "gpl_source", gpl_listed if gpl_listed is not None else gpl))
    files = ci_release(
        site, version, arches=("x86_64",), sign_key=sk, payload_key=sk, channel=channel, extra_assets=extra
    )
    files.update(blobs)
    return files


def trust() -> dict[str, AgentReleaseKey]:
    with session_scope() as db:
        found = db.execute(select(AgentReleaseKey)).scalars().all()
        db.expunge_all()
    return {r.key: r for r in found}


def test_a_release_signed_by_the_new_key_is_accepted_through_the_signed_chain(gh, site):
    a_sk, a = site["sk"], site["pub"]  # the environment trusts A only
    b_sk, b = new_key()
    gh.add("v3.5.0", release(site, "3.5.0", b_sk, chain=chain_doc(link(a_sk, a, b)), keyring=keyring_doc([a, b])))
    out = sync(gh)
    assert out["outcome"] == "ok", out
    assert out["counts"]["imported"] == 1 and rows()[("3.5.0", "x86_64")].release_key == b
    learned = trust()
    assert set(learned) == {b} and (learned[b].status, learned[b].via, learned[b].learned_from) == (
        "trusted",
        "chain",
        a,
    )
    changes = audits(release_sync.TRUST_ACTION)
    assert [(e.detail["key"], e.detail["change"]) for e in changes] == [(b, "trusted")]
    # Persisted: the next release B signs verifies without its chain.
    gh.add("v3.6.0", release(site, "3.6.0", b_sk))
    assert sync(gh)["counts"]["imported"] == 1


def test_the_chain_is_read_by_name_even_when_release_json_does_not_list_it(gh, site):
    b_sk, b = new_key()
    gh.add("v3.5.0", release(site, "3.5.0", b_sk, chain=chain_doc(link(site["sk"], site["pub"], b)), list_chain=False))
    out = sync(gh)
    assert out["counts"]["imported"] == 1 and trust()[b].via == "chain"


def test_a_link_with_a_bad_signature_or_from_an_unknown_key_is_ignored(gh, site):
    forger_sk, forger = new_key()
    b_sk, b = new_key()
    # Claims to be A's link but the forger signed it; and a correct link from a key nobody trusts.
    bad = {"from": site["pub"], "to": b, "sig": forger_sk.sign(release_keys.link_message(site["pub"], b)).hex()}
    gh.add("v3.5.0", release(site, "3.5.0", b_sk, chain=chain_doc(bad, link(forger_sk, forger, b))))
    out = sync(gh)
    assert out["counts"]["imported"] == 0 and out["counts"]["rejected"] == 1
    assert "does not verify" in out["rejections"][0]["reason"]
    assert trust() == {} and rows() == {}


def test_malformed_chains_are_ignored_as_a_whole():
    sk, a = new_key()
    _, b = new_key()
    good = link(sk, a, b)
    for raw in (
        b"not json",
        json.dumps({"v": 2, "links": [good]}).encode(),
        json.dumps({"v": 1, "links": [good], "extra": 1}).encode(),
        json.dumps({"v": 1, "links": [{**good, "note": "x"}]}).encode(),
        json.dumps({"v": 1, "links": [{**good, "to": a}]}).encode(),  # from == to
        json.dumps({"v": 1, "links": [good] * 33}).encode(),
    ):
        assert release_keys.parse_chain(raw) == []
    links = release_keys.parse_chain(chain_doc(good))
    assert release_keys.extend({a}, set(), links) == {b: a}
    assert release_keys.extend({a}, {b}, links) == {}  # never a revoked key
    assert release_keys.extend({a}, {a}, links) == {}  # nor from one


def test_a_revocation_holds_for_every_release_of_the_run_and_withdraws_what_the_revoked_key_signed(gh, site, api):
    a_sk, a = site["sk"], site["pub"]
    b_sk, b = new_key()
    gh.add("v3.1.0", release(site, "3.1.0", a_sk))
    assert sync(gh)["counts"]["imported"] == 1  # stored while A was good
    old_id = str(rows()[("3.1.0", "x86_64")].id)
    # One run: B takes over and revokes A; a HIGHER version that A signs (the compromised key) is listed too.
    gh.add("v3.2.0", release(site, "3.2.0", b_sk, chain=chain_doc(link(a_sk, a, b)), keyring=keyring_doc([b], [a])))
    gh.add("v3.3.0", release(site, "3.3.0", a_sk))
    out = sync(gh)
    found = rows()
    assert ("3.3.0", "x86_64") not in found and found[("3.2.0", "x86_64")].release_key == b
    reasons = {r["release"]: r["reason"] for r in out["rejections"]}
    assert "revoked release key" in reasons[f"{REPO}@v3.3.0"], out["rejections"]
    assert found[("3.1.0", "x86_64")].withdrawn_at is not None  # A signed it: not installable any more
    withdrawn = [e for e in audits("agent_release.withdraw") if e.target_id == old_id]
    assert withdrawn and withdrawn[0].detail["reason"] == "release_key_revoked"
    state = trust()
    assert state[a].status == "revoked" and state[a].learned_from == b and state[b].status == "trusted"
    # Persisted: a new run refuses A even though the environment still lists it.
    gh.add("v3.4.0", release(site, "3.4.0", a_sk))
    again = sync(gh)
    assert ("3.4.0", "x86_64") not in rows()
    assert any("revoked release key" in r["reason"] for r in again["rejections"])
    # The console sees the state: A is a root of the environment and revoked; B came by the chain.
    tenant = make_tenant()
    _, root = make_user(tenant, "admin", platform_admin=True)
    view = api.get("/api/agent-releases/sync", headers=auth(login(api, root))).json()["release_keys"]
    by_key = {k["key"]: k for k in view["keys"]}
    assert by_key[a]["status"] == "revoked" and by_key[a]["root"] is True
    assert by_key[b]["status"] == "trusted" and by_key[b]["via"] == "chain" and view["trusted"] == 1
    # Uploads follow the same trust: a payload A signed is refused, one B signed is accepted.
    up = api.post(
        "/api/agent-releases",
        headers=auth(login(api, root)),
        files={"file": ("p.tar.gz", release(site, "3.9.0", a_sk)["payload-3.9.0-x86_64.tar.gz"])},
    )
    assert up.status_code == 400
    up = api.post(
        "/api/agent-releases",
        headers=auth(login(api, root)),
        files={"file": ("p.tar.gz", release(site, "3.9.1", b_sk)["payload-3.9.1-x86_64.tar.gz"])},
    )
    assert up.status_code == 201, up.text


def test_a_keyring_that_revokes_its_own_signer_is_refused_and_nothing_applies(gh, site):
    _, c = new_key()
    gh.add("v3.5.0", release(site, "3.5.0", site["sk"], keyring=keyring_doc([c], [site["pub"]])))
    out = sync(gh)
    assert out["counts"]["imported"] == 0 and rows() == {} and trust() == {}
    assert "revokes the key that signed" in out["rejections"][0]["reason"]


def test_a_keyring_whose_bytes_differ_from_release_json_is_refused(gh, site):
    _, c = new_key()
    files = release(site, "3.5.0", site["sk"], keyring=keyring_doc([c]))
    files[release_keys.KEYRING_NAME] = keyring_doc([c], [site["pub"]])  # swapped after signing
    gh.add("v3.5.0", files)
    out = sync(gh)
    assert out["counts"]["imported"] == 0 and trust() == {}
    assert "does not match the sha256/size" in out["rejections"][0]["reason"]


def test_the_stable_release_json_promotes_the_stored_beta_payload_and_never_demotes(gh, site):
    beta = release(site, "3.7.0", site["sk"], channel="beta")
    gh.add("v3.7.0-beta", beta)
    sync(gh)
    assert rows()[("3.7.0", "x86_64")].channel == "beta"
    # promote_to_stable.sh: the SAME assets, only release.json re-signed with channel stable.
    doc = json.loads(beta["release.json"])
    doc["channel"] = "stable"
    raw = json.dumps(doc, indent=2).encode()
    stable = {**beta, "release.json": raw, "release.json.sig": site["sk"].sign(raw)}
    gh.add("v3.7.0", stable)
    out = sync(gh)
    assert out["counts"]["imported"] == 0
    row = rows()[("3.7.0", "x86_64")]
    assert row.channel == "stable"
    promoted = audits(release_sync.CHANNEL_ACTION)
    assert len(promoted) == 1 and promoted[0].detail["to"] == "stable" and promoted[0].target_id == str(row.id)
    sync(gh)  # the beta release.json is still listed: the row stays stable, no second promotion
    assert rows()[("3.7.0", "x86_64")].channel == "stable" and len(audits(release_sync.CHANNEL_ACTION)) == 1


def test_the_gpl_source_is_imported_with_its_release_and_served_publicly(gh, site, gw):
    src = b"\x1f\x8b" + b"gpl source tarball" * 50
    gh.add("v3.8.0", release(site, "3.8.0", site["sk"], gpl=src))
    out = sync(gh)
    assert out["outcome"] == "ok", out
    with session_scope() as db:
        row = db.get(AgentReleaseGplSource, "ebpf-gpl-sources-3.8.0.tar.gz")
        assert row is not None and row.sha256 == hashlib.sha256(src).hexdigest() and row.version == "3.8.0"
    got = gw.get("/pkg/gpl/ebpf-gpl-sources-3.8.0.tar.gz")  # no credentials: the offer is public
    assert got.status_code == 200 and got.content == src
    assert gw.get("/pkg/gpl/ebpf-gpl-sources-9.9.9.tar.gz").status_code == 404
    assert gw.get("/pkg/gpl/../ebpf-gpl-sources-3.8.0.tar.gz").status_code == 404
    assert len(audits(release_sync.GPL_ACTION)) == 1
    assert sync(gh)["counts"]["imported"] == 0 and len(audits(release_sync.GPL_ACTION)) == 1  # once


def test_a_gpl_source_that_differs_from_release_json_is_refused_alone(gh, site, gw):
    src = b"\x1f\x8b" + b"x" * 100
    gh.add("v3.8.1", release(site, "3.8.1", site["sk"], gpl=src, gpl_listed=b"\x1f\x8b" + b"y" * 100))
    out = sync(gh)
    assert out["counts"]["imported"] == 1  # the payload still comes in
    assert any("sha256/size" in r["reason"] for r in out["rejections"]), out["rejections"]
    with session_scope() as db:
        assert db.get(AgentReleaseGplSource, "ebpf-gpl-sources-3.8.1.tar.gz") is None
    assert gw.get("/pkg/gpl/ebpf-gpl-sources-3.8.1.tar.gz").status_code == 404
