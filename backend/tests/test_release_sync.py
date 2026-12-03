"""Release importer (openedr/release_sync.py, docs/features/agent-releases.md) against fake GitHub and
HTTPS-index servers (httpx.MockTransport, no network), with payloads and release.json signed exactly
like the agent's CI (tests/release_helpers.py)."""

import contextlib
import itertools
import json
import logging
import re
import secrets
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import delete, select, update
from sqlalchemy.exc import OperationalError

from openedr import agent_release, release_sync
from openedr.agent_release import release_dir
from openedr.db import session_scope
from openedr.install_links import active_releases, selections
from openedr.models import AgentRelease, AgentReleaseSelection, AgentReleaseSync, AuditEvent, AvContentPack
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests.conftest import auth, login, make_tenant, make_user
from tests.release_helpers import av_files, last_audit_id, make_payload, new_key, sha256_hex

REPO = "SEGARK-oficial/segark-edr-agent"
API = "https://api.github.test"
OBJECTS = "objects.github.test"


def ci_release(
    site: dict[str, Any],
    version: str,
    *,
    channel: str = "stable",
    arches: tuple[str, ...] = ("x86_64", "aarch64"),
    sign_key: Any = None,
    payload_key: Any = None,
    payload_version: str | None = None,
    payload_arch: dict[str, str] | None = None,
    sha_override: str | None = None,
    size_delta: int = 0,
    size: int | None = None,
    av_sequence: int | None = None,
    extra_assets: list[dict[str, Any]] | None = None,
) -> dict[str, bytes]:
    """The files the agent's CI attaches to a GitHub Release (release/ci_release.sh). With
    ``av_sequence``: payloads that ship antimalware, ``kind`` on every asset and the ``av_content``
    assets (agent W1.7; additive fields of release.json v1)."""
    files: dict[str, bytes] = {}
    assets: list[dict[str, Any]] = []
    sums = []
    av = av_files(av_sequence) if av_sequence else {}
    for arch in arches:
        name = f"payload-{version}-{arch}.tar.gz"
        path = make_payload(
            site["tmp"] / f"{uuid.uuid4().hex}-{name}",
            payload_key or site["sk"],
            version=payload_version or version,
            arch=(payload_arch or {}).get(arch, arch),
            extra=av,
        )
        data = path.read_bytes()
        files[name] = data
        files[f"sbom-{arch}.cdx.json"] = b'{"bomFormat":"CycloneDX"}'
        sums.append(f"{sha256_hex(data)}  {name}")
        assets.append(
            {
                "name": name,
                "arch": arch,
                "sha256": sha_override or sha256_hex(data),
                "size": size if size is not None else len(data) + size_delta,
                **({"kind": "agent_payload"} if av_sequence else {}),
            }
        )
    for rel, (data, _mode) in av.items():
        if rel.startswith("share/av-content/"):
            ch = rel.rsplit("/", 1)[1].split("-", 1)[0]
            name = f"av-content-{ch}-{av_sequence}.savc"
            files[name] = data
            assets.append(
                {
                    "name": name,
                    "arch": "any",
                    "kind": "av_content",
                    "sha256": sha256_hex(data),
                    "size": len(data),
                    "sequence": av_sequence,
                    "channel": ch,
                    "min_engine": 1,
                }
            )
    assets.extend(extra_assets or [])
    doc = {
        "v": 1,
        "version": version,
        "channel": channel,
        "commit": "0123456789abcdef0123456789abcdef01234567",
        "published_at": "2026-10-22T12:00:00Z",
        "assets": assets,
    }
    raw = json.dumps(doc, indent=2).encode()
    files["release.json"] = raw
    files["release.json.sig"] = (sign_key or site["sk"]).sign(raw)
    files["SHA256SUMS"] = ("\n".join(sums) + "\n").encode()
    return files


class FakeGitHub:
    """GitHub Releases: the list, and asset downloads through the API that redirect (302) to another
    host with a pre-signed URL, like api.github.com -> objects.githubusercontent.com."""

    def __init__(self, token: str) -> None:
        self.token = token
        self.releases: list[dict[str, Any]] = []
        self.blobs: dict[int, bytes] = {}
        self.names: dict[int, str] = {}
        self.requests: list[httpx.Request] = []
        self.redirect_scheme = "https"
        self.redirect_query = "X-Amz-Signature=deadbeef"  # what a pre-signed object URL carries
        self._next = 100

    def add(self, tag: str, files: dict[str, bytes], *, prerelease: bool = False, draft: bool = False) -> None:
        assets = []
        for name, data in files.items():
            self._next += 1
            self.blobs[self._next], self.names[self._next] = data, name
            assets.append({"id": self._next, "name": name, "size": len(data), "url": "https://evil.test/steal"})
        self.releases.insert(0, {"tag_name": tag, "draft": draft, "prerelease": prerelease, "assets": assets})

    def downloads(self, name_part: str) -> list[httpx.Request]:
        return [
            r
            for r in self.requests
            if r.url.host == OBJECTS and name_part in self.names[int(r.url.path.rsplit("/", 1)[1])]
        ]

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.host == "api.github.test":
            if request.headers.get("authorization") != f"Bearer {self.token}":
                return httpx.Response(401, json={"message": "Bad credentials"})
            if request.url.path == f"/repos/{REPO}/releases":
                return httpx.Response(200, json=self.releases)
            match = re.fullmatch(rf"/repos/{REPO}/releases/assets/(\d+)", request.url.path)
            if match and request.headers.get("accept") == "application/octet-stream":
                location = f"{self.redirect_scheme}://{OBJECTS}/blob/{match[1]}?{self.redirect_query}"
                return httpx.Response(302, headers={"Location": location})
        if request.url.host == OBJECTS:
            blob = self.blobs.get(int(request.url.path.rsplit("/", 1)[1]))
            if blob is not None:
                return httpx.Response(200, content=blob)
        return httpx.Response(404, json={"message": "Not Found"})


@pytest.fixture
def gh(site, monkeypatch):
    token = "test-only-" + secrets.token_hex(20)  # generated: never a literal in the repository
    s = get_settings()
    monkeypatch.setattr(s, "agent_release_github_repo", REPO)
    monkeypatch.setattr(s, "agent_release_github_token", token)
    monkeypatch.setattr(s, "agent_release_github_api_url", API)
    monkeypatch.setattr(s, "agent_release_index_url", None)
    monkeypatch.setattr(s, "agent_release_index_token", None)
    monkeypatch.setattr(s, "agent_release_auto_promote", False)
    monkeypatch.setattr(s, "agent_release_keep", 5)
    return FakeGitHub(token)


def sync(fake: Any) -> dict[str, Any]:
    out = release_sync.run_once(transport=httpx.MockTransport(fake.handler))
    assert out is not None
    return out


def rows() -> dict[tuple[str, str], AgentRelease]:
    with session_scope() as db:
        found = db.execute(select(AgentRelease)).scalars().all()
        db.expunge_all()
    return {(r.version, r.arch): r for r in found}


_AUDIT_SINCE = {"id": 0}


@pytest.fixture(autouse=True)
def _audit_window():
    """``audits`` sees the events of the running test only: other modules (and earlier tests) leave theirs in
    the append-only table, so absolute counts would depend on the order the suite runs in."""
    _AUDIT_SINCE["id"] = last_audit_id()
    yield
    _AUDIT_SINCE["id"] = 0


def audits(action: str) -> list[AuditEvent]:
    with session_scope() as db:
        found = db.execute(
            select(AuditEvent)
            .where(AuditEvent.action == action, AuditEvent.id > _AUDIT_SINCE["id"])
            .order_by(AuditEvent.id)
        ).scalars()
        out = list(found)
        db.expunge_all()
    return out


def stored(sha: str) -> Path:
    return release_dir(Path(get_settings().package_dir)) / f"{sha}.tar.gz"


def no_temp_files() -> bool:
    d = release_dir(Path(get_settings().package_dir))
    return not d.exists() or not list(d.glob(".import-*"))


def active(arch: str = "x86_64") -> str | None:
    with session_scope() as db:
        return {r.arch: r.version for r in active_releases(db)}.get(arch)


# ----------------------------------------------------------------------------- GitHub source


def test_imports_a_signed_ci_release_and_never_forwards_the_token(gh, site):
    files = ci_release(site, "3.2.0")
    gh.add("v3.2.0", files)
    gh.add("handmade", {"notes.txt": b"no release.json: not from the CI"})
    gh.add("v9.9.9", ci_release(site, "9.9.9"), draft=True)  # drafts are never read
    out = sync(gh)
    assert out["outcome"] == "ok", out
    assert out["counts"] | {} == {
        "imported": 2,
        "skipped": 0,
        "ignored": 1,
        "failed": 0,
        "rejected": 0,
        "pruned": 0,
        "content_imported": 0,
        "content_pruned": 0,
    }
    found = rows()
    assert set(found) == {("3.2.0", "x86_64"), ("3.2.0", "aarch64")}
    for arch in ("x86_64", "aarch64"):
        row = found[("3.2.0", arch)]
        data = files[f"payload-3.2.0-{arch}.tar.gz"]
        assert row.sha256 == sha256_hex(data) and stored(row.sha256).read_bytes() == data
        assert (row.channel, row.source, row.source_ref) == ("stable", "github", f"{REPO}@v3.2.0")
        assert row.published_at.isoformat().startswith("2026-10-22T12:00:00") and row.uploaded_by is None
        assert row.promoted_at is None  # auto-promotion is off: imported, not offered yet
    assert active() is None and "awaiting_promotion" in selection("x86_64").notes
    # The token goes to the API origin only; the object store behind the redirect never sees it.
    api_calls = [r for r in gh.requests if r.url.host == "api.github.test"]
    objects = [r for r in gh.requests if r.url.host == OBJECTS]
    assert api_calls and all(r.headers["authorization"] == f"Bearer {gh.token}" for r in api_calls)
    assert objects and all("authorization" not in r.headers for r in objects)
    assert not [r for r in gh.requests if r.url.host == "evil.test"]  # listing URLs are never followed
    assert all(r.headers.get("x-github-api-version") for r in api_calls if r.url.path.endswith("/releases"))
    imports = [e for e in audits("agent_release.import") if e.outcome == "success"]
    assert len(imports) == 2 and imports[0].actor_type == "system" and imports[0].tenant_id is None
    assert imports[0].detail["commit"].startswith("0123456789ab") and gh.token not in json.dumps(imports[0].detail)
    assert no_temp_files()
    # Idempotent: the same release is skipped by its sha256, nothing downloaded again.
    before = len(gh.downloads("payload-"))
    again = sync(gh)
    assert again["counts"]["imported"] == 0 and again["counts"]["skipped"] == 2
    assert len(gh.downloads("payload-")) == before


@pytest.fixture
def no_packs():
    """No AV content pack row left by another test, nor by this one."""
    with session_scope() as db:
        db.execute(delete(AvContentPack))
    yield
    with session_scope() as db:
        db.execute(delete(AvContentPack))


def test_a_release_with_antimalware_content_imports_records_and_stores_the_packs(gh, site, no_packs):
    files = ci_release(site, "3.4.0", av_sequence=7000, extra_assets=[{"name": "future.bin", "kind": "x"}])
    gh.add("v3.4.0", files)
    out = sync(gh)
    assert out["outcome"] == "ok", out
    assert out["counts"]["imported"] == 2 and out["counts"]["rejected"] == 0
    assert out["counts"]["content_imported"] == 2
    ids = set()
    for arch in ("x86_64", "aarch64"):
        row = rows()[("3.4.0", arch)]
        ids.add(str(row.id))
        assert row.contents["etc-av"] == ["av-content-keys.json", "av-engine.json"]
        assert agent_release.antimalware(row.contents).label() == "7000"
    imports = [e for e in audits("agent_release.import") if e.outcome == "success" and e.target_id in ids]
    assert len(imports) == 2
    for e in imports:
        listed = {(c["channel"], c["sequence"], c["min_engine"]) for c in e.detail["av_content"]}
        assert listed == {("signatures", 7000, 1), ("hashes", 7000, 1)} and "av_content_refused" not in e.detail
    # Stored and offered by the update catalogs: the same bytes every payload carries in share/av-content/.
    with session_scope() as db:
        stored_packs = {(p.channel, p.sequence): p.sha256 for p in db.execute(select(AvContentPack)).scalars()}
    assert stored_packs == {
        (ch, 7000): sha256_hex(files[f"av-content-{ch}-7000.savc"]) for ch in ("signatures", "hashes")
    }
    assert gh.downloads("future") == []  # an asset of another kind is never downloaded


def test_release_json_content_assets_are_read_from_their_fields():
    sk, pub = new_key()
    good = {
        "name": "av-content-hashes-9000.savc",
        "arch": "any",
        "kind": "av_content",
        "sha256": "A" * 64,
        "size": 10,
        "sequence": 9000,
        "channel": "hashes",
        "min_engine": 1,
    }
    # The fields say what the pack is; the name is only how it is downloaded.
    renamed = {**good, "name": "pack.savc", "channel": "signatures", "sequence": 9001, "min_engine": 0}
    payload = {
        "name": "payload-1.0.0-x86_64.tar.gz",
        "arch": "x86_64",
        "kind": "agent_payload",
        "sha256": "b" * 64,
        "size": 5,
    }
    broken = [
        {**good, "name": "b1.savc", "arch": "x86_64"},
        {**good, "name": "b2.savc", "sequence": True},
        {**good, "name": "b3.savc", "sequence": 0},
        {**good, "name": "b4.savc", "size": 0},
        {**good, "name": "b5.savc", "min_engine": -1},
        {**good, "name": "b6.savc", "sha256": "zz"},
        {**good, "name": "b7.savc", "channel": "experimental"},
        {**good, "name": "av-content-hashes-9002.tar.gz"},
        good,  # repeated
    ]
    doc = {
        "v": 1,
        "version": "1.0.0",
        "channel": "beta",
        "commit": "0" * 40,
        "published_at": "2026-10-22T12:00:00Z",
        "assets": [payload, good, renamed, *broken],
    }
    raw = json.dumps(doc).encode()
    parsed = release_sync.verify_release_doc(raw, sk.sign(raw), [pub], 1 << 30)
    assert [a.name for a in parsed.assets] == ["payload-1.0.0-x86_64.tar.gz"]  # kind is additive
    assert [(c.channel, c.sequence, c.sha256) for c in parsed.content] == [
        ("hashes", 9000, "a" * 64),
        ("signatures", 9001, "a" * 64),
    ]
    assert len(parsed.content_refused) == len(broken)
    assert "duplicate" in parsed.content_refused[-1][1]


def test_release_json_accepts_only_its_known_top_level_keys():
    """A document of another kind signed by the release key (an in-toto statement with ``_type`` and its own
    ``channel``) is never read as a release: any top-level key outside the v1 schema refuses it (05/11/2026)."""
    sk, pub = new_key()
    payload = {"name": "payload-1.0.0-x86_64.tar.gz", "arch": "x86_64", "sha256": "a" * 64, "size": 5}
    base = {
        "v": 1,
        "version": "1.0.0",
        "channel": "stable",
        "commit": "0" * 40,
        "published_at": "2026-10-22T12:00:00Z",
        "assets": [payload],
    }
    raw = json.dumps(base).encode()
    assert release_sync.verify_release_doc(raw, sk.sign(raw), [pub], 1 << 30).channel == "stable"
    for extra in (
        {"_type": "https://in-toto.io/Statement/v1"},
        {"predicateType": "https://slsa.dev/provenance/v1"},
        {"subject": []},
        {"note": "x"},
    ):
        raw = json.dumps({**base, **extra}).encode()
        with pytest.raises(release_sync.ReleaseError, match="unknown top-level keys"):
            release_sync.verify_release_doc(raw, sk.sign(raw), [pub], 1 << 30)


def test_a_release_json_signed_by_another_key_is_refused_before_any_download(gh, site):
    forger, _ = new_key()
    gh.add("v3.2.0", ci_release(site, "3.2.0", sign_key=forger))
    out = sync(gh)
    assert out["outcome"] == "partial" and out["counts"]["rejected"] == 1 and rows() == {}
    assert "does not verify" in out["rejections"][0]["reason"] and out["rejections"][0]["asset"] == "release.json"
    assert gh.downloads("payload-") == []
    denied = [e for e in audits("agent_release.import") if e.outcome == "denied"]
    assert denied and "does not verify" in denied[-1].detail["reason"]
    status = sync(gh)  # still reported, not re-audited
    assert status["counts"]["rejected"] == 1 and status["rejections"][0].get("known")
    assert status["rejections"][0]["kind"] == "rejected"
    assert len([e for e in audits("agent_release.import") if e.outcome == "denied"]) == len(denied)


def test_a_refusal_is_checked_again_once_the_verification_rules_change(gh, site, monkeypatch):
    """A refusal is remembered with the rules of the platform build that made it. After an upgrade that changes a
    rule (the Windows agent's binary renamed, 2026-11-19), what an older build refused is checked again, once,
    instead of staying "já recusada antes" for a release the platform now accepts."""
    forger, _ = new_key()
    gh.add("v3.2.1", ci_release(site, "3.2.1", sign_key=forger))
    sync(gh)
    assert sync(gh)["rejections"][0].get("known")  # same build: remembered
    denied = len([e for e in audits("agent_release.import") if e.outcome == "denied"])
    monkeypatch.setattr(release_sync, "RULES", "another-build")
    after = sync(gh)  # an upgrade: checked again (still refused here, so audited once more)
    assert after["counts"]["rejected"] == 1 and not after["rejections"][0].get("known")
    assert len([e for e in audits("agent_release.import") if e.outcome == "denied"]) == denied + 1
    assert sync(gh)["rejections"][0].get("known")  # and remembered under the new rules
    # a refusal remembered before the rules were (no "rules" field) is checked again too
    with session_scope() as db:
        row = db.get(AgentReleaseSync, 1)
        row.rejected = {k: {kk: vv for kk, vv in v.items() if kk != "rules"} for k, v in (row.rejected or {}).items()}
    assert not sync(gh)["rejections"][0].get("known")


def test_a_payload_whose_sha256_or_size_differs_from_release_json_is_refused(gh, site):
    gh.add("v3.2.0", ci_release(site, "3.2.0", arches=("x86_64",), sha_override="0" * 64))
    gh.add("v3.3.0", ci_release(site, "3.3.0", arches=("x86_64",), size_delta=-1))
    out = sync(gh)
    reasons = {r["release"]: r["reason"] for r in out["rejections"]}
    assert "sha256" in reasons[f"{REPO}@v3.2.0"] and "larger than" in reasons[f"{REPO}@v3.3.0"]
    assert out["counts"]["imported"] == 0 and rows() == {} and no_temp_files()
    assert not list(release_dir(Path(get_settings().package_dir)).glob("*.tar.gz"))
    # Not downloaded (nor audited) again on the next run; retried after a day.
    downloads, denied = len(gh.downloads("payload-")), len(audits("agent_release.import"))
    again = sync(gh)
    assert again["counts"]["rejected"] == 2 and len(gh.downloads("payload-")) == downloads
    assert len(audits("agent_release.import")) == denied
    with session_scope() as db:
        row = db.get(AgentReleaseSync, 1)
        row.rejected = {k: {**v, "until": "2000-01-01T00:00:00+00:00"} for k, v in row.rejected.items()}
    sync(gh)
    assert len(gh.downloads("payload-")) == downloads + 2


def test_a_release_above_the_size_limit_is_refused_without_downloading(gh, site, monkeypatch):
    monkeypatch.setattr(get_settings(), "max_agent_release_bytes", 100)  # the fake payloads have ~600 bytes
    gh.add("v3.2.0", ci_release(site, "3.2.0", arches=("x86_64",)))
    out = sync(gh)
    assert out["counts"]["rejected"] == 1 and "above 100 bytes" in out["rejections"][0]["reason"]
    assert gh.downloads("payload-") == []


@pytest.mark.parametrize(
    ("kw", "reason"),
    [
        ({"payload_version": "3.2.1"}, "the signed manifest says 3.2.1 (x86_64)"),
        ({"payload_arch": {"x86_64": "aarch64"}}, "the signed manifest says 3.2.0 (aarch64)"),
        ({"payload_key": "other"}, "does not verify"),
    ],
)
def test_a_payload_that_fails_verification_or_names_another_version_is_refused_and_not_retried(gh, site, kw, reason):
    if kw.get("payload_key") == "other":
        kw = {"payload_key": new_key()[0]}
    gh.add("v3.2.0", ci_release(site, "3.2.0", arches=("x86_64",), **kw))
    out = sync(gh)
    assert out["outcome"] == "partial" and rows() == {} and no_temp_files()
    assert reason in out["rejections"][0]["reason"], out["rejections"]
    downloads = len(gh.downloads("payload-"))
    assert downloads == 1
    # Deterministic refusal of the bytes release.json vouches for: not downloaded again with the same keys.
    again = sync(gh)
    assert again["counts"]["rejected"] == 1 and len(gh.downloads("payload-")) == downloads
    assert rows() == {}


def test_a_release_already_uploaded_is_skipped_and_a_clashing_version_is_refused(gh, site, api):
    files = ci_release(site, "3.2.0")
    tenant = make_tenant()
    _, root = make_user(tenant, "admin", platform_admin=True)
    token = login(api, root)
    up = api.post(
        "/api/agent-releases",
        headers=auth(token),
        files={"file": ("p.tar.gz", files["payload-3.2.0-x86_64.tar.gz"])},
    )
    assert up.status_code == 201
    other = make_payload(
        site["tmp"] / "other.tar.gz", site["sk"], version="3.2.0", arch="aarch64", extra={"share/x": (b"y", 0o644)}
    )
    assert (
        api.post("/api/agent-releases", headers=auth(token), files={"file": ("o", other.read_bytes())}).status_code
        == 201
    )
    gh.add("v3.2.0", files)
    out = sync(gh)
    assert out["counts"]["skipped"] == 1 and out["counts"]["imported"] == 0 and out["counts"]["rejected"] == 1
    assert "already registered with other bytes" in out["rejections"][0]["reason"]
    assert rows()[("3.2.0", "x86_64")].source == "upload"


def test_order_and_keep_follow_the_signed_version_not_the_source_metadata(gh, site, monkeypatch):
    monkeypatch.setattr(get_settings(), "agent_release_keep", 2)
    monkeypatch.setattr(get_settings(), "agent_release_auto_promote", True)
    # Listed newest-first by creation date: 3.3.0 was published before 3.1.0 and 3.2.0. The GitHub
    # prerelease flags lie; only release.json (signed) says what is beta.
    gh.add("v3.3.0", ci_release(site, "3.3.0", arches=("x86_64",)), prerelease=True)
    gh.add("v3.1.0", ci_release(site, "3.1.0", arches=("x86_64",)))
    gh.add("v3.2.0", ci_release(site, "3.2.0", arches=("x86_64",)))
    gh.add(
        "3.4.0-dev.7.gabc1234",
        ci_release(site, "3.4.0-dev.7.gabc1234", channel="beta", arches=("x86_64",)),
        prerelease=False,
    )
    out = sync(gh)
    found = rows()
    assert set(found) == {("3.3.0", "x86_64"), ("3.2.0", "x86_64"), ("3.4.0-dev.7.gabc1234", "x86_64")}
    assert found[("3.3.0", "x86_64")].channel == "stable"
    assert found[("3.4.0-dev.7.gabc1234", "x86_64")].channel == "beta"
    assert gh.downloads("payload-3.1.0") == [] and out["counts"]["imported"] == 3
    # Auto-promotion on: the newest stable is offered; the beta build only to a beta selection.
    assert active() == "3.3.0"
    with session_scope() as db:
        db.add(AgentReleaseSelection(arch="x86_64", channel="beta", mode="latest", auto_promote=True))
    assert active() == "3.4.0-dev.7.gabc1234"


def test_auto_promotion_is_per_architecture(gh, site, monkeypatch):
    monkeypatch.setattr(get_settings(), "agent_release_auto_promote", True)
    with session_scope() as db:
        db.add(AgentReleaseSelection(arch="aarch64", auto_promote=False))
    gh.add("v3.2.0", ci_release(site, "3.2.0"))
    sync(gh)
    found = rows()
    assert found[("3.2.0", "x86_64")].promoted_at is not None and found[("3.2.0", "aarch64")].promoted_at is None
    assert active("x86_64") == "3.2.0" and active("aarch64") is None


def test_keep_prunes_old_imports_unless_selected_and_withdrawal_sticks(gh, site, monkeypatch):
    monkeypatch.setattr(get_settings(), "agent_release_keep", 2)
    monkeypatch.setattr(get_settings(), "agent_release_auto_promote", True)
    for v in ("3.1.0", "3.2.0"):
        gh.add(f"v{v}", ci_release(site, v, arches=("x86_64",)))
    sync(gh)
    first = rows()[("3.1.0", "x86_64")]
    with session_scope() as db:  # pinned: kept even when it falls out of the window
        db.add(AgentReleaseSelection(arch="x86_64", mode="pinned", release_id=first.id, auto_promote=True))
    gh.add("v3.3.0", ci_release(site, "3.3.0", arches=("x86_64",)))
    gh.add("v3.4.0", ci_release(site, "3.4.0", arches=("x86_64",)))
    out = sync(gh)
    found = rows()
    assert found[("3.1.0", "x86_64")].withdrawn_at is None and stored(first.sha256).exists()
    second = found[("3.2.0", "x86_64")]
    assert second.withdrawn_at is not None and not stored(second.sha256).exists() and out["counts"]["pruned"] == 1
    assert audits("agent_release.prune")[-1].detail["version"] == "3.2.0"
    # A pruned or withdrawn release is not imported again, and withdrawal keeps it out of every selection.
    with session_scope() as db:
        db.execute(update(AgentRelease).where(AgentRelease.version == "3.4.0").values(withdrawn_at=utc_now()))
        db.execute(update(AgentReleaseSelection).values(mode="latest", release_id=None))
    assert active() == "3.3.0"
    again = sync(gh)
    assert again["counts"]["imported"] == 0 and rows()[("3.4.0", "x86_64")].withdrawn_at is not None
    assert active() == "3.3.0"


def test_prune_deletes_payload_files_only_after_its_transaction_commits(gh, site, monkeypatch):
    for v in ("3.1.0", "3.2.0", "3.3.0"):
        gh.add(f"v{v}", ci_release(site, v, arches=("x86_64",)))
    assert sync(gh)["counts"]["imported"] == 3
    oldest = rows()[("3.1.0", "x86_64")]
    real = release_sync.session_scope

    @contextlib.contextmanager
    def commit_fails():
        with real() as db:
            yield db
            raise OperationalError("COMMIT", {}, ConnectionResetError("connection lost"))

    monkeypatch.setattr(release_sync, "session_scope", commit_fails)
    with pytest.raises(OperationalError):
        release_sync.prune(2)
    # Rolled back: the release is still registered (and installable), so its file must still be there.
    assert stored(oldest.sha256).exists() and rows()[("3.1.0", "x86_64")].withdrawn_at is None
    monkeypatch.setattr(release_sync, "session_scope", real)
    assert release_sync.prune(2) == 1
    assert not stored(oldest.sha256).exists() and rows()[("3.1.0", "x86_64")].withdrawn_at is not None
    assert stored(rows()[("3.2.0", "x86_64")].sha256).exists()


def test_presigned_download_urls_never_reach_the_logs_or_the_status(gh, site, caplog):
    """GitHub redirects asset downloads to release-assets.githubusercontent.com with a short-lived
    credential in the query string (`sig=`, `X-Amz-Signature=`): httpx logs every request URL at INFO,
    and the importer's own messages must carry scheme://host/path only."""
    secret = "SECRET" + secrets.token_hex(8)
    gh.redirect_query = f"sp=r&sv=2018-11-09&sig={secret}&se=2026-10-22T22%3A00%3A00Z"
    gh.add("v3.2.0", ci_release(site, "3.2.0", arches=("x86_64",)))
    gh.add("v3.3.0", ci_release(site, "3.3.0", arches=("x86_64",), sha_override="0" * 64))  # refused
    caplog.set_level(logging.DEBUG)
    out = sync(gh)
    assert out["counts"]["imported"] == 1 and out["counts"]["rejected"] == 1, out
    assert [r for r in gh.requests if secret in str(r.url)], "the fake did redirect with the credential"
    # A transfer that breaks while streaming (a failure path that reports the URL).
    gh.add("v3.4.0", ci_release(site, "3.4.0", arches=("x86_64",)))
    serve = gh.handler

    def broken(request):
        if request.url.host == OBJECTS and "3.4.0" in gh.names[int(request.url.path.rsplit("/", 1)[1])]:

            def cut_short():
                yield b"\x1f\x8b"
                raise httpx.ReadError("connection reset by peer", request=request)

            return httpx.Response(200, content=cut_short())
        return serve(request)

    again = release_sync.run_once(transport=httpx.MockTransport(broken))
    assert again["counts"]["failed"] == 1 and again["outcome"] == "partial", again
    assert any("ReadError while reading https://objects.github.test/blob/" in r["reason"] for r in again["rejections"])
    logged = caplog.text + "".join(str(r.__dict__) for r in caplog.records)
    assert secret not in logged and "sig=" not in logged
    assert secret not in json.dumps(out) + json.dumps(again)
    with session_scope() as db:
        assert secret not in json.dumps(release_sync.status_view(db))
    assert logging.getLogger("httpx").getEffectiveLevel() >= logging.WARNING
    assert logging.getLogger("httpcore").getEffectiveLevel() >= logging.WARNING


def test_a_redirect_to_plain_http_is_refused(gh, site):
    gh.redirect_scheme = "http"
    gh.add("v3.2.0", ci_release(site, "3.2.0", arches=("x86_64",)))
    out = sync(gh)
    assert out["outcome"] == "partial" and out["counts"]["failed"] == 1 and rows() == {}
    assert "non-https" in out["rejections"][0]["reason"]
    assert not [r for r in gh.requests if r.url.scheme == "http"]


def test_one_instance_at_a_time_and_a_failed_listing_is_an_error(gh, site):
    with session_scope() as db:
        assert release_sync.acquire_lease(db, "other-instance")
    assert release_sync.run_once(transport=httpx.MockTransport(gh.handler)) is None
    with session_scope() as db:
        assert release_sync.status_view(db)["running"] is True
        db.execute(update(AgentReleaseSync).values(lease_owner=None, lease_until=None))
    gh.token = "wrong"  # the fake answers 401
    out = sync(gh)
    assert out["outcome"] == "error" and "HTTP 401" in out["error"]
    with session_scope() as db:
        row = db.get(AgentReleaseSync, 1)
        assert row.lease_owner is None and row.last_outcome == "error"
        assert get_settings().agent_release_github_token not in json.dumps(release_sync.status_view(db))


def _slow_clock(monkeypatch, step_s: int) -> None:
    """Every look at the importer's clock is ``step_s`` later, and payloads arrive in small chunks: a
    download of the ~600-byte fake payloads then "takes" many minutes."""
    ticks = itertools.count(0, step_s)
    monkeypatch.setattr(release_sync, "_clock", lambda: next(ticks))
    monkeypatch.setattr(release_sync, "DOWNLOAD_CHUNK", 64)


def test_the_lease_is_renewed_while_a_long_download_runs(gh, site, monkeypatch):
    gh.add("v3.2.0", ci_release(site, "3.2.0", arches=("x86_64",)))
    _slow_clock(monkeypatch, 70)  # ~10 chunks: about 12 minutes, with the lease at 15
    renewals: list[str] = []
    real = release_sync.renew_lease

    def spy(db, owner):
        renewals.append(owner)
        return real(db, owner)

    monkeypatch.setattr(release_sync, "renew_lease", spy)
    out = sync(gh)
    assert out["outcome"] == "ok" and out["counts"]["imported"] == 1, out
    # Renewed about once a minute of download, not only after each asset.
    assert len(renewals) >= 8 and len(set(renewals)) == 1


def test_a_download_past_its_deadline_fails_and_is_retried(gh, site, monkeypatch):
    monkeypatch.setattr(get_settings(), "agent_release_download_timeout_s", 1800)
    gh.add("v3.2.0", ci_release(site, "3.2.0", arches=("x86_64",)))
    _slow_clock(monkeypatch, 400)  # ~10 chunks: over an hour
    out = sync(gh)
    assert out["outcome"] == "partial" and out["counts"]["failed"] == 1 and rows() == {}, out
    assert "deadline" in out["rejections"][0]["reason"] and "1800 s" in out["rejections"][0]["reason"]
    assert no_temp_files() and not list(release_dir(Path(get_settings().package_dir)).glob("*.tar.gz"))
    monkeypatch.setattr(get_settings(), "agent_release_download_timeout_s", 86400)
    assert sync(gh)["counts"]["imported"] == 1  # transient: the next run tries again


def test_an_instance_that_lost_its_lease_stops_cleanly_and_stores_nothing(gh, site, monkeypatch):
    """The lease expired under a stuck run and another instance took it: the first one must stop with
    "lease held by another instance" (not an IntegrityError from both storing the same release), and
    leave the status to the instance that holds the lease."""
    gh.add("v3.2.0", ci_release(site, "3.2.0", arches=("x86_64",)))
    serve = gh.handler

    def takeover(request):
        if request.url.host == OBJECTS and "payload-" in gh.names[int(request.url.path.rsplit("/", 1)[1])]:
            with session_scope() as db:  # as if LEASE_S had passed: the other instance gets the lease
                later = utc_now() + timedelta(seconds=release_sync.LEASE_S + 1)
                assert release_sync.acquire_lease(db, "other-instance", later)
        return serve(request)

    out = release_sync.run_once(transport=httpx.MockTransport(takeover))
    assert out is not None and out["outcome"] == "busy" and out["error"] == release_sync.LEASE_HELD, out
    assert rows() == {} and no_temp_files()
    with session_scope() as db:
        row = db.get(AgentReleaseSync, 1)
        assert row.lease_owner == "other-instance" and row.last_outcome is None  # not overwritten
    # A second instance that cannot take the lease fails cleanly too (the --once command exits 75).
    assert release_sync.run_once(transport=httpx.MockTransport(gh.handler)) is None
    monkeypatch.setattr(release_sync, "run_once", lambda **_kw: None)
    assert release_sync.main(["--once"]) == 75


def test_not_configured_and_the_once_command(site, monkeypatch, capsys):
    s = get_settings()
    monkeypatch.setattr(s, "agent_release_github_repo", None)
    monkeypatch.setattr(s, "agent_release_index_url", None)
    assert release_sync.main(["--once"]) == 1
    printed = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert printed["outcome"] == "not_configured"
    with session_scope() as db:
        status = release_sync.status_view(db)
    assert status["configured"] is False and status["service_running"] is True


# ----------------------------------------------------------------------------- HTTPS index source


class FakeIndex:
    HOST = "dl.segark.test"
    MIRROR = "mirror.other.test"

    def __init__(self, token: str) -> None:
        self.token = token
        self.files: dict[str, bytes] = {}
        self.requests: list[httpx.Request] = []

    def publish(self, base: str, files: dict[str, bytes]) -> str:
        for name, data in files.items():
            self.files[f"{base}/{name}"] = data
        return f"{base}/release.json"

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        url = f"{request.url.scheme}://{request.url.host}{request.url.path}"
        if request.url.host == self.HOST and request.headers.get("authorization") != f"Bearer {self.token}":
            return httpx.Response(403)
        if url in self.files:
            return httpx.Response(200, content=self.files[url])
        return httpx.Response(404)


def test_imports_from_an_https_index_with_the_token_for_its_own_host_only(site, monkeypatch):
    token = "test-only-" + secrets.token_hex(20)
    fake = FakeIndex(token)
    s = get_settings()
    monkeypatch.setattr(s, "agent_release_github_repo", None)
    monkeypatch.setattr(s, "agent_release_index_url", f"https://{fake.HOST}/agent/index.json")
    monkeypatch.setattr(s, "agent_release_index_token", token)
    monkeypatch.setattr(s, "agent_release_auto_promote", True)
    monkeypatch.setattr(s, "agent_release_keep", 5)
    own = fake.publish(f"https://{fake.HOST}/agent/3.2.0", ci_release(site, "3.2.0", arches=("x86_64",)))
    nested = fake.publish(f"https://{fake.HOST}/agent/arm/3.1.0", ci_release(site, "3.1.0", arches=("aarch64",)))
    fake.files[f"https://{fake.HOST}/agent/index.json"] = json.dumps(["3.2.0/release.json", nested]).encode()
    out = release_sync.run_once(transport=httpx.MockTransport(fake.handler))
    assert out is not None and out["outcome"] == "ok" and out["counts"]["imported"] == 2, out
    found = rows()
    assert found[("3.2.0", "x86_64")].source == "index" and found[("3.2.0", "x86_64")].source_ref == own
    assert found[("3.1.0", "aarch64")].source_ref == nested
    assert fake.requests and all(r.url.host == fake.HOST for r in fake.requests)
    assert all(r.headers.get("authorization") == f"Bearer {token}" for r in fake.requests)
    assert active("x86_64") == "3.2.0" and active("aarch64") == "3.1.0"


def test_index_entries_outside_the_index_origin_are_refused(site, monkeypatch):
    """release.json URLs (and so their signatures and payloads) must stay on the index's origin: an
    index entry must not make the importer fetch from, or vouch for, any other host."""
    token = "test-only-" + secrets.token_hex(20)
    fake = FakeIndex(token)
    s = get_settings()
    monkeypatch.setattr(s, "agent_release_github_repo", None)
    monkeypatch.setattr(s, "agent_release_index_url", f"https://{fake.HOST}/agent/index.json")
    monkeypatch.setattr(s, "agent_release_index_token", token)
    monkeypatch.setattr(s, "agent_release_auto_promote", True)
    own = fake.publish(f"https://{fake.HOST}/agent/3.2.0", ci_release(site, "3.2.0", arches=("x86_64",)))
    mirrored = fake.publish(f"https://{fake.MIRROR}/3.1.0", ci_release(site, "3.1.0", arches=("aarch64",)))
    foreign = [
        mirrored,  # another host, even with valid signed files
        f"http://{fake.HOST}/agent/3.0.0/release.json",  # another scheme
        f"https://{fake.HOST}:8443/agent/3.0.1/release.json",  # another port
        f"//{fake.MIRROR}/3.0.2/release.json",  # scheme-relative: resolves to another host
    ]
    malformed = f"https://{fake.HOST}:99999/agent/3.0.4/release.json"  # refused alone, not the whole run
    with_credentials = f"https://user:pw@{fake.HOST}/agent/3.0.3/release.json"
    denied_before = len([e for e in audits("agent_release.import") if e.outcome == "denied"])
    fake.files[f"https://{fake.HOST}/agent/index.json"] = json.dumps(
        ["3.2.0/release.json", *foreign, with_credentials, malformed]
    ).encode()
    out = release_sync.run_once(transport=httpx.MockTransport(fake.handler))
    assert out is not None and out["outcome"] == "partial", out
    assert out["counts"] | {} == {
        "imported": 1,
        "skipped": 0,
        "ignored": 0,
        "failed": 0,
        "rejected": 6,
        "pruned": 0,
        "content_imported": 0,
        "content_pruned": 0,
    }
    assert rows()[("3.2.0", "x86_64")].source_ref == own and ("3.1.0", "aarch64") not in rows()
    reasons = [r["reason"] for r in out["rejections"]]
    assert sum(f"outside the index origin https://{fake.HOST}" in r for r in reasons) == 4, reasons
    assert sum("credentials" in r for r in reasons) == 1, reasons
    assert sum("not a valid URL" in r for r in reasons) == 1, reasons
    assert all(r["asset"] == "release.json" for r in out["rejections"])
    assert "pw" not in json.dumps(out)  # the refused URL is reported without its credentials
    # Nothing was fetched from anywhere but the index origin.
    assert all((r.url.scheme, r.url.host, r.url.port) == ("https", fake.HOST, None) for r in fake.requests)
    assert all(r.headers.get("authorization") == f"Bearer {token}" for r in fake.requests)
    denied = [e for e in audits("agent_release.import") if e.outcome == "denied"][denied_before:]
    assert len(denied) == 6 and all(
        any(k in e.detail["reason"] for k in ("outside the index origin", "credentials", "not a valid URL"))
        for e in denied
    )
    # Remembered: the next run neither audits nor fetches them again, but still reports them.
    again = release_sync.run_once(transport=httpx.MockTransport(fake.handler))
    assert again["counts"]["rejected"] == 6 and again["counts"]["skipped"] == 1
    assert len([e for e in audits("agent_release.import") if e.outcome == "denied"]) == denied_before + 6
    assert all((r.url.scheme, r.url.host, r.url.port) == ("https", fake.HOST, None) for r in fake.requests)


# ----------------------------------------------------------------------------- console API


def test_sync_status_and_run_now_api(gh, site, api):
    tenant = make_tenant()
    tokens = {}
    for role in ("analyst", "admin"):
        _, name = make_user(tenant, role)
        tokens[role] = login(api, name)
    _, root = make_user(tenant, "admin", platform_admin=True)
    tokens["platform"] = login(api, root)
    assert api.get("/api/agent-releases/sync", headers=auth(tokens["analyst"])).status_code == 403
    assert api.post("/api/agent-releases/sync", headers=auth(tokens["admin"])).status_code == 403
    r = api.post("/api/agent-releases/sync", headers=auth(tokens["platform"]))
    assert r.status_code == 202 and r.json()["requested_at"] and r.json()["service_running"] is False
    assert audits("agent_release.sync_request")
    with session_scope() as db:
        row = db.get(AgentReleaseSync, 1)
        assert release_sync.due(row, 3600, utc_now())
    gh.add("v3.2.0", ci_release(site, "3.2.0", arches=("x86_64",)))
    sync(gh)
    status = api.get("/api/agent-releases/sync", headers=auth(tokens["admin"])).json()
    assert status["configured"] is True and status["source"] == "github" and status["source_name"] == REPO
    assert status["last_outcome"] == "ok" and status["counts"]["imported"] == 1 and status["requested_at"] is None
    assert status["service_running"] is True and status["next_run_at"]
    assert gh.token not in json.dumps(status)
    with session_scope() as db:
        row = db.get(AgentReleaseSync, 1)
        assert not release_sync.due(row, 3600, utc_now())
    listed = api.get("/api/agent-releases", headers=auth(tokens["admin"])).json()["items"]
    assert listed[0]["source"] == "github" and listed[0]["promoted"] is False and listed[0]["active"] is False
    assert listed[0]["source_ref"] == f"{REPO}@v3.2.0" and listed[0]["published_at"].startswith("2026-10-22")


def selection(arch: str):
    with session_scope() as db:
        sel = selections(db)[arch]
        db.expunge_all()
    return sel
