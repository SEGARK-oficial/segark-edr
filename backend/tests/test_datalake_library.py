"""The data lake catalog (data/datalake_library.json) and the ``cidr`` search operator."""

import json
import time
from pathlib import Path

import pytest

from openedr import datalake_library, search
from openedr.http import ApiError
from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user

DATA = Path(datalake_library.__file__).with_name("data")
CATEGORIES = {"ioc", "network", "process", "auth", "persistence", "containers"}


def _live_queries() -> dict[str, dict[str, dict]]:
    out: dict[str, dict[str, dict]] = {}
    for sistema, name in (("linux", "live_discover_library.json"), ("windows", "live_discover_library_windows.json")):
        doc = json.loads((DATA / name).read_text(encoding="utf-8"))
        out[sistema] = {q["id"]: q for q in doc["queries"]}
    return out


def test_every_entry_is_valid_against_the_search_schema():
    lib = datalake_library.library()
    assert lib["engine"] == "datalake" and lib["default_range"] == "7d"
    assert {c["id"] for c in lib["categories"]} == CATEGORIES
    assert {e["category"] for e in lib["searches"]} == CATEGORIES  # no empty category
    for item in lib["searches"]:
        assert item["engine"] == "datalake"
        definition = datalake_library.resolve(item, {p["name"]: p["example"] for p in item["params"]})
        assert definition["range"] == {"preset": "7d"}, item["id"]
        if definition["kind"] == "events":
            table = search.TYPED[definition["feed"]]  # every catalog search reads a typed table
            assert set(definition.get("columns", [])) <= set(table.types), item["id"]
            search.check_filters(definition["feed"], [search.Filter(**f) for f in definition.get("filters", [])])


def test_the_examples_named_in_the_plan_exist():
    ids = {e["id"] for e in datalake_library.library()["searches"]}
    assert {
        "net_connections_to_ip",
        "net_connections_to_cidr",
        "ioc_sha256_sightings",
        "auth_logins_from_ip",
        "proc_children_of_process",
        "dns_queries_for_domain",
        "file_writes_under_path",
        "cont_containers_of_image",
    } <= ids


def test_live_discover_links_point_at_real_queries_and_variables():
    live = _live_queries()
    linked = 0
    for item in datalake_library.library()["searches"]:
        link = item.get("live_discover")
        if link is None:
            continue
        linked += 1
        query = live[link["sistema"]].get(link["id"])
        assert query is not None, (item["id"], link["id"])
        declared = {v["name"] for v in query.get("variables", [])}
        assert set(link["vars"]) <= declared, (item["id"], set(link["vars"]) - declared)
    assert linked >= 10
    item = datalake_library.entry("net_connections_to_ip")
    assert datalake_library.live_discover_link(item, {"ip": "203.0.113.9"}) == {
        "id": "hunt:ioc_connections_to_ip",
        "sistema": "linux",
        "vars": {"ip": "203.0.113.9"},
    }
    assert datalake_library.live_discover_link(item, {}) is None  # a link without the value would mislead
    assert (
        datalake_library.live_discover_link(datalake_library.entry("cont_network_of_container"), {"container": "ab"})
        is None
    )


@pytest.mark.parametrize(
    ("kind", "value", "expected"),
    [
        ("ip", " 203.0.113.7 ", "203.0.113.7"),
        ("ip", "2001:DB8::1", "2001:db8::1"),
        ("cidr", "10.1.2.3/8", "10.0.0.0/8"),
        ("cidr", "203.0.113.7", "203.0.113.7/32"),
        ("sha256", "AB" * 32, "ab" * 32),
        ("domain", "Exemplo.COM.", "exemplo.com"),
        ("port", "0443", "443"),
        ("path", "C:\\Windows\\Temp", "C:\\Windows\\Temp"),
        ("container", "3F2A9C", "3f2a9c"),
    ],
)
def test_parameters_are_typed_and_normalised(kind, value, expected):
    assert datalake_library.check_param(kind, value) == expected


@pytest.mark.parametrize(
    ("kind", "value"),
    [
        ("ip", "300.1.1.1"),
        ("ip", "evil.example"),
        ("cidr", "10.0.0.0/4"),
        ("cidr", "::/0"),
        ("cidr", "::/64"),
        ("cidr", "not-a-net"),
        ("sha256", "abc"),
        ("domain", "exem plo.com"),
        ("domain", "-bad-.com"),
        ("port", "70000"),
        ("port", "ssh"),
        ("path", "relative/dir"),
        ("guid", "a b"),
        ("text", "line\nbreak"),
        ("text", "   "),
    ],
)
def test_bad_parameters_are_refused(kind, value):
    with pytest.raises(ApiError):
        datalake_library.check_param(kind, value)


def test_optional_parameters_drop_their_filters_and_unknown_ones_are_refused():
    item = datalake_library.entry("auth_failed_logins")
    assert [f["field"] for f in datalake_library.resolve(item, {})["filters"]] == ["message"]
    with_ip = datalake_library.resolve(item, {"ip": "203.0.113.7"})
    assert with_ip["filters"][1] == {"field": "address", "op": "eq", "value": "203.0.113.7"}
    with pytest.raises(ApiError):
        datalake_library.resolve(item, {"nope": "x"})
    with pytest.raises(ApiError):
        datalake_library.resolve(datalake_library.entry("net_connections_to_ip"), {})
    # A template inside a value (user=<name>) and the window chosen by the analyst.
    user = datalake_library.resolve(datalake_library.entry("auth_user_sessions"), {"user": "root"}, "24h")
    assert user["filters"][0]["value"] == "user=root" and user["range"] == {"preset": "24h"}


@pytest.fixture
def net(api, gw):
    tenant = make_tenant()
    _, analyst = make_user(tenant, "analyst")
    _, viewer = make_user(tenant, "viewer")
    device = enroll(gw, make_enrollment_token(tenant))
    now = int(time.time())
    rows = [
        ar.network(1, "/usr/bin/curl", "203.0.113.7", 443, ts=now - 50),
        ar.network(2, "/usr/bin/curl", "198.51.100.20", 443, ts=now - 40),
        ar.network(3, "/usr/bin/ssh", "2001:db8::5", 22, ts=now - 30),
        ar.network(4, "/usr/bin/x", "", 0, ts=now - 20),  # no address: must not break the query
        ar.network(5, "/usr/bin/y", "not-an-ip", 1, ts=now - 10),
    ]
    body, headers = feed_request(device, rows, batch_id=1)
    assert (
        gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers).status_code
        == 202
    )
    return {"analyst": login(api, analyst), "viewer": login(api, viewer)}


def _addresses(api, token, cidr):
    r = api.post(
        "/api/search/events",
        json={"feed": "network_connections", "filters": [{"field": "remote_address", "op": "cidr", "value": cidr}]},
        headers=auth(token),
    )
    return r.status_code, sorted(i["columns"]["remote_address"] for i in r.json().get("items", []))


def test_cidr_operator_matches_ipv4_and_ipv6_ranges(api, net):
    t = net["analyst"]
    assert _addresses(api, t, "203.0.113.0/24") == (200, ["203.0.113.7"])
    assert _addresses(api, t, "203.0.0.0/16") == (200, ["203.0.113.7"])
    assert _addresses(api, t, "198.0.0.0/8") == (200, ["198.51.100.20"])
    assert _addresses(api, t, "198.51.100.20") == (200, ["198.51.100.20"])
    assert _addresses(api, t, "2001:db8::/32") == (200, ["2001:db8::5"])
    assert _addresses(api, t, "192.0.2.0/24") == (200, [])
    for bad in ("10.0.0.0/4", "::/0", "x' OR '1'='1", "10.0.0.0/8; DROP TABLE events"):
        assert _addresses(api, t, bad)[0] == 400, bad


def test_cidr_value_is_a_bound_parameter():
    q = search.Query("t")
    sql = search._condition(q, "remote_address", "String", search.Filter("remote_address", "cidr", "10.9.9.9/8"))
    assert "10.0.0.0/8" not in sql and "10.9.9.9" not in sql
    assert list(q.params.values())[-1] == "10.0.0.0/8"
    assert "isIPAddressInRange" in sql and "{p1:String}" in sql
    with pytest.raises(ApiError):
        search._condition(q, "remote_port", "UInt16", search.Filter("remote_port", "cidr", "10.0.0.0/8"))
    with pytest.raises(ApiError):
        search._condition(q, "mitre", "Array(String)", search.Filter("mitre", "cidr", "10.0.0.0/8"))


def test_catalog_api(api, net):
    r = api.get("/api/datalake/library", headers=auth(net["viewer"]))
    assert r.status_code == 200
    body = r.json()
    assert body["engine"] == "datalake" and len(body["searches"]) >= 20
    assert all(s["engine"] == "datalake" for s in body["searches"])
    r = api.post(
        "/api/datalake/library/net_connections_to_cidr/resolve",
        json={"values": {"cidr": "203.0.113.200/24"}, "range": "24h"},
        headers=auth(net["analyst"]),
    )
    assert r.status_code == 200, r.text
    resolved = r.json()
    assert resolved["definition"]["filters"] == [{"field": "remote_address", "op": "cidr", "value": "203.0.113.0/24"}]
    assert resolved["definition"]["range"] == {"preset": "24h"} and resolved["live_discover"] is None
    found = api.post(
        "/api/search/events",
        json={"feed": resolved["definition"]["feed"], "filters": resolved["definition"]["filters"]},
        headers=auth(net["analyst"]),
    ).json()
    assert [i["columns"]["remote_address"] for i in found["items"]] == ["203.0.113.7"]
    bad = api.post(
        "/api/datalake/library/net_connections_to_ip/resolve",
        json={"values": {"ip": "nope"}},
        headers=auth(net["analyst"]),
    )
    assert bad.status_code == 400 and bad.json()["error"]["code"] == "invalid_parameter"
    assert api.post("/api/datalake/library/nope/resolve", json={}, headers=auth(net["analyst"])).status_code == 404
    assert api.post("/api/datalake/library/../x/resolve", json={}, headers=auth(net["analyst"])).status_code == 404


def test_who_wrote_a_file_from_the_av_detection_and_from_file_activity(api, gw):
    """The av quarantine row of a file carries no process. The on-access detection of the same file (the scan at
    close, after the write) carries the writer with its command line, user and parent, also under /tmp, where the
    file activity table does not look (only the watched directories). The two catalog searches answer "who wrote
    this file" from each source, and their rows carry the guid that opens the exact process tree."""
    tenant = make_tenant()
    _, analyst = make_user(tenant, "analyst")
    device = enroll(gw, make_enrollment_token(tenant))
    sha = "79a47c33335fe1ed871a23cf7972652ee08a3ec0afed1c2dc6b5a8df675e153d"
    now = int(time.time())
    writer = ar.detection("boot-40312", 97782, "medium", name="Malware", exe="./network", sha256=sha, ts=now - 30)
    writer["columns"].update(
        target_kind="file",
        target_path="/tmp/payload",
        process_guid="0fa9f736:97782:9018284",
        parent_guid="0fa9f736:97748:9018085",
        parent_exe="/bin/bash",
        parent_cmdline="./retea -c",
    )
    other = ar.detection("boot-40313", 4242, exe="/usr/bin/cat", sha256=sha, ts=now - 20)
    other["columns"].update(target_kind="file", target_path="/var/tmp/payload")  # same hash, another path
    rows = [
        ar.av_event("boot-40317", "clean", path="/tmp/payload", sha256=sha, ts=now - 10),  # no pid, no guid
        writer,
        other,
        ar.file(97748, "/bin/bash", "create", "/etc/sysctl.conf", ts=now - 40),
        ar.file(97748, "/bin/bash", "open", "/etc/sysctl.conf", ts=now - 39),  # a read is not a write
    ]
    rows[-2]["columns"]["process_guid"] = "0fa9f736:97748:9018085"
    body, headers = feed_request(device, rows, batch_id=1)
    posted = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert posted.status_code == 202
    token = login(api, analyst)

    def run(search_id: str, values: dict[str, str]) -> list[dict]:
        r = api.post(f"/api/datalake/library/{search_id}/resolve", json={"values": values}, headers=auth(token))
        assert r.status_code == 200, r.text
        d = r.json()["definition"]
        found = api.post(
            "/api/search/events",
            json={"feed": d["feed"], "filters": d["filters"], "device_id": device["device_id"]},
            headers=auth(token),
        )
        assert found.status_code == 200, found.text
        return [i["columns"] for i in found.json()["items"]]

    by_detection = run("file_writer_from_detections", {"path": "/tmp/payload", "sha256": sha.upper()})
    assert [(c["exe"], c["process_guid"], c["user"], c["parent_exe"], c["parent_cmdline"]) for c in by_detection] == [
        ("./network", "0fa9f736:97782:9018284", "root", "/bin/bash", "./retea -c")
    ]
    assert by_detection[0]["cmdline"].startswith("./network")
    assert len(run("file_writer_from_detections", {"path": "/tmp/payload"})) == 1  # the hash is optional
    assert run("file_writer_from_activity", {"path": "/tmp/payload"}) == []  # /tmp is not a watched directory
    activity = run("file_writer_from_activity", {"path": "/etc/sysctl.conf"})
    assert [(c["exe"], c["action"], c["process_guid"]) for c in activity] == [
        ("/bin/bash", "create", "0fa9f736:97748:9018085")
    ]
