"""Contract §12.3: the log lines the agent's sources dropped judged per status (``logSourcesWindow``), never on the
lifetime ``<logSources dropped>`` (lab, 2026-12-11: 790 syslog lines dropped at boot kept the host yellow)."""

from datetime import timedelta

from openedr.log_sources_window import log_sources_window
from openedr.timeutil import utc_now
from tests.conftest import enroll, make_enrollment_token, make_tenant
from tests.test_sensor_window import T1, T2, _post_status, _snapshot, _status_xml

NOW = utc_now()
BEFORE = NOW - timedelta(minutes=15)


def _ls(dropped: str) -> dict[str, str]:
    return {"sources": "8", "active": "3", "missing": "4", "disabled": "1", "dropped": dropped}


def test_window_is_what_the_status_added():
    w = log_sources_window(_ls("790"), _ls("795"), BEFORE, now=NOW)
    assert w is not None and (w["dropped"], w["first"], w["restarted"]) == ("5", "false", "false")
    # the boot burst stays in the lifetime counter and no longer counts
    w = log_sources_window(_ls("790"), _ls("790"), BEFORE, now=NOW)
    assert w is not None and w["dropped"] == "0"


def test_first_status_never_counts_and_no_element_no_window():
    w = log_sources_window(None, _ls("790"), None, now=NOW)
    assert w is not None and (w["dropped"], w["first"]) == ("0", "true")
    assert log_sources_window(_ls("1"), None, BEFORE, now=NOW) is None


def test_lower_counter_is_a_restart_only_in_a_newer_status():
    w = log_sources_window(_ls("790"), _ls("12"), BEFORE, previous_timestamp=T1, current_timestamp=T2, now=NOW)
    assert w is not None and (w["dropped"], w["restarted"]) == ("12", "true")
    kept = {"dropped": "4", "restarted": "false", "first": "false", "since": ""}
    late = log_sources_window(
        _ls("790"), _ls("12"), BEFORE, previous_window=kept, previous_timestamp=T2, current_timestamp=T1, now=NOW
    )
    assert late == kept, "a late status keeps the previous window"


def test_a_retry_keeps_the_first_delivery_and_garbage_is_zero():
    first = {"dropped": "6", "restarted": "false", "first": "false", "since": ""}
    w = log_sources_window(_ls("796"), _ls("796"), NOW - timedelta(seconds=10), previous_window=first, now=NOW)
    assert w == first
    w = log_sources_window(_ls("lots"), _ls("-3"), BEFORE, now=NOW)
    assert w is not None and w["dropped"] == "0"


def test_gateway_stores_the_window_and_ignores_a_spoofed_element(gw):
    device = enroll(gw, make_enrollment_token(make_tenant()))

    def logs(dropped: str, extra: str = "") -> str:
        return (
            f'<logSources sources="8" active="3" missing="4" disabled="1" linesRead="9" eventsEmitted="2"'
            f' dropped="{dropped}" parseErrors="0"/>{extra}'
        )

    _post_status(gw, device, _status_xml(device, None, logs("790")))
    assert _snapshot(device)["logSourcesWindow"]["first"] == "true"
    spoof = '<logSourcesWindow dropped="999"/>'
    _post_status(gw, device, _status_xml(device, None, logs("795", spoof), at=T2))
    w = _snapshot(device)["logSourcesWindow"]
    assert (w["dropped"], w["first"]) == ("5", "false"), "what this status added, never the agent's element"
