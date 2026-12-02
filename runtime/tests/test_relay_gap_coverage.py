"""Management-access loss shown to readers: relay-gaps.jsonl in the observation query and the feed status."""

from datetime import datetime, timedelta, timezone
import json

import pytest

from serving_runtime.enforcement.events import ObservationQuery
from serving_runtime.observation.observation_feed import ObservationFeed
from serving_runtime.observation.relay_gap_log import GapAwareObservationQuery

MANAGEMENT = "management_access/access.jsonl"
ENGINE_AUDIT = "engine_audit/engine.worker.pid12.jsonl"
BASE = datetime(2026, 12, 2, 10, 0, 0, tzinfo=timezone.utc)


def stamp(seconds):
    return (BASE + timedelta(seconds=seconds)).isoformat()


def gap(gap_id, *, stream=MANAGEMENT, opened, closed, name="source_truncated", error="SourceChanged"):
    return {
        "schema": "node-observation-relay-gap/1.0", "gap_id": gap_id, "stream": stream,
        "cause": {"name": name, "error": error}, "opened_at": opened, "closed_at": closed,
        "last_healthy_at": opened, "segment_before": 1, "segment_after": 2,
    }


def write_gaps(audit, rows, raw=()):
    audit.mkdir(exist_ok=True)
    body = "".join(json.dumps(row) + "\n" for row in rows) + "".join(line + "\n" for line in raw)
    (audit / "relay-gaps.jsonl").write_text(body)


def journal(tmp_path, audit, count=0, source="management_listener"):
    """A query over `count` records, one per second from BASE; the response lists the newest 50."""
    query = GapAwareObservationQuery(tmp_path / "observations.jsonl", gap_audit_path=audit)
    query.store.check_writable()
    for number in range(count):
        query.store.append({"source": source, "kind": "management_access", "observed_at": stamp(number), "data_origin": "real"})
    return query


def coverage(query, source="management_listener"):
    return query.query({"source": source})["coverage"]


# --- the query response --------------------------------------------------------------------

def test_an_empty_answer_over_a_closed_management_gap_cannot_confirm_that_nothing_happened(tmp_path):
    audit = tmp_path / "audit"
    write_gaps(audit, [gap("g1", opened=stamp(5), closed=stamp(9))])
    seen = coverage(journal(tmp_path, audit))
    assert seen["relay_gap_status"] == "present" and seen["relay_gap_overlap"] is True
    assert [item["gap_id"] for item in seen["relay_gaps"]] == ["g1"]
    assert seen["relay_gaps"][0]["cause"] == {"name": "source_truncated", "error": "SourceChanged"}
    assert seen["absence_confirmable"] is False and "확정할 수 없음" in seen["note"]


def test_gaps_of_the_engine_audit_stream_do_not_touch_management_access(tmp_path):
    audit = tmp_path / "audit"
    write_gaps(audit, [gap("g1", stream=ENGINE_AUDIT, opened=stamp(5), closed=stamp(9))])
    seen = coverage(journal(tmp_path, audit))
    assert seen["relay_gaps"] == [] and seen["relay_gap_overlap"] is False
    assert seen["absence_confirmable"] is True and seen["note"] is None


def test_a_broken_transport_has_no_stream_and_counts_for_management_access(tmp_path):
    audit = tmp_path / "audit"
    write_gaps(audit, [gap("t1", stream=None, opened=stamp(5), closed=None, name="transport", error="TIMEOUT")])
    seen = coverage(journal(tmp_path, audit))
    assert [item["gap_id"] for item in seen["relay_gaps"]] == ["t1"] and seen["absence_confirmable"] is False
    assert seen["relay_gaps"][0]["closed_at"] is None, "still open: it reaches to now"


def test_the_last_line_of_a_gap_id_is_its_state(tmp_path):
    audit = tmp_path / "audit"
    rows = [gap("t1", stream=None, opened="2026-12-01T00:00:00+00:00", closed=None, name="transport", error="TIMEOUT"),
            gap("t1", stream=None, opened="2026-12-01T00:00:00+00:00", closed="2026-12-01T00:00:10+00:00", name="transport", error="TIMEOUT")]
    write_gaps(audit, rows)
    seen = coverage(journal(tmp_path, audit, count=60))  # the answer starts at second 10
    assert seen["relay_gaps"] == [] and seen["absence_confirmable"] is True, "the open line alone would reach to now"


def test_only_gaps_that_touch_the_listed_span_count(tmp_path):
    audit = tmp_path / "audit"
    write_gaps(audit, [gap("old", opened=stamp(-4000), closed=stamp(-3990)), gap("inside", opened=stamp(20), closed=stamp(30))])
    seen = coverage(journal(tmp_path, audit, count=60))  # 50 newest listed: seconds 10..59
    assert [item["gap_id"] for item in seen["relay_gaps"]] == ["inside"] and seen["absence_confirmable"] is False


@pytest.mark.parametrize("before, touches", [(30, True), (120, False)])
def test_the_two_node_clocks_are_covered_by_a_margin_of_a_minute(tmp_path, before, touches):
    audit = tmp_path / "audit"
    write_gaps(audit, [gap("g1", opened=stamp(10 - before - 5), closed=stamp(10 - before))])
    assert coverage(journal(tmp_path, audit, count=60))["relay_gap_overlap"] is touches


def test_unreadable_lines_are_counted_and_stop_the_answer_from_being_confirmed(tmp_path):
    audit = tmp_path / "audit"
    write_gaps(audit, [gap("old", opened=stamp(-4000), closed=stamp(-3990))],
               raw=["{not json", json.dumps({"schema": "other/1.0", "gap_id": "x"}), json.dumps(["list"])])
    seen = coverage(journal(tmp_path, audit, count=60))
    assert seen["relay_gap_unreadable_lines"] == 3 and seen["relay_gaps"] == []
    assert seen["absence_confirmable"] is False and "확정할 수 없음" in seen["note"]


def test_no_gap_file_means_the_relay_has_recorded_no_gap(tmp_path):
    audit = tmp_path / "audit"
    audit.mkdir()
    seen = coverage(journal(tmp_path, audit))
    assert seen["relay_gap_status"] == "absent" and seen["absence_confirmable"] is True and seen["relay_gaps"] == []


def test_without_a_gap_directory_the_answer_says_it_cannot_tell(tmp_path):
    seen = coverage(journal(tmp_path, None))
    assert seen["relay_gap_status"] == "not_configured" and seen["absence_confirmable"] is None
    assert seen["relay_gaps"] == [] and seen["relay_gap_overlap"] is False


def test_a_file_path_in_the_audit_directory_finds_the_same_gap_file(tmp_path):
    audit = tmp_path / "audit"
    write_gaps(audit, [gap("g1", opened=stamp(5), closed=stamp(9))])
    seen = coverage(journal(tmp_path, audit / "engine.worker.pid12.jsonl"))
    assert [item["gap_id"] for item in seen["relay_gaps"]] == ["g1"]


def test_an_unreadable_gap_file_is_not_a_clean_answer(tmp_path):
    audit = tmp_path / "audit"
    audit.mkdir()
    (audit / "relay-gaps.jsonl").mkdir()  # exists, cannot be read as a file
    seen = coverage(journal(tmp_path, audit))
    assert seen["relay_gap_status"] == "read_error" and seen["absence_confirmable"] is False and seen["relay_gap_overlap"] is True


def test_other_sources_get_no_coverage_and_the_plain_query_is_unchanged(tmp_path):
    audit = tmp_path / "audit"
    write_gaps(audit, [gap("g1", opened=stamp(5), closed=stamp(9))])
    query = journal(tmp_path, audit, count=3, source="hubble")
    assert "coverage" not in query.query({"source": "hubble"})
    plain = ObservationQuery(tmp_path / "observations.jsonl").query({"source": "hubble"})
    assert {key: value for key, value in query.query({"source": "hubble"}).items() if key != "generated_at"} == {
        key: value for key, value in plain.items() if key != "generated_at"}


def test_a_journal_read_that_was_cut_at_the_tail_also_starts_the_span_at_the_oldest_listed_record(tmp_path, monkeypatch):
    audit = tmp_path / "audit"
    write_gaps(audit, [gap("before", opened=stamp(-4000), closed=stamp(-3990))])
    query = journal(tmp_path, audit, count=3)  # three records only: not cut by the 50-row ceiling
    read = query.store.read_recent
    monkeypatch.setattr(query.store, "read_recent", lambda: (read()[0], read()[1], True))
    assert query.query({"source": "management_listener"})["coverage"]["relay_gaps"] == []
    (tmp_path / "other").mkdir()
    uncut = journal(tmp_path / "other", audit, count=3)
    assert uncut.query({"source": "management_listener"})["coverage"]["relay_gap_overlap"] is True


# --- the feed status -----------------------------------------------------------------------

def feed(tmp_path, audit, kind="management_listener"):
    access = tmp_path / "management" / "access.jsonl"
    access.parent.mkdir(exist_ok=True)
    access.write_text("")
    access.chmod(0o640)
    return ObservationFeed(
        kind=kind, path=access, data_dir=tmp_path / "data", data_origin="real", environment="lab", run_id="run-a",
        **({"relay_gap_log": audit} if audit is not None else {}),
    )


def status(item):
    return item._status(mode="append", processed=0, accepted=0, duplicates=0, rejected=[], out_of_window=0,
                        first_line=None, heartbeat={"configured": False}, idle=True)


def now_stamp(seconds_ago):
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)).isoformat()


def test_the_feed_status_counts_recent_gaps_and_names_the_last_one(tmp_path):
    audit = tmp_path / "audit"
    write_gaps(audit, [
        gap("old", opened=now_stamp(7300), closed=now_stamp(7290)),
        gap("recent-1", opened=now_stamp(1210), closed=now_stamp(1200)),
        gap("other", stream=ENGINE_AUDIT, opened=now_stamp(310), closed=now_stamp(300)),
        gap("recent-2", stream=None, opened=now_stamp(110), closed=now_stamp(100), name="transport", error="TIMEOUT"),
    ])
    seen = status(feed(tmp_path, audit))["relay_gaps"]
    assert seen["status"] == "present" and seen["recent_window_s"] == 3600 and seen["recent_count"] == 2
    assert seen["last"]["gap_id"] == "recent-2" and seen["last"]["cause"]["name"] == "transport"
    assert seen["unreadable_lines"] == 0


def test_an_open_gap_counts_as_recent_and_unreadable_lines_are_reported(tmp_path):
    audit = tmp_path / "audit"
    write_gaps(audit, [gap("t1", stream=None, opened=now_stamp(8000), closed=None, name="transport", error="TIMEOUT")], raw=["garbage"])
    seen = status(feed(tmp_path, audit))["relay_gaps"]
    assert seen["recent_count"] == 1 and seen["last"]["closed_at"] is None and seen["unreadable_lines"] == 1


def test_the_feed_status_for_other_kinds_or_without_a_path_has_no_relay_gaps(tmp_path):
    audit = tmp_path / "audit"
    write_gaps(audit, [gap("g1", opened=now_stamp(20), closed=now_stamp(10))])
    assert "relay_gaps" not in status(feed(tmp_path, None))
    assert "relay_gaps" not in status(feed(tmp_path, audit, kind="hubble"))


def test_the_last_gap_is_shown_even_when_none_is_recent(tmp_path):
    audit = tmp_path / "audit"
    write_gaps(audit, [gap("old", opened=now_stamp(7300), closed=now_stamp(7290))])
    seen = status(feed(tmp_path, audit))["relay_gaps"]
    assert seen["recent_count"] == 0 and seen["last"]["gap_id"] == "old"
