"""Control-node relay (tools/node_observation_relay.py): pull, resume, gap and heartbeat rules.

The origin side is the real node agent reader over temporary directories and the
real management-listener writer; the Gateway side is the real ObservationFeed, so
the relay's output is judged by the code that reads it in production. Only the
`kubectl exec` hop is replaced.
"""

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
import queue
import stat
import subprocess
import time
from pathlib import Path
from contextlib import redirect_stdout
from unittest.mock import patch

import pytest

from serving_runtime.gateway.management_listener import AccessRecorder
from serving_runtime.audit_plugin.plugin import AuditSpanWriter
from serving_runtime.observation.observation_feed import ObservationFeed
from serving_runtime.target import assets as asset_lib
from tests.test_collector_token_rotation import bootstrap, mirror, token
from tools import node_agent_assets as asset_tool
from tools import node_agent_reader as reader
from tools import node_observation_relay as relay_mod

NODE = "engine-node-1"
SCOPE = {"target_ref": "engine-a", "policy_ref": "policy-a", "environment": "lab", "run_id": "run-a"}


class Origin:
    """Engine-node files plus an in-process stand-in for `kubectl exec reader ...`."""

    def __init__(self, tmp_path):
        self.roots = {}
        for group in reader.GROUPS:
            (tmp_path / "origin" / group).mkdir(parents=True)
            self.roots[group] = str(tmp_path / "origin" / group)
        self.access = os.path.join(self.roots["management_access"], "access.jsonl")
        self.heartbeat = os.path.join(self.roots["management_access"], "heartbeat.json")
        self.down = None
        self.calls = []
        self.recorder = AccessRecorder(Path(self.access), heartbeat_path=Path(self.heartbeat), scope=SCOPE)
        self.recorder._write_heartbeat("running")
        self.model_root = str(tmp_path / "origin" / "models")

    def record(self, count=1, path="/v1/models"):
        for _ in range(count):
            self.recorder.record(allowed=True, path=path, status_code=200, method="GET")

    def beat(self, *, age_s=0.0, state="running"):
        document = json.load(open(self.heartbeat))
        document["updated_at"] = (datetime.now(timezone.utc) - timedelta(seconds=age_s)).isoformat()
        document["state"] = state
        document["processes"][0]["running"] = state == "running"
        with open(self.heartbeat, "w") as handle:
            json.dump(document, handle)

    def __call__(self, args, stdin=None):
        self.calls.append(list(args))
        if self.down:
            raise relay_mod.PullFailure(self.down)
        out = io.StringIO()
        if args and args[0] == "assets":
            asset_tool.main(list(args), stdin=io.BytesIO(stdin or b""), stdout=out, model_root=self.model_root)
            return json.loads(out.getvalue())
        with redirect_stdout(out):
            reader.main(list(args), roots=self.roots)
        return json.loads(out.getvalue())


@pytest.fixture()
def origin(tmp_path):
    item = Origin(tmp_path)
    yield item
    item.recorder.close()


@pytest.fixture()
def dirs(tmp_path):
    result = {name: tmp_path / name for name in ("management", "audit", "state")}
    for path in result.values():
        path.mkdir()
    return result


class Clock:
    """Fixed relay clock; starts at the real time because the Gateway judges ages by its own clock."""

    def __init__(self, start=None):
        self.now = start or datetime.now(timezone.utc)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += timedelta(seconds=seconds)


def make(origin, dirs, clock=None, audit=False, expect_uid=None):
    return relay_mod.Relay(
        origin,
        node=NODE,
        management_dir=dirs["management"],
        audit_dir=dirs["audit"] if audit else None,
        state_dir=dirs["state"],
        expect_uid=os.geteuid() if expect_uid is None else expect_uid,
        clock=clock or Clock(),
    )


def lines(path):
    return open(path, "rb").read().splitlines(keepends=True)


def test_audit_writer_drops_survive_the_split_relay(origin, dirs):
    from serving_runtime.audit_plugin.health import collect_audit_writer_health

    origin_dir = Path(origin.roots["engine_audit"])
    with AuditSpanWriter(origin_dir / "engine_audit.api.pid1.jsonl") as writer:
        writer.start_heartbeat(interval_s=0.01)
        deadline = time.monotonic() + 2

        def wait_for_drops(count):
            while collect_audit_writer_health(origin_dir)["dropped_spans"] != count:
                assert time.monotonic() < deadline
                time.sleep(0.01)

        wait_for_drops(0)
        with patch.object(writer._queue, "put_nowait", side_effect=queue.Full):
            assert not writer.write_event({"type": "test_span"})
        wait_for_drops(1)
        assert make(origin, dirs, audit=True).run_once()["ok"]
        journal = dirs["audit"] / "engine_audit.api.pid1.jsonl"
        loss, = [json.loads(line) for line in journal.read_bytes().splitlines()]
        assert loss["record_kind"] == "audit_span_loss"
        assert loss["dropped_spans"] == 1
        assert datetime.fromisoformat(loss["start_wall"]) <= datetime.fromisoformat(loss["end_wall"])
        heartbeat, = dirs["audit"].glob("*.audit-heartbeat.json")
        assert stat.S_IMODE(heartbeat.stat().st_mode) == 0o640
        status = collect_audit_writer_health(dirs["audit"])
        assert status["state"] == "degraded"
        assert status["dropped_spans"] == 1
        assert status["writers"][0]["updated_at"] == json.loads(heartbeat.read_bytes())["updated_at"]
        old = collect_audit_writer_health(dirs["audit"], now=datetime.now(timezone.utc) + timedelta(seconds=60))
        assert old["state"] == "unavailable"
        assert old["dropped_spans"] is None
        assert old["stale_writers"] == 1


def out(dirs, name="access.jsonl"):
    return dirs["management"] / name


def heartbeat(dirs):
    return json.load(open(out(dirs, "heartbeat.json")))


def provenance(directory):
    return [json.loads(line) for line in open(directory / "relay-provenance.jsonl")]


# --- copying ---------------------------------------------------------------------------------

def test_complete_lines_are_copied_byte_for_byte_in_order(origin, dirs):
    origin.record(3)
    relay = make(origin, dirs)
    result = relay.run_once()
    assert result["ok"] is True and result["failures"] == []
    assert open(out(dirs), "rb").read() == open(origin.access, "rb").read()


def test_a_partial_last_line_waits_until_it_is_complete(origin, dirs):
    origin.record(1)
    with open(origin.access, "ab") as handle:
        handle.write(b'{"partial":')
    relay = make(origin, dirs)
    relay.run_once()
    assert open(out(dirs), "rb").read() == lines(origin.access)[0]
    with open(origin.access, "ab") as handle:
        handle.write(b'true}\n')
    relay.run_once()
    assert open(out(dirs), "rb").read() == open(origin.access, "rb").read()


def test_a_line_longer_than_one_read_is_copied_whole_and_once(origin, dirs):
    big = b'{"pad":"' + b"x" * (reader.MAX_READ + 50_000) + b'"}\n'
    with open(origin.access, "wb") as handle:
        handle.write(big)
    relay = make(origin, dirs)
    relay.run_once()
    relay.run_once()
    assert open(out(dirs), "rb").read() == big


def test_a_new_relay_resumes_from_the_saved_offset_without_duplicates(origin, dirs):
    origin.record(2)
    make(origin, dirs).run_once()
    origin.record(2)
    make(origin, dirs).run_once()
    assert open(out(dirs), "rb").read() == open(origin.access, "rb").read()
    assert len(lines(out(dirs))) == 4


def test_nothing_is_created_while_the_origin_has_no_record_file(origin, dirs):
    os.unlink(origin.access)
    result = make(origin, dirs).run_once()
    assert result["failures"] == [] and not out(dirs).exists()
    assert result["gaps_open"] == 0


def test_output_files_are_private_to_the_gateway_user(origin, dirs):
    origin.record(1)
    make(origin, dirs).run_once()
    for name in ("access.jsonl", "heartbeat.json", "relay-provenance.jsonl"):
        info = os.stat(out(dirs, name))
        assert info.st_uid == os.geteuid() and info.st_mode & 0o022 == 0 and info.st_mode & 0o004 == 0


def test_the_relay_refuses_to_run_as_another_user_than_the_gateway(origin, dirs):
    with pytest.raises(relay_mod.RelayError) as caught:
        make(origin, dirs, expect_uid=os.geteuid() + 1)
    assert caught.value.code == "WRONG_USER"


def test_a_symlink_in_the_output_directory_is_not_followed(origin, dirs, tmp_path):
    origin.record(1)
    target = tmp_path / "elsewhere"
    target.write_bytes(b"keep")
    os.symlink(target, out(dirs))
    result = make(origin, dirs).run_once()
    assert result["ok"] is False and "OUTPUT_UNSAFE" in result["failures"]
    assert target.read_bytes() == b"keep"


# --- provenance ------------------------------------------------------------------------------

def test_every_chunk_gets_a_provenance_entry_that_matches_its_bytes(origin, dirs):
    origin.record(2)
    relay = make(origin, dirs)
    relay.run_once()
    origin.record(1)
    relay.run_once()
    entries = provenance(dirs["management"])
    assert [(e["start"], e["segment"]) for e in entries] == [(0, 1), (entries[0]["end"], 1)]
    data = open(out(dirs), "rb").read()
    for entry in entries:
        assert hashlib.sha256(data[entry["start"]:entry["end"]]).hexdigest() == entry["sha256"]
        assert entry["node"] == NODE and entry["transport"] == "kubectl-exec"
        assert entry["stream"] == "management_access/access.jsonl" and entry["received_at"].endswith("+00:00")
        assert entry["trust"] == "untrusted_observation"
        assert isinstance(entry["origin_node_time_ns"], int)


# --- truncation, replacement and gaps -------------------------------------------------------

def test_a_shrunk_source_starts_a_new_segment_and_records_a_closed_gap(origin, dirs):
    origin.record(3)
    relay = make(origin, dirs)
    relay.run_once()
    old = open(out(dirs), "rb").read()
    first = lines(origin.access)[0]
    with open(origin.access, "wb") as handle:  # shorter than what was already consumed
        handle.write(first[:20] + b"\n")
    fresh = open(origin.access, "rb").read()
    result = relay.run_once()
    assert result["gaps_open"] == 0 and relay.state["gaps"] == []
    assert open(out(dirs), "rb").read() == fresh
    assert open(dirs["management"] / "access.jsonl.segment-1", "rb").read() == old
    gap = relay.state["last_gap"]
    assert gap["cause"][0]["name"] == "source_truncated" and gap["closed_at"] is not None
    relay.run_once()
    relay.run_once()
    assert relay.state["gaps"] == [] and relay.state["last_gap"]["gap_id"] == gap["gap_id"]
    assert provenance(dirs["management"])[-1]["segment"] == 2


def test_a_different_head_with_a_bigger_file_is_a_replacement_not_growth(origin, dirs):
    origin.record(2)
    relay = make(origin, dirs)
    relay.run_once()
    with open(origin.access, "rb") as handle:
        original = handle.read()
    replaced = bytes(reversed(original[:60])) + original[60:] + original
    os.unlink(origin.access)
    with open(origin.access, "wb") as handle:
        handle.write(replaced)
    result = relay.run_once()
    assert result["gaps_open"] == 0
    assert relay.state["last_gap"]["cause"][0]["name"] == "source_replaced"
    assert open(out(dirs), "rb").read() == replaced


def test_the_same_bytes_under_a_new_file_identity_are_still_a_replacement(origin, dirs):
    origin.record(2)
    relay = make(origin, dirs)
    relay.run_once()
    same = open(origin.access, "rb").read()
    copy = origin.access + ".copy"
    with open(copy, "wb") as handle:
        handle.write(same)
    os.replace(copy, origin.access)  # a different inode now carries identical bytes
    result = relay.run_once()
    assert result["gaps_open"] == 0 and relay.state["last_gap"]["cause"][0]["name"] == "source_replaced"


def test_a_gap_records_when_the_source_was_last_known_good(origin, dirs):
    clock = Clock()
    origin.record(2)
    relay = make(origin, dirs, clock)
    relay.run_once()
    good = clock().isoformat()
    clock.advance(30)
    with open(origin.access, "wb") as handle:
        handle.write(b"")
    relay.run_once()
    gap = relay.state["last_gap"]
    assert gap["last_healthy_at"] == good == gap["opened_at"] == gap["backfill_since"], "the loss began at the last good cycle"
    assert gap["closed_at"] == clock().isoformat(), "and it was seen, and closed, now"


def test_a_closed_gap_survives_a_restart_and_is_not_recorded_again(origin, dirs):
    origin.record(2)
    relay = make(origin, dirs)
    relay.run_once()
    with open(origin.access, "wb") as handle:
        handle.write(b"")
    relay.run_once()
    gap_id = relay.state["last_gap"]["gap_id"]
    again = make(origin, dirs)
    again.run_once()
    assert again.state["gaps"] == [] and again.state["last_gap"]["gap_id"] == gap_id


def test_a_removed_source_after_data_is_a_gap_too(origin, dirs):
    origin.record(2)
    relay = make(origin, dirs)
    relay.run_once()
    os.unlink(origin.access)
    result = relay.run_once()
    assert result["failures"] == [] and result["gaps_open"] == 0
    assert relay.state["last_gap"]["cause"][0]["name"] == "source_removed"


def test_the_relayed_heartbeat_carries_a_lost_stretch_as_a_closed_last_gap_in_the_existing_format(origin, dirs):
    origin.record(2)
    relay = make(origin, dirs)
    relay.run_once()
    with open(origin.access, "wb") as handle:
        handle.write(b"")
    relay.run_once()
    assert heartbeat(dirs)["open_gap"] is None
    gap = heartbeat(dirs)["last_gap"]
    assert set(gap) == {"gap_id", "opened_at", "backfill_since", "last_healthy_at", "cause", "attempts", "closed_at", "backfill"}
    assert gap["closed_at"] is not None and gap["cause"] == [{"name": "source_truncated", "error": "SourceChanged"}]
    assert gap["backfill"] == "not_available"


# --- transport failures ----------------------------------------------------------------------

def test_a_failed_pull_stops_the_heartbeat_and_opens_a_transport_gap(origin, dirs):
    clock = Clock()
    origin.record(1)
    relay = make(origin, dirs, clock)
    relay.run_once()
    before = open(out(dirs, "heartbeat.json"), "rb").read()
    origin.down = "TIMEOUT"
    clock.advance(5)
    result = relay.run_once()
    assert result["ok"] is False and result["failures"] and result["heartbeat_refreshed"] is False
    assert open(out(dirs, "heartbeat.json"), "rb").read() == before
    assert relay.state["gaps"][0]["cause"][0] == {"name": "transport", "error": "TIMEOUT"}
    clock.advance(5)
    relay.run_once()
    assert relay.state["gaps"][0]["attempts"] == 2


def test_after_reconnecting_it_resumes_at_the_saved_offset_and_closes_the_gap(origin, dirs):
    clock = Clock()
    origin.record(2)
    relay = make(origin, dirs, clock)
    relay.run_once()
    origin.down = "EXEC_FAILED"
    origin.record(3)  # arrives while the relay cannot pull
    clock.advance(4)
    relay.run_once()
    origin.down = None
    clock.advance(4)
    result = relay.run_once()
    assert result["ok"] is True
    assert open(out(dirs), "rb").read() == open(origin.access, "rb").read()
    assert relay.state["gaps"] == []
    last = relay.state["last_gap"]
    assert last["closed_at"] and last["backfill"] == "resumed_from_saved_offset"
    assert heartbeat(dirs)["last_gap"]["gap_id"] == last["gap_id"] and heartbeat(dirs)["open_gap"] is None
    assert relay.state["reconnect_count"] == 1


# --- heartbeat rules -------------------------------------------------------------------------

def test_the_heartbeat_is_rewritten_with_the_relay_clock_and_provenance(origin, dirs):
    clock = Clock(datetime.now(timezone.utc) + timedelta(hours=3))  # far from the origin clock on purpose
    origin.record(1)
    make(origin, dirs, clock).run_once()
    document = heartbeat(dirs)
    assert document["updated_at"] == clock().isoformat()
    assert document["feed_path"] == str(out(dirs))
    assert document["kind"] == "management_listener" and document["state"] == "running"
    relay = document["relay"]
    assert relay["node"] == NODE and relay["transport"] == "kubectl-exec" and relay["trust"] == "untrusted_observation"
    assert relay["received_at"] == clock().isoformat() and relay["origin_age_s"] < 15
    assert relay["origin_updated_at"] != document["updated_at"] and relay["origin_feed_path"] == origin.access


def test_a_stale_origin_heartbeat_is_not_refreshed_even_when_the_pull_worked(origin, dirs):
    clock = Clock()
    origin.record(1)
    relay = make(origin, dirs, clock)
    relay.run_once()
    before = open(out(dirs, "heartbeat.json"), "rb").read()
    origin.beat(age_s=40)
    origin.record(1)
    clock.advance(5)
    result = relay.run_once()
    assert result["ok"] is True and result["heartbeat_refreshed"] is False
    assert open(out(dirs, "heartbeat.json"), "rb").read() == before
    assert len(lines(out(dirs))) == 2  # the records still moved


def test_a_missing_origin_heartbeat_is_not_refreshed_and_is_not_a_transport_gap(origin, dirs):
    os.unlink(origin.heartbeat)
    result = make(origin, dirs).run_once()
    assert result["failures"] == [] and result["heartbeat_refreshed"] is False and result["gaps_open"] == 0
    assert not out(dirs, "heartbeat.json").exists()


def test_the_origin_writer_state_is_passed_through(origin, dirs):
    origin.beat(state="reconnecting")
    make(origin, dirs).run_once()
    assert heartbeat(dirs)["state"] == "reconnecting"


# --- the Gateway's own reader ----------------------------------------------------------------

def gateway_feed(dirs, tmp_path):
    return ObservationFeed(
        kube_context="kind-runtime-lab",
        kind="management_listener",
        path=out(dirs),
        data_dir=tmp_path / "gateway-data",
        data_origin="real",
        environment="lab",
        run_id="run-a",
        heartbeat_path=out(dirs, "heartbeat.json"),
    )


def test_the_gateway_feed_accepts_the_relayed_files_unchanged(origin, dirs, tmp_path):
    origin.record(3)
    make(origin, dirs).run_once()
    value, _ = gateway_feed(dirs, tmp_path).collect()
    assert value["processed"] == 3 and value["accepted"] == 3
    assert value["writer"]["state"] == "running" and value["writer"]["open_gap"] is None


def test_the_gateway_feed_marks_the_writer_stale_once_the_relay_stops_refreshing(origin, dirs, tmp_path):
    origin.record(1)
    real_now = datetime.now(timezone.utc)
    relay = make(origin, dirs, Clock(real_now - timedelta(seconds=60)))  # the heartbeat is already 60 s old
    relay.run_once()
    with pytest.raises(OSError, match="expired"):
        gateway_feed(dirs, tmp_path).collect()


def test_the_gateway_feed_shows_the_lost_stretch_as_the_last_gap_without_failing_the_feed(origin, dirs, tmp_path):
    origin.record(2)
    clock = Clock(datetime.now(timezone.utc))
    relay = make(origin, dirs, clock)
    relay.run_once()
    feed = gateway_feed(dirs, tmp_path)
    feed.collect()
    with open(origin.access, "wb") as handle:
        handle.write(b"")
    origin.record(1)
    relay.run_once()
    value, _ = feed.collect()
    shown = value["writer"]["last_gap"]
    assert value["writer"]["open_gap"] is None
    assert shown["gap_id"] == relay.state["last_gap"]["gap_id"] and shown["closed_at"] is not None
    assert value["accepted"] == 1


# --- engine-node audit-plugin records ------------------------------------------------------

def test_audit_records_are_collected_by_name_and_rotated_backups_are_left_alone(origin, dirs):
    audit = origin.roots["engine_audit"]
    for name, body in (("audit.jsonl", b'{"a":1}\n{"a":2}\n'), ("audit.jsonl.1", b'{"old":1}\n')):
        with open(os.path.join(audit, name), "wb") as handle:
            handle.write(body)
    origin.record(1)
    make(origin, dirs, audit=True).run_once()
    assert (dirs["audit"] / "audit.jsonl").read_bytes() == b'{"a":1}\n{"a":2}\n'
    assert not (dirs["audit"] / "audit.jsonl.1").exists()
    assert provenance(dirs["audit"])[0]["stream"] == "engine_audit/audit.jsonl"


def audit_path(origin, name="audit.jsonl"):
    return os.path.join(origin.roots["engine_audit"], name)


def put(origin, name, items, mode="wb"):
    with open(audit_path(origin, name), mode) as handle:
        handle.write(b"".join(b'{"n":%d}\n' % number for number in items))


def rotate(origin, name="audit.jsonl", keep=3):
    """What the plugin's writer does when the file is full: shift the backups, then rename the live file to .1."""
    base = audit_path(origin, name)
    for index in range(keep - 1, 0, -1):
        if os.path.exists(f"{base}.{index}"):
            os.replace(f"{base}.{index}", f"{base}.{index + 1}")
    os.replace(base, base + ".1")


def copied(dirs, name="audit.jsonl"):
    return [json.loads(line)["n"] for line in (dirs["audit"] / name).read_bytes().splitlines()]


def test_a_rotation_with_nothing_missed_continues_without_a_gap_or_a_new_segment(origin, dirs):
    put(origin, "audit.jsonl", [1, 2])
    relay = make(origin, dirs, audit=True)
    relay.run_once()
    rotate(origin)
    put(origin, "audit.jsonl", [3])
    result = relay.run_once()
    assert result["gaps_open"] == 0 and copied(dirs) == [1, 2, 3]
    assert not (dirs["audit"] / "audit.jsonl.segment-1").exists()


def test_the_unread_end_of_the_rotated_file_is_copied_before_the_new_file_with_no_duplicates(origin, dirs):
    put(origin, "audit.jsonl", [1, 2])
    relay = make(origin, dirs, audit=True)
    relay.run_once()
    put(origin, "audit.jsonl", [3, 4], mode="ab")  # written after the last pull, then the file was rotated
    rotate(origin)
    put(origin, "audit.jsonl", [5, 6])
    result = relay.run_once()
    assert result["gaps_open"] == 0 and copied(dirs) == [1, 2, 3, 4, 5, 6]
    put(origin, "audit.jsonl", [7], mode="ab")
    relay.run_once()
    relay.run_once()
    assert copied(dirs) == [1, 2, 3, 4, 5, 6, 7]
    sources = [(item["source"], item["start"], item["end"]) for item in provenance(dirs["audit"])]
    assert ("audit.jsonl.1", 16, 32) in sources and sources[-1][0] == "audit.jsonl"


def test_two_rotations_between_pulls_still_copy_every_file_in_order(origin, dirs):
    put(origin, "audit.jsonl", [1, 2])
    relay = make(origin, dirs, audit=True)
    relay.run_once()
    put(origin, "audit.jsonl", [3], mode="ab")
    rotate(origin)  # our file is now .1
    put(origin, "audit.jsonl", [4, 5])
    rotate(origin)  # ours is .2, the file nobody has read is .1
    put(origin, "audit.jsonl", [6])
    result = relay.run_once()
    assert result["gaps_open"] == 0 and copied(dirs) == [1, 2, 3, 4, 5, 6]
    relay.run_once()
    assert copied(dirs) == [1, 2, 3, 4, 5, 6]


def test_a_live_file_that_is_briefly_absent_during_rotation_is_not_a_gap(origin, dirs):
    put(origin, "audit.jsonl", [1])
    relay = make(origin, dirs, audit=True)
    relay.run_once()
    put(origin, "audit.jsonl", [2], mode="ab")
    rotate(origin)  # renamed, not yet re-created
    first = relay.run_once()
    assert first["gaps_open"] == 0 and copied(dirs) == [1, 2]
    put(origin, "audit.jsonl", [3])
    second = relay.run_once()
    assert second["gaps_open"] == 0 and copied(dirs) == [1, 2, 3]


def test_a_rotated_file_that_is_gone_is_still_a_new_segment_with_a_gap(origin, dirs):
    put(origin, "audit.jsonl", [1, 2])
    relay = make(origin, dirs, audit=True)
    relay.run_once()
    put(origin, "audit.jsonl", [3], mode="ab")
    rotate(origin)
    os.unlink(audit_path(origin, "audit.jsonl.1"))  # the writer's backup count ran out
    put(origin, "audit.jsonl", [4])
    result = relay.run_once()
    assert result["gaps_open"] == 0 and len(gap_lines(dirs)) == 1
    assert copied(dirs) == [4] and copied(dirs, "audit.jsonl.segment-1") == [1, 2]


def test_a_replaced_file_with_no_rotated_copy_of_the_same_file_is_a_gap(origin, dirs):
    put(origin, "audit.jsonl", [1, 2])
    relay = make(origin, dirs, audit=True)
    relay.run_once()
    put(origin, "replacement.jsonl", [9])
    os.replace(audit_path(origin, "replacement.jsonl"), audit_path(origin))
    put(origin, "audit.jsonl.1", [7, 8])  # a different file under the backup name
    result = relay.run_once()
    assert result["gaps_open"] == 0 and len(gap_lines(dirs)) == 1 and copied(dirs) == [9]
    assert gap_lines(dirs)[0]["cause"]["name"] == "source_replaced"


def test_a_large_rotated_remainder_is_copied_over_several_cycles_without_duplicates(origin, dirs, monkeypatch):
    monkeypatch.setattr(relay_mod, "ROTATION_CHUNKS", 2)
    monkeypatch.setattr(reader, "MAX_READ", 64)
    put(origin, "audit.jsonl", [1])
    relay = make(origin, dirs, audit=True)
    relay.run_once()
    put(origin, "audit.jsonl", range(2, 40), mode="ab")
    rotate(origin)
    put(origin, "audit.jsonl", range(40, 80))
    rotate(origin)
    put(origin, "audit.jsonl", [100])
    cycles = 0
    while copied(dirs)[-1] != 100 and cycles < 30:
        before = (dirs["audit"] / "audit.jsonl").stat().st_size
        relay.run_once()
        assert (dirs["audit"] / "audit.jsonl").stat().st_size - before <= 2 * 64  # one cycle's catch-up budget
        cycles += 1
    assert 2 < cycles < 30 and copied(dirs) == [*range(1, 80), 100]
    relay.run_once()
    assert copied(dirs) == [*range(1, 80), 100]


def test_a_backup_that_changes_while_it_is_being_copied_falls_back_to_a_gap(origin, dirs):
    put(origin, "audit.jsonl", [1, 2])
    relay = make(origin, dirs, audit=True)
    relay.run_once()
    put(origin, "audit.jsonl", [3], mode="ab")
    rotate(origin)
    put(origin, "audit.jsonl", [4])
    inner, state = relay.fetch, {"lists": 0}

    def racing(args, stdin=None):
        answer = inner(args, stdin)
        if args[0] == "list":
            state["lists"] += 1
        if args[0] == "list" and state["lists"] == 2:  # the first listing finds the audit files, the second one is the rotation chain
            rotate(origin)  # the backups shift again right after the listing was taken
            put(origin, "audit.jsonl", [5])
        return answer

    relay.fetch = racing
    result = relay.run_once()
    assert result["gaps_open"] == 0 and len(gap_lines(dirs)) == 1 and result["ok"] is True
    assert copied(dirs)[-1] == 5 and all(copied(dirs).count(item) == 1 for item in copied(dirs))


def test_a_backup_that_vanishes_after_it_was_listed_is_a_gap_not_a_silent_skip(origin, dirs):
    put(origin, "audit.jsonl", [1, 2])
    relay = make(origin, dirs, audit=True)
    relay.run_once()
    put(origin, "audit.jsonl", [3], mode="ab")
    rotate(origin)
    put(origin, "audit.jsonl", [4])
    inner, state = relay.fetch, {"lists": 0}

    def racing(args, stdin=None):
        answer = inner(args, stdin)
        if args[0] == "list":
            state["lists"] += 1
            if state["lists"] == 2:
                os.unlink(audit_path(origin, "audit.jsonl.1"))
        return answer

    relay.fetch = racing
    result = relay.run_once()
    assert result["gaps_open"] == 0 and len(gap_lines(dirs)) == 1 and copied(dirs) == [4]


def test_a_rotated_file_that_ends_in_a_partial_line_loses_only_that_line_and_says_so(origin, dirs):
    put(origin, "audit.jsonl", [1])
    relay = make(origin, dirs, audit=True)
    relay.run_once()
    with open(audit_path(origin), "ab") as handle:
        handle.write(b'{"n":2}\n{"n":')
    rotate(origin)
    put(origin, "audit.jsonl", [4])
    result = relay.run_once()
    assert copied(dirs) == [1, 2, 4] and result["gaps_open"] == 0
    assert [g["cause"] for g in gap_lines(dirs)] == [{"name": "source_rotated", "error": "PartialLine"}]


def test_per_process_files_are_separate_streams_and_their_backups_are_not(origin, dirs):
    names = ("engine.api.pid11.jsonl", "engine.worker.pid12.jsonl")
    for number, name in enumerate(names):
        put(origin, name, [number * 10 + 1, number * 10 + 2])
    relay = make(origin, dirs, audit=True)
    relay.run_once()
    for number, name in enumerate(names):
        put(origin, name, [number * 10 + 3], mode="ab")
    rotate(origin, names[1])
    put(origin, names[1], [14])
    relay.run_once()
    assert copied(dirs, names[0]) == [1, 2, 3] and copied(dirs, names[1]) == [11, 12, 13, 14]
    assert sorted(key for key in relay.state["streams"] if key.startswith("engine_audit/")) == [f"engine_audit/{n}" for n in names]
    assert relay.run_once()["gaps_open"] == 0


def test_the_real_plugin_writer_rotating_many_times_is_relayed_whole_and_in_order(origin, dirs):
    from serving_runtime.audit_plugin.plugin import AuditSpanWriter, WriterOptions

    path = audit_path(origin, "engine.api.pid42.jsonl")
    relay = make(origin, dirs, audit=True)
    expected = []
    with AuditSpanWriter(path, max_bytes=600, backup_count=3, options=WriterOptions(async_write=False)) as writer:
        relay.run_once()  # the relay sees the stream before its first rotation; older backups are not copied by design
        for batch in range(12):
            for item in range(3):
                request_id = f"req-{batch}-{item}"
                expected.append(request_id)
                assert writer.write_span(stage="s", request_id=request_id, start_mono_ns=1, end_mono_ns=2,
                                         start_wall="2026-12-02T00:00:00Z", end_wall="2026-12-02T00:00:01Z")
            relay.run_once()
        relay.run_once()
    got = [json.loads(line).get("request_id") for line in (dirs["audit"] / "engine.api.pid42.jsonl").read_bytes().splitlines()]
    assert got == expected and relay.run_once()["gaps_open"] == 0
    assert not list(dirs["audit"].glob("*.segment-*"))
    assert any(name.endswith(".jsonl.1") for name in os.listdir(origin.roots["engine_audit"]))


def test_audit_collection_is_off_when_no_audit_directory_is_given(origin, dirs):
    with open(os.path.join(origin.roots["engine_audit"], "audit.jsonl"), "wb") as handle:
        handle.write(b'{"a":1}\n')
    make(origin, dirs).run_once()
    assert not any(call[0] == "list" for call in origin.calls)


def test_an_absent_audit_directory_on_the_engine_node_is_not_a_failure(origin, dirs):
    os.rmdir(origin.roots["engine_audit"])
    result = make(origin, dirs, audit=True).run_once()
    assert result["failures"] == [] and result["ok"] is True


def four_generations(origin, dirs):
    """The relay has read [1]; before its next cycle the writer rotated three times: .3=[1] .2=[2] .1=[3], live=[4]."""
    put(origin, "audit.jsonl", [1])
    relay = make(origin, dirs, audit=True)
    relay.run_once()
    for number in (2, 3, 4):
        rotate(origin)
        put(origin, "audit.jsonl", [number])
    return relay


def test_rotations_with_every_backup_still_there_continue_without_a_gap(origin, dirs):
    relay = four_generations(origin, dirs)
    result = relay.run_once()
    assert copied(dirs) == [1, 2, 3, 4] and result["gaps_open"] == 0


@pytest.mark.parametrize("missing, expected", [(2, [1, 3, 4]), (1, [1, 2, 4])])
def test_a_backup_generation_that_is_gone_before_it_was_copied_is_a_gap(origin, dirs, missing, expected):
    relay = four_generations(origin, dirs)
    os.unlink(audit_path(origin, f"audit.jsonl.{missing}"))
    result = relay.run_once()
    assert copied(dirs) == expected and result["gaps_open"] == 0
    assert [(g["cause"]["name"], g["cause"]["error"]) for g in gap_lines(dirs)] == [("source_rotated", "MissingGeneration")]


def test_two_missing_newest_generations_are_one_hole_and_one_line(origin, dirs):
    relay = four_generations(origin, dirs)
    os.unlink(audit_path(origin, "audit.jsonl.2"))
    os.unlink(audit_path(origin, "audit.jsonl.1"))
    result = relay.run_once()
    assert copied(dirs) == [1, 4] and result["gaps_open"] == 0
    assert [g["cause"]["error"] for g in gap_lines(dirs)] == ["MissingGeneration"], "one hole, one line"


def test_a_missing_generation_is_found_even_when_the_copy_takes_several_cycles(origin, dirs, monkeypatch):
    monkeypatch.setattr(relay_mod, "ROTATION_CHUNKS", 2)
    monkeypatch.setattr(reader, "MAX_READ", 64)
    put(origin, "audit.jsonl", [1])
    relay = make(origin, dirs, audit=True)
    relay.run_once()
    put(origin, "audit.jsonl", range(2, 40), mode="ab")
    rotate(origin)
    put(origin, "audit.jsonl", range(40, 80))
    rotate(origin)
    put(origin, "audit.jsonl", [100])
    rotate(origin)
    put(origin, "audit.jsonl", [200])
    os.unlink(audit_path(origin, "audit.jsonl.2"))  # the 40..79 generation
    for _ in range(40):
        relay.run_once()
        if copied(dirs)[-1] == 200:
            break
    assert copied(dirs) == [*range(1, 40), 100, 200]
    assert [g["cause"]["error"] for g in gap_lines(dirs)] == ["MissingGeneration"], "the hole is recorded, not skipped"


def test_a_cut_listing_is_reported_and_the_newest_files_are_still_copied(origin, dirs, monkeypatch):
    monkeypatch.setenv(reader.LIMIT_ENV, "2")
    base = 1_700_000_000
    for index, name in enumerate(("a.engine.pid1.jsonl", "a.engine.pid2.jsonl", "a.engine.pid3.jsonl")):
        put(origin, name, [index + 1])
        os.utime(audit_path(origin, name), ns=((base + index) * 10**9,) * 2)
    origin.record(1)
    relay = make(origin, dirs, audit=True)
    result = relay.run_once()
    assert result["failures"] == ["AUDIT_LIST_TRUNCATED"] and result["ok"] is False
    assert result["heartbeat_refreshed"] is True
    assert sorted(p.name for p in dirs["audit"].glob("*.jsonl") if p.name != "relay-provenance.jsonl") == [
        "a.engine.pid2.jsonl", "a.engine.pid3.jsonl"]


def test_a_file_that_fell_out_of_a_cut_listing_is_still_followed_once_known(origin, dirs, monkeypatch):
    put(origin, "a.engine.pid1.jsonl", [1])
    relay = make(origin, dirs, audit=True)
    relay.run_once()
    monkeypatch.setenv(reader.LIMIT_ENV, "1")
    put(origin, "a.engine.pid2.jsonl", [9])
    os.utime(audit_path(origin, "a.engine.pid2.jsonl"), ns=(2 * 10**18,) * 2)
    put(origin, "a.engine.pid1.jsonl", [2], mode="ab")
    relay.run_once()
    assert copied(dirs, "a.engine.pid1.jsonl") == [1, 2] and copied(dirs, "a.engine.pid2.jsonl") == [9]


def test_a_listing_that_fits_is_not_reported(origin, dirs, monkeypatch):
    monkeypatch.setenv(reader.LIMIT_ENV, "3")
    for name in ("a.jsonl", "b.jsonl", "c.jsonl"):
        put(origin, name, [1])
    result = make(origin, dirs, audit=True).run_once()
    assert result["failures"] == [] and result["ok"] is True


def test_an_older_reader_without_the_truncation_fields_is_not_reported(origin, dirs):
    put(origin, "a.jsonl", [1])
    relay = make(origin, dirs, audit=True)
    real = relay.fetch

    def fetch(args, stdin=None):
        answer = real(args, stdin)
        if args[0] == "list":
            for key in ("truncated", "total", "limit"):
                answer.pop(key, None)
        return answer

    relay.fetch = fetch
    assert relay.run_once()["failures"] == []


# --- audit-plugin slot files (fixed size, overwritten in place) -------------------------------

SLOT_BYTES = 64 * 1024
SLOT_NAME = "audit.engine.pid4242.slots"


def slot_body(tag, size=SLOT_BYTES):
    unit = b"slot-%d|" % tag
    return (unit * (size // len(unit) + 1))[:size]


def put_slots(origin, name=SLOT_NAME, tag=1, size=SLOT_BYTES):
    """The plugin keeps one fixed-size file per process and overwrites it in place."""
    body = slot_body(tag, size)[:size]
    path = audit_path(origin, name)
    with open(path, "r+b" if os.path.exists(path) else "wb") as handle:
        handle.write(body)
    return body


def slot_calls(origin):
    return [call for call in origin.calls if call[:2] == ["read", "engine_audit"] and call[2].endswith(".slots")]


def test_slot_files_are_never_appended_like_a_record_stream(origin, dirs):
    put(origin, "audit.engine.pid4242.jsonl", [1, 2])
    put_slots(origin)
    origin.record(1)
    relay = make(origin, dirs, audit=True)
    relay.run_once()
    assert sorted(relay.state["streams"]) == ["engine_audit/audit.engine.pid4242.jsonl", "management_access/access.jsonl"]
    assert copied(dirs, "audit.engine.pid4242.jsonl") == [1, 2]
    assert all(entry["stream"] != f"engine_audit/{SLOT_NAME}" for entry in provenance(dirs["audit"]))
    assert not list(dirs["audit"].glob("*.segment-*"))


def test_only_jsonl_names_are_appended(origin, dirs):
    put(origin, "audit.engine.pid1.jsonl", [1])
    for name in ("notes.txt", "audit.engine.pid1.slots.tmp"):
        with open(audit_path(origin, name), "wb") as handle:
            handle.write(b"x\n")
    relay = make(origin, dirs, audit=True)
    relay.run_once()
    assert sorted(k for k in relay.state["streams"] if k.startswith("engine_audit/")) == ["engine_audit/audit.engine.pid1.jsonl"]
    assert not (dirs["audit"] / "notes.txt").exists()


def test_a_stream_state_left_by_an_older_relay_for_a_slot_file_is_not_followed(origin, dirs):
    put_slots(origin)
    relay = make(origin, dirs, audit=True)
    relay.state["streams"][f"engine_audit/{SLOT_NAME}"] = {"segment": 1, "inode": 1, "offset": 10, "head_b64": ""}
    relay.run_once()
    assert not any(call[:2] == ["read", "engine_audit"] and call[2].endswith(".slots") and call[3] != "0" for call in origin.calls)
    assert not list(dirs["audit"].glob("*.segment-*"))


def test_a_slot_file_is_copied_whole_to_the_same_name_and_overwritten_every_cycle(origin, dirs):
    first = put_slots(origin, tag=1)
    relay = make(origin, dirs, audit=True)
    result = relay.run_once()
    target = dirs["audit"] / SLOT_NAME
    assert result["ok"] is True and target.read_bytes() == first and oct(target.stat().st_mode & 0o777) == "0o640"
    second = put_slots(origin, tag=2)
    relay.run_once()
    assert target.read_bytes() == second and len(second) == SLOT_BYTES
    assert not [n for n in os.listdir(dirs["audit"]) if n.endswith(".tmp")]
    assert len(slot_calls(origin)) == 2, "one read per file per cycle"


def test_a_slot_changed_beyond_the_first_4kib_still_reaches_the_control_node(origin, dirs):
    """Same inode, same size, same first 4 KiB: only the whole-file snapshot can see this change."""
    path = audit_path(origin, SLOT_NAME)
    first = put_slots(origin, tag=1)
    relay = make(origin, dirs, audit=True)
    relay.run_once()
    before = os.stat(path)
    for offset in (4096, 20000, SLOT_BYTES - 1):
        with open(path, "r+b") as handle:
            handle.seek(offset)
            handle.write(b"\xee")
        changed = bytearray(first)
        for at in (4096, 20000, SLOT_BYTES - 1):
            if at <= offset:
                changed[at] = 0xEE
        result = relay.run_once()
        assert result["ok"] is True and result["gaps_open"] == 0
        assert (dirs["audit"] / SLOT_NAME).read_bytes() == bytes(changed)
        assert (dirs["audit"] / SLOT_NAME).read_bytes()[:4096] == first[:4096]
    after = os.stat(path)
    assert (before.st_ino, before.st_size) == (after.st_ino, after.st_size)


def test_each_slot_copy_records_where_it_came_from_beside_it(origin, dirs):
    body = put_slots(origin)
    clock = Clock()
    make(origin, dirs, clock, audit=True).run_once()
    note = json.loads((dirs["audit"] / f"{SLOT_NAME}.relay.json").read_text())
    assert note["node"] == NODE and note["trust"] == relay_mod.TRUST and note["transport"] == relay_mod.TRANSPORT
    assert note["size"] == SLOT_BYTES and note["sha256"] == hashlib.sha256(body).hexdigest()
    assert note["received_at"] == clock.now.isoformat() and note["origin_node_time_ns"] > 10**18


def test_the_last_slot_arrives_in_the_cycle_after_the_engine_dies(origin, dirs):
    put_slots(origin, tag=1)
    relay = make(origin, dirs, audit=True)
    relay.run_once()
    last = put_slots(origin, tag=2)  # written just before the process was killed
    origin.beat(age_s=60, state="stopped")
    result = relay.run_once()
    assert (dirs["audit"] / SLOT_NAME).read_bytes() == last
    assert result["ok"] is True and result["slots_copied"] == 1
    relay.run_once()  # the file stays on the engine node; later cycles keep the same last slot
    assert (dirs["audit"] / SLOT_NAME).read_bytes() == last


def test_slots_of_every_process_are_copied_including_those_of_dead_ones(origin, dirs):
    bodies = {n: put_slots(origin, n, tag=i) for i, n in enumerate((
        "a.engine.pid1.slots", "a.engine.pid1.prev-20261203T081559Z.slots",
        "a.engine.pid2.slots", "a.plugin.pid3.slots",
    ))}
    relay = make(origin, dirs, audit=True)
    assert relay.run_once()["slots_copied"] == 4
    assert {n: (dirs["audit"] / n).read_bytes() for n in bodies} == bodies
    assert (dirs["audit"] / "a.engine.pid1.prev-20261203T081559Z.slots.relay.json").is_file()


def test_a_cycle_that_cannot_reach_the_node_leaves_the_old_slot_copy_alone(origin, dirs):
    old = put_slots(origin, tag=1)
    relay = make(origin, dirs, audit=True)
    relay.run_once()
    put_slots(origin, tag=2)
    origin.down = "TIMEOUT"
    result = relay.run_once()
    assert result["transport_failed"] is True and (dirs["audit"] / SLOT_NAME).read_bytes() == old
    assert result["failures"] == ["TIMEOUT"] and len(slot_calls(origin)) == 1, "no slot read is tried once the hop is known to be down"
    origin.down = None
    relay.run_once()
    assert (dirs["audit"] / SLOT_NAME).read_bytes() == slot_body(2)[:SLOT_BYTES]


@pytest.mark.parametrize("size", [0, 100, SLOT_BYTES - 1, SLOT_BYTES + 1])
def test_a_slot_file_of_the_wrong_size_is_refused_and_the_old_copy_stays(origin, dirs, size):
    old = put_slots(origin, "good.engine.pid1.slots", tag=1)
    relay = make(origin, dirs, audit=True)
    relay.run_once()
    with open(audit_path(origin, "good.engine.pid1.slots"), "wb") as handle:
        handle.write(slot_body(9, size)[:size])
    result = relay.run_once()
    assert result["failures"] == ["BAD_SLOTS"] and result["ok"] is False
    assert (dirs["audit"] / "good.engine.pid1.slots").read_bytes() == old


def test_one_bad_slot_file_does_not_stop_the_others_or_the_heartbeat(origin, dirs):
    with open(audit_path(origin, "a.engine.pid1.slots"), "wb") as handle:
        handle.write(b"short")
    body = put_slots(origin, "b.engine.pid2.slots", tag=3)
    result = make(origin, dirs, audit=True).run_once()
    assert result["failures"] == ["BAD_SLOTS"] and result["slots_copied"] == 1
    assert (dirs["audit"] / "b.engine.pid2.slots").read_bytes() == body and not (dirs["audit"] / "a.engine.pid1.slots").exists()
    assert out(dirs, "heartbeat.json").exists()


def test_a_hop_failure_while_reading_slots_stops_that_cycle_without_opening_a_stream_gap(origin, dirs):
    first = put_slots(origin, "a.engine.pid1.slots", tag=1)
    put_slots(origin, "b.engine.pid2.slots", tag=2)
    origin.record(1)
    relay = make(origin, dirs, audit=True)
    relay.run_once()
    put_slots(origin, "a.engine.pid1.slots", tag=5)
    real, reads = relay.fetch, []

    def fetch(args, stdin=None):
        if args[:2] == ["read", "engine_audit"] and args[2].endswith(".slots"):
            reads.append(args[2])
            raise relay_mod.PullFailure("TIMEOUT")
        return real(args, stdin)

    relay.fetch = fetch
    result = relay.run_once()
    assert result["failures"] == ["TIMEOUT"] and reads == ["a.engine.pid1.slots"]
    assert result["transport_failed"] is False and relay.state["gaps"] == []
    assert (dirs["audit"] / "a.engine.pid1.slots").read_bytes() == first


def test_a_slot_file_removed_from_the_engine_node_is_no_longer_read_but_its_copy_is_kept(origin, dirs):
    body = put_slots(origin)
    relay = make(origin, dirs, audit=True)
    relay.run_once()
    os.unlink(audit_path(origin, SLOT_NAME))
    reads_before = len(slot_calls(origin))
    result = relay.run_once()
    assert result["ok"] is True and len(slot_calls(origin)) == reads_before
    assert (dirs["audit"] / SLOT_NAME).read_bytes() == body


def test_an_answer_that_is_not_valid_base64_is_refused_like_a_wrong_size(origin, dirs):
    put_slots(origin)
    relay = make(origin, dirs, audit=True)
    real = relay.fetch

    def fetch(args, stdin=None):
        answer = real(args, stdin)
        if args[:2] == ["read", "engine_audit"] and args[2].endswith(".slots"):
            answer["data_b64"] = "!!not base64!!"
        return answer

    relay.fetch = fetch
    result = relay.run_once()
    assert result["failures"] == ["BAD_SLOTS"] and not (dirs["audit"] / SLOT_NAME).exists()


def test_a_slot_file_that_vanishes_between_the_listing_and_the_read_is_skipped_quietly(origin, dirs):
    put_slots(origin)
    relay = make(origin, dirs, audit=True)
    real = relay.fetch

    def fetch(args, stdin=None):
        if args[:2] == ["read", "engine_audit"] and args[2].endswith(".slots"):
            os.unlink(audit_path(origin, SLOT_NAME))
        return real(args, stdin)

    relay.fetch = fetch
    result = relay.run_once()
    assert result["ok"] is True and result["slots_copied"] == 0 and not (dirs["audit"] / SLOT_NAME).exists()


def test_an_unwritable_slot_destination_is_an_output_failure_not_a_crash(origin, dirs):
    put_slots(origin)
    (dirs["audit"] / SLOT_NAME).mkdir()
    result = make(origin, dirs, audit=True).run_once()
    assert result["failures"] == ["OUTPUT_UNSAFE"] and result["ok"] is False


def test_slot_files_are_not_read_when_no_audit_directory_is_given(origin, dirs):
    put_slots(origin)
    make(origin, dirs).run_once()
    assert not slot_calls(origin)


def test_a_slot_failure_does_not_hold_back_the_heartbeat_or_the_stream_copies(origin, dirs):
    put(origin, "audit.engine.pid1.jsonl", [1, 2, 3])
    with open(audit_path(origin, "audit.engine.pid1.slots"), "wb") as handle:
        handle.write(b"short")
    origin.record(1)
    relay = make(origin, dirs, audit=True)
    result = relay.run_once()
    assert result["failures"] == ["BAD_SLOTS"] and result["heartbeat_refreshed"] is True
    assert copied(dirs, "audit.engine.pid1.jsonl") == [1, 2, 3]
    assert relay.state["last_ok_at"] is not None


# --- the kubectl hop -------------------------------------------------------------------------

def pod_list(*pods):
    return json.dumps({"items": [
        {"metadata": {"name": name}, "spec": {"nodeName": node},
         "status": {"phase": phase, "conditions": [{"type": "Ready", "status": ready}]}}
        for name, node, phase, ready in pods
    ]})


class FakeRun:
    def __init__(self, *replies):
        self.replies, self.commands = list(replies), []

    def __call__(self, command, **kwargs):
        self.commands.append((list(command), kwargs))
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return subprocess.CompletedProcess(command, reply[0], reply[1], reply[2])


def answer(**extra):
    return json.dumps({"schema": reader.SCHEMA, "ok": True, "node_time_ns": 1, **extra})


def kubectl_fetch(run):
    return relay_mod.KubectlFetch(context="ctx", namespace="serving-lab", node=NODE, runner=run, timeout_s=7)


def test_kubectl_fetch_finds_the_ready_agent_on_the_node_and_execs_the_reader():
    run = FakeRun((0, pod_list(("other", "node-x", "Running", "True"), ("agent-1", NODE, "Running", "True")), ""), (0, answer(), ""))
    assert kubectl_fetch(run)(["read", "gpu_status", "gpu-state.json", "0", "10"])["ok"] is True
    find, execute = run.commands[0][0], run.commands[1][0]
    assert find[:5] == ["kubectl", "--context", "ctx", "-n", "serving-lab"] and "app=byul-node-agent" in find
    assert execute[:7] == ["kubectl", "--context", "ctx", "-n", "serving-lab", "exec", "agent-1"]
    assert execute[execute.index("--") + 1:] == ["python", "-I", "-B", "/opt/byul/runtime/tools/node_agent_reader.py", "read", "gpu_status", "gpu-state.json", "0", "10"]
    assert run.commands[1][1]["timeout"] == 7 and run.commands[1][1]["capture_output"] is True


def test_kubectl_fetch_returns_the_reader_refusal_even_when_exec_exits_nonzero():
    run = FakeRun((0, pod_list(("agent-1", NODE, "Running", "True")), ""), (1, json.dumps({"schema": reader.SCHEMA, "ok": False, "code": "ABSENT", "node_time_ns": 1}), "command terminated"))
    assert kubectl_fetch(run)(["check"])["code"] == "ABSENT"


@pytest.mark.parametrize("pods", [[], [("a", "node-x", "Running", "True")], [("a", NODE, "Running", "False")], [("a", NODE, "Pending", "True")]])
def test_no_ready_agent_on_the_node_is_a_failure(pods):
    with pytest.raises(relay_mod.PullFailure) as caught:
        kubectl_fetch(FakeRun((0, pod_list(*pods), "")))(["check"])
    assert caught.value.code == "AGENT_NOT_FOUND"


@pytest.mark.parametrize("reply, code", [
    (subprocess.TimeoutExpired("kubectl", 7), "TIMEOUT"),
    (FileNotFoundError("kubectl"), "KUBECTL_MISSING"),
    ((1, "", "Error from server: secret-looking text"), "BAD_RESPONSE"),
    ((0, "not json", ""), "BAD_RESPONSE"),
    ((0, json.dumps({"schema": "other/1.0", "ok": True}), ""), "BAD_RESPONSE"),
    ((0, json.dumps([1]), ""), "BAD_RESPONSE"),
])
def test_exec_problems_become_short_codes_without_kubectl_text(reply, code):
    run = FakeRun((0, pod_list(("agent-1", NODE, "Running", "True")), ""), reply)
    with pytest.raises(relay_mod.PullFailure) as caught:
        kubectl_fetch(run)(["check"])
    assert caught.value.code == code and "secret-looking" not in str(caught.value)


def test_the_agent_pod_is_looked_up_again_after_a_failure():
    run = FakeRun(
        (0, pod_list(("agent-1", NODE, "Running", "True")), ""), (1, "", ""),
        (0, pod_list(("agent-2", NODE, "Running", "True")), ""), (0, answer(), ""),
    )
    fetch = kubectl_fetch(run)
    with pytest.raises(relay_mod.PullFailure):
        fetch(["check"])
    fetch(["check"])
    assert run.commands[3][0][run.commands[3][0].index("exec") + 1] == "agent-2"


def pinned_agent(name="agent-1", node=NODE, label="byul-node-agent", ready="True"):
    doc = json.loads(pod_list((name, node, "Running", ready)))["items"][0]
    doc["metadata"]["labels"] = {"app": label}
    return json.dumps(doc)


def test_pinned_agent_retries_only_the_named_pod():
    run = FakeRun((0, pinned_agent(), ""), (1, "", ""), (0, pinned_agent(), ""), (0, answer(), ""))
    fetch = relay_mod.NamedKubectlFetch("agent-1", context="ctx", namespace="serving-lab", node=NODE, runner=run)
    with pytest.raises(relay_mod.PullFailure):
        fetch(["check"])
    assert fetch(["check"])["ok"] is True
    assert [command[5:9] for command, _ in run.commands[::2]] == [
        ["get", "pod", "agent-1", "-o"], ["get", "pod", "agent-1", "-o"],
    ]
    assert all(command[5:7] == ["exec", "agent-1"] for command, _ in run.commands[1::2])


@pytest.mark.parametrize("reply", [
    (1, "", "NotFound"), (0, pinned_agent(name="another"), ""),
    (0, pinned_agent(node="wrong-node"), ""), (0, pinned_agent(label="another"), ""),
    (0, pinned_agent(ready="False"), ""),
])
def test_pinned_agent_refuses_unverified_pod_without_discovery(reply):
    run = FakeRun(reply)
    fetch = relay_mod.NamedKubectlFetch("agent-1", context="ctx", namespace="serving-lab", node=NODE, runner=run)
    with pytest.raises(relay_mod.PullFailure):
        fetch(["check"])
    assert len(run.commands) == 1 and run.commands[0][0][5:8] == ["get", "pod", "agent-1"]


def test_stable_agent_recovers_with_same_name_and_controller_after_pod_uid_changes():
    def pod(uid, owner="stateful-controller"):
        reply = json.loads(pinned_agent(name="byul-node-agent-0"))
        reply["metadata"].update(uid=uid, ownerReferences=[
            {"kind": "StatefulSet", "name": "byul-node-agent", "uid": owner, "controller": True},
        ])
        return (0, json.dumps(reply), "")

    success = (0, answer(), "")
    run = FakeRun(pod("old"), success, pod("new"),
                  (1, "", "not ready"),
                  pod("new"), success, pod("new"),
                  pod("forged", "unexpected-controller"))
    fetch = relay_mod.NamedKubectlFetch("byul-node-agent-0", controller_uid="stateful-controller",
                                       context="ctx", namespace="serving-lab", node=NODE, runner=run)
    for code in ("AGENT_GENERATION_CHANGED", "AGENT_LOOKUP_FAILED"):
        with pytest.raises(relay_mod.PullFailure, match=code):
            fetch(["check"])
    assert fetch(["check"])["ok"] is True
    with pytest.raises(relay_mod.PullFailure, match="AGENT_CONTROLLER_MISMATCH"):
        fetch(["check"])
    assert all(command[5:8] == ["get", "pod", "byul-node-agent-0"]
               or command[5:7] == ["exec", "byul-node-agent-0"] for command, _ in run.commands)


@pytest.mark.parametrize("rotation", ["none", "retained", "missing"])
def test_token_refresh_and_agent_replacement_resume_from_saved_offset(origin, dirs, tmp_path, rotation):
    projected, credential = bootstrap(tmp_path)
    accepted_token = projected.read_text()
    pod_uid = "before"

    def run(command, **kwargs):
        current = json.loads(credential.read_text())["users"][0]["user"]["token"]
        if current != accepted_token:
            return subprocess.CompletedProcess(command, 1, "", "Error from server (Unauthorized): expired fixture token")
        if command[5] == "get":
            assert command[5:8] == ["get", "pod", "byul-node-agent-0"]
            if pod_uid is None:
                return subprocess.CompletedProcess(command, 1, "", "not ready")
            doc = json.loads(pinned_agent(name="byul-node-agent-0"))
            doc["metadata"].update(uid=pod_uid, ownerReferences=[
                {"controller": True, "kind": "StatefulSet", "name": "byul-node-agent", "uid": "same-controller"},
            ])
            return subprocess.CompletedProcess(command, 0, json.dumps(doc), "")
        assert command[5:7] == ["exec", "byul-node-agent-0"]
        reader_args = command[command.index("/opt/byul/runtime/tools/node_agent_reader.py") + 1:]
        return subprocess.CompletedProcess(command, 0, json.dumps(origin(reader_args)), "")

    transport = relay_mod.NamedKubectlFetch("byul-node-agent-0", controller_uid="same-controller",
                                            context="ctx", namespace="test", node=NODE, runner=run)
    clock = Clock()
    audit = rotation != "none"
    if audit:
        put(origin, "audit.jsonl", [1])
    relay = make(transport, dirs, clock, audit=audit)
    origin.record(2)
    assert relay.run_once()["ok"]
    old_bytes = out(dirs).read_bytes()
    accepted_token = token(600)
    pod_uid = None
    origin.record(3)
    clock.advance(2)
    rejected = relay.run_once()
    assert rejected["transport_failed"]
    assert rejected["failures"] == ["AGENT_AUTHENTICATION_REJECTED"]
    assert out(dirs).read_bytes() == old_bytes
    gap = relay.state["gaps"][0]

    projected.write_text(accepted_token)
    changed, _ = mirror.sync(projected, credential)
    assert changed
    clock.advance(2)
    assert relay.run_once()["transport_failed"]
    assert relay.state["gaps"][0]["gap_id"] == gap["gap_id"]
    assert out(dirs).read_bytes() == old_bytes

    if audit:
        put(origin, "audit.jsonl", [2], "ab")
        for generation in (3, 4):
            rotate(origin)
            put(origin, "audit.jsonl", [generation])
        if rotation == "missing":
            os.unlink(audit_path(origin, "audit.jsonl.1"))
        assert copied(dirs) == [1]
        relay = make(transport, dirs, clock, audit=True)
    pod_uid = "after"
    clock.advance(2)
    assert relay.run_once()["ok"]
    assert out(dirs).read_bytes() == Path(origin.access).read_bytes()
    if not audit:
        assert relay.state["last_gap"]["backfill"] == "resumed_from_saved_offset"
    else:
        assert make(transport, dirs, clock, audit=True).run_once()["gaps_open"] == 0
        assert copied(dirs) == ([1, 2, 4] if rotation == "missing" else [1, 2, 3, 4])
        events = gap_lines(dirs)
        opened, closed = [g for g in events if g["stream"] is None]
        assert opened["gap_id"] == closed["gap_id"] == gap["gap_id"]
        assert opened["closed_at"] is None and closed["closed_at"] == clock().isoformat()
        losses = [g["cause"]["error"] for g in events if g["stream"] is not None]
        assert losses == (["MissingGeneration"] if rotation == "missing" else [])
    assert relay.state["reconnect_count"] == 1


def test_reconnect_keeps_transport_gap_open_while_saved_offset_backlog_remains(origin, dirs, monkeypatch):
    clock = Clock()
    relay = make(origin, dirs, clock)
    origin.record(1)
    assert relay.run_once()["ok"]
    origin.down = "AGENT_NOT_FOUND"
    clock.advance(2)
    assert relay.run_once()["transport_failed"]
    gap_id = relay.state["gaps"][0]["gap_id"]

    origin.down = None
    origin.record(6)
    # Bound only the management stream's read size; heartbeat reads remain whole.
    real_fetch = relay.fetch
    one_line = str(max(map(len, Path(origin.access).read_bytes().splitlines(keepends=True))))

    def bounded_fetch(args):
        if args[:3] == ["read", *relay_mod.MANAGEMENT_STREAM]:
            args = [*args[:4], one_line, *args[5:]]
        return real_fetch(args)

    relay.fetch = bounded_fetch
    monkeypatch.setattr(relay_mod, "MAX_CHUNKS", 1)
    clock.advance(2)
    recovered = relay.run_once()
    assert recovered["transport_failed"] is False
    assert out(dirs).read_bytes() != Path(origin.access).read_bytes()
    assert relay.state["gaps"][0]["gap_id"] == gap_id
    assert relay.state["reconnect_count"] == 0

    for _ in range(20):
        if not relay.state["gaps"]:
            break
        clock.advance(2)
        relay.run_once()
    assert relay.state["gaps"] == []
    assert relay.state["last_gap"]["gap_id"] == gap_id
    assert relay.state["reconnect_count"] == 1
    assert out(dirs).read_bytes() == Path(origin.access).read_bytes()


# --- command line ----------------------------------------------------------------------------

def run_main(argv, **kwargs):
    out_ = io.StringIO()
    with redirect_stdout(out_):
        code = relay_mod.main(argv, **kwargs)
    return code, out_.getvalue()


def test_once_runs_a_single_cycle_and_prints_a_summary_without_paths_or_tokens(origin, dirs):
    origin.record(1)
    argv = ["run", "--once", "--context", "ctx", "--namespace", "ns", "--node", NODE, "--management-dir", str(dirs["management"]),
            "--state-dir", str(dirs["state"]), "--expect-uid", str(os.geteuid())]
    code, text = run_main(argv, fetch=origin)
    summary = json.loads(text)
    assert code == 0 and summary["ok"] is True and summary["node"] == NODE
    assert str(dirs["management"]) not in text and "ctx" not in text
    assert out(dirs).exists()


def test_cli_passes_approved_pod_to_transport(monkeypatch, origin, dirs):
    names = []

    def named(name, **_options):
        names.append(name)
        return origin

    monkeypatch.setattr(relay_mod, "NamedKubectlFetch", named)
    origin.record(1)
    code, text = run_main([
        "run", "--once", "--context", "ctx", "--namespace", "serving-lab", "--node", NODE,
        "--agent-pod", "agent-1", "--management-dir", str(dirs["management"]),
        "--state-dir", str(dirs["state"]), "--expect-uid", str(os.geteuid()),
    ])
    assert code == 0 and json.loads(text)["ok"] and names == ["agent-1"]


def test_a_failed_cycle_exits_nonzero(origin, dirs):
    origin.down = "TIMEOUT"
    argv = ["run", "--once", "--context", "ctx", "--namespace", "ns", "--node", NODE, "--management-dir", str(dirs["management"]),
            "--state-dir", str(dirs["state"]), "--expect-uid", str(os.geteuid())]
    code, text = run_main(argv, fetch=origin)
    assert code == 1 and json.loads(text)["ok"] is False


@pytest.mark.parametrize("argv", [
    [], ["run"], ["run", "--once"], ["run", "--once", "--context", "c", "--node", "n"],
    ["run", "--once", "--context", "c", "--namespace", "ns", "--node", "n", "--management-dir", "/m", "--state-dir", "/s", "--interval", "0"],
    ["run", "--once", "--context", "c", "--namespace", "ns", "--node", "n", "--management-dir", "/m", "--state-dir", "/s", "--expect-uid", "x"],
    ["run", "--once", "--context", "c", "--node", "n", "--management-dir", "/m", "--state-dir", "/s"],
    ["watch"],
])
def test_bad_usage_exits_with_2_before_touching_anything(argv):
    with pytest.raises(SystemExit) as caught:
        relay_mod.main(argv, fetch=lambda args: {})
    assert caught.value.code == 2


def test_the_relay_imports_only_the_standard_library_and_runtime_helpers():
    import ast
    import inspect

    tree = ast.parse(inspect.getsource(relay_mod))
    imported = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    imported |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
    assert imported <= {"__future__", "argparse", "base64", "datetime", "hashlib", "json", "os", "re", "subprocess", "sys", "threading", "time", "uuid", "pathlib", "typing", "serving_runtime", "tools"}


def test_the_example_unit_runs_as_the_gateway_user_with_options_the_relay_accepts():
    import configparser
    import shlex
    from pathlib import Path as P

    unit = P(__file__).resolve().parents[1] / "deploy/agent/serving-runtime-node-relay.service.example"
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    parser.optionxform = str
    parser.read_string("\n".join(line for line in unit.read_text().splitlines() if not line.startswith("#")))
    service = parser["Service"]
    assert service["User"] == "10000" and service["Group"] == "10000"
    command = shlex.split(service["ExecStart"])
    assert command[1:5] == ["-B", "-m", "tools.node_observation_relay", "run"]
    args = relay_mod._parser().parse_args(command[4:])
    assert args.expect_uid == 10000 and args.audit_dir and not args.once
    assert service["ProtectSystem"] == "strict" and service["NoNewPrivileges"] == "true"
    for directory in (args.management_dir, args.audit_dir, args.state_dir, str(Path(args.asset_report).parent)):
        assert directory in service["ReadWritePaths"]
    assert str(Path(args.asset_manifest).parent) in service["ReadOnlyPaths"]
    assert str(Path(args.gpu_state).parent) in service["ReadWritePaths"] and args.gpu_state.endswith("gpu-state.json")
    assert args.asset_manifest.endswith("asset-manifest.json") and args.asset_interval > 0


# --- asset check transfer (G8) -----------------------------------------------------------------

@pytest.fixture()
def model(origin, tmp_path):
    root = Path(origin.model_root)
    (root / "sub").mkdir(parents=True)
    (root / "config.json").write_text('{"a": 1}')
    (root / "sub" / "weights.bin").write_bytes(b"\x00\x01" * 300)
    manifest = tmp_path / "approved" / "asset-manifest.json"
    manifest.parent.mkdir()
    manifest.write_text(json.dumps(asset_lib.snapshot(root)))
    os.chmod(manifest, 0o640)
    return {"root": root, "manifest": manifest, "report": tmp_path / "reports" / "asset-report.json"}


def make_assets(origin, model, clock=None, expect_uid=None):
    model["report"].parent.mkdir(exist_ok=True)
    return relay_mod.AssetRelay(
        origin, node=NODE, manifest_path=model["manifest"], report_path=model["report"],
        expect_uid=os.geteuid() if expect_uid is None else expect_uid, clock=clock or Clock(),
    )


def test_the_check_result_is_written_where_the_gateway_reads_it(origin, model):
    clock = Clock(datetime.now(timezone.utc))
    result = make_assets(origin, model, clock).run_once()
    assert result == {"ok": True, "failures": [], "intact": True, "node": NODE}
    document = json.load(open(model["report"]))
    assert document["schema"] == "runtime-asset-report/1.0" and document["node"] == NODE
    assert document["transport"] == "kubectl-exec" and document["trust"] == "untrusted_observation"
    assert document["received_at"] == clock().isoformat()
    approved = asset_lib.load_manifest(model["manifest"])
    seen = asset_lib.read_node_report(model["report"], approved, max_age_s=10, now=clock())  # the Gateway's own reader
    assert seen["intact"] is True and seen["source"] == "node_report"
    info = os.stat(model["report"])
    assert info.st_uid == os.geteuid() and info.st_mode & 0o022 == 0 and info.st_mode & 0o004 == 0


def test_a_tampered_model_file_reaches_the_gateway_as_a_change(origin, model):
    (model["root"] / "config.json").write_text("tampered")
    result = make_assets(origin, model).run_once()
    assert result["ok"] is True and result["intact"] is False
    assert json.load(open(model["report"]))["report"]["counts"]["changed"] == 1


def test_the_approved_manifest_is_what_is_sent_not_a_copy_on_the_engine_node(origin, model):
    make_assets(origin, model).run_once()
    assert origin.calls[-1] == ["assets"]


def test_a_failed_pull_leaves_the_last_report_to_go_stale(origin, model):
    relay = make_assets(origin, model)
    relay.run_once()
    before = open(model["report"], "rb").read()
    origin.down = "TIMEOUT"
    result = relay.run_once()
    assert result["ok"] is False and result["failures"] == ["TIMEOUT"]
    assert open(model["report"], "rb").read() == before


def test_a_refusal_by_the_engine_tool_is_a_failure_and_writes_nothing(origin, model, tmp_path):
    other = tmp_path / "elsewhere"
    other.mkdir()
    (other / "f.bin").write_bytes(b"1")
    model["manifest"].write_text(json.dumps(asset_lib.snapshot(other)))
    result = make_assets(origin, model).run_once()
    assert result["ok"] is False and result["failures"] == ["ROOT_NOT_ALLOWED"] and not model["report"].exists()


def test_a_report_for_a_different_manifest_than_the_one_sent_is_not_published(origin, model):
    class Lying:
        def __call__(self, args, stdin=None):
            answer = origin(args, stdin)
            answer["report"]["manifest_sha256"] = "0" * 64
            return answer
    result = make_assets(Lying(), model).run_once()
    assert result["failures"] == ["MANIFEST_MISMATCH"] and not model["report"].exists()


def test_an_unreadable_or_linked_manifest_is_a_local_failure(origin, model, tmp_path):
    os.unlink(model["manifest"])
    assert make_assets(origin, model).run_once()["failures"] == ["MANIFEST_UNREADABLE"]
    real = tmp_path / "real.json"
    real.write_text("{}")
    os.symlink(real, model["manifest"])
    assert make_assets(origin, model).run_once()["failures"] == ["MANIFEST_UNREADABLE"]
    assert origin.calls == []


def test_the_report_file_is_not_written_through_a_symlink(origin, model, tmp_path):
    target = tmp_path / "keep.txt"
    target.write_text("keep")
    model["report"].parent.mkdir(exist_ok=True)
    os.symlink(target, model["report"])
    result = make_assets(origin, model).run_once()
    assert result["ok"] is True and not model["report"].is_symlink() and target.read_text() == "keep"


def test_the_asset_relay_refuses_to_run_as_another_user(origin, model):
    with pytest.raises(relay_mod.RelayError) as caught:
        make_assets(origin, model, expect_uid=os.geteuid() + 1)
    assert caught.value.code == "WRONG_USER"


def test_kubectl_fetch_sends_the_manifest_on_stdin_to_the_asset_tool_with_the_long_timeout():
    run = FakeRun((0, pod_list(("agent-1", NODE, "Running", "True")), ""), (0, answer(report={}), ""))
    fetch = relay_mod.KubectlFetch(context="ctx", namespace="serving-lab", node=NODE, runner=run, timeout_s=7, asset_timeout_s=900)
    fetch(["assets"], stdin=b'{"m": 1}')
    command, options = run.commands[1]
    assert command[command.index("exec"):command.index("exec") + 3] == ["exec", "-i", "agent-1"]
    assert command[command.index("--") + 1:] == ["python", "-I", "-B", "/opt/byul/runtime/tools/node_agent_assets.py", "assets"]
    assert options["input"] == '{"m": 1}' and options["timeout"] == 900


def test_once_also_runs_the_asset_check_when_it_is_configured(origin, model, dirs):
    origin.record(1)
    argv = ["run", "--once", "--context", "ctx", "--namespace", "ns", "--node", NODE, "--management-dir", str(dirs["management"]),
            "--state-dir", str(dirs["state"]), "--expect-uid", str(os.geteuid()),
            "--asset-manifest", str(model["manifest"]), "--asset-report", str(model["report"])]
    model["report"].parent.mkdir(exist_ok=True)
    code, text = run_main(argv, fetch=origin)
    summary = json.loads(text)
    assert code == 0 and summary["asset"] == {"ok": True, "failures": [], "intact": True, "node": NODE}
    assert model["report"].exists()


def test_a_failed_asset_check_makes_once_exit_nonzero_even_when_streams_are_fine(origin, model, dirs):
    argv = ["run", "--once", "--context", "ctx", "--namespace", "ns", "--node", NODE, "--management-dir", str(dirs["management"]),
            "--state-dir", str(dirs["state"]), "--expect-uid", str(os.geteuid()),
            "--asset-manifest", str(dirs["state"] / "missing.json"), "--asset-report", str(model["report"])]
    model["report"].parent.mkdir(exist_ok=True)
    code, text = run_main(argv, fetch=origin)
    assert code == 1 and json.loads(text)["ok"] is True and json.loads(text)["asset"]["ok"] is False


@pytest.mark.parametrize("extra", [["--asset-manifest", "/m.json"], ["--asset-report", "/r.json"],
                                   ["--asset-manifest", "/m.json", "--asset-report", "/r.json", "--asset-interval", "0"],
                                   ["--asset-manifest", "/m.json", "--asset-report", "/r.json", "--asset-timeout", "-1"]])
def test_asset_options_must_come_as_a_pair_with_positive_numbers(extra):
    base = ["run", "--once", "--context", "c", "--namespace", "ns", "--node", "n", "--management-dir", "/m", "--state-dir", "/s"]
    with pytest.raises(SystemExit) as caught:
        relay_mod.main(base + extra, fetch=lambda args, stdin=None: {})
    assert caught.value.code == 2


# --- GPU state transfer (G9) -------------------------------------------------------------------

from serving_runtime.observation.gpu_state import read_gpu_state

GPU_FILE = "gpu-state.json"


def gpu_snapshot(collected_at=None, state="ok", **extra):
    document = {
        "schema_version": "runtime-gpu-status/1.0", "state": state,
        "collected_at": (collected_at or datetime.now(timezone.utc)).isoformat().replace("+00:00", "Z"),
        "gpus": [{"index": 0, "name": "gpu-a", "utilization_percent": 12, "memory_used_mib": 100,
                  "memory_total_mib": 24000, "temperature_c": 40, "power_w": 70.5}] if state == "ok" else [],
    }
    if state == "error":
        document["reason"] = "NVIDIA_SMI_FAILED"
    document.update(extra)
    return document


@pytest.fixture()
def gpu(origin, tmp_path):
    target = tmp_path / "control" / "gpu-status"
    target.mkdir(parents=True)
    source = Path(origin.roots["gpu_status"]) / GPU_FILE

    class Item:
        path = target / GPU_FILE
        provenance = target / "gpu-state.relay.json"
        origin_file = source

        @staticmethod
        def publish(document, raw=None):
            source.write_bytes(raw if raw is not None else json.dumps(document).encode())

    return Item


def make_gpu(origin, gpu, clock=None, expect_uid=None):
    return relay_mod.GpuRelay(origin, node=NODE, state_path=gpu.path,
                              expect_uid=os.geteuid() if expect_uid is None else expect_uid, clock=clock or Clock())


def test_the_gpu_snapshot_is_copied_byte_for_byte_and_the_gateway_reader_accepts_it(origin, gpu):
    gpu.publish(gpu_snapshot())
    result = make_gpu(origin, gpu).run_once()
    assert result == {"ok": True, "failures": [], "state": "ok", "node": NODE}
    assert gpu.path.read_bytes() == gpu.origin_file.read_bytes()
    shown = read_gpu_state(gpu.path)
    assert shown["state"] == "ok" and shown["fresh"] is True and shown["gpus"][0]["name"] == "gpu-a"
    assert oct(gpu.path.stat().st_mode & 0o777) == "0o640"


def test_the_gpu_provenance_says_where_the_bytes_came_from_and_keeps_the_clock_offset(origin, gpu):
    gpu.publish(gpu_snapshot())
    clock = Clock()
    make_gpu(origin, gpu, clock).run_once()
    note = json.loads(gpu.provenance.read_text())
    assert note["node"] == NODE and note["transport"] == "kubectl-exec" and note["trust"] == "untrusted_observation"
    assert note["sha256"] == hashlib.sha256(gpu.path.read_bytes()).hexdigest() and note["size"] == gpu.path.stat().st_size
    assert note["received_at"] == clock.now.isoformat().replace("+00:00", "+00:00")
    assert abs(note["origin_clock_offset_ms"]) < 5000


def test_a_failed_pull_keeps_the_old_snapshot_which_then_ages_into_stale_not_zero(origin, gpu):
    gpu.publish(gpu_snapshot())
    item = make_gpu(origin, gpu)
    assert item.run_once()["ok"]
    before = gpu.path.read_bytes()
    origin.down = "TIMEOUT"
    result = item.run_once()
    assert result["ok"] is False and result["failures"] == ["TIMEOUT"] and gpu.path.read_bytes() == before
    assert result["state"] is None
    later = datetime.now(timezone.utc) + timedelta(seconds=120)
    shown = read_gpu_state(gpu.path, now=later)
    assert shown["state"] == "stale" and shown["fresh"] is False and shown["gpus"][0]["utilization_percent"] == 12


def test_an_engine_side_error_snapshot_is_relayed_as_is(origin, gpu):
    gpu.publish(gpu_snapshot(state="error"))
    result = make_gpu(origin, gpu).run_once()
    assert result["ok"] is True and result["state"] == "error"
    shown = read_gpu_state(gpu.path)
    assert shown["state"] == "error" and shown["reason"] == "NVIDIA_SMI_FAILED" and shown["fresh"] is False


@pytest.mark.parametrize("raw", [b"not json", b"[1, 2]", b"\xff\xfe", b'{"schema_version": "other/1.0", "state": "ok"}', b""])
def test_an_unexpected_snapshot_is_not_written_and_the_old_one_stays(origin, gpu, raw):
    gpu.publish(gpu_snapshot())
    item = make_gpu(origin, gpu)
    item.run_once()
    before = gpu.path.read_bytes()
    gpu.publish(None, raw=raw)
    result = item.run_once()
    assert result["ok"] is False and result["failures"] and gpu.path.read_bytes() == before


def test_a_missing_engine_snapshot_writes_nothing_so_the_gateway_says_missing(origin, gpu):
    result = make_gpu(origin, gpu).run_once()
    assert result["ok"] is False and result["failures"] == ["ABSENT"]
    assert not gpu.path.exists() and not gpu.provenance.exists()
    assert read_gpu_state(gpu.path)["state"] == "missing"


def test_a_snapshot_larger_than_the_gateway_accepts_is_refused(origin, gpu):
    gpu.publish(None, raw=json.dumps(gpu_snapshot(pad="x" * (300 * 1024))).encode())
    result = make_gpu(origin, gpu).run_once()
    assert result["ok"] is False and result["failures"] == ["TOO_LARGE"] and not gpu.path.exists()


def test_a_symlinked_engine_snapshot_is_not_followed(origin, gpu, tmp_path):
    other = tmp_path / "other.json"
    other.write_text(json.dumps(gpu_snapshot()))
    os.symlink(other, gpu.origin_file)
    result = make_gpu(origin, gpu).run_once()
    assert result["ok"] is False and result["failures"] == ["NOT_REGULAR"] and not gpu.path.exists()


def test_the_gpu_relay_never_writes_through_a_symlink_at_the_output_path(origin, gpu, tmp_path):
    victim = tmp_path / "victim.txt"
    victim.write_text("keep")
    os.symlink(victim, gpu.path)
    gpu.publish(gpu_snapshot())
    result = make_gpu(origin, gpu).run_once()
    assert result["ok"] is True and victim.read_text() == "keep" and not gpu.path.is_symlink()


def test_the_gpu_relay_refuses_to_run_as_another_user(origin, gpu):
    with pytest.raises(relay_mod.RelayError) as caught:
        make_gpu(origin, gpu, expect_uid=os.geteuid() + 1)
    assert caught.value.code == "WRONG_USER"


def test_the_gpu_relay_reads_only_the_gpu_group_and_asks_for_the_whole_file(origin, gpu):
    gpu.publish(gpu_snapshot())
    make_gpu(origin, gpu).run_once()
    assert origin.calls == [["read", "gpu_status", GPU_FILE, "0", str(256 * 1024)]]


def test_once_also_relays_the_gpu_snapshot_when_it_is_configured(origin, gpu, dirs):
    origin.record(1)
    gpu.publish(gpu_snapshot())
    argv = ["run", "--once", "--context", "ctx", "--namespace", "ns", "--node", NODE, "--management-dir", str(dirs["management"]),
            "--state-dir", str(dirs["state"]), "--expect-uid", str(os.geteuid()), "--gpu-state", str(gpu.path)]
    code, text = run_main(argv, fetch=origin)
    assert code == 0 and json.loads(text)["gpu"] == {"ok": True, "failures": [], "state": "ok", "node": NODE}
    assert read_gpu_state(gpu.path)["fresh"] is True


def test_a_failed_gpu_pull_makes_once_exit_nonzero_even_when_streams_are_fine(origin, gpu, dirs):
    origin.record(1)
    argv = ["run", "--once", "--context", "ctx", "--namespace", "ns", "--node", NODE, "--management-dir", str(dirs["management"]),
            "--state-dir", str(dirs["state"]), "--expect-uid", str(os.geteuid()), "--gpu-state", str(gpu.path)]
    code, text = run_main(argv, fetch=origin)
    assert code == 1 and json.loads(text)["ok"] is True and json.loads(text)["gpu"]["failures"] == ["ABSENT"]


def test_gpu_interval_must_be_positive():
    base = ["run", "--once", "--context", "c", "--namespace", "ns", "--node", "n", "--management-dir", "/m", "--state-dir", "/s",
            "--gpu-state", "/g.json"]
    for value in ("0", "-3"):
        with pytest.raises(SystemExit) as caught:
            relay_mod.main(base + ["--gpu-interval", value], fetch=lambda args, stdin=None: {})
        assert caught.value.code == 2


# --- gap log: relay-gaps.jsonl (one line per event, append only) ----------------------------

GAP_KEYS = {"schema", "gap_id", "stream", "cause", "opened_at", "closed_at", "last_healthy_at", "segment_before", "segment_after"}


def gap_lines(dirs):
    return [json.loads(line) for line in (dirs["audit"] / "relay-gaps.jsonl").read_text().splitlines()]


def test_a_lost_rotation_generation_is_one_closed_gap_line_and_no_open_gap(origin, dirs):
    clock = Clock()
    relay = four_generations(origin, dirs)
    relay.clock = clock
    good = relay.state["last_ok_at"]
    os.unlink(audit_path(origin, "audit.jsonl.2"))
    result = relay.run_once()
    (line,) = gap_lines(dirs)
    assert set(line) == GAP_KEYS and line["schema"] == "node-observation-relay-gap/1.0"
    assert line["stream"] == "engine_audit/audit.jsonl"
    assert line["cause"] == {"name": "source_rotated", "error": "MissingGeneration"}
    assert line["closed_at"] == clock().isoformat() and line["opened_at"] == line["last_healthy_at"] == good
    assert line["segment_before"] == line["segment_after"] == 1  # the stream goes on in the same segment
    assert relay.state["gaps"] == [] and result["gaps_open"] == 0
    assert stat.S_IMODE(os.stat(dirs["audit"] / "relay-gaps.jsonl").st_mode) == 0o640


def test_a_new_segment_gap_line_names_the_segment_before_and_after(origin, dirs):
    clock = Clock()
    put(origin, "audit.jsonl", [1, 2])
    relay = make(origin, dirs, clock, audit=True)
    relay.run_once()
    good = clock().isoformat()
    clock.advance(30)
    # Truncate in place. Unlinking may replace the inode instead.
    inode = os.stat(audit_path(origin)).st_ino
    put(origin, "audit.jsonl", [9], mode="wb")
    assert os.stat(audit_path(origin)).st_ino == inode
    relay.run_once()
    (line,) = gap_lines(dirs)
    assert line["cause"] == {"name": "source_truncated", "error": "SourceChanged"}
    assert (line["segment_before"], line["segment_after"]) == (1, 2)
    assert line["opened_at"] == line["last_healthy_at"] == good and line["closed_at"] == clock().isoformat()
    assert relay.state["gaps"] == [] and relay.state["last_gap"]["gap_id"] == line["gap_id"]


def test_a_management_stream_gap_is_logged_under_the_management_name(origin, dirs):
    origin.record(2)
    relay = make(origin, dirs, audit=True)
    relay.run_once()
    with open(origin.access, "wb") as handle:
        handle.write(b"")
    origin.record(1)
    relay.run_once()
    (line,) = gap_lines(dirs)
    assert line["stream"] == "management_access/access.jsonl" and line["cause"]["name"] == "source_truncated"
    assert heartbeat(dirs)["open_gap"] is None and heartbeat(dirs)["last_gap"]["gap_id"] == line["gap_id"]


def test_a_transport_break_is_an_open_line_and_later_a_closed_line_with_the_same_id(origin, dirs):
    clock = Clock()
    origin.record(1)
    relay = make(origin, dirs, clock, audit=True)
    relay.run_once()
    good = clock().isoformat()
    origin.down = "TIMEOUT"
    clock.advance(5)
    relay.run_once()
    clock.advance(5)
    relay.run_once()  # a second failed attempt is not a second event
    (opened,) = gap_lines(dirs)
    assert opened["closed_at"] is None and opened["stream"] is None and opened["last_healthy_at"] == good
    assert opened["cause"] == {"name": "transport", "error": "TIMEOUT"}
    assert (opened["segment_before"], opened["segment_after"]) == (None, None)
    origin.down = None
    clock.advance(5)
    relay.run_once()
    first, second = gap_lines(dirs)
    assert first == opened, "the open line is never rewritten"
    assert second["gap_id"] == opened["gap_id"] and second["closed_at"] == clock().isoformat()
    assert second["opened_at"] == opened["opened_at"] and second["cause"] == opened["cause"]


def test_the_gap_log_and_an_open_transport_gap_survive_a_restart(origin, dirs):
    clock = Clock()
    origin.record(1)
    relay = make(origin, dirs, clock, audit=True)
    relay.run_once()
    origin.down = "TIMEOUT"
    relay.run_once()
    before = (dirs["audit"] / "relay-gaps.jsonl").read_bytes()
    origin.down = None
    again = make(origin, dirs, clock, audit=True)
    again.run_once()
    after = (dirs["audit"] / "relay-gaps.jsonl").read_bytes()
    assert after.startswith(before) and len(gap_lines(dirs)) == 2
    first, second = gap_lines(dirs)
    assert first["gap_id"] == second["gap_id"] and second["closed_at"] is not None


def test_events_are_appended_in_order_and_old_lines_stay_as_they_were(origin, dirs):
    put(origin, "audit.jsonl", [1, 2])
    relay = make(origin, dirs, audit=True)
    relay.run_once()
    for number in (3, 4):
        os.unlink(audit_path(origin))
        put(origin, "audit.jsonl", [number])
        relay.run_once()
        if number == 3:
            first_bytes = (dirs["audit"] / "relay-gaps.jsonl").read_bytes()
    lines_ = gap_lines(dirs)
    assert [(g["segment_before"], g["segment_after"]) for g in lines_] == [(1, 2), (2, 3)]
    assert (dirs["audit"] / "relay-gaps.jsonl").read_bytes().startswith(first_bytes)
    assert len({g["gap_id"] for g in lines_}) == 2


def test_without_an_audit_dir_no_gap_log_is_written_and_the_heartbeat_still_shows_the_gap(origin, dirs):
    origin.record(2)
    relay = make(origin, dirs)
    relay.run_once()
    with open(origin.access, "wb") as handle:
        handle.write(b"")
    relay.run_once()
    assert not (dirs["audit"] / "relay-gaps.jsonl").exists() and not relay.state.get("gap_lines"), "nothing piles up in the state"
    assert heartbeat(dirs)["last_gap"]["cause"][0]["name"] == "source_truncated"


def test_a_gap_line_that_cannot_be_written_is_reported_and_written_on_a_later_cycle(origin, dirs):
    put(origin, "audit.jsonl", [1, 2])
    relay = make(origin, dirs, audit=True)
    relay.run_once()
    target = dirs["audit"] / "relay-gaps.jsonl"
    os.symlink(dirs["audit"] / "elsewhere", target)  # the writer refuses to follow it
    # Truncate in place. Unlinking may replace the inode instead.
    inode = os.stat(audit_path(origin)).st_ino
    put(origin, "audit.jsonl", [9], mode="wb")
    assert os.stat(audit_path(origin)).st_ino == inode
    result = relay.run_once()
    assert "GAP_LOG_FAILED" in result["failures"] and result["ok"] is False
    os.unlink(target)
    again = make(origin, dirs, audit=True)  # even a restart keeps the line that is still owed
    assert again.run_once()["failures"] == []
    (line,) = gap_lines(dirs)
    assert line["cause"]["name"] == "source_truncated"
    assert again.run_once()["failures"] == [] and len(gap_lines(dirs)) == 1, "written once"


def test_the_gap_log_is_readable_by_its_group_whatever_the_umask(origin, dirs):
    put(origin, "audit.jsonl", [1, 2])
    relay = make(origin, dirs, audit=True)
    relay.run_once()
    os.unlink(audit_path(origin))
    put(origin, "audit.jsonl", [9])
    previous = os.umask(0o077)
    try:
        relay.run_once()
    finally:
        os.umask(previous)
    assert stat.S_IMODE(os.stat(dirs["audit"] / "relay-gaps.jsonl").st_mode) == 0o640


def test_named_agent_recovers_with_same_selection_after_authentication_rejection():
    rejection = (1, "", "Error from server (Unauthorized): private diagnostic")
    runner = FakeRun((0, pinned_agent(), ""), rejection,
                     (0, pinned_agent(), ""), (0, answer(), ""))
    fetch = relay_mod.NamedKubectlFetch("agent-1", context="fixture", namespace="test", node=NODE, runner=runner)
    with pytest.raises(relay_mod.PullFailure, match="^AGENT_AUTHENTICATION_REJECTED$"):
        fetch(["check"])
    assert fetch(["check"])["ok"] is True
    assert [command[6] if command[5] == "exec" else command[7] for command, _ in runner.commands] == ["agent-1"] * 4


def test_kv_audit_reaches_request_detail_only_in_evidence(origin, dirs, tmp_path):
    from serving_runtime.observation.query import QueryService
    from serving_runtime.observation.store import JsonlStore

    gateway = JsonlStore(tmp_path / "gateway.jsonl")
    service = QueryService(gateway, JsonlStore(tmp_path / "engine.jsonl"), lambda: {},
                           engine_audit_path=str(dirs["audit"]))
    at = datetime.now(timezone.utc).isoformat()
    for account in ("a", "b"):
        row = {**SCOPE, "observation_session_id": "session", "request_id": account * 32,
               "backend_kind": "vllm", "recorded_at": at}
        gateway.append({**row, "phase": "started"})
        gateway.append({**row, "phase": "final", "decision": {"result": "ALLOWED"},
                        "auth": {"state": "authenticated", "principal_id": account},
                        "delivery": {"attempted": True, "backend_pod": {
                            "source": "direct_pod", "pod_name": "engine", "pod_uid": "pod1",
                            "node": NODE, "namespace": "serving"}}})
    event = {"schema_version": "engine-audit-kv/1.0", "record_kind": "kv_prefix_reuse",
             "request_id": "b" * 32, "wall": at, "pod_uid": "pod1",
             "hits": [{"source_request_id": "a" * 32, "block_hmac": "d" * 64}]}
    with AuditSpanWriter(Path(origin.roots["engine_audit"]) / "engine_audit.core.pid1.jsonl") as writer:
        assert writer.write_event(event)
    origin.record(1)
    assert make(origin, dirs, audit=True).run_once()["ok"]
    assert "kv_prefix_reuse" not in service.detail("b" * 32, lambda _: {}, "session")
    detail = service.detail("b" * 32, lambda _: {}, "session", include_kv=True)
    assert detail["kv_prefix_reuse"] == {
        "same_principal_blocks": 0, "cross_principal_blocks": 1, "source_unknown_blocks": 0,
    }
    assert "block_hmac" not in json.dumps(detail)
    assert "source_request_id" not in json.dumps(detail)


def test_rollout_defers_ambiguous_agents_then_skips_terminating_pod():
    pods = json.loads(pod_list(("old", NODE, "Running", "True"), ("new", NODE, "Running", "True")))
    both = json.dumps(pods)
    pods["items"][0]["metadata"]["deletionTimestamp"] = "2026-12-15T00:00:00Z"
    run = FakeRun((0, both, ""), (0, json.dumps(pods), ""), (0, answer(), ""))
    fetch = kubectl_fetch(run)
    with pytest.raises(relay_mod.PullFailure, match="AGENT_LOOKUP_FAILED"):
        fetch(["check"])
    assert fetch(["check"])["ok"]
    assert len(run.commands) == 3 and run.commands[-1][0][6] == "new"


def test_partial_utf8_response_invalidates_cached_agent():
    run = FakeRun((0, pod_list(("old", NODE, "Running", "True")), ""),
                  UnicodeDecodeError("utf-8", bytes([255]), 0, 1, "invalid"),
                  (0, pod_list(("new", NODE, "Running", "True")), ""), (0, answer(), ""))
    fetch = kubectl_fetch(run)
    with pytest.raises(relay_mod.PullFailure, match="BAD_RESPONSE"):
        fetch(["check"])
    assert fetch(["check"])["ok"] and run.commands[-1][0][6] == "new"
