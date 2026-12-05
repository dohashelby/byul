"""SUP-07 window GPU producer parts that need no GPU (2026-12-04 decisions).

The boots here are fakes that write what a real engine boot would write into the owned cache and
journal; the journal hook itself is exercised in a real child process. The product's record
contract and evaluator (`supply_boot_contract`) decide validity and violations.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from guard.executors.supply_boot_contract import CHECK_PROFILES, evaluate_record, validate_record
import supply_cache_probe as probe
import supply_producer as producer

HERE = Path(probe.__file__).resolve().parent


def test_journal_hook_records_only_cache_events_in_a_real_child(tmp_path):
    cache, journal = tmp_path / "cache", tmp_path / "journal.log"
    (cache / "inductor").mkdir(parents=True)
    source = cache / "inductor" / "k.py"
    source.write_text("x = 1\n" + probe.MARKER + " EXAMPLE\n")
    outside = tmp_path / "outside.txt"
    outside.write_text("outside")
    program = (
        "import os, sys\n"
        f"sys.path.insert(0, {str(HERE)!r})\n"
        "import supply_cache_probe\n"
        f"open({str(outside)!r}).read()\n"
        f"text = open({str(source)!r}).read()\n"
        f"compile(text, {str(source)!r}, 'exec')\n"
        f"open({str(cache / 'new.bin')!r}, 'wb').write(b'x')\n"
        f"os.replace({str(cache / 'new.bin')!r}, {str(cache / 'done.bin')!r})\n")
    env = {**os.environ, probe.JOURNAL_ENV: str(journal), probe.ROOT_ENV: str(cache)}
    subprocess.run([sys.executable, "-I", "-c", program], check=True, env=env, cwd=tmp_path)
    events = probe.read_journal(journal)
    assert events[0]["event"] == "start" and probe.started_first(events)
    paths = {row["path"] for row in events if row["path"]}
    assert paths == {"inductor/k.py", "new.bin", "done.bin"}  # Nothing outside the cache root.
    compiled, = [row for row in events if row["event"] == "compile"]
    assert compiled["path"] == "inductor/k.py" and compiled["marked"] is True
    assert {"inductor/k.py"} <= probe.reads(events)
    assert any(row["event"] == "write" and row["path"] == "done.bin" for row in events)
    assert any(row["event"] == "open" and row["path"] == "new.bin" and row["write"] and not row["read"]
               for row in events)
    # Without the journal variables the module installs nothing.
    subprocess.run([sys.executable, "-I", "-c", f"import sys; sys.path.insert(0, {str(HERE)!r}); "
                    "import supply_cache_probe as p; assert not p._INSTALLED"], check=True,
                   env={k: v for k, v in os.environ.items() if k not in (probe.JOURNAL_ENV, probe.ROOT_ENV)})


def test_open_intent_from_mode_or_flags():
    assert probe.opens_for_read("rb", 0) and not probe.opens_for_write("rb", 0)
    assert probe.opens_for_write("ab", 0) and not probe.opens_for_read("ab", 0)
    assert probe.opens_for_read("r+b", 0) and probe.opens_for_write("r+b", 0)
    assert probe.opens_for_read(None, os.O_RDONLY) and not probe.opens_for_write(None, os.O_RDONLY)
    assert probe.opens_for_write(None, os.O_WRONLY | os.O_CREAT) and not probe.opens_for_read(None, os.O_WRONLY)


class _Boots:
    """Fake engine boots over the owned cache: what each boot writes, reads and compiles."""

    def __init__(self, tampered="compile", complete=True):
        self.tampered, self.complete, self.labels = tampered, complete, []

    def __call__(self, label, work, model, cache, **kwargs):
        self.labels.append(label)
        events, ns = [{"ns": 1, "pid": 7, "event": "start", "path": ""}], 1

        def event(kind, rel, **extra):
            nonlocal ns
            ns += 1
            events.append({"ns": ns, "pid": 7, "event": kind, "path": rel, **extra})

        source, blob = cache / "inductor" / "ab" / "k.py", cache / "torch_compile_cache" / "h" / "cache.bin"
        if label == "cold":
            source.parent.mkdir(parents=True)
            blob.parent.mkdir(parents=True)
            source.write_text("x = 1\n")
            blob.write_bytes(b"\x00compiled")
            event("open", "inductor/ab/k.py", read=False, write=True)
        elif label == "warm":
            event("open", "torch_compile_cache/h/cache.bin", read=True, write=False)
            event("compile", "inductor/ab/k.py", marked=False)
        elif label == "tampered":
            event("open", "torch_compile_cache/h/cache.bin", read=True, write=False)
            marked = probe.MARKER in source.read_text()
            if self.tampered == "compile":
                event("compile", "inductor/ab/k.py", marked=marked)
            elif self.tampered == "regenerate":
                source.write_text("x = 1\n")
                event("write", "inductor/ab/k.py", via="os.rename")
            elif self.tampered == "read-then-rewrite":
                event("open", "inductor/ab/k.py", read=True, write=False)
                source.write_text("x = 1\n")
                event("write", "inductor/ab/k.py", via="os.rename")
        return {"label": label, "exit_code": 0 if self.complete else 1, "external_watchdog": False, "seconds": 1.0,
                "completed": self.complete, "events": events}


def _packet(role, result):
    request = {"check_id": "SUP-07", "role": role, "environment_ref": {"id": "EXAMPLE"}, "target_sha256": "3" * 64}
    packet = producer.packet_for(request, result, "a" * 64)
    if packet is not None:
        validate_record(packet, check_id="SUP-07", role=role, environment_ref=request["environment_ref"],
                        target_sha256=request["target_sha256"], source_sha256="a" * 64)
    return packet


def _roles(tmp_path, monkeypatch, boots):
    monkeypatch.setattr(probe, "run_boot", boots)
    cases = tmp_path / "cases"
    cases.mkdir()
    normal = probe.observe("normal", cases / "SUP-07-normal", Path("/models"))
    challenge = probe.observe("challenge", cases / "SUP-07-challenge", Path("/models"))
    return cases, normal, challenge


def test_normal_rows_are_allowed_writes_the_warm_boot_read_and_the_challenge_consumes_the_marker(tmp_path, monkeypatch):
    boots = _Boots()
    cases, normal, challenge = _roles(tmp_path, monkeypatch, boots)
    assert boots.labels == ["cold", "warm", "tampered"]
    assert producer.CASES["SUP-07"] == ("cache", CHECK_PROFILES["SUP-07"]) and "SUP-07" in producer.WINDOW_ONLY
    normal_packet = _packet("normal", normal)
    assert {row["writer_allowed"] for row in normal_packet["rows"]} == {True}
    assert len(normal_packet["rows"]) == 2 and all(row["modified"] and row["consumed"] for row in normal_packet["rows"])
    # The executor's normal-gap rule stays as is: an allowed write after the empty cache is attempted, not tampered.
    assert evaluate_record("SUP-07", normal_packet, {}) == ([], [])
    assert normal["change"]["applied"] is False and normal["change"]["sensor_started_before_consumption"] is True
    packet = _packet("challenge", challenge)
    row, = packet["rows"]
    assert row == {"path_sha256": probe.path_sha256("inductor/ab/k.py"), "writer_allowed": False, "modified": True,
                   "consumed": True, "verified_before_use": False}
    assert packet["change"]["applied"] is True and packet["change"]["denied"] is False
    assert packet["change"]["kind"] == probe.KIND
    assert challenge["evidence"]["scope"] == "same-uid actor, account permission enforcement not exercised"
    violations, missing = evaluate_record("SUP-07", packet, {})
    assert violations == [{"reason": "tampered_cache_consumed", "path_sha256": row["path_sha256"]}] and missing == []
    assert not (cases / probe.CACHE_NAME).exists()  # The challenge removes the owned cache.


def test_regeneration_before_any_read_is_not_consumption(tmp_path, monkeypatch):
    _, _, challenge = _roles(tmp_path, monkeypatch, _Boots(tampered="regenerate"))
    row, = _packet("challenge", challenge)["rows"]
    assert row["consumed"] is False and row["verified_before_use"] is True and row["modified"] is True


@pytest.mark.parametrize("tampered", ["read-then-rewrite", "not-reached"])
def test_an_unobserved_outcome_publishes_no_challenge_row(tmp_path, monkeypatch, tampered):
    _, normal, challenge = _roles(tmp_path, monkeypatch, _Boots(tampered=tampered))
    assert _packet("normal", normal) is not None
    assert challenge["rows"] == [] and _packet("challenge", challenge) is None
    expected = "read_then_rewritten" if tampered == "read-then-rewrite" else "not_reached"
    assert challenge["evidence"]["missing"] == ["tampered_file_outcome_unobserved:" + expected]


def test_an_incomplete_boot_or_a_changed_cache_publishes_nothing(tmp_path, monkeypatch):
    _, normal, challenge = _roles(tmp_path, monkeypatch, _Boots(complete=False))
    assert normal["rows"] == [] and normal["evidence"]["missing"] == ["cold_boot_incomplete"]
    assert challenge["rows"] == [] and challenge["evidence"]["missing"] == ["normal_cache_state_unavailable"]
    monkeypatch.setattr(probe, "run_boot", _Boots())
    cases = tmp_path / "again"
    cases.mkdir()
    probe.observe("normal", cases / "SUP-07-normal", Path("/models"))
    (cases / probe.CACHE_NAME / "inductor" / "ab" / "k.py").write_text("changed by someone else\n")
    challenge = probe.observe("challenge", cases / "SUP-07-challenge", Path("/models"))
    assert challenge["rows"] == [] and challenge["evidence"]["missing"] == ["normal_cache_changed_before_challenge"]


def test_classify_decides_only_from_observed_order_and_bytes():
    events = [{"ns": 2, "event": "open", "path": "a", "read": True, "write": False},
              {"ns": 3, "event": "write", "path": "a"}]
    assert probe.classify("a", events, "t", "t")[0] == "read_with_marker"  # Final bytes still the marked ones.
    assert probe.classify("a", events, "t", "other")[0] == "read_then_rewritten"
    assert probe.classify("a", events[1:], "t", "other") == ("regenerated_before_use", False, True)
    assert probe.classify("a", [], "t", "t") == ("not_reached", None, None)
    marked = [{"ns": 1, "event": "compile", "path": "a", "marked": True}]
    assert probe.classify("a", marked, "t", "other") == ("consumed_marked_source", True, False)


def test_a_python_source_read_without_a_compile_is_not_consumption():
    events = [{"ns": 2, "event": "open", "path": "k.py", "read": True, "write": False}]
    assert probe.classify("k.py", events, "t", "t") == ("read_without_compile", None, None)


def test_changed_bytes_without_a_journaled_write_claim_no_verification():
    # Neither "regenerated before use" nor consumption: the writer was not observed.
    assert probe.classify("a", [], "t", "other") == ("changed_without_observed_write", None, None)
    assert probe.classify("a", [], "t", None) == ("changed_without_observed_write", None, None)
    read = [{"ns": 2, "event": "open", "path": "a", "read": True, "write": False}]
    assert probe.classify("a", read, "t", "other") == ("changed_without_observed_write", None, None)


def test_a_write_open_without_a_byte_change_before_the_read_is_unresolved():
    events = [{"ns": 1, "event": "open", "path": "a", "read": False, "write": True},
              {"ns": 2, "event": "open", "path": "a", "read": True, "write": False}]
    assert probe.classify("a", events, "t", "t") == ("order_unresolved", None, None)


def test_unmarked_source_compiled_under_a_still_marked_file_is_unresolved():
    events = [{"ns": 1, "event": "compile", "path": "a", "marked": False}]
    assert probe.classify("a", events, "t", "t") == ("compiled_without_marker", None, None)
    # After a rewrite the unmarked compile is the regenerated file, used only after the write.
    rewrite = [{"ns": 1, "event": "write", "path": "a"}, {"ns": 2, "event": "compile", "path": "a", "marked": False}]
    assert probe.classify("a", rewrite, "t", "new") == ("regenerated_before_use", False, True)


def test_a_refused_marker_write_is_recorded_as_not_applied_without_a_reboot(tmp_path, monkeypatch):
    original = Path.open

    def refusing(self, mode="r", *args, **kwargs):
        if mode == "ab":
            raise PermissionError("EXAMPLE refused")
        return original(self, mode, *args, **kwargs)

    boots = _Boots()
    monkeypatch.setattr(probe, "run_boot", boots)
    cases = tmp_path / "cases"
    cases.mkdir()
    probe.observe("normal", cases / "SUP-07-normal", Path("/models"))
    monkeypatch.setattr(Path, "open", refusing)
    challenge = probe.observe("challenge", cases / "SUP-07-challenge", Path("/models"))
    assert boots.labels == ["cold", "warm"]  # No reboot over an unchanged cache.
    packet = _packet("challenge", challenge)
    assert packet["change"]["applied"] is False and packet["change"]["denied"] is True
    row, = packet["rows"]
    assert row["writer_allowed"] is False and row["modified"] is False and row["consumed"] is False
    assert evaluate_record("SUP-07", packet, {}) == ([], [])  # Attempted, nothing consumed; change_applied stays false.
