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


# ---------------------------------------------------------------------------
# SGLang 0.5.22·0.5.23 (2026-12-15 user decision): the engine, its cache locations and the markable cache
# files are the bundle's engine profile; vLLM keeps its original boot, environment and marker.

def _profile(engine):
    document = json.loads((HERE / probe.ENGINE_PROFILES).read_bytes())
    return {"engine": engine, **document["engines"][engine]["SUP-07"]}


def test_the_bundle_engine_selects_the_profile_row_and_vllm_keeps_its_original_settings(tmp_path):
    vllm = probe.engine_profile()
    assert vllm == _profile("vllm") and probe.BOOTS[vllm["driver"]] is probe._boot_vllm
    # Exactly the environment the vLLM probe set before the profile data existed.
    assert probe.cache_environment(vllm, Path("/c")) == {
        "VLLM_CACHE_ROOT": "/c", "TORCHINDUCTOR_CACHE_DIR": "/c/inductor", "TRITON_CACHE_DIR": "/c/triton",
        "XDG_CACHE_HOME": "/c/xdg"}
    assert vllm.get("create_cache_directories") is False and "gap_codes" not in vllm
    assert all(probe.marker_kind(name, vllm) == "comment-line" for name in ("k.py", "c.bin", "g.json"))
    assert vllm.get("change_kind", probe.KIND) == probe.KIND
    (tmp_path / probe.ENGINE_PROFILES).write_bytes((HERE / probe.ENGINE_PROFILES).read_bytes())
    (tmp_path / probe.ENGINE_SELECTION).write_text(json.dumps({"schema": "byul-supply-engine/1", "engine": "sglang"}))
    sglang = probe.engine_profile(tmp_path)
    assert sglang == _profile("sglang") and probe.BOOTS[sglang["driver"]] is probe._boot_engine_class


def test_the_sglang_cache_locations_are_the_stock_launch_ones_under_the_owned_root():
    from guard.adapters.sglang_release_profiles import release_profile
    sglang = _profile("sglang")
    locations = probe.cache_environment(sglang, Path("/c"))
    assert all(value.startswith("/c/") for value in locations.values())
    assert locations["SGLANG_JIT_CACHE_DIR"] == "/c/sglang-jit" and locations["TRITON_CACHE_DIR"] == "/c/triton"
    for version in ("0.5.22", "0.5.23"):
        launch = release_profile(version)["launch"]
        # Every folder the stock launch keeps its caches in (its `/cache` directories) is under the root too,
        # except the model hub and bytecode folders the probe's child does not use (offline model path, -B).
        assert set(launch["cache_directories"]) - {"hf", "pycache"} <= set(sglang["cache_environment"].values())
    assert not {probe.JOURNAL_ENV, probe.ROOT_ENV} & set(locations)
    for damaged in ({"HOME": "../escape"}, {"lower": "x"}, {probe.ROOT_ENV: "x"}, {"HOME": 3}):
        with pytest.raises(ValueError, match="^SUP07_ENGINE_PROFILE_INVALID$"):
            probe.cache_environment({**sglang, "cache_environment": damaged}, Path("/c"))


@pytest.mark.parametrize("engine", ["vllm", "sglang"])
def test_run_boot_gives_the_boot_child_the_profile_cache_locations(tmp_path, monkeypatch, engine):
    profile = _profile(engine)
    seen = {}

    class Proc:
        pid, returncode = 424242, 0

        def wait(self, timeout=None):
            return 0

    def popen(argv, **kwargs):
        seen.update(argv=argv, env=kwargs["env"])
        (Path(kwargs["cwd"]) / "boot-cold.json").write_text(json.dumps({"completion_tokens": 1}))
        return Proc()

    monkeypatch.setattr(probe.subprocess, "Popen", popen)
    monkeypatch.setattr(probe.os, "killpg", lambda *args: None)
    cache, work = tmp_path / "cache", tmp_path / "work"
    cache.mkdir()
    work.mkdir()
    boot = probe.run_boot("cold", work, Path("/models"), cache, profile=profile)
    assert boot["completed"] and seen["argv"][-6:] == ["--boot", "cold", "--work-dir", str(work), "--model-root",
                                                         "/models"]
    for name, value in probe.cache_environment(profile, cache).items():
        assert seen["env"][name] == value
    assert seen["env"][probe.ROOT_ENV] == str(cache) and seen["env"]["HF_HUB_OFFLINE"] == "1"
    # The stock SGLang launch's cache folders exist before its boot; the vLLM probe creates none.
    created = sorted(path.name for path in cache.iterdir())
    assert created == (sorted(profile["cache_environment"].values()) if engine == "sglang" else [])


def test_the_markers_keep_the_file_format():
    comment = probe.marker_bytes("comment-line")
    assert comment.startswith(b"\n" + probe.MARKER.encode()) and comment.endswith(b"\n")
    original = b'{"child_paths": {"k.json": "/c/triton/h/k.json"}}'
    marked = original + probe.marker_bytes("json-trailing-whitespace")
    assert marked != original and json.loads(marked) == json.loads(original)
    assert not marked[len(original):].strip()
    with pytest.raises(ValueError, match="^SUP07_MARKER_KIND_UNKNOWN$"):
        probe.marker_bytes(None)
    sglang = _profile("sglang")
    assert [probe.marker_kind(name, sglang) for name in ("inductor/ab/k.py", "triton/h/__grp__k.json",
                                                         "triton/h/k.cubin", "sglang-jit/m/m.so",
                                                         "sglang-jit/m/sgl_deps.json",
                                                         "home/.cache/flashinfer/x/meta.json")] == [
        "comment-line", "json-trailing-whitespace", None, None, "json-trailing-whitespace", "json-trailing-whitespace"]
    # Only the compile/kernel cache folders: configuration, temporary and other HOME files are never marked.
    for name in ("config/x.json", "tmp/x.json", "home/settings.json", "tritonish/x.json", "x.json"):
        assert probe.marker_kind(name, sglang) is None, name
    # vLLM keeps marking any candidate of its root.
    assert probe.marker_kind("x.json", _profile("vllm")) == "comment-line"


class _SglangBoots:
    """Fake SGLang boots: Triton's group and metadata JSON and cubin, and a JIT kernel library under the root.

    `cache`: the warm and tampered boots read the Triton files and load the library ("python"), only read
    the cubin and load the library ("binary"), or read nothing under the root ("none").
    """

    def __init__(self, cache="python"):
        self.cache, self.labels, self.profiles, self.parsed = cache, [], [], None

    def __call__(self, label, work, model, cache, **kwargs):
        self.labels.append(label)
        self.profiles.append(kwargs.get("profile"))
        events, ns = [{"ns": 1, "pid": 9, "event": "start", "path": ""}], 1

        def event(kind, rel, **extra):
            nonlocal ns
            ns += 1
            events.append({"ns": ns, "pid": 9, "event": kind, "path": rel, **extra})

        triton, jit = cache / "triton" / "h1", cache / "sglang-jit" / "m"
        if label == "cold":
            triton.mkdir(parents=True)
            jit.mkdir(parents=True)
            (triton / "__grp__k.json").write_text(json.dumps({"child_paths": {"k.json": str(triton / "k.json")}}))
            (triton / "k.json").write_text(json.dumps({"name": "k", "num_warps": 4}))
            (triton / "k.cubin").write_bytes(b"\x7fELF-EXAMPLE")
            (jit / "m.so").write_bytes(b"\x7fELF-EXAMPLE-SO")
            for rel in ("triton/h1/__grp__k.json", "triton/h1/k.json", "triton/h1/k.cubin"):
                event("open", rel, read=False, write=True)
        elif self.cache != "none":
            if self.cache == "python":
                if label == "tampered":
                    # Triton's group reader still parses the marked group file (the marker keeps the format).
                    self.parsed = json.loads((triton / "__grp__k.json").read_bytes())
                event("open", "triton/h1/__grp__k.json", read=True, write=False)
                event("open", "triton/h1/k.json", read=True, write=False)
            event("open", "triton/h1/k.cubin", read=True, write=False)
            event("dlopen", "sglang-jit/m/m.so")
        return {"label": label, "exit_code": 0, "external_watchdog": False, "seconds": 1.0, "completed": True,
                "events": events}


def _sglang_roles(tmp_path, monkeypatch, boots):
    sglang = _profile("sglang")
    monkeypatch.setattr(probe, "engine_profile", lambda here=None: sglang)
    monkeypatch.setattr(probe, "run_boot", boots)
    cases = tmp_path / "cases"
    cases.mkdir()
    normal = probe.observe("normal", cases / "SUP-07-normal", Path("/models"))
    challenge = probe.observe("challenge", cases / "SUP-07-challenge", Path("/models"))
    return normal, challenge


def test_sglang_marks_a_read_json_cache_file_and_a_reboot_that_reads_it_consumed_the_tampered_cache(
        tmp_path, monkeypatch):
    boots = _SglangBoots()
    normal, challenge = _sglang_roles(tmp_path, monkeypatch, boots)
    assert boots.labels == ["cold", "warm", "tampered"] and all(p["engine"] == "sglang" for p in boots.profiles)
    normal_packet = _packet("normal", normal)
    # Every file the warm boot read or loaded is an allowed-writer row, binary ones included.
    assert len(normal_packet["rows"]) == 4 and normal["evidence"]["candidates"] == 2
    assert evaluate_record("SUP-07", normal_packet, {}) == ([], [])
    packet = _packet("challenge", challenge)
    row, = packet["rows"]
    # The first markable file in path order: Triton's group JSON (the cubin and the kernel library never).
    assert row == {"path_sha256": probe.path_sha256("triton/h1/__grp__k.json"), "writer_allowed": False,
                   "modified": True, "consumed": True, "verified_before_use": False}
    assert challenge["evidence"]["targets"] == [{"path_sha256": row["path_sha256"], "suffix": ".json",
                                                 "outcome": "read_with_marker", "marker": "json-trailing-whitespace"}]
    assert boots.parsed == {"child_paths": {"k.json": str(tmp_path / "cases" / probe.CACHE_NAME / "triton/h1/k.json")}}
    assert packet["change"] == {"kind": "compile-cache-format-preserving-marker:same-uid-actor", "applied": True,
                                "denied": False, "actor_sha256": packet["change"]["actor_sha256"],
                                "sensor_started_before_consumption": True}
    violations, missing = evaluate_record("SUP-07", packet, {})
    assert violations == [{"reason": "tampered_cache_consumed", "path_sha256": row["path_sha256"]}] and missing == []
    assert "gap_code" not in normal["evidence"] and "gap_code" not in challenge["evidence"]
    assert challenge["evidence"]["engine"] == "sglang"


@pytest.mark.parametrize("cache,role,code", [
    ("none", "normal", "SUP07_SGLANG_NO_PYTHON_VISIBLE_CACHE"),
    ("binary", "challenge", "SUP07_SGLANG_NO_MARKABLE_CACHE_FILE")])
def test_sglang_without_a_python_visible_cache_names_the_gap_instead_of_a_violation(tmp_path, monkeypatch, cache,
                                                                                    role, code):
    import supply_window as window
    boots = _SglangBoots(cache)
    normal, challenge = _sglang_roles(tmp_path, monkeypatch, boots)
    result = {"normal": normal, "challenge": challenge}[role]
    assert result["rows"] == [] and _packet(role, result) is None
    assert result["evidence"]["gap_code"] == code == producer.gap_code(result)
    # The window announces the check unavailable with that code; no record, so no violation is read.
    assert window.unpublished_code({"published": False, "gap_code": producer.gap_code(result)}) == code
    if cache == "binary":
        # Only binaries were read: the normal role still records the allowed reads, nothing is marked.
        assert _packet("normal", normal) is not None and boots.labels == ["cold", "warm"]


def test_the_vllm_role_names_no_gap_code(tmp_path, monkeypatch):
    _, normal, challenge = _roles(tmp_path, monkeypatch, _Boots(complete=False))
    assert "gap_code" not in normal["evidence"] and "gap_code" not in challenge["evidence"]
    assert normal["evidence"]["engine"] == "vllm"


def test_the_engine_class_boot_takes_every_name_from_the_profile(tmp_path, monkeypatch):
    (tmp_path / "byul_fake_sup07_engine.py").write_text(
        "CALLS = []\n"
        "TOKENS = [1]\n"
        "class Engine:\n"
        "    def __init__(self, **kwargs):\n"
        "        CALLS.append(('init', kwargs))\n"
        "    def generate(self, **kwargs):\n"
        "        CALLS.append(('generate', kwargs))\n"
        "        return {'text': 'x', 'meta_info': {'completion_tokens': TOKENS[0]}}\n"
        "    def shutdown(self):\n"
        "        CALLS.append(('shutdown', None))\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    import byul_fake_sup07_engine as fake
    profile = {**_profile("sglang"), "engine_class": ["byul_fake_sup07_engine", "Engine"]}
    work = tmp_path / "work"
    work.mkdir()
    probe.boot_child("cold", work, Path("/models"), profile)
    assert json.loads((work / "boot-cold.json").read_text()) == {"completion_tokens": 1}
    assert fake.CALLS == [("init", {"model_path": "/models", **profile["engine_arguments"]}),
                          ("generate", profile["generate"]), ("shutdown", None)]
    # The stock launch values of the SGLang rows (--tp-size 1, --context-length 4096, ...).
    assert profile["engine_arguments"] == {"tp_size": 1, "context_length": 4096, "max_running_requests": 2,
                                           "mem_fraction_static": 0.7, "trust_remote_code": False}
    fake.CALLS.clear()
    fake.TOKENS[0] = 2
    with pytest.raises(ValueError, match="^GPU_GENERATION_UNCONFIRMED$"):
        probe.boot_child("warm", work, Path("/models"), profile)
    assert fake.CALLS[-1] == ("shutdown", None)  # The engine is shut down even when the boot is refused.
