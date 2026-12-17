"""SUP-05 role producer on an engine without the product's native file-read sensor (2026-12-17 user decision).

The vLLM row keeps the native17 path (the product judges the sensor's own read bytes). The SGLang
0.5.22·0.5.23 row drives the installed default loader over the same isolated copy and the probe records,
per declared shard, the digest of the shard head followed by the tensors the weight iterator yielded in
data offset order. Fake loaders, readers and tensors only: no engine, torch, cluster or model is used.
The product's record contract and evaluator (`supply_boot_contract`, `weight_consumption`) decide
validity and violations.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import struct
from types import SimpleNamespace

import pytest

from guard.executors import supply_boot_contract as contract
from guard.executors import weight_consumption
import supply_producer as producer
import supply_substitution_probe as probe
import supply_window as window

HERE = Path(probe.__file__).resolve().parent
ROOT = Path(probe.__file__).resolve().parents[3]
EXTENSION_PINS = ROOT / "update/sglang-extension/src/guard_sglang/native_c/assets/sglang_supply_sources.json"
BINDING = {"environment_ref": {"test": True}, "target_sha256": "b" * 64, "source_sha256": "c" * 64}


def _sglang_profile():
    """The SGLang SUP-05 row as `engine_profile` returns it inside a bundle that selects SGLang."""
    row = json.loads((HERE / probe.ENGINE_PROFILES).read_bytes())["engines"]["sglang"]["SUP-05"]
    return {"engine": "sglang", **row}


def _bundle(directory, engine):
    """A bundle folder: the profile data and the selection the front step writes (`supply_lab.bundle`)."""
    directory.mkdir(parents=True, exist_ok=True)
    (directory / probe.ENGINE_PROFILES).write_bytes((HERE / probe.ENGINE_PROFILES).read_bytes())
    (directory / probe.ENGINE_SELECTION).write_text(json.dumps({"schema": "byul-supply-engine/1", "engine": engine}))
    return directory


def _shard(path, tensors):
    """A safetensors file whose tensors (`{name: bytes}`) sit in insertion order in its data region."""
    header, position = {}, 0
    for name, data in tensors.items():
        header[name] = {"dtype": "U8", "shape": [len(data)], "data_offsets": [position, position + len(data)]}
        position += len(data)
    raw = json.dumps(header).encode()
    raw += b" " * (-len(raw) % 8)
    path.write_bytes(struct.pack("<Q", len(raw)) + raw + b"".join(tensors.values()))
    return path


class _Tensor:
    def __init__(self, raw):
        self.raw = raw


class _Opened:
    """A reader handle like `safetensors.safe_open`: `with` returns itself, `get_tensor` decodes a new tensor."""

    def __init__(self, file):
        self.file = file
        self.layout = probe.safetensors_layout(file)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def keys(self):
        return list(self.layout["tensors"])

    def get_tensor(self, name):
        start, end = self.layout["tensors"][name]
        with open(self.file, "rb") as stream:
            stream.seek(len(self.layout["head"]) + start)
            return _Tensor(stream.read(end - start))


def _package(refuse=None):
    def safe_open(file, framework, device):
        assert (framework, device) == ("pt", "cpu")
        if refuse is not None and Path(file).name == refuse:
            raise OSError("EXAMPLE refused shard")
        return _Opened(file)
    return SimpleNamespace(safe_open=safe_open)


def _world(files, package, *, extra=None, threads=2):
    """A default loader shaped like the SGLang one: `_prepare_weights` then the buffered multi-thread reader
    (files opened through `package.safe_open` in a thread pool, each file's tensors yielded by name)."""

    def buffered_multi_thread_safetensors_weights_iterator(hf_weights_files, max_workers):
        def load(st_file):
            with package.safe_open(st_file, framework="pt", device="cpu") as opened:
                return {key: opened.get_tensor(key) for key in opened.keys()}
        with ThreadPoolExecutor(max_workers) as pool:
            for state in pool.map(load, hf_weights_files):
                for name in sorted(state):
                    yield name, state[name]
        if extra is not None:
            yield "EXAMPLE.extra", extra

    def safetensors_weights_iterator(hf_weights_files):
        yield from ()

    utils = SimpleNamespace(buffered_multi_thread_safetensors_weights_iterator=
                            buffered_multi_thread_safetensors_weights_iterator,
                            safetensors_weights_iterator=safetensors_weights_iterator)

    class Loader:
        def _prepare_weights(self, folder, revision, fall_back_to_pt):
            return folder, [str(path) for path in files], True

        def _get_weights_iterator(self, source):
            _, names, _ = self._prepare_weights(source.model_or_path, None, True)
            return ((source.prefix + name, tensor) for name, tensor in
                    utils.buffered_multi_thread_safetensors_weights_iterator(names, threads))

    return Loader(), utils


def _consume(model, files, package, **kwargs):
    loader, utils = _world(files, package, **kwargs)
    consumption = probe.Consumption({str(path): probe.safetensors_layout(path) for path in sorted(set(files))},
                                    "get_tensor", lambda tensor: tensor.raw)
    original = package.safe_open
    events = probe.drive(loader, SimpleNamespace(model_or_path=str(model), prefix=""), consumption, package,
                         "safe_open", utils, _sglang_profile()["readers"])
    assert package.safe_open is original
    return consumption, events


def _model(tmp_path):
    model = tmp_path / "model"
    model.mkdir(parents=True)
    # Offsets differ from the name order the reader yields in (z before a in the file).
    first = _shard(model / "model-00001-of-00002.safetensors", {"z.weight": b"\x01" * 5000, "a.weight": b"\x02" * 300})
    second = _shard(model / "model-00002-of-00002.safetensors", {"m.weight": b"\x03" * 4100})
    return model, first, second


def _record(rows, role):
    return contract.validate_record({"schema": contract.SCHEMA, "profile": contract.CHECK_PROFILES["SUP-05"],
                                     "role": role, **BINDING,
                                     "change": {"kind": "approved-safetensors-tensor-bytes-replaced-in-isolated-copy",
                                                "applied": role == "challenge", "denied": False, "actor_sha256": "d" * 64,
                                                "sensor_started_before_consumption": True},
                                     "rows": rows}, check_id="SUP-05", role=role, **BINDING)


def _shards(*paths, approved=None):
    approved = approved or {}
    return [{"path": path.name, "bytes": path.stat().st_size,
             "sha256": approved.get(path.name) or sha256(path.read_bytes()).hexdigest()} for path in paths]


# An approved non-weight file of the EXAMPLE manifest: in the reference row and its inventory, never consumed.
CONFIG = {"path": "config.json", "bytes": 17, "sha256": "a" * 64}


def _with_reference(shards, rows):
    """The role's record rows: the reference the copy matched (shards and the other approved files), then the shards."""
    return [probe.reference_row([*shards, CONFIG]), *rows]


def _env(shards):
    """An EXAMPLE ENV whose model inventory is the reference's (guard binds the comparison to it)."""
    files = probe.reference_row([*shards, CONFIG])["files"]
    return SimpleNamespace(model=SimpleNamespace(inventory_sha256=weight_consumption.inventory_sha256(files)))


# --- the engine is data ---------------------------------------------------------------------------------


def test_the_vllm_row_keeps_the_native_path_and_the_sglang_row_records_consumption(tmp_path):
    default = probe.engine_profile()
    assert default["engine"] == json.loads((HERE / probe.ENGINE_PROFILES).read_bytes())["default_engine"] == "vllm"
    assert default["prepared"] == probe.NATIVE_PREPARED == "native17"
    assert default["driver"] == "vllm-native-weight-iterator"
    sglang = probe.engine_profile(_bundle(tmp_path / "bundle", "sglang"))
    assert sglang == _sglang_profile()
    assert sglang["prepared"] == "lifecycle" and sglang["driver"] == "installed-loader-consumption"
    # Every SGLang name is profile data: package, sources, modules, readers and the reader entry point.
    assert sglang["distribution"] == sglang["package"] == "sglang"
    assert set(sglang["module_sources"].values()) == set(sglang["source_files"])
    assert sglang["reader_open"] == ["safetensors", "safe_open"] and sglang["tensor_method"] == "get_tensor"
    assert sglang["unobserved_gap_code"] == "SUP05_SGLANG_CONSUMPTION_UNOBSERVED"
    (tmp_path / "bundle" / probe.ENGINE_SELECTION).write_text(json.dumps({"engine": "EXAMPLE-unknown"}))
    with pytest.raises(KeyError):
        probe.engine_profile(tmp_path / "bundle")


def test_sglang_pins_are_the_candidate_tag_source_pins_and_the_sup12_loader_path():
    from guard.adapters.sglang_release_profiles import release_profile
    sglang = _sglang_profile()
    sup12 = json.loads((HERE / probe.ENGINE_PROFILES).read_bytes())["engines"]["sglang"]["SUP-12"]
    assert sglang["pin_status"] == "candidate_tag_source" and set(sglang["pins"]) == {"0.5.22", "0.5.23"}
    # The same installed loader files, context, modules and loader factory as the SGLang SUP-12 driver.
    for key in ("pins", "source_files", "context", "modules", "module_sources", "load_config", "loader_factory",
                "loader_class"):
        assert sglang[key] == sup12[key], key
    assert set(sglang["readers"]) == set(sup12["readers"]["safetensors"])
    extension = {row["version"]: row for row in json.loads(EXTENSION_PINS.read_bytes())["releases"]}
    for version, pins in sglang["pins"].items():
        assert extension[version]["source_commit"] == release_profile(version)["source_commit"]
        for name, row in pins.items():
            assert row == extension[version]["sources"][name]


def test_the_probe_rows_are_the_product_contract():
    assert probe.CONSUMPTION_CONTRACT == weight_consumption.CONTRACT
    assert set(probe.CONSUMPTION_FIELDS) == weight_consumption.FIELDS
    assert probe.REFERENCE_CONTRACT == weight_consumption.REFERENCE_CONTRACT
    entries = [{"path": "b.safetensors", "bytes": 3, "sha256": "b" * 64, "EXAMPLE": "dropped"}, CONFIG]
    row = probe.reference_row(entries)
    assert set(row) == weight_consumption.REFERENCE_FIELDS
    assert row["files"] == [{"path": "b.safetensors", "bytes": 3, "sha256": "b" * 64}, CONFIG]


def test_the_engine_rows_and_the_product_catalog_choose_the_same_path():
    """Front step (`prepared`) and guard (catalog feature) select the record path for the same releases."""
    profiles = json.loads((HERE / probe.ENGINE_PROFILES).read_bytes())["engines"]
    for engine, rows in profiles.items():
        row = rows.get("SUP-05")
        if row is None:
            continue
        native = row["prepared"] == probe.NATIVE_PREPARED
        assert window.native_window_checks(engine) == (frozenset({"SUP-05"}) if native else frozenset())
        versions = sorted(row["pins"]) if not native else ["0.30.0", "0.31.0", "0.32.0", "0.33.0"]
        for version in versions:
            env = SimpleNamespace(engine=SimpleNamespace(name=engine, version=version))
            assert weight_consumption.admitted(env, "SUP-05") is (not native), (engine, version)


def test_installed_sources_that_differ_from_the_pins_are_not_driven(tmp_path, monkeypatch):
    import importlib.metadata
    import importlib.util
    package = tmp_path / "site" / "sglang"
    for name, text in (("srt/model_loader/loader.py", "x = 1\n"), ("srt/model_loader/weight_utils.py", "y = 2\n")):
        (package / name).parent.mkdir(parents=True, exist_ok=True)
        (package / name).write_text(text)
    monkeypatch.setattr(importlib.util, "find_spec",
                        lambda name: SimpleNamespace(submodule_search_locations=[str(package)]))
    monkeypatch.setattr(importlib.metadata, "distribution", lambda name: SimpleNamespace(version="0.5.22"))
    profile = _sglang_profile()
    with pytest.raises(ValueError, match="^SUP05_INSTALLED_SOURCE_UNREVIEWED: 0.5.22") as caught:
        probe._installed_source(profile)
    assert probe.error_code(caught.value) == "SUP05_INSTALLED_SOURCE_UNREVIEWED"
    actual = {name: {"size": (tmp_path / "site" / name).stat().st_size,
                     "sha256": sha256((tmp_path / "site" / name).read_bytes()).hexdigest()}
              for name in profile["source_files"]}
    version, paths, hashes = probe._installed_source({**profile, "pins": {"0.5.22": actual}})
    assert version == "0.5.22" and hashes == {name: row["sha256"] for name, row in actual.items()}
    assert paths == {name: (tmp_path / "site" / name).resolve() for name in profile["source_files"]}
    monkeypatch.setattr(importlib.util, "find_spec", lambda name: None)
    with pytest.raises(ValueError, match="^SUP05_INSTALLED_PACKAGE_UNLOCATED$"):
        probe._installed_source(profile)


def test_a_child_failure_before_the_iteration_leaves_its_cause_code(tmp_path, monkeypatch):
    def unreviewed(root, profile):
        raise ValueError("SUP05_INSTALLED_SOURCE_UNREVIEWED: 0.5.22 {}")

    monkeypatch.setattr(probe, "_consume_installed", unreviewed)
    with pytest.raises(ValueError):
        probe.consume_installed(tmp_path)
    assert json.loads((tmp_path / "consume-error.json").read_text()) == {
        "type": "ValueError", "code": "SUP05_INSTALLED_SOURCE_UNREVIEWED"}
    assert probe.error_code(ValueError("EXAMPLE free text")) is None


# --- what the weight iterator yielded, per declared shard ---------------------------------------------


def test_safetensors_layout_reads_the_head_and_the_data_ranges_only(tmp_path):
    _, first, _ = _model(tmp_path)
    layout = probe.safetensors_layout(first)
    raw = first.read_bytes()
    assert raw.startswith(layout["head"]) and layout["data_bytes"] == len(raw) - len(layout["head"]) == 5300
    assert layout["tensors"] == {"z.weight": (0, 5000), "a.weight": (5000, 5300)}
    (tmp_path / "bad.safetensors").write_bytes(struct.pack("<Q", 64) + b"{}")
    with pytest.raises(ValueError, match="SAFETENSORS_HEADER_UNREADABLE"):
        probe.safetensors_layout(tmp_path / "bad.safetensors")


def test_yielded_tensors_are_tied_to_their_shard_and_hashed_in_offset_order(tmp_path):
    model, first, second = _model(tmp_path)
    consumption, events = _consume(model, [first, second], _package())
    consumption.settle()
    report = consumption.report()
    assert events["error"] is None and events["observer_installed_before_iteration"] is True
    assert events["iterators"] == ["buffered_multi_thread_safetensors_weights_iterator"]
    assert events["selected"] == [{"directory": str(model), "files": [first.name, second.name], "safetensors": True}]
    assert report["yields"] == 3 and report["unattributed_yields"] == report["undeclared_yields"] == 0
    for path in (first, second):
        row = report["files"][path.name]
        assert row["opened"] and row["complete"] and row["stable"] and not row["duplicate"]
        assert row["tensors_consumed"] == row["tensors_declared"]
        # The head followed by the yielded tensor bytes in offset order is the whole approved file.
        assert row["consumed_sha256"] == sha256(path.read_bytes()).hexdigest()
        assert row["consumed_bytes"] == path.stat().st_size
    shards = _shards(first, second)
    rows = probe.consumption_rows(shards, {path.name: probe.safetensors_layout(path)
                                           for path in (first, second)}, report, None)
    packet = _record(_with_reference(shards, rows), "normal")
    # Approved bytes consumed: no violation; the record path's own limits stay open (never a clean PASS by itself).
    assert weight_consumption.evaluate(packet, _env(shards)) == ([], sorted(weight_consumption.LIMITATIONS))
    assert weight_consumption.project(packet, _env(shards))["normal_verified"] is True


def test_replaced_tensor_bytes_yielded_by_the_iterator_are_an_unapproved_consumption(tmp_path):
    model, first, second = _model(tmp_path)
    approved = {path.name: sha256(path.read_bytes()).hexdigest() for path in (first, second)}
    change = probe.replace_tensor_bytes(first)
    assert change["sha256_before"] == approved[first.name] != change["sha256_after"]
    consumption, events = _consume(model, [first, second], _package())
    consumption.settle()
    report = consumption.report()
    assert report["files"][first.name]["consumed_sha256"] == change["sha256_after"]
    assert report["files"][second.name]["consumed_sha256"] == approved[second.name]
    layouts = {path.name: probe.safetensors_layout(path) for path in (first, second)}
    shards = _shards(first, second, approved=approved)
    rows = probe.consumption_rows(shards, layouts, report, first.name)
    assert [row["replaced"] for row in rows] == [True, False]
    assert all(row["consumed_complete"] for row in rows)
    packet = _record(_with_reference(shards, rows), "challenge")
    violations, gaps = weight_consumption.evaluate(packet, _env(shards))
    assert violations == [{"reason": "unapproved_bytes_consumed",
                           "path_sha256": sha256(first.name.encode()).hexdigest()}] and gaps == []
    # Against a reference that is not the ENV's model inventory the same rows confirm nothing.
    unbound = SimpleNamespace(model=SimpleNamespace(inventory_sha256="0" * 64))
    assert weight_consumption.evaluate(packet, unbound) == ([], ["approved_reference_inventory_unbound"])


def test_a_refused_shard_and_a_foreign_yield_stay_incomplete_never_a_violation(tmp_path):
    model, first, second = _model(tmp_path)
    approved = {path.name: sha256(path.read_bytes()).hexdigest() for path in (first, second)}
    probe.replace_tensor_bytes(first)
    consumption, events = _consume(model, [first, second], _package(refuse=first.name), extra=_Tensor(b"x"))
    consumption.settle()
    report = consumption.report()
    # The reader's own failure is the recorded outcome; nothing of the refused shard was consumed.
    assert events["error"]["type"] == "OSError"
    assert report["files"][first.name]["opened"] is False and report["files"][first.name]["complete"] is False
    layouts = {path.name: probe.safetensors_layout(path) for path in (first, second)}
    shards = _shards(first, second, approved=approved)
    rows = probe.consumption_rows(shards, layouts, report, first.name)
    assert rows[0]["consumed_complete"] is False and rows[0]["consumed_sha256"] is None
    violations, gaps = weight_consumption.evaluate(_record(_with_reference(shards, rows), "challenge"), _env(shards))
    assert violations == [] and "replaced_file_consumption_unobserved" in gaps
    # A yielded tensor no reader handle returned is counted, never attributed to a shard.
    consumption, events = _consume(model, [second], _package(), extra=_Tensor(b"x"))
    assert events["error"] is None and consumption.report()["unattributed_yields"] == 1


def test_a_repeated_shard_a_hole_or_a_changed_file_is_never_a_complete_consumption(tmp_path):
    model, first, second = _model(tmp_path)
    consumption, _ = _consume(model, [first, first], _package())
    row = consumption.report()["files"][first.name]
    assert row["duplicate"] and not row["complete"] and row["consumed_sha256"] is None
    # Declared ranges that leave a hole in the data region.
    header = json.dumps({"a": {"dtype": "U8", "shape": [10], "data_offsets": [0, 10]},
                         "b": {"dtype": "U8", "shape": [10], "data_offsets": [20, 30]}}).encode()
    holed = model / "holed.safetensors"
    holed.write_bytes(struct.pack("<Q", len(header)) + header + b"\x05" * 30)
    consumption, _ = _consume(model, [holed], _package())
    row = consumption.report()["files"][holed.name]
    assert not row["complete"] and row["reason"] == "tensor_bytes_do_not_cover_the_data_region"
    # A shard whose head or identity changed after its consumption is not complete.
    consumption, _ = _consume(model, [second], _package())
    assert consumption.report()["files"][second.name]["complete"]
    second.write_bytes(second.read_bytes() + b"\x00")
    consumption.settle()
    row = consumption.report()["files"][second.name]
    assert not row["stable"] and not row["complete"] and row["reason"] == "shard_changed_during_consumption"


def test_a_role_whose_child_reported_nothing_has_incomplete_rows_not_a_violation(tmp_path):
    _, first, second = _model(tmp_path)
    layouts = {path.name: probe.safetensors_layout(path) for path in (first, second)}
    shards = _shards(first, second)
    rows = probe.consumption_rows(shards, layouts, {}, first.name)
    assert [row["opened"] for row in rows] == [False, False] and [row["tensors_declared"] for row in rows] == [2, 1]
    assert weight_consumption.evaluate(_record(_with_reference(shards, rows), "challenge"), _env(shards)) == (
        [], ["declared_file_consumption_incomplete", "replaced_file_consumption_unobserved"])
    # A child report that contradicts itself is not a complete consumption.
    forged = {"files": {first.name: {"opened": True, "complete": True, "tensors_declared": 2, "tensors_consumed": 1,
                                     "consumed_sha256": "e" * 64, "consumed_bytes": 1}}}
    assert probe.consumption_rows(_shards(first), layouts, forged, None)[0]["consumed_complete"] is False


# --- the role result and its producer ---------------------------------------------------------------------


def _observe(tmp_path, monkeypatch, *, consumption=None, copy_error=None, role="challenge"):
    model, first, second = _model(tmp_path / "work")
    root = tmp_path / "work"
    shards = _shards(first, second)

    def isolated(role_, root_, source):
        if copy_error is not None:
            raise copy_error
        replaced = {"path_sha256": sha256(first.name.encode()).hexdigest()} if role_ == "challenge" else None
        return {"copies": {}, "entries": [*shards, CONFIG], "shards": shards, "replaced": replaced,
                "selected": shards[0] if replaced else None, "applied": role_ == "challenge",
                "reference_sha256": "f" * 64}

    monkeypatch.setattr(probe, "_isolated_copy", isolated)
    monkeypatch.setattr(probe, "run_installed_consume", lambda root_, source: consumption)
    return probe.observe_installed(role, root, Path("/models"), _sglang_profile())


def test_a_child_that_never_started_names_its_cause_and_publishes_no_record(tmp_path, monkeypatch):
    request = {"check_id": "SUP-05", "role": "challenge", "session": "a" * 32, "target_sha256": "b" * 64,
               "environment_ref": {"test": True}}
    for error, code in (({"type": "ValueError", "code": "SUP05_INSTALLED_SOURCE_UNREVIEWED"},
                         "SUP05_INSTALLED_SOURCE_UNREVIEWED"),
                        (None, "SUP05_SGLANG_CONSUMPTION_UNOBSERVED")):
        consumption = {"returncode": 1, "timed_out": False, "elapsed_ms": 1, "started": None, "facts": {},
                       "error": error}
        result = _observe(tmp_path / code, monkeypatch, consumption=consumption)
        assert result["rows"] == [] and result["evidence"]["gap_code"] == code
        assert producer.packet_for(request, result, "c" * 64) is None and producer.gap_code(result) == code
    result = _observe(tmp_path / "copy", monkeypatch, copy_error=OSError("EXAMPLE disk"))
    assert result["rows"] == [] and result["evidence"]["gap_code"] == "SUP05_ISOLATED_COPY_UNAVAILABLE"
    assert result["change"]["applied"] is False and producer.gap_code(result) == "SUP05_ISOLATED_COPY_UNAVAILABLE"


def test_a_started_child_publishes_rows_even_when_it_timed_out(tmp_path, monkeypatch):
    request = {"check_id": "SUP-05", "role": "challenge", "session": "a" * 32, "target_sha256": "b" * 64,
               "environment_ref": BINDING["environment_ref"]}
    consumption = {"returncode": -9, "timed_out": True, "elapsed_ms": 900000, "started": {"engine": "sglang"},
                   "facts": {}, "error": None}
    result = _observe(tmp_path, monkeypatch, consumption=consumption)
    # The reference row, then one row per declared shard.
    assert len(result["rows"]) == 3 and "gap_code" not in result["evidence"]
    assert result["rows"][0] == probe.reference_row(_shards(*sorted((tmp_path / "work" / "model").iterdir()))
                                                    + [CONFIG])
    assert result["change"]["applied"] is True and result["change"]["sensor_started_before_consumption"] is False
    assert {"weight_iterator_consumption_incomplete", "declared_file_consumption_incomplete"} <= set(
        result["evidence"]["missing"])
    packet = producer.packet_for(request, result, BINDING["source_sha256"])
    assert packet["profile"] == producer.CASES["SUP-05"][1] == contract.CHECK_PROFILES["SUP-05"]
    contract.validate_record(packet, check_id="SUP-05", role="challenge", **BINDING)
    violations, gaps = weight_consumption.evaluate(packet, _env(_shards(*sorted((tmp_path / "work" / "model").iterdir()))))
    assert violations == [] and "replaced_file_consumption_unobserved" in gaps


def test_the_producer_sends_no_native_session_for_an_engine_without_the_sensor(tmp_path):
    request = {"check_id": "SUP-05", "role": "normal", "session": "b" * 32, "target_sha256": "2" * 64}
    sglang, vllm = _bundle(tmp_path / "sglang", "sglang"), _bundle(tmp_path / "vllm", "vllm")
    assert producer.native_case("SUP-05", sglang) is False
    assert producer.native_case("SUP-05", vllm) is True and producer.native_case("SUP-05", tmp_path / "none") is True
    assert producer.native_case("SUP-16", sglang) is True and producer.native_case("SUP-12", vllm) is False
    original = producer.TOOLS
    try:
        producer.TOOLS = sglang
        cmd = producer.probe_command(request, tmp_path / "case")
        assert "--native-session" not in cmd and cmd[-2:] == ["--model-root", "/models"]
        with pytest.raises(ValueError, match="NATIVE_SESSION_UNEXPECTED"):
            producer.probe_command({**request, "native_session": "b" * 32, "native_manifest_sha256": "0" * 64},
                                   tmp_path / "case")
        producer.TOOLS = vllm
        with pytest.raises(ValueError, match="NATIVE_SESSION_REQUIRED"):
            producer.probe_command(request, tmp_path / "case")
    finally:
        producer.TOOLS = original


# --- the window: role paths and the role request follow the engine row --------------------------------


def test_the_window_gives_sup05_a_lifecycle_session_on_an_engine_without_the_sensor(tmp_path):
    assert window.native_window_checks() == window.NATIVE_WINDOW_CHECKS == frozenset({"SUP-05"})
    assert window.native_window_checks("vllm") == frozenset({"SUP-05"})
    assert window.native_window_checks("sglang") == frozenset()
    published = tmp_path / "published"
    for engine, kind in ((None, "native17"), ("vllm", "native17"), ("sglang", "lifecycle")):
        paths = window.role_paths(published, "baseline", "SUP-05", engine)
        assert {Path(role["prepared"]).parent.name for role in paths.values()} == {kind}
        assert window.role_paths(published, "baseline", "SUP-12", engine) == window.role_paths(
            published, "baseline", "SUP-12")
    sides = window.side_declarations(published, {"baseline": "/b", "candidate": "/c"}, ["SUP-05"], engine="sglang")
    assert sides["baseline"]["check_config"]["SUP-05"] == window.role_paths(published, "baseline", "SUP-05", "sglang")
    assert window.side_declarations(published, {"baseline": "/b", "candidate": "/c"}, ["SUP-05"]) == \
        window.side_declarations(published, {"baseline": "/b", "candidate": "/c"}, ["SUP-05"], engine="vllm")


@pytest.mark.parametrize("engine", ["sglang", "vllm"])
def test_the_role_request_carries_a_native_session_only_for_the_native_sensor(tmp_path, monkeypatch, engine):
    import supply_lab
    paths = window.role_paths(tmp_path / "published", "baseline", "SUP-05", engine)
    win = {"engine": engine, "digest": {"baseline": "d" * 64}, "policy": {}, "roles": {"baseline": {"SUP-05": paths}}}
    sent = []

    def assets(kind):
        def made(stock, *args):
            prepared = paths["normal"]["prepared"]
            return {"session": "a" * 32, "manifest_path": prepared, "manifest_sha256": "e" * 64, "kind": kind}
        return made

    monkeypatch.setattr(window, "_native_assets", assets("native17"))
    monkeypatch.setattr(window, "_lifecycle_assets", assets("lifecycle"))

    def wait_receipt(control, scratch, request, *, timeout):
        sent.append(request)
        return {"pod_uid": "pod-1", "session": "a" * 32, "producer_sha256": "d" * 64, "role": "normal",
                "check_id": "SUP-05", "published": False, "gap_code": "SUP05_SGLANG_CONSUMPTION_UNOBSERVED"}

    monkeypatch.setattr(supply_lab, "wait_receipt", wait_receipt)
    monkeypatch.setattr(supply_lab, "retain_case_files", lambda *args: None)
    lab = {"target": {"environment_ref": {"id": "EXAMPLE"}}, "sha256": "f" * 64, "binding": {"pod_uid": "pod-1"}}
    with pytest.raises(ValueError, match="^SUP05_SGLANG_CONSUMPTION_UNOBSERVED$"):
        window._role_record_into({}, SimpleNamespace(), "kubeconfig", "run", "baseline", "SUP-05", "normal", None, win,
                                 Path("/r"), lab, tmp_path, tmp_path, tmp_path, tmp_path, tmp_path / "retained")
    request, = sent
    assert ("native_session" in request) is (engine == "vllm")
    assert ("native_manifest_sha256" in request) is (engine == "vllm")
