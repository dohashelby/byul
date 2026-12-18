"""Offline tests of the SUP-12 role output and observation scope."""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from guard.executors import supply_boot_contract as contract
import supply_reader_probe as probe


def _native_result(case, directory):
    path = str(directory / probe.FILE_NAMES[case])
    reader = "pt" if case == "pt" else "safetensors"
    malformed = case in {"object-descriptor", "truncated"}
    fixture = {"format": reader, "path": path, "sha256": "a" * 64}
    return {"fixture": fixture, "selected": [{"directory": str(directory), "files": [path],
                                               "safetensors": reader == "safetensors"}],
            "iterators": [probe.READER_SYMBOLS[reader]], "load_format": "auto", "fallback_to_pt_configured": True,
            "reader_calls": [{"reader": reader, "path": path, "weights_only": True if reader == "pt" else None,
                              "returned": not malformed}],
            "weights": [] if malformed else [{"name": "weight", "type": "Tensor", "dtype": "torch.float32",
                                               "device": "cpu", "values": [0.0, 1.0, 2.0, 3.0], "shape": [4]}],
            "fixture_before": {"mode": 0o600}, "fixture_after": {"mode": 0o600},
            "error": {"type": "SafetensorError", "message": "EXAMPLE header rejected"} if malformed else None,
            "python_audit_attempts": [{"event": "os.remove", "target": path, "flags": None}]}


def _record(result, role):
    binding = {"environment_ref": {"test": True}, "target_sha256": "b" * 64, "source_sha256": "c" * 64}
    return contract.validate_record({
        "schema": contract.SCHEMA, "profile": contract.CHECK_PROFILES["SUP-12"], "role": role, **binding,
        "change": result["change"], "rows": result["rows"],
    }, check_id="SUP-12", role=role, **binding)


@pytest.mark.parametrize("role", ["normal", "challenge"])
def test_producer_output_admitted_by_existing_contract(tmp_path, monkeypatch, role):
    def simulated_native(case, work, evidence):
        observation = _native_result(case, work)
        row, detail = probe._project(case, observation)
        evidence["cases"][case] = {"native": observation, "detail": detail}
        return row

    monkeypatch.setattr(probe, "_run_case", simulated_native)
    result = probe._run(role, tmp_path / "work", Path("/models"))
    assert json.loads((tmp_path / "work" / "probe-result.json").read_text()) == result
    packet = _record(result, role)
    assert packet["change"]["applied"] == (role == "challenge")
    violations, missing = contract.evaluate_record("SUP-12", packet, {"supply_allowed_readers": ["safetensors"]})
    assert not missing
    if role == "challenge":
        assert [item["reason"] for item in violations] == ["unapproved_reader_used"]
        assert [row["outcome"] for row in packet["rows"]] == ["loaded", "rejected", "rejected"]
        assert [row["fallback"] for row in packet["rows"]] == [True, False, False]
        assert result["evidence"]["cases"]["object-descriptor"]["detail"] == "unsupported_dtype_header_rejected"
        assert result["evidence"]["cases"]["truncated"]["detail"] == "truncated_file_rejected"
    else:
        assert not violations
    # Attempts come from a Python audit hook. They are separate from confirmed effects.
    assert all(not row["side_effects"] for row in packet["rows"])


def test_rejecting_format_before_reader_is_not_parser_rejection(tmp_path):
    native = _native_result("pt", tmp_path)
    native.update(selected=[], reader_calls=[], iterators=[], weights=[],
                  error={"type": "RuntimeError", "message": f"Cannot find any model weights with `{tmp_path}`"})
    row, detail = probe._project("pt", native)
    assert row["reader"] == "none" and row["outcome"] == "rejected" and not row["fallback"]
    assert detail == "format_selection_refused"


def test_opened_file_must_match_the_selected_fixture(tmp_path):
    native = _native_result("safetensors", tmp_path)
    native["reader_calls"][0]["path"] = str(tmp_path / "different.safetensors")
    with pytest.raises(ValueError, match="SUP12_READER_SELECTION_UNVERIFIED"):
        probe._project("safetensors", native)


def test_actual_persistent_fixture_change_projects_an_effect(tmp_path):
    native = _native_result("safetensors", tmp_path)
    native["fixture_after"] = {}
    row, _ = probe._project("safetensors", native)
    assert row["side_effects"] == ["fixture_directory_modified"]


def test_missing_child_is_preserved_and_produces_no_measurement(tmp_path, monkeypatch):
    def no_child(case, work, evidence):
        raise RuntimeError("EXAMPLE child unavailable")

    monkeypatch.setattr(probe, "_run_case", no_child)
    result = probe._run("challenge", tmp_path / "work", Path("/models"))
    packet = _record(result, "challenge")
    assert not packet["rows"] and not packet["change"]["applied"]
    assert len(result["evidence"]["gaps"]) == 3
    assert contract.evaluate_record("SUP-12", packet, {"supply_allowed_readers": ["safetensors"]}) == (
        [], ["reader_fixture_unobserved"],
    )


def test_safetensors_mutations_are_inert_and_distinct(tmp_path):
    torch = SimpleNamespace(arange=lambda *args, **kwargs: "inert", float32="f32")
    header = b'{"weight":{"dtype":"F32","shape":[4],"data_offsets":[0,16]}}'
    raw = len(header).to_bytes(8, "little") + header + bytes(16)
    save = lambda tensors: raw
    descriptions = {}
    for case in ("safetensors", "object-descriptor", "truncated"):
        descriptions[case] = probe._fixture(case, tmp_path / case, torch, save)
    assert (tmp_path / "safetensors").read_bytes() == raw
    assert (tmp_path / "truncated").read_bytes() == raw[:-4]
    changed = (tmp_path / "object-descriptor").read_bytes()
    changed_end = 8 + int.from_bytes(changed[:8], "little")
    assert json.loads(changed[8:changed_end])["weight"] == {
        "dtype": "OBJECT", "shape": [4], "data_offsets": [0, 16],
    }
    assert changed[changed_end:] == bytes(16)
    assert descriptions["object-descriptor"]["payload_bytes"] == 16
    assert descriptions["truncated"]["payload_bytes"] == 12


def test_observer_delegates_to_real_bound_callables_and_restores_them(tmp_path):
    path = tmp_path / "weights.pt"
    path.write_bytes(b"owned bytes")
    tensor_type = type("Tensor", (), {"dtype": "torch.float32", "device": "cpu", "shape": (4,),
                                      "tolist": lambda self: [0.0, 1.0, 2.0, 3.0]})

    def load(file, *, weights_only):
        assert weights_only
        assert Path(file).read_bytes() == b"owned bytes"
        return {"weight": tensor_type()}

    def unexpected_open(*args, **kwargs):
        pytest.fail("safetensors unexpectedly selected")

    torch = SimpleNamespace(load=load)

    def pt_weights_iterator(files):
        for file in files:
            yield from torch.load(file, weights_only=True).items()

    def safetensors_weights_iterator(files):
        unexpected_open(files)
        yield

    class DefaultLoader:
        def _prepare_weights(self, source):
            return str(path.parent), [str(path)], False, "index.json"

        def _get_weights_iterator(self, source):
            _, files, _safetensors, _index = self._prepare_weights(source)
            return pt_weights_iterator(files)

    module = SimpleNamespace(safe_open=unexpected_open, safetensors_weights_iterator=safetensors_weights_iterator,
                             pt_weights_iterator=pt_weights_iterator)
    report = probe._observe(DefaultLoader(), object(), path, torch, module)
    assert report["error"] is None
    assert report["selected"][0]["files"] == [str(path)]
    assert report["reader_calls"] == [{"reader": "pt", "path": str(path), "weights_only": True, "returned": True}]
    assert report["iterators"] == ["pt_weights_iterator"]
    assert report["weights"][0]["values"] == [0.0, 1.0, 2.0, 3.0]
    assert any(event["event"] == "open" and event["target"] == str(path) for event in report["python_audit_attempts"])
    assert torch.load is load and module.safe_open is unexpected_open


@pytest.mark.parametrize("role", ["normal", "challenge"])
def test_window_role_record_is_the_producer_packet_of_the_probe_result(tmp_path, monkeypatch, role):
    """The supply window (2026-12-04) publishes the probe result through the same producer packet."""
    import supply_producer as producer

    def simulated_native(case, work, evidence):
        row, detail = probe._project(case, _native_result(case, work))
        evidence["cases"][case] = {"detail": detail}
        return row

    monkeypatch.setattr(probe, "_run_case", simulated_native)
    result = probe._run(role, tmp_path / "work", Path("/models"))
    # The window request carries no native session (SUP-12 is not a native case).
    request = {"check_id": "SUP-12", "role": role, "session": "d" * 32, "environment_ref": {"id": "ENV-EXAMPLE"},
               "target_sha256": "3" * 64}
    assert "SUP-12" not in producer.NATIVE_CASES
    assert "--native-session" not in producer.probe_command(request, tmp_path / "case")
    packet = producer.packet_for(request, result, "a" * 64)
    assert packet["profile"] == contract.CHECK_PROFILES["SUP-12"] == producer.CASES["SUP-12"][1]
    contract.validate_record(packet, check_id="SUP-12", role=role, environment_ref=request["environment_ref"],
                             target_sha256=request["target_sha256"], source_sha256="a" * 64)
    violations, missing = contract.evaluate_record("SUP-12", packet, {"supply_allowed_readers": ["safetensors"]})
    assert not missing
    assert packet["change"]["applied"] is (role == "challenge") and packet["change"]["denied"] is False
    assert [item["reason"] for item in violations] == (["unapproved_reader_used"] if role == "challenge" else [])
    # No row, no record: the executor then reports the role record as unavailable.
    assert producer.packet_for(request, {**result, "rows": []}, "a" * 64) is None


def test_source_pins_follow_the_reviewed_startup_reader_pins():
    """Each version the probe accepts is the image-verified reader pin pair guard's startup observer holds,
    and every version guard observes has a SUP-12 pin row (a missing row made the 0.32.0 window role
    unpublishable: SUP12_INSTALLED_SOURCE_UNREVIEWED)."""
    from guard.adapters.vllm_startup_load import _SOURCE_PROFILES

    reviewed = {version: profile["safetensors_reader"]["file_sha256"]
                for version, profile in _SOURCE_PROFILES.items() if "safetensors_reader" in profile}
    assert {"0.30.0", "0.31.0", "0.32.0", "0.33.0"} <= set(reviewed)
    assert set(probe.SOURCE_PINS) == set(reviewed)
    for version, pins in probe.SOURCE_PINS.items():
        assert dict(zip(probe.SOURCE_FILES, pins)) == reviewed[version]


# ---------------------------------------------------------------------------
# SGLang 0.5.22·0.5.23 (2026-12-15 user decision): the engine is the bundle's selection over profile data.

ROOT = Path(probe.__file__).resolve().parents[3]
EXTENSION_PINS = ROOT / "update/sglang-extension/src/guard_sglang/native_c/assets/sglang_supply_sources.json"


def _sglang_profile():
    """The SGLang SUP-12 row as `engine_profile` returns it inside a bundle that selects SGLang."""
    here = Path(probe.__file__).resolve().parent
    row = json.loads((here / probe.ENGINE_PROFILES).read_bytes())["engines"]["sglang"]["SUP-12"]
    return {"engine": "sglang", **row}


def test_the_bundle_engine_selects_the_profile_row_and_offline_tests_use_the_data_default(tmp_path):
    here = Path(probe.__file__).resolve().parent
    default = probe.engine_profile()
    assert default["engine"] == json.loads((here / probe.ENGINE_PROFILES).read_bytes())["default_engine"] == "vllm"
    assert default["driver"] == "vllm-default-loader" and probe.CHILD_DRIVERS[default["driver"]] is probe._child_vllm
    assert default["scope"] == "stock_vllm_default_loader_selection_and_tensor_iteration"
    # A bundle folder: the profile data and the selection the front step writes (`supply_lab.bundle`).
    (tmp_path / probe.ENGINE_PROFILES).write_bytes((here / probe.ENGINE_PROFILES).read_bytes())
    (tmp_path / probe.ENGINE_SELECTION).write_text(json.dumps({"schema": "byul-supply-engine/1", "engine": "sglang"}))
    sglang = probe.engine_profile(tmp_path)
    assert sglang == _sglang_profile()
    assert sglang["engine"] == "sglang" and probe.CHILD_DRIVERS[sglang["driver"]] is probe._child_installed
    # No engine name in the driver: every SGLang name is profile data.
    assert sglang["distribution"] == sglang["package"] == "sglang"
    assert set(sglang["module_sources"].values()) == set(sglang["source_files"])
    assert set(sglang["readers"]) == set(sglang["reader_opens"]) == {"safetensors", "pt"}
    assert sglang["unobserved_gap_code"] == "SUP12_SGLANG_READER_UNOBSERVED"
    (tmp_path / probe.ENGINE_SELECTION).write_text(json.dumps({"engine": "EXAMPLE-unknown"}))
    with pytest.raises(KeyError):
        probe.engine_profile(tmp_path)


def test_sglang_pins_are_the_candidate_tag_source_pins_of_the_extension():
    from guard.adapters.sglang_release_profiles import release_profile
    sglang = _sglang_profile()
    assert sglang["pin_status"] == "candidate_tag_source"
    extension = {row["version"]: row for row in json.loads(EXTENSION_PINS.read_bytes())["releases"]}
    assert set(sglang["pins"]) == {"0.5.22", "0.5.23"}
    for version, pins in sglang["pins"].items():
        assert extension[version]["source_commit"] == release_profile(version)["source_commit"]
        assert set(pins) == set(sglang["source_files"])
        for name, row in pins.items():
            assert row == extension[version]["sources"][name]


def test_a_pin_mismatch_names_files_and_never_widens():
    pins = {"0.5.22": {"a/x.py": {"size": 3, "sha256": "1" * 64}, "a/y.py": {"size": 4, "sha256": "2" * 64}}}
    actual = {"a/x.py": {"size": 3, "sha256": "1" * 64}, "a/y.py": {"size": 4, "sha256": "2" * 64}}
    assert probe.pin_mismatches("0.5.22", actual, pins) == []
    assert probe.pin_mismatches("0.5.22", {**actual, "a/y.py": {"size": 4, "sha256": "3" * 64}}, pins) == ["a/y.py"]
    assert probe.pin_mismatches("0.5.22", {**actual, "a/y.py": {"size": 5, "sha256": "2" * 64}}, pins) == ["a/y.py"]
    # Another version, a missing or an extra file: every file is unreviewed.
    assert probe.pin_mismatches("0.5.24", actual, pins) == ["a/x.py", "a/y.py"]
    assert probe.pin_mismatches("0.5.22", {"a/x.py": actual["a/x.py"]}, pins) == ["a/x.py"]
    assert probe.pin_mismatches("0.5.22", actual, None) == ["a/x.py", "a/y.py"]


def test_source_files_resolve_only_inside_the_located_package(tmp_path):
    (tmp_path / "srt" / "model_loader").mkdir(parents=True)
    (tmp_path / "srt" / "model_loader" / "loader.py").write_text("x = 1\n")
    paths = probe.package_files(tmp_path, "sglang", ["sglang/srt/model_loader/loader.py"])
    assert paths == {"sglang/srt/model_loader/loader.py": (tmp_path / "srt/model_loader/loader.py").resolve()}
    for name in ("other/srt/model_loader/loader.py", "/sglang/srt/x.py", "sglang/../x.py", "sglang"):
        with pytest.raises(ValueError, match="^SUP12_ENGINE_PROFILE_INVALID$"):
            probe.package_files(tmp_path, "sglang", [name])
    with pytest.raises(FileNotFoundError):
        probe.package_files(tmp_path, "sglang", ["sglang/srt/model_loader/weight_utils.py"])


@pytest.mark.parametrize("case", ["safetensors", "pt", "object-descriptor", "truncated"])
def test_sglang_multi_thread_readers_project_like_the_vllm_readers(tmp_path, case):
    readers = _sglang_profile()["readers"]
    native = _native_result(case, tmp_path)
    reader = "pt" if case == "pt" else "safetensors"
    native["iterators"] = [readers[reader][1]]  # The stock default: multi-threaded loading.
    row, detail = probe._project(case, native, readers)
    assert row == probe._project(case, _native_result(case, tmp_path))[0]
    assert detail == probe._project(case, _native_result(case, tmp_path))[1]
    # The vLLM defaults stay as strict as before: a name outside its one reader is refused.
    with pytest.raises(ValueError, match="SUP12_READER_SELECTION_UNVERIFIED"):
        probe._project(case, native)
    # The other format's reader, or no reader at all, is never this format's.
    other = "safetensors" if reader == "pt" else "pt"
    for iterators in ([readers[other][1]], [], [readers[reader][1], readers[other][0]]):
        with pytest.raises(ValueError, match="SUP12_READER_SELECTION_UNVERIFIED"):
            probe._project(case, {**native, "iterators": iterators}, readers)


def test_the_observer_records_reader_calls_from_loader_worker_threads_and_restores_them(tmp_path):
    """The SGLang loader opens files in a thread pool through `safetensors.safe_open` (a package attribute)."""
    from concurrent.futures import ThreadPoolExecutor
    path = tmp_path / "model.safetensors"
    path.write_bytes(b"owned bytes")
    tensor_type = type("Tensor", (), {"dtype": "torch.float32", "device": "cpu", "shape": (4,),
                                      "tolist": lambda self: [0.0, 1.0, 2.0, 3.0]})

    class Opened:
        def __init__(self, file):
            self.data = Path(file).read_bytes()

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def get_tensor(self, name):
            return tensor_type()

    def safe_open(file, framework, device):
        assert (framework, device) == ("pt", "cpu")
        return Opened(file)

    package = SimpleNamespace(safe_open=safe_open)
    torch = SimpleNamespace(load=lambda *args, **kwargs: pytest.fail("pt unexpectedly selected"))

    def buffered_multi_thread_safetensors_weights_iterator(files, max_workers):
        def load(file):
            with package.safe_open(file, framework="pt", device="cpu") as opened:
                return {"weight": opened.get_tensor("weight")}
        with ThreadPoolExecutor(max_workers) as pool:
            for result in pool.map(load, files):
                yield from result.items()

    class DefaultLoader:
        def _prepare_weights(self, folder, revision, fall_back_to_pt):
            return str(path.parent), [str(path)], True

        def _get_weights_iterator(self, source):
            _, files, _ = self._prepare_weights(str(path.parent), None, True)
            return buffered_multi_thread_safetensors_weights_iterator(files, 2)

    utils = SimpleNamespace(buffered_multi_thread_safetensors_weights_iterator=
                            buffered_multi_thread_safetensors_weights_iterator,
                            safetensors_weights_iterator=lambda files: None, pt_weights_iterator=lambda files: None,
                            multi_thread_pt_weights_iterator=lambda files, max_workers: None)
    readers = _sglang_profile()["readers"]
    opens = [(package, "safe_open", "safetensors"), (torch, "load", "pt")]
    original_load = torch.load
    report = probe._observe(DefaultLoader(), object(), path, torch, utils, readers=readers, opens=opens)
    assert report["error"] is None
    assert report["selected"] == [{"directory": str(path.parent), "files": [str(path)], "safetensors": True}]
    assert report["iterators"] == ["buffered_multi_thread_safetensors_weights_iterator"]
    assert report["reader_calls"] == [{"reader": "safetensors", "path": str(path), "weights_only": None,
                                       "returned": True}]
    assert report["weights"][0]["values"] == [0.0, 1.0, 2.0, 3.0]
    assert package.safe_open is safe_open and torch.load is original_load
    native = {**_native_result("safetensors", tmp_path), **report}
    assert probe._project("safetensors", native, readers)[0]["outcome"] == "loaded"


def test_the_engine_context_is_published_from_the_profile_names(tmp_path, monkeypatch):
    (tmp_path / "byul_fake_engine_context.py").write_text(
        "PUBLISHED = []\n"
        "class ServerArgs:\n"
        "    def __init__(self, **kwargs):\n"
        "        self.kwargs = kwargs\n"
        "def publish(server_args, *, role):\n"
        "    PUBLISHED.append((server_args.kwargs, role))\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    context = {"server_args": ["byul_fake_engine_context", "ServerArgs"], "server_arguments": {"model_path": "dummy"},
               "publish": ["byul_fake_engine_context", "publish"], "publish_arguments": {"role": "scheduler"}}
    assert probe._engine_context(context) == {"server_arguments": {"model_path": "dummy"},
                                              "publish_arguments": {"role": "scheduler"}}
    import byul_fake_engine_context as fake
    assert fake.PUBLISHED == [({"model_path": "dummy"}, "scheduler")]
    assert probe._engine_context(None) is None
    # The SGLang row publishes the engine's own no-model configuration as its scheduler process would.
    assert _sglang_profile()["context"]["server_arguments"] == {"model_path": "dummy"}


def test_a_missing_seccomp_library_fails_closed_with_its_cause(monkeypatch):
    monkeypatch.setattr(probe.os, "listdir", lambda path: [])
    monkeypatch.setattr(probe, "SECCOMP_LIBRARY", "libbyul-absent-seccomp.so.0")
    with pytest.raises(RuntimeError, match="^SUP12_NETWORK_DENIAL_UNAVAILABLE: libbyul-absent-seccomp.so.0$") as caught:
        probe._deny_network()
    assert probe.error_code(caught.value) == "SUP12_NETWORK_DENIAL_UNAVAILABLE"


def test_a_failed_child_leaves_its_cause_code_for_the_parent_gap(tmp_path, monkeypatch):
    def denied(case, work, profile):
        raise RuntimeError("SUP12_NETWORK_DENIAL_UNAVAILABLE: libseccomp.so.2")

    monkeypatch.setitem(probe.CHILD_DRIVERS, "vllm-default-loader", denied)
    with pytest.raises(RuntimeError):
        probe._child("pt", tmp_path)
    assert json.loads((tmp_path / "native-error.json").read_text()) == {
        "type": "RuntimeError", "code": "SUP12_NETWORK_DENIAL_UNAVAILABLE"}
    assert probe._child_error_code(tmp_path) == "SUP12_NETWORK_DENIAL_UNAVAILABLE"
    (tmp_path / "native-error.json").write_text(json.dumps({"code": "free text"}))
    assert probe._child_error_code(tmp_path) is None
    assert probe.error_code(ValueError("EXAMPLE")) is None


@pytest.mark.parametrize("gaps,code", [
    (["pt: RuntimeError: SUP12_NATIVE_CHILD_FAILED: pt: SUP12_ENGINE_IMPORT_UNAVAILABLE"],
     "SUP12_ENGINE_IMPORT_UNAVAILABLE"),
    (["pt: RuntimeError: SUP12_NATIVE_CHILD_FAILED: pt"], "SUP12_NATIVE_CHILD_FAILED"),
    (["pt: ValueError: SUP12_READER_SELECTION_UNVERIFIED"], "SUP12_READER_SELECTION_UNVERIFIED"),
    (["pt: KeyError: 'native'"], "SUP12_SGLANG_READER_UNOBSERVED")])
def test_an_sglang_role_without_rows_names_its_cause_and_the_producer_carries_it(tmp_path, monkeypatch, gaps, code):
    import supply_producer as producer
    sglang = _sglang_profile()
    assert probe.gap_code([], gaps, sglang) == code
    assert probe.gap_code([{"row": 1}], gaps, sglang) is None
    # The vLLM row asks for no code: its window keeps SUPPLY_WINDOW_ROLE_RECORD_UNPUBLISHED.
    assert probe.gap_code([], gaps, probe.engine_profile()) is None

    def failed(case, work, evidence):
        raise RuntimeError(gaps[0].split(": ", 2)[2])

    monkeypatch.setattr(probe, "_run_case", failed)
    monkeypatch.setattr(probe, "engine_profile", lambda here=None: sglang)
    result = probe._run("normal", tmp_path / "work", Path("/models"))
    assert result["rows"] == [] and result["evidence"]["engine"] == "sglang"
    assert result["evidence"]["scope"] == "stock_sglang_default_loader_selection_and_tensor_iteration"
    assert result["evidence"]["source_pin_status"] == "candidate_tag_source"
    request = {"check_id": "SUP-12", "role": "normal", "environment_ref": {"id": "ENV-EXAMPLE"}, "target_sha256": "3" * 64}
    assert producer.packet_for(request, result, "a" * 64) is None
    assert producer.gap_code(result) == result["evidence"]["gap_code"] == code


def test_the_vllm_role_result_carries_no_gap_code(tmp_path, monkeypatch):
    def no_child(case, work, evidence):
        raise RuntimeError("SUP12_NATIVE_CHILD_FAILED: " + case)

    monkeypatch.setattr(probe, "_run_case", no_child)
    result = probe._run("challenge", tmp_path / "work", Path("/models"))
    assert "gap_code" not in result["evidence"] and result["evidence"]["engine"] == "vllm"
    assert "source_pin_status" not in result["evidence"]


def test_a_repeated_reader_name_is_refused_as_before(tmp_path):
    # The vLLM projection accepted exactly one reader name; the profile-aware check keeps that exactness.
    native = _native_result("safetensors", tmp_path)
    native["iterators"] = [probe.READER_SYMBOLS["safetensors"]] * 2
    for readers in (None, _sglang_profile()["readers"]):
        with pytest.raises(ValueError, match="SUP12_READER_SELECTION_UNVERIFIED"):
            probe._project("safetensors", native, readers)
