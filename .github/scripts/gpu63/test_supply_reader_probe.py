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
