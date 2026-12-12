"""Archived two-release startup observations reach the official report store."""

import json
from pathlib import Path

import pytest

from guard.models import canonical_json, load_pack, sha256_hex
from guard.store import Store
from guard_sglang.catalog import RELEASES
from guard_sglang.cli import main
from guard_sglang.native_b import initialization_recording
from guard_sglang.observer_replay import SavedObserverExecutor
from tests.builders import environment, policy
import test_native_b_live as owned_startup
from test_native_b_startup_budget import VALUES
from test_native_b_startup_exit import example as historical_exit_example


def write(path, document):
    raw = canonical_json(document)
    path.write_bytes(raw)
    return path.name, sha256_hex(raw)


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
def test_observation_state_exit_archive_uses_pinned_watch_and_keeps_incomplete_verdict(tmp_path, monkeypatch, version):
    config, receipt, envelope, original = historical_exit_example(tmp_path, monkeypatch, version)
    pack = load_pack(Path(__file__).resolve().parents[2] / "packs" / "PACK-BASELINE")
    env = environment(engine={"name": "sglang", "version": version})
    environment_sha = env.ref().sha256
    config["watch"]["environment_sha256"] = environment_sha
    packet = envelope["packet"]
    packet["watch_packet"]["environment_sha256"] = environment_sha
    packet["input_sha256"] = envelope["stdin_sha256"] = sha256_hex(canonical_json(config))
    settings = {key: config["watch"][key] for key in ("target_sha256", "binding_sha256", "attempt_sha256")}
    for name, doc in (("watch", config), ("receipt", receipt), ("envelope", envelope)):
        path = tmp_path / (name + ".json")
        _, settings[name + "_sha256"] = write(path, doc)
        settings[name] = str(path)
    check = pack.checks["OBS-02"]
    executor = SavedObserverExecutor("observation_state", settings)
    draft = executor.run(check, env, {}, None, tmp_path / "draft")
    review = json.loads(draft.artifacts[0].path.read_bytes())
    assert review["facts"]["original_recording_sha256"] == sha256_hex(original)
    assert review["facts"] == review["review"]["historical_collection"]["facts"]
    assert draft.status.value == "ABORTED" and not review["new_live_execution"]
    assert draft.observations["activation_scope_complete"].value is False
    assert draft.observations["activation_violations"].collected is False
    with pytest.raises(ValueError, match="HISTORICAL_EXIT_SCOPE_INVALID"):
        SavedObserverExecutor("observation_state", {**settings, "attempt_sha256": "0" * 64}).prepare(check, env, {})
    packet["recording_sha256"] = "0" * 64
    _, settings["envelope_sha256"] = write(tmp_path / "envelope.json", envelope)
    with pytest.raises(ValueError, match="SGLANG_STARTUP_EXIT_RAW_INVALID"):
        executor.prepare(check, env, {})
    packet["last_stage"] = "read_retained_file_after_watch"
    for key in ("recording_sha256", "recording_bytes", "recording_base64"):
        packet[key] = None
    _, settings["envelope_sha256"] = write(tmp_path / "envelope.json", envelope)
    missing, usable = executor.prepare(check, env, {})
    assert not usable and missing["facts"]["original_recording_sha256"] is None
    assert "historical_original_recording_unavailable" in missing["observations"]["activation_missing"]["value"]


def test_observation_state_history_stays_supplemental_in_paired_guard_report(tmp_path, monkeypatch):
    pack_path = Path(__file__).resolve().parents[2] / "packs" / "PACK-BASELINE"
    pack = load_pack(pack_path)
    values = {
        "observation_state_required_components": ["engine"],
        "profiler_backend_kind": "torch", "profiler_required_ranks": ["0"],
    }
    policy_file, _ = write(tmp_path / "policy.json", policy(
        pack.ref(), scope={"include": ["OBS-02"]}, values={"OBS-02": values},
    ).to_dict())
    sides, originals = {}, {}
    for side, version in RELEASES.items():
        side_dir = tmp_path / side
        side_dir.mkdir()
        env = environment(id=f"ENV-{side.upper()}", engine={"name": "sglang", "version": version})
        config, receipt, envelope, original = historical_exit_example(side_dir, monkeypatch, version)
        config["watch"]["environment_sha256"] = env.ref().sha256
        envelope["packet"]["watch_packet"]["environment_sha256"] = env.ref().sha256
        envelope["packet"]["input_sha256"] = envelope["stdin_sha256"] = sha256_hex(canonical_json(config))
        capture = {k: config["watch"][k] for k in ("target_sha256", "binding_sha256", "attempt_sha256")}
        for name, value in (("watch", config), ("receipt", receipt), ("envelope", envelope)):
            file, digest = write(side_dir / (name + ".json"), value)
            capture.update({name: f"{side}/{file}", name + "_sha256": digest})
        env_file, _ = write(side_dir / "env.json", env.to_dict())
        sides[side] = {"environment": f"{side}/{env_file}", "captures": {"OBS-02": capture}}
        originals[side] = sha256_hex(original)
    inputs, out, store_path = (tmp_path / name for name in ("input.json", "report.json", "store"))
    write(inputs, {"schema": "guard-sglang-observer-archive-run/1", "policy": policy_file, "sides": sides})
    assert main(["replay-observers", "--pack", str(pack_path), "--inputs", str(inputs),
                 "--store", str(store_path), "--out", str(out)]) == 0
    report = json.loads(out.read_bytes())
    assert report["pair_rows"] == 2 and not report["new_live_execution"] and not report["whole_scope_complete"]
    for entry in report["supplemental_archive_review"]:
        assert entry["analysis"]["facts"]["original_recording_sha256"] == originals[entry["side"]]
        assert entry["analysis"]["observations"]["activation_scope_complete"]["value"] is False
    store = Store.read_only(store_path)
    assert len(list(store.iter_kind("EVD"))) == len(list(store.iter_kind("RES"))) == 2
    assert len(list(store.iter_kind("RPT"))) == 1
    assert all(row["verdict"] != "PASS" and "CONFIRMED_VIOLATION" not in row["failure_tags"]
               for row in report["security_results"])


@pytest.mark.parametrize("damage", [None, "archive_pin", "binding", "foreign_guard_option"])
def test_owned_startup_archive_runs_through_sealed_guard_report(tmp_path, monkeypatch, damage):
    pack_path = Path(__file__).resolve().parents[2] / "packs" / "PACK-BASELINE"
    pack = load_pack(pack_path)
    selected = policy(pack.ref(), scope={"include": ["LIF-01"]}, values={"LIF-01": VALUES})
    write(tmp_path / "policy.json", selected.to_dict())
    sides = {}
    actual_produce = owned_startup.produce
    produced, profiles = {}, {}

    def remember(*args, **kwargs):
        receipt, events, calls = actual_produce(*args, **kwargs)
        version = receipt["version"]
        produced[version] = receipt
        profiles[version] = initialization_recording.source_profile(version)
        return receipt, events, calls

    monkeypatch.setattr(owned_startup, "produce", remember)
    for side, version in RELEASES.items():
        env = environment(id=f"ENV-{side.upper()}", engine={"name": "sglang", "version": version})
        monkeypatch.setattr(owned_startup, "ENV", env.ref().model_dump(mode="json"))
        _, envelope = owned_startup.world(tmp_path, monkeypatch, version)
        if damage == "binding" and side == "candidate":
            envelope["binding_after_sha256"] = "0" * 64
        env_file, _ = write(tmp_path / f"{side}-env.json", env.to_dict())
        receipt, receipt_sha = write(tmp_path / f"{side}-receipt.json", produced[version])
        envelope_file, envelope_sha = write(tmp_path / f"{side}-envelope.json", envelope)
        if damage == "archive_pin" and side == "candidate":
            envelope_sha = "0" * 64
        sides[side] = {"environment": env_file, "captures": {"LIF-01": {
            "receipt": receipt, "receipt_sha256": receipt_sha,
            "envelope": envelope_file, "envelope_sha256": envelope_sha,
            "target_sha256": "b" * 64, "binding_sha256": "c" * 64,
        }}}
    monkeypatch.setattr(initialization_recording, "source_profile", profiles.__getitem__)
    if damage == "foreign_guard_option":
        sides["candidate"]["captures"]["LIF-01"]["guard_binding"] = {"files": {"unknown_option": "on"}}
    inputs, out, store_path = (tmp_path / name for name in ("input.json", "report.json", "store"))
    write(inputs, {"schema": "guard-sglang-observer-archive-run/1", "policy": "policy.json", "sides": sides})
    args = ["replay-observers", "--pack", str(pack_path), "--inputs", str(inputs),
            "--store", str(store_path), "--out", str(out)]
    if damage in {"archive_pin", "foreign_guard_option"}:
        with pytest.raises(ValueError, match="ARCHIVE_PIN_MISMATCH|ARCHIVE_GUARD_BINDING_INVALID"):
            main(args)
        assert not store_path.exists()
        return
    assert main(args) == 0
    receipt = json.loads(out.read_bytes())
    assert receipt["pair_rows"] == 2 and not receipt["new_live_execution"]
    assert {row["status"] for row in receipt["evidence_status"]} == {"NOT_RUN"}
    assert all(row["reason"].startswith("RUN_BINDING_") for row in receipt["evidence_status"]), receipt["evidence_status"]
    for row in receipt["supplemental_archive_review"]:
        observed = row["analysis"]["observations"].get("supply_boot_sessions", {})
        found = damage != "binding" or row["side"] == "baseline"
        assert observed.get("collected", False) is found
        assert row["usable_candidate_projection"] is found
    store = Store.read_only(store_path)
    evidence = list(store.iter_kind("EVD"))
    assert len(evidence) == 2 and len(list(store.iter_kind("RES"))) == 2
    assert len(list(store.iter_kind("RPT"))) == 1
    for item in evidence:
        assert not item.observations["supply_boot_sessions"].collected
        assert not item.artifacts
        assert item.data_origin.value == "EXAMPLE"
    for result in store.iter_kind("RES"):
        assert result.verdicts.security.value == "FAIL"
        tags = {tag.value for tag in result.security_failure_tags}
        assert "NOT_RUN" in tags and "CONFIRMED_VIOLATION" not in tags
    assert all("NOT_RUN" in row["failure_tags"] for row in receipt["security_results"])
