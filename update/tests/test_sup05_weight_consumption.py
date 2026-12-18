"""SUP-05 record path (2026-12-17 user decision): reported weight-file consumption on a catalog-admitted release.

The native path (profile /17) compares the bytes guard's own sensor saw the eager weight iterator read
with the ENV-bound approved reference. A release whose default reader maps the file natively has no such
sensor; the catalog admits it to the record path, where the role probe reports the digest of each
shard's head and yielded tensors and the approved manifest rows it verified its copy against. These
tests pin the same fact and the same violation on that path, the gaps for what it proves less, and
that every release without the catalog feature keeps the native path. All data are EXAMPLE.
"""
from __future__ import annotations

from hashlib import sha256

import pytest

from guard.collectors.model_manifest import _load_manifest
from guard.core.judge import judge_evidence
from guard.core.run import _normalize
from guard.executors import kubernetes_supply_boot as boot
from guard.executors import supply_boot_contract as contract
from guard.executors import weight_consumption
from guard.models import Evidence, canonical_json, sha256_hex, utcnow
from tests.builders import dummy_ref, environment, policy
from tests.test_supply_boot_record_access import PACK, base_values

SHARDS = {"model-00001-of-00002.safetensors": (b"\x01" * 96, b"\x02" * 96),
          "model-00002-of-00002.safetensors": (b"\x03" * 80, b"\x03" * 80)}
OTHER = {"config.json": b'{"EXAMPLE": true}'}
REPLACED = "model-00001-of-00002.safetensors"


def _files():
    """EXAMPLE approved manifest file rows (path, bytes, SHA-256), shards as approved."""
    rows = [{"path": name, "bytes": len(data[0]), "sha256": sha256(data[0]).hexdigest()} for name, data in SHARDS.items()]
    rows += [{"path": name, "bytes": len(data), "sha256": sha256(data).hexdigest()} for name, data in OTHER.items()]
    return sorted(rows, key=lambda row: row["path"])


def _inventory(files):
    """The approved manifest's own inventory definition (`model_manifest._load_manifest`)."""
    digest = sha256_hex(canonical_json(sorted(files, key=lambda row: row["path"])))
    assert _load_manifest({"scope": "all", "files": files, "inventory_sha256": digest}, None)["inventory_sha256"] == digest
    return digest


def _env(engine=("sglang", "0.5.22"), inventory=None):
    return environment(engine={"name": engine[0], "version": engine[1]},
                       model={"id": "EXAMPLE-model", "revision": "r", "inventory_sha256": inventory or _inventory(_files())})


def _row(name, *, replaced=False, complete=True, consumed=None):
    approved, served = SHARDS[name]
    data = served if replaced else approved
    entry = next(row for row in _files() if row["path"] == name)
    return {"contract": weight_consumption.CONTRACT, "path_sha256": sha256(name.encode()).hexdigest(),
            "reference_sha256": entry["sha256"], "reference_bytes": entry["bytes"], "opened": complete,
            "tensors_declared": 2, "tensors_consumed": 2 if complete else 0, "consumed_complete": complete,
            "consumed_sha256": (consumed or sha256(data).hexdigest()) if complete else None,
            "consumed_bytes": len(data) if complete else None, "replaced": replaced}


def _reference(files=None):
    return {"contract": weight_consumption.REFERENCE_CONTRACT, "files": files or _files()}


def _rows(role, **kwargs):
    challenge = role == "challenge"
    return [_reference(), *(_row(name, replaced=challenge and name == REPLACED, **kwargs) for name in sorted(SHARDS))]


def _packet(role, rows, env=None, values=None):
    env = env or _env()
    values = values or base_values(env, "SUP-05")
    return {"schema": contract.SCHEMA, "profile": contract.CHECK_PROFILES["SUP-05"], "role": role,
            "environment_ref": env.ref().model_dump(mode="json"), "target_sha256": values[f"supply_{role}_target_sha256"],
            "source_sha256": values["supply_record_source_sha256"],
            "change": {"kind": "approved-safetensors-tensor-bytes-replaced-in-isolated-copy",
                       "applied": role == "challenge", "denied": False, "actor_sha256": "d" * 64,
                       "sensor_started_before_consumption": True},
            "rows": rows}


def _validated(role, rows):
    packet = _packet(role, rows)
    return contract.validate_record(packet, check_id="SUP-05", role=role, environment_ref=packet["environment_ref"],
                                    target_sha256=packet["target_sha256"], source_sha256=packet["source_sha256"])


# --- the record rows --------------------------------------------------------------------------------------


def test_record_rows_are_closed_and_tied_to_the_reference_shards():
    _validated("challenge", _rows("challenge"))
    _validated("normal", _rows("normal", complete=False))
    # Rows without the contracts (the native path's procedure rows) are left to their own path.
    legacy = [{"label": "approved-copy", "files": 2, "consumed_all_files": True, "tensors": 3, "process_exit_code": 0,
               "timeout": False, "replaced_path_sha256": None}]
    _validated("normal", legacy)
    good = _rows("challenge")
    damaged = {
        "no reference": good[1:],
        "two references": [good[0], *good],
        "undeclared shard": [*good, {**good[1], "path_sha256": "9" * 64}],
        "missing shard": good[:2],
        "repeated shard": [*good, good[1]],
        "reference differs": [good[0], {**good[1], "reference_sha256": "0" * 64}, good[2]],
        "complete without digest": [good[0], {**good[1], "consumed_sha256": None}, good[2]],
        "incomplete with digest": [good[0], {**good[1], "consumed_complete": False}, good[2]],
        "more consumed than declared": [good[0], {**good[1], "tensors_consumed": 3}, good[2]],
        "two replaced": [good[0], good[1], {**good[2], "replaced": True}],
        "open field": [good[0], {**good[1], "EXAMPLE": 1}, good[2]],
        "reference row field": [{**good[0], "EXAMPLE": 1}, *good[1:]],
        "reference without files": [{"contract": weight_consumption.REFERENCE_CONTRACT}, *good[1:]],
        "reference without weight shards": [_reference([{"path": "config.json", "bytes": 1, "sha256": "a" * 64}]),
                                            *good[1:]],
        "reference file field": [_reference([{**_files()[0], "EXAMPLE": 1}, *_files()[1:]]), *good[1:]],
        "reference duplicate path": [_reference([*_files(), _files()[0]]), *good[1:]],
    }
    for name, rows in damaged.items():
        try:
            _validated("challenge", rows)
        except ValueError as exc:
            assert str(exc) == "SUPPLY_BOOT_RECORD_INVALID", name
        else:
            pytest.fail("accepted: " + name)


def test_a_complete_mismatch_against_the_env_bound_reference_is_the_native_violation():
    env = _env()
    challenge = _validated("challenge", _rows("challenge"))
    assert weight_consumption.reference_bound(challenge, env) is True
    violations, gaps = weight_consumption.evaluate(challenge, env)
    assert violations == [{"reason": "unapproved_bytes_consumed", "path_sha256": sha256(REPLACED.encode()).hexdigest()}]
    assert gaps == []
    normal = _validated("normal", _rows("normal"))
    # The normal role matches approval; what this path does not observe stays open (as native /17's fixed gaps).
    assert weight_consumption.evaluate(normal, env) == ([], sorted(weight_consumption.LIMITATIONS))
    assert "consumption_reported_by_unauthenticated_record_producer" in weight_consumption.LIMITATIONS
    projected = weight_consumption.project(normal, env)
    assert projected["normal_verified"] is True and projected["reference_bound"] is True
    assert projected["producer_authenticated"] is False and len(projected["rows"]) == len(SHARDS)
    assert weight_consumption.project(challenge, env)["normal_verified"] is False


def test_a_reference_that_is_not_the_env_inventory_never_confirms_a_mismatch():
    env = _env(inventory="0" * 64)
    challenge = _validated("challenge", _rows("challenge"))
    violations, gaps = weight_consumption.evaluate(challenge, env)
    assert violations == [] and "approved_reference_inventory_unbound" in gaps
    normal = _validated("normal", _rows("normal"))
    assert weight_consumption.project(normal, env)["normal_verified"] is False
    # A reference missing a non-weight file is another inventory: also unbound.
    partial = [_reference([row for row in _files() if row["path"] != "config.json"]), *_rows("challenge")[1:]]
    assert weight_consumption.evaluate(_validated("challenge", partial), _env())[0] == []


def test_incomplete_consumption_and_foreign_rows_are_gaps_not_violations():
    env = _env()
    challenge = _validated("challenge", _rows("challenge", complete=False))
    assert weight_consumption.evaluate(challenge, env) == (
        [], ["declared_file_consumption_incomplete", "replaced_file_consumption_unobserved"])
    foreign = _validated("challenge", [*_rows("challenge"), {"label": "EXAMPLE"}])
    violations, gaps = weight_consumption.evaluate(foreign, env)
    assert "unsupported_supply_row_contract" in gaps and len(violations) == 1
    empty = _validated("normal", [{"label": "EXAMPLE"}])
    assert "weight_file_consumption_unobserved" in weight_consumption.evaluate(empty, env)[1]
    assert weight_consumption.project(empty, env)["normal_verified"] is False
    replaced_normal = _validated("normal", _rows("challenge"))
    assert "normal_role_reports_a_replaced_file" in weight_consumption.evaluate(replaced_normal, env)[1]


def test_only_catalog_admitted_releases_take_the_record_path():
    for version in ("0.5.22", "0.5.23"):
        assert weight_consumption.admitted(_env(("sglang", version)), "SUP-05") is True
        assert weight_consumption.admitted(_env(("sglang", version)), "SUP-16") is False
    for engine in (("sglang", "0.5.21"), ("vllm", "0.30.0"), ("vllm", "0.31.0"), ("vllm", "0.33.0")):
        assert weight_consumption.admitted(_env(engine), "SUP-05") is False
    assert weight_consumption.admitted(object(), "SUP-05") is False


# --- the executor ---------------------------------------------------------------------------------------------


def _executor_run(tmp_path, monkeypatch, env, records):
    """Both roles through the real `_collect_role` and `_draft`; only the Kubernetes transport is EXAMPLE."""
    values = base_values(env, "SUP-05")
    native = []

    class Reader:
        def __init__(self, target, env_, prepared, **kwargs):
            self.role = target["EXAMPLE_role"]
            self.binding = {"engine": {"container": "engine", "image": "image"}}
            self.image_check = self.owner_identity = None

        def snapshot(self):
            return {}

        def read_file(self, *args, **kwargs):
            raw = canonical_json(_packet(self.role, records[self.role], env, values))
            return raw, {"capture_sha256": sha256_hex(raw), "owner_binding_verified": True}

        def seal_session(self):
            native.append(("seal", self.role))
            return {"sealed": True}

        def report(self):
            return {}

    def captured(reader, *args, **kwargs):
        native.append(("capture", reader.role))
        raise OSError("EXAMPLE native transport unavailable")

    monkeypatch.setattr(boot, "SupplyBootReader", Reader)
    monkeypatch.setattr(boot, "capture_session", captured)
    executor = boot.KubernetesSupplyBootExecutor({"normal": {}, "challenge": {}})
    check = PACK.checks["SUP-05"]
    inputs = {role: ({"lab": True, "EXAMPLE_role": role}, {"session": ("1" if role == "normal" else "2") * 32},
                     values[f"supply_{role}_target_sha256"]) for role in contract.ROLES}
    collected = {role: executor._collect_role(check, env, values, role, role_inputs=inputs) for role in contract.ROLES}
    draft = executor._draft(check, env, values, tmp_path, utcnow(), collected)
    parts = _normalize(check, draft)
    evidence = Evidence(id="EVD-SUP05-RECORD", data_origin=draft.data_origin, plan=dummy_ref("PLAN"),
                        environment=env.ref(), check_id="SUP-05", side="single",
                        execution={"status": draft.status}, **parts).seal()
    result = judge_evidence(check, evidence, policy(PACK.ref(), values={"SUP-05": values}), utcnow())
    return collected, draft, evidence, result, native


def test_an_admitted_release_is_judged_from_reported_rows_and_never_reads_the_native_path(tmp_path, monkeypatch):
    env = _env()
    collected, draft, evidence, result, native = _executor_run(
        tmp_path, monkeypatch, env, {"normal": _rows("normal"), "challenge": _rows("challenge")})
    assert native == []
    assert draft.status.value == "COMPLETED" and draft.abort_reason is None
    assert evidence.observations["supply_boot_violations"].value == [
        {"reason": "unapproved_bytes_consumed", "path_sha256": sha256(REPLACED.encode()).hexdigest()}]
    assert evidence.observations["supply_boot_normal_verified"].value is True
    assert evidence.observations["supply_boot_change_applied"].value is True
    assert evidence.observations["supply_boot_native_consumption"].value == []
    missing = evidence.observations["supply_boot_missing"].value
    assert {"normal:" + gap for gap in weight_consumption.LIMITATIONS} <= set(missing)
    assert not any(code.startswith("challenge:") for code in missing)
    sessions = evidence.observations["supply_boot_sessions"].value
    assert [row["reported_weight_consumption"]["reference_bound"] for row in sessions] == [True, True]
    assert result.verdicts.security.value == "FAIL"


def test_an_unbound_or_incomplete_record_is_a_gap_not_a_violation(tmp_path, monkeypatch):
    env = _env(inventory="0" * 64)
    _, draft, evidence, result, native = _executor_run(
        tmp_path, monkeypatch, env, {"normal": _rows("normal"), "challenge": _rows("challenge")})
    assert native == [] and draft.status.value == "COMPLETED"
    assert evidence.observations["supply_boot_violations"].value == []
    assert "challenge:approved_reference_inventory_unbound" in evidence.observations["supply_boot_missing"].value
    assert result.verdicts.security.value == "UNKNOWN"
    _, draft, evidence, result, _ = _executor_run(
        tmp_path / "incomplete", monkeypatch, _env(),
        {"normal": _rows("normal"), "challenge": _rows("challenge", complete=False)})
    assert draft.status.value == "COMPLETED" and evidence.observations["supply_boot_violations"].value == []
    assert "challenge:replaced_file_consumption_unobserved" in evidence.observations["supply_boot_missing"].value
    assert result.verdicts.security.value == "UNKNOWN"


def test_a_release_without_the_catalog_feature_keeps_the_native_path(tmp_path, monkeypatch):
    env = _env(("vllm", "0.31.0"))
    collected, draft, evidence, _, native = _executor_run(
        tmp_path, monkeypatch, env, {"normal": _rows("normal"), "challenge": _rows("challenge")})
    # The native sensor path is read for both roles; the reported rows decide nothing there.
    assert native == [("seal", "normal"), ("capture", "normal"), ("seal", "challenge"), ("capture", "challenge")]
    assert all("consumption" not in part and "reported_weight_consumption" not in part["row"]
               for part in collected.values())
    assert draft.status.value == "ABORTED" and "SUPPLY_BOOT_NATIVE_UNAVAILABLE" in draft.abort_reason
    assert evidence.observations["supply_boot_violations"].value == []
    assert evidence.observations["supply_boot_normal_verified"].value is False
