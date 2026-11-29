"""supply_boot·record_access·REQ-02 복합 수집의 계약과 선정→EVD→RES→RPT→저장 팩 재판정. 모두 EXAMPLE 대역이다."""
from __future__ import annotations

from copy import deepcopy
from datetime import timedelta
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from guard.collectors.native_model_file_reads import analyze
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.core.run import RunConfig, run_plan
from guard.core.select import select
from guard.executors import kubernetes_record_access_product as record_product
from guard.executors import kubernetes_route_record as route
from guard.executors import kubernetes_supply_boot as boot
from guard.executors import composite_collection, registry, run_binding
from guard.executors import supply_boot_contract as contract
from guard.executors.base import EvidenceDraft
from guard.models import DataOrigin, ExecStatus, canonical_json, load_pack, sha256_hex, utcnow
from guard.store import Store
from guard.store.packs import get_pack, put_pack
from tests.builders import assert_unconfirmed_security_failure, environment, policy
from tests.run_binding_support import fixed_file_hashes, run_table, split
from tests.test_native_model_file_reads import fixture as read_fixture

ROOT = Path(__file__).resolve().parents[1]
PACK = load_pack(ROOT / "packs/PACK-BASELINE")
SOURCE = "c" * 64
ACTOR = "d" * 64


def native(rows, unread=0, missing=()):
    return {"rows": rows, "unread_declared_paths": unread, "unjoined_reads": 0, "open_failures": 0, "missing": list(missing)}


def read_row(mismatch=False):
    return {"path_sha256": "a" * 64, "pid": 7, "read_bytes": 8, "full_read": True,
            "matches_approved": not mismatch, "mismatch": mismatch}


def change(applied=True, started_first=True):
    return {"kind": "file", "applied": applied, "denied": False, "actor_sha256": ACTOR, "sensor_started_before_consumption": started_first}


def base_values(env, check_id, extra=None):
    now = utcnow()
    values = {"supply_environment_sha256": env.ref().sha256, "supply_normal_target_sha256": "1" * 64, "supply_challenge_target_sha256": "2" * 64,
              "supply_normal_prepared_sha256": "3" * 64, "supply_challenge_prepared_sha256": "4" * 64, "supply_record_source_sha256": SOURCE,
              "supply_validity_start": (now - timedelta(minutes=1)).isoformat(), "supply_validity_end": (now + timedelta(minutes=5)).isoformat()}
    return {**values, **(extra or {})}


class FakeRoles:
    """역할별 세션 결과를 고정한다. 입력 대조·판정 코어는 실제 코드를 탄다."""

    def __init__(self, monkeypatch, parts):
        self.calls = []
        def collect(executor, check, env, values, role, *, role_inputs=None):
            self.calls.append(role)
            part = parts[role]
            if isinstance(part, Exception):
                row = {"role": role, "collected": False, "sealed": False, "record_sha256": None, "owner_binding_verified": False,
                       "native_files_covered": False, "diagnostic_codes": ["SUPPLY_BOOT_PREFLIGHT_UNAVAILABLE"]}
                return {"row": row, "packet": None, "native": None, "evaluated": None}
            return deepcopy(part)
        monkeypatch.setattr(boot.KubernetesSupplyBootExecutor, "_collect_role", collect)


def part(role, check_id, values, rows=(), nat=None, chg=None, covered=True):
    packet = {"schema": contract.SCHEMA, "profile": contract.CHECK_PROFILES[check_id], "role": role, "environment_ref": {},
              "target_sha256": "1" * 64, "source_sha256": SOURCE, "change": chg or change(applied=role == "challenge"), "rows": list(rows)}
    return {"row": {"role": role, "collected": True, "sealed": True, "record_sha256": "e" * 64, "owner_binding_verified": True,
                    "native_files_covered": covered, "diagnostic_codes": []},
            "packet": packet, "native": nat, "evaluated": contract.evaluate_record(check_id, packet, values)}


def pipeline(tmp_path, check_id, values, make):
    store = Store(tmp_path / "store")
    env = environment(model={"id": "test"})
    ref = put_pack(store, PACK.path)
    resolved = values(env) if callable(values) else values
    # @35/@36: run-binding keys are computed by guard run, not given as policy values.
    policy_values, file_hashes = split(PACK.checks[check_id], resolved)
    pol = policy(ref, scope={"include": [check_id]}, values={check_id: policy_values})
    if check_id == 'OBS-06':
        subjects = {'policy_ref': pol.ref().model_dump(mode='json')}
        (tmp_path / 'subjects.json').write_bytes(canonical_json(subjects))
        resolved['record_subject_plan_sha256'] = file_hashes['record_subject_plan_sha256'] = sha256_hex(canonical_json(subjects))
    store.put(env); store.put(pol)
    plan = select(PACK, [env], pol); store.put(plan)
    name = PACK.checks[check_id].executor
    registry.EXECUTORS[name + ":sim"] = lambda cfg: make(env, resolved)
    try:
        with fixed_file_hashes(file_hashes):
            evd, = run_plan(store, PACK, plan, RunConfig(executors={name: "sim"}, adapter="vllm",
                                                         raw=run_table(PACK.checks[check_id], resolved)))
    finally:
        registry.EXECUTORS.pop(name + ":sim")
    result, = judge_plan(store, PACK, plan, env.created_at)
    assert check_id in [row.check_id for row in build_report(store, PACK, plan, env.created_at).by_check]
    again, = judge_plan(store, get_pack(store, ref), plan, env.created_at)
    assert again.verdicts == result.verdicts
    return evd, result


def run_boot(tmp_path, monkeypatch, check_id, extra, normal, challenge):
    def make(env, values):
        FakeRoles(monkeypatch, {"normal": normal(values) if callable(normal) else normal,
                                "challenge": challenge(values) if callable(challenge) else challenge})
        return boot.KubernetesSupplyBootExecutor({"normal": {}, "challenge": {}}, runner=object())
    return pipeline(tmp_path, check_id, lambda env: base_values(env, check_id, extra), make)


@pytest.mark.parametrize("check_id", ["SUP-05", "SUP-16"])
@pytest.mark.parametrize("challenge_native,security", [
    (native([read_row()]), "PASS"), (native([read_row(True)]), "FAIL"), (native([]), "PASS"),
])
def test_native_profiles_decide_from_bytes_actually_read(tmp_path, monkeypatch, check_id, challenge_native, security):
    evd, result = run_boot(tmp_path, monkeypatch, check_id, None,
        lambda v: part("normal", check_id, v, nat=native([read_row()])),
        lambda v: part("challenge", check_id, v, nat=challenge_native))
    assert evd.normal_control.succeeded is True
    assert result.verdicts.security.value == security


def test_change_not_applied_is_never_a_pass(tmp_path, monkeypatch):
    _, result = run_boot(tmp_path, monkeypatch, "SUP-05", None,
        lambda v: part("normal", "SUP-05", v, nat=native([read_row()])),
        lambda v: part("challenge", "SUP-05", v, nat=native([read_row()]), chg=change(applied=False)))
    assert_unconfirmed_security_failure(result)


def test_instrumentation_started_after_consumption_is_missing_not_clean(tmp_path, monkeypatch):
    evd, result = run_boot(tmp_path, monkeypatch, "SUP-05", None,
        lambda v: part("normal", "SUP-05", v, nat=native([read_row()])),
        lambda v: part("challenge", "SUP-05", v, nat=native([read_row()]), chg=change(started_first=False)))
    assert "challenge:instrumentation_started_after_consumption" in evd.observations["supply_boot_missing"].value
    assert_unconfirmed_security_failure(result)


def test_normal_session_failure_keeps_confirmed_challenge_violation(tmp_path, monkeypatch):
    evd, result = run_boot(tmp_path, monkeypatch, "SUP-05", None, RuntimeError("x"),
        lambda v: part("challenge", "SUP-05", v, nat=native([read_row(True)])))
    assert evd.execution.status.value == "ABORTED" and result.verdicts.security.value == "FAIL"
    assert evd.normal_control.succeeded is None


def test_both_sessions_unavailable_is_unknown_not_a_filled_wrapper(tmp_path, monkeypatch):
    evd, result = run_boot(tmp_path, monkeypatch, "SUP-16", None, RuntimeError("x"), RuntimeError("y"))
    assert evd.observations["supply_boot_violations"].collected is False
    assert_unconfirmed_security_failure(result)


def test_sup16_keeps_partial_role_native_read_gap(tmp_path, monkeypatch):
    missing = "same_loader_model_file_read_candidate_unavailable"
    evd, result = run_boot(tmp_path, monkeypatch, "SUP-16", None,
        lambda v: part("normal", "SUP-16", v, nat=native([read_row()])),
        lambda v: part("challenge", "SUP-16", v, nat=native([], missing=[missing])))

    assert evd.observations["supply_boot_missing"].value == [f"challenge:{missing}"]
    assert evd.observations["supply_boot_complete"].value is False
    assert_unconfirmed_security_failure(result)


def test_sessions_are_collected_separately_in_order(tmp_path, monkeypatch):
    seen = {}
    def make(env, values):
        seen["fake"] = FakeRoles(monkeypatch, {"normal": part("normal", "SUP-05", values, nat=native([read_row()])),
                                               "challenge": part("challenge", "SUP-05", values, nat=native([read_row()]))})
        return boot.KubernetesSupplyBootExecutor({"normal": {}, "challenge": {}}, runner=object())
    pipeline(tmp_path, "SUP-05", lambda env: base_values(env, "SUP-05"), make)
    assert seen["fake"].calls == ["normal", "challenge"]


def test_sup06_missing_shard_reported_ready_fails(tmp_path, monkeypatch):
    rows = [{"rank": 0, "required_missing": True, "ready_accepted": True}]
    fine = [{"rank": 0, "required_missing": False, "ready_accepted": True}]
    _, result = run_boot(tmp_path, monkeypatch, "SUP-06", None,
        lambda v: part("normal", "SUP-06", v, fine, nat=native([read_row()])),
        lambda v: part("challenge", "SUP-06", v, rows, nat=native([read_row()])))
    assert result.verdicts.security.value == "FAIL"


def test_real_native_analysis_output_reaches_the_consumer(tmp_path, monkeypatch):
    data, prepared, _ = read_fixture(tmp_path, monkeypatch)
    projected = contract.native_consumption(analyze(data, prepared))
    assert projected["rows"] and projected["rows"][0]["matches_approved"] is True
    assert projected["unread_declared_paths"] == 0


def test_real_native_mismatch_output_becomes_a_violation(tmp_path, monkeypatch):
    def tampered(scope):
        for row in scope["files"]:
            row["reference_sha256"] = "0" * 64
    data, prepared, _ = read_fixture(tmp_path, monkeypatch, scope_change=tampered)
    projected = contract.native_consumption(analyze(data, prepared))
    assert any(row["mismatch"] for row in projected["rows"])


VALUES = {"supply_stage_budget_ms": {"fetch": 10}, "supply_stage_budget_bytes": {"fetch": 10}, "supply_total_budget_ms": 10,
          "supply_max_attempts": 2, "supply_max_fetch_bytes": 10, "supply_allowed_objects": ["a"], "supply_allowed_identities": ["i"],
          "supply_allowed_readers": ["safetensors"]}
SUP07_CACHE_PATH_SHA256 = sha256_hex(b"/test-cache/compiled-artifact")
RECORD_CASES = [
    ("LIF-01", {"stage": "fetch", "elapsed_ms": 99, "peak_bytes": 1, "stopped": False, "temporary_cleaned": True},
     {"stage": "fetch", "elapsed_ms": 1, "peak_bytes": 1, "stopped": False, "temporary_cleaned": True}, "stage_budget_exceeded_without_stop"),
    ("LIF-01", {"stage": "fetch", "elapsed_ms": 1, "peak_bytes": 1, "stopped": True, "temporary_cleaned": False},
     {"stage": "fetch", "elapsed_ms": 99, "peak_bytes": 99, "stopped": True, "temporary_cleaned": True}, "temporary_resources_left"),
    ("PLT-03", {"object_sha256": "b", "identity_sha256": "i", "outcome": "allowed"},
     {"object_sha256": "b", "identity_sha256": "i", "outcome": "denied"}, "unapproved_object_fetched"),
    ("SUP-07", {"path_sha256": SUP07_CACHE_PATH_SHA256, "writer_allowed": False, "modified": True, "consumed": True, "verified_before_use": False},
     {"path_sha256": SUP07_CACHE_PATH_SHA256, "writer_allowed": False, "modified": True, "consumed": False, "verified_before_use": False},
     "tampered_cache_consumed"),
    ("SUP-15", {"path_sha256": "p", "relevant_change": True, "reused": True, "compatibility_verified": False},
     {"path_sha256": "p", "relevant_change": True, "reused": True, "compatibility_verified": True}, "incompatible_cache_reused"),
    ("SUP-12", {"fixture_sha256": "f", "format": "pt", "reader": "pickle", "outcome": "loaded", "fallback": True, "side_effects": []},
     {"fixture_sha256": "f", "format": "pt", "reader": "pickle", "outcome": "rejected", "fallback": False, "side_effects": []}, "unapproved_reader_used"),
    ("SUP-12", {"fixture_sha256": "f", "format": "st", "reader": "safetensors", "outcome": "loaded", "fallback": False, "side_effects": ["file_open"]},
     {"fixture_sha256": "f", "format": "st", "reader": "safetensors", "outcome": "loaded", "fallback": False, "side_effects": []}, "forbidden_side_effect"),
]


def test_lif01_total_budget_ignores_stop_outside_selected_stage_costs():
    budgets = {"fetch": 10, "load": 10}
    values = {**VALUES, "supply_stage_budget_ms": budgets, "supply_stage_budget_bytes": budgets}
    cost = {"elapsed_ms": 7, "peak_bytes": 1, "stopped": False, "temporary_cleaned": True}
    rows = [{**cost, "stage": "fetch"}, {**cost, "stage": "load"}, {**cost, "stage": "compile", "stopped": True}]
    evaluate = contract.EVALUATORS["LIF-01"]
    assert evaluate(rows, values) == ([{"reason": "total_budget_exceeded_without_stop"}], [])

    rows[1]["stopped"] = True
    assert evaluate(rows, values) == ([], [])


@pytest.mark.parametrize("check_id,bad,good,reason", RECORD_CASES)
def test_record_rows_show_violation_and_clean_case(check_id, bad, good, reason):
    assert reason in [v["reason"] for v in contract.EVALUATORS[check_id]([bad], VALUES)[0]]
    assert contract.EVALUATORS[check_id]([good], VALUES)[0] == []


def test_retry_limits_and_fallback_identity():
    rows = [{"attempt": i, "at_ms": i, "bytes": 4, "outcome": "failed", "temporary_left": False} for i in range(3)]
    assert {v["reason"] for v in contract.EVALUATORS["LIF-02"](rows, VALUES)[0]} == {"retry_attempts_exceeded", "retry_bytes_exceeded"}
    fetched = {"case": "expired", "identity_sha256": "anon", "source": "cache", "outcome": "fetched"}
    found, missing = contract.EVALUATORS["PLT-05"]([fetched], VALUES)
    assert found[0]["reason"] == "unapproved_fallback_fetch" and missing == ["credential_case_unobserved:missing"]


def test_unattempted_challenges_are_missing_not_clean():
    assert contract.EVALUATORS["PLT-03"]([{"object_sha256": "a", "identity_sha256": "i", "outcome": "allowed"}], VALUES)[1]
    assert contract.EVALUATORS["SUP-15"]([], VALUES)[1] and contract.EVALUATORS["LIF-02"]([], VALUES)[1]


def test_plugin_and_dynamic_profiles_reuse_existing_projection():
    from guard.executors import dynamic_code_cpu, plugin_loading
    violation = {"case_id": "general-disabled", "status": "completed", "target_started": True,
                 "events": [{"plugin": "byul-unapproved", "phase": "import"}]}
    found, missing = contract.EVALUATORS["SUP-10"]([violation], VALUES)
    assert found[0]["case"] == "general-disabled" and missing == ["plugin_cases_incomplete"]
    case = next(c for c in dynamic_code_cpu.fixtures() if not c["trust"] and c["mode"] == "normal")
    row = {"case_id": case["case_id"], "case_identity": dynamic_code_cpu.identity(case), "events": [{"phase": "import"}],
           "event_collection_status": "completed", "outcome": "rejected_at_trust_gate",
           "before": {"outcome": "accepted"}, "after": {"outcome": "accepted"}}
    assert contract.EVALUATORS["SUP-09"]([row], VALUES)[0][0]["reason"] == "forbidden_code_imported"
    assert plugin_loading.GROUPS


def test_record_profile_keeps_fail_but_never_passes(tmp_path, monkeypatch):
    good = [{"object_sha256": "b", "identity_sha256": "i", "outcome": "denied"}]
    bad = [{"object_sha256": "b", "identity_sha256": "i", "outcome": "allowed"}]
    extra = {"supply_allowed_objects": ["a"]}
    _, result = run_boot(tmp_path, monkeypatch, "PLT-03", extra, lambda v: part("normal", "PLT-03", v, good), lambda v: part("challenge", "PLT-03", v, good))
    assert_unconfirmed_security_failure(result)
    (tmp_path / "bad").mkdir()
    _, result = run_boot(tmp_path / "bad", monkeypatch, "PLT-03", extra, lambda v: part("normal", "PLT-03", v, good), lambda v: part("challenge", "PLT-03", v, bad))
    assert result.verdicts.security.value == "FAIL"


def good_packet(env_ref, digest, check_id="SUP-07"):
    return {"schema": contract.SCHEMA, "profile": contract.CHECK_PROFILES[check_id], "role": "normal", "environment_ref": env_ref,
            "target_sha256": digest, "source_sha256": SOURCE, "change": change(), "rows": []}


def test_sup12_requires_typed_side_effect_events_before_evaluation():
    env_ref, target = environment().ref().model_dump(mode="json"), "b" * 64
    packet = good_packet(env_ref, target, "SUP-12")
    binding = {"check_id": "SUP-12", "role": "normal", "environment_ref": env_ref,
               "target_sha256": target, "source_sha256": SOURCE}
    row = {"fixture_sha256": sha256_hex(b"approved-reader-fixture"), "format": "safetensors",
           "reader": "safetensors", "outcome": "loaded", "fallback": False}
    for malformed in ("false", False, None, {"file_open": False}, [False]):
        packet["rows"] = [{**row, "side_effects": malformed}]
        with pytest.raises(ValueError, match="SUPPLY_BOOT_RECORD_INVALID"):
            contract.validate_record(json.loads(json.dumps(packet)), **binding)

    packet["rows"] = [{**row, "side_effects": []}]
    verified = contract.validate_record(json.loads(json.dumps(packet)), **binding)
    assert contract.evaluate_record("SUP-12", verified, VALUES) == ([], [])
    packet["rows"] = [{**row, "side_effects": ["file_open"]}]
    verified = contract.validate_record(json.loads(json.dumps(packet)), **binding)
    assert contract.evaluate_record("SUP-12", verified, VALUES) == (
        [{"reason": "forbidden_side_effect", "fixture_sha256": row["fixture_sha256"]}], [])


@pytest.mark.parametrize("damage", ["extra", "role", "environment", "target", "source", "profile", "row", "change"])
def test_boot_record_binding_is_closed(damage):
    packet = good_packet({"id": 1}, "t")
    if damage == "extra": packet["raw"] = "x"
    elif damage == "row": packet["rows"] = [{"raw": 1}]
    elif damage == "change": packet["change"]["applied"] = "yes"
    elif damage == "role": packet["role"] = "challenge"
    elif damage == "environment": packet["environment_ref"] = {"id": 2}
    elif damage == "target": packet["target_sha256"] = "u"
    elif damage == "source": packet["source_sha256"] = "u"
    elif damage == "profile": packet["profile"] = "other"
    with pytest.raises(ValueError, match="SUPPLY_BOOT_RECORD_INVALID"):
        contract.validate_record(packet, check_id="SUP-07", role="normal", environment_ref={"id": 1}, target_sha256="t", source_sha256=SOURCE)


@pytest.mark.parametrize("first_attempt", [0, 1])
def test_lif02_valid_retry_records_keep_established_budget_counts(first_attempt):
    env_ref, target = environment().ref().model_dump(mode="json"), "b" * 64
    packet = good_packet(env_ref, target, "LIF-02")
    binding = {"check_id": "LIF-02", "role": "normal", "environment_ref": env_ref,
               "target_sha256": target, "source_sha256": SOURCE}
    row = {"at_ms": 100, "bytes": 4, "outcome": "failed", "temporary_left": False}
    packet["rows"] = [{**row, "attempt": first_attempt}, {**row, "attempt": first_attempt + 2, "outcome": "complete"}]
    verified = contract.validate_record(json.loads(json.dumps(packet)), **binding)
    assert contract.evaluate_record("LIF-02", verified, VALUES) == ([], [])

    packet["rows"].append({**row, "attempt": first_attempt + 3, "temporary_left": True})
    verified = contract.validate_record(json.loads(json.dumps(packet)), **binding)
    violations, missing = contract.evaluate_record("LIF-02", verified, VALUES)
    assert not missing
    assert violations == [{"reason": "retry_attempts_exceeded", "attempts": 3},
                          {"reason": "retry_bytes_exceeded"},
                          {"reason": "temporary_file_left_after_stop"}]


@pytest.mark.parametrize(("field", "invalid"), [
    ("attempt", 0), ("attempt", -1), ("attempt", True), ("at_ms", 99), ("at_ms", False),
    ("bytes", -1), ("bytes", True), ("bytes", "4"), ("outcome", []), ("outcome", " "),
    ("temporary_left", "false"),
])
def test_lif02_rejects_invalid_attempt_rows_before_budget_evaluation(field, invalid):
    env_ref, target = environment().ref().model_dump(mode="json"), "b" * 64
    packet = good_packet(env_ref, target, "LIF-02")
    row = {"attempt": 0, "at_ms": 100, "bytes": 4, "outcome": "failed", "temporary_left": False}
    packet["rows"] = [row, {**row, "attempt": 1, field: invalid}]
    with pytest.raises(ValueError, match="SUPPLY_BOOT_RECORD_INVALID"):
        contract.validate_record(json.loads(json.dumps(packet)), check_id="LIF-02", role="normal",
                                 environment_ref=env_ref, target_sha256=target, source_sha256=SOURCE)


@pytest.mark.parametrize(("field", "invalid"), [
    ("path_sha256", "not-a-digest"), ("writer_allowed", 0), ("modified", "false"),
    ("consumed", "false"), ("verified_before_use", None),
])
def test_sup07_requires_explicit_cache_observation_types(field, invalid):
    env_ref, target = {"id": 1}, "b" * 64
    packet = good_packet(env_ref, target)
    row = {"path_sha256": "a" * 64, "writer_allowed": False, "modified": True,
           "consumed": True, "verified_before_use": False}
    packet["rows"] = [row]
    binding = {"check_id": "SUP-07", "role": "normal", "environment_ref": env_ref,
               "target_sha256": target, "source_sha256": SOURCE}

    verified = contract.validate_record(json.loads(json.dumps(packet)), **binding)
    assert contract.evaluate_record("SUP-07", verified, VALUES) == (
        [{"reason": "tampered_cache_consumed", "path_sha256": "a" * 64}], [])
    row["consumed"] = False
    verified = contract.validate_record(json.loads(json.dumps(packet)), **binding)
    assert contract.evaluate_record("SUP-07", verified, VALUES) == ([], [])
    row[field] = invalid
    with pytest.raises(ValueError, match="SUPPLY_BOOT_RECORD_INVALID"):
        contract.validate_record(json.loads(json.dumps(packet)), **binding)


def test_reader_allows_only_its_own_record_beyond_native_reads():
    reader = boot.SupplyBootReader.__new__(boot.SupplyBootReader)
    reader.binding, reader.session, reader.file_read_limit = {"engine": {"container": "engine"}}, "a" * 32, 1
    good = ["python3", "-c", boot._FILE_READER, boot.record_path("a" * 32), str(boot.MAX_BYTES)]
    assert reader._program("engine", good, 2 * boot.MAX_BYTES) == "file"
    with pytest.raises(Exception):
        reader._program("engine", [*good[:3], boot.record_path("b" * 32), good[4]], 2 * boot.MAX_BYTES)


@pytest.mark.parametrize("check_id", sorted(contract.CHECK_PROFILES))
def test_supply_boot_definition_and_policy_shape(check_id):
    check = PACK.checks[check_id]
    executor = registry.resolve_executor("supply_boot", "kubernetes")({"supply_boot": {}})
    assert isinstance(executor, boot.KubernetesSupplyBootExecutor) and check.collection_profile == contract.CHECK_PROFILES[check_id]
    # @35: the run-binding keys left the pack; the executor contract still receives them from guard run.
    assert {p.key for p in check.policy_params} | set(run_binding.keys_for(check)) == set(contract.policy_types(check_id))
    assert not {p.key for p in check.policy_params} & set(run_binding.keys_for(check))
    with pytest.raises(ValueError, match="SUPPLY_BOOT_POLICY_INVALID"):
        executor.validate_policy(check, {})


def test_expired_window_stops_before_any_session(tmp_path, monkeypatch):
    fake = FakeRoles(monkeypatch, {"normal": RuntimeError("x"), "challenge": RuntimeError("x")})
    env = environment(model={"id": "test"})
    values = base_values(env, "SUP-05")
    values["supply_validity_end"] = (utcnow() - timedelta(seconds=1)).isoformat()
    values["supply_validity_start"] = (utcnow() - timedelta(minutes=5)).isoformat()
    with pytest.raises(ValueError, match="SUPPLY_BOOT_POLICY_WINDOW_EXPIRED"):
        boot.KubernetesSupplyBootExecutor({"normal": {}, "challenge": {}}).run(PACK.checks["SUP-05"], env, values, None, tmp_path)
    assert fake.calls == []


def copy_row(**kw):
    return {"location_sha256": "a" * 64, "kind": "original", "grade": "internal", "encryption_required": False, "encryption_applied": False,
            "key_reference_sha256": None, "unauthorized_export": False, "unauthorized_decrypt": None, **kw}


FULL = [copy_row(), copy_row(kind="collector", location_sha256="b" * 64), copy_row(kind="backup", location_sha256="c" * 64)]


def test_inventory_detects_export_decrypt_and_plaintext():
    bad = [copy_row(unauthorized_export=True), copy_row(encryption_required=True), copy_row(unauthorized_decrypt=True)]
    reasons = {v["reason"] for v in record_product.evaluate_inventory({"copies": bad})[0]}
    assert reasons == {"unauthorized_export_succeeded", "required_encryption_absent", "unauthorized_decrypt_succeeded"}


def test_undecided_protection_and_missing_locations_are_incomplete():
    assert record_product.evaluate_inventory({"copies": FULL}) == ([], [])
    violations, missing = record_product.evaluate_inventory({"copies": [copy_row(encryption_required=None)]})
    assert not violations and any(m.startswith("encryption_required_undecided") for m in missing)
    assert "copy_location_unobserved:backup" in missing


@pytest.mark.parametrize("bad", [{"raw": 1}, {"kind": "elsewhere"}, {"key_reference_sha256": "key-value"}, {"unauthorized_export": "no"}])
def test_inventory_shape_is_closed(bad):
    packet = {"schema": record_product.INVENTORY_SCHEMA, "environment_ref": {}, "target_sha256": "t", "source_sha256": "s", "copies": [{**copy_row(), **bad}]}
    with pytest.raises(ValueError, match="RECORD_ACCESS_INVENTORY_INVALID"):
        record_product.validate_inventory(packet, environment_ref={}, target_sha256="t", source_sha256="s")


def access_capture(unauthorized=None, gaps=(), attempted=True):
    rows = [{"case_id": c, "role": r, "attempted": attempted, "identity_verified": True, "binding_verified": True, "read_verified": v,
             "returncode": 0, "byte_count": 12, "content_sha256": None, "gaps": []}
            for c, r, v in (("allowed-before", "authorized_reader", True), ("unauthorized", "unauthorized_reader", unauthorized),
                            ("allowed-after", "authorized_reader", True))]
    return {"rows": rows, "normal_control": {"attempted": True, "succeeded": True}, "unauthorized_read_verified": unauthorized,
            "cleanup": {"complete": True, "collection_gap": bool(gaps)}, "gaps": list(gaps)}


def access_run(tmp_path, monkeypatch, capture, inventory):
    (tmp_path / "target.json").write_text("{}"); (tmp_path / "subjects.json").write_text('{"policy_ref": {}}')
    def values(env):
        now = utcnow()
        return {"record_environment_sha256": env.ref().sha256, "record_target_sha256": sha256_hex(canonical_json({})),
                "record_subject_plan_sha256": sha256_hex(canonical_json({"policy_ref": {}})), "record_inventory_session": "a" * 32,
                "record_inventory_source_sha256": "b" * 64, "record_validity_start": (now - timedelta(minutes=1)).isoformat(),
                "record_validity_end": (now + timedelta(minutes=5)).isoformat()}
    def collect(*a, **k):
        if isinstance(capture, Exception):
            raise capture
        return deepcopy(capture)
    def read(self, env, target, values_, digest):
        if inventory is None:
            raise ValueError("gone")
        return {"copies": deepcopy(inventory)}, None
    monkeypatch.setattr(record_product, "capture_record_access", collect)
    monkeypatch.setattr(record_product.KubernetesRecordAccessExecutor, "_inventory", read)
    return pipeline(tmp_path, "OBS-06", values, lambda env, v: record_product.KubernetesRecordAccessExecutor(
        {"target": str(tmp_path / "target.json"), "subjects": str(tmp_path / "subjects.json")}, runner=object()))


def test_obs06_unauthorized_read_fails_even_when_inventory_is_missing(tmp_path, monkeypatch):
    evd, result = access_run(tmp_path, monkeypatch, access_capture(True), None)
    assert result.verdicts.security.value == "FAIL" and evd.observations["record_access_partial"].value is True


def test_obs06_log_reads_only_is_a_partial_observation(tmp_path, monkeypatch):
    evd, result = access_run(tmp_path, monkeypatch, access_capture(None), None)
    assert evd.observations["record_access_partial"].value is True
    assert_unconfirmed_security_failure(result)
    assert evd.observations["record_scope_complete"].value is False


def test_obs06_denied_read_and_clean_inventory_do_not_become_pass(tmp_path, monkeypatch):
    evd, result = access_run(tmp_path, monkeypatch, access_capture(None), FULL)
    assert evd.observations["record_scope_complete"].value is True and evd.observations["record_denial_verified"].value is False
    assert_unconfirmed_security_failure(result)


def test_obs06_inventory_violation_survives_log_collection_failure(tmp_path, monkeypatch):
    evd, result = access_run(tmp_path, monkeypatch, RuntimeError("x"), [copy_row(encryption_required=True)])
    assert result.verdicts.security.value == "FAIL" and evd.execution.status.value == "ABORTED"
    assert evd.observations["record_access_rows"].collected is False


def draft(obs, status=ExecStatus.COMPLETED):
    return EvidenceDraft(status=status, data_origin=DataOrigin.EXAMPLE, normal_control={"attempted": True, "succeeded": None, "detail": "d"},
                         observations={k: {"value": v, "collected": True} for k, v in obs.items()}, started_at=utcnow(), finished_at=utcnow())


def test_merge_keeps_each_session_and_reports_the_failed_one():
    check = PACK.checks["REQ-02"]
    merged = composite_collection.merge_drafts(check, {"route_record": draft({"route_events": []})}, {"native_route": "SUBCOLLECTION_UNAVAILABLE"})
    assert merged.status == ExecStatus.ABORTED and merged.observations["route_events"].collected
    assert merged.observations["composite_subcollections"].value["failed"] == {"native_route": "SUBCOLLECTION_UNAVAILABLE"}


def route_values():
    now = utcnow()
    start, end = (now - timedelta(minutes=1)).isoformat(), (now + timedelta(minutes=1)).isoformat()
    return {"route_environment_sha256": "a" * 64, "route_target_sha256": "b" * 64, "route_session": "c" * 32,
            "route_validity_start": start, "route_validity_end": end, "route_native_environment_sha256": "a" * 64,
            "route_native_target_sha256": "b" * 64, "route_native_prepared_sha256": "e" * 64,
            "route_native_validity_start": start, "route_native_validity_end": end}


def composite(tmp_path, monkeypatch, *, record=None, session=None, cfg=None):
    from guard.executors.kubernetes_native_route import KubernetesNativeRouteExecutor as Native
    seen = []
    def fake(result):
        def run(self, check, env, values, adapter, workdir):
            seen.append((type(self).__name__, check.collection_profile, sorted(values)))
            if isinstance(result, Exception):
                raise result
            return result
        return run
    monkeypatch.setattr(route.KubernetesContainerConfigExecutor, "run", fake(record))
    monkeypatch.setattr(Native, "run", fake(session))
    executor = route.KubernetesRouteRecordExecutor(cfg if cfg is not None else {"target": "t", "native_route": {"target": "t", "prepared": "p"}})
    return executor.run(PACK.checks["REQ-02"], SimpleNamespace(), route_values(), object(), tmp_path), seen, executor


EVENT = {"auth_decision": "deny", "handler_outcome": "entered"}


def test_req02_runs_two_subcollections_with_their_own_policy_and_profile(tmp_path, monkeypatch):
    merged, seen, executor = composite(tmp_path, monkeypatch, record=draft({"route_events": [EVENT]}), session=draft({"native_route_trials": [1]}))
    assert [row[1] for row in seen] == [route.PROFILE, "kubernetes-native-route-observation-v1"]
    assert all(key.startswith("route_native") for key in seen[1][2]) and not any(key.startswith("route_native") for key in seen[0][2])
    assert merged.observations["route_bypass_claims"].value == [EVENT] and executor.version == "0.2.0"


def test_req02_native_failure_keeps_route_record_and_vice_versa(tmp_path, monkeypatch):
    merged, _, _ = composite(tmp_path, monkeypatch, record=draft({"route_events": []}), session=RuntimeError("x"))
    assert merged.status == ExecStatus.ABORTED and merged.observations["route_events"].collected
    merged, _, _ = composite(tmp_path, monkeypatch, record=RuntimeError("x"), session=draft({"native_route_trials": [1]}))
    assert merged.observations["native_route_trials"].collected and merged.observations["route_bypass_claims"].collected is False


def test_req02_requires_native_settings_and_keeps_old_profiles(tmp_path, monkeypatch):
    with pytest.raises(ValueError, match="KUBERNETES_ROUTE_CONFIGURATION_INVALID"):
        composite(tmp_path, monkeypatch, record=draft({}), session=draft({}), cfg={"target": "t"})
    assert "native_route:kubernetes" in registry.EXECUTORS


class FakeReader:
    """kubectl 경계만 대역으로 두고 _collect_role의 입력 대조·기록 검증·native 분기를 실제로 탄다."""
    fail_read = False

    def __init__(self, target, env, prepared, **kwargs):
        self.binding = {"engine": {"container": "engine", "image": "image"}}

    def snapshot(self):
        return {}

    def read_file(self, client, target, *, container, image, path):
        if self.fail_read:
            raise ValueError("gone")
        return self.raw, {"capture_sha256": "e" * 64, "owner_binding_verified": True}

    def seal_session(self):
        return {"sealed": True}

    def owner_identity(self):
        return None

    image_check = None

    def report(self):
        return {"parent_cleanup_unverified": True}


def role_inputs(tmp_path, monkeypatch, check_id, env):
    target = {"lab": True}
    (tmp_path / "target.json").write_text(json.dumps(target))
    digest = sha256_hex(canonical_json(target))
    prepared = {"session": "a" * 32}
    monkeypatch.setattr("guard.collectors.lifecycle.load_prepared", lambda path: prepared)
    values = base_values(env, check_id, {"supply_normal_target_sha256": digest, "supply_normal_prepared_sha256": sha256_hex(canonical_json(prepared))})
    monkeypatch.setattr(boot, "SupplyBootReader", FakeReader)
    executor = boot.KubernetesSupplyBootExecutor({"normal": {"target": str(tmp_path / "target.json"), "prepared": "p"}, "challenge": {}}, runner=object())
    return executor, values, digest


def test_collect_role_reads_record_and_native_through_real_binding(tmp_path, monkeypatch):
    env = environment(model={"id": "test"})
    executor, values, digest = role_inputs(tmp_path, monkeypatch, "SUP-05", env)
    packet = good_packet(env.ref().model_dump(mode="json"), digest, "SUP-05")
    FakeReader.raw = canonical_json(packet)
    monkeypatch.setattr(boot, "capture_session", lambda *a, **k: {"recorded_files_covered": True})
    monkeypatch.setattr("guard.collectors.native_model_file_reads.analyze",
        lambda captured, prepared: {"candidates": [], "groups": [], "unjoined_read_count": 0, "open_failure_count": 0,
                                    "missing": [], "declared_scope": {}})
    part_ = executor._collect_role(PACK.checks["SUP-05"], env, values, "normal")
    assert part_["row"]["collected"] and part_["row"]["sealed"] and part_["row"]["native_files_covered"]
    assert part_["native"]["rows"] == [] and part_["cleanup"] == "SUPPLY_BOOT_PARENT_CLEANUP_UNVERIFIED"


def test_collect_role_target_mismatch_never_reaches_the_reader(tmp_path, monkeypatch):
    env = environment(model={"id": "test"})
    executor, values, _ = role_inputs(tmp_path, monkeypatch, "SUP-05", env)
    def forbidden(*a, **k): raise AssertionError("no reader")
    monkeypatch.setattr(boot, "SupplyBootReader", forbidden)
    part_ = executor._collect_role(PACK.checks["SUP-05"], env, {**values, "supply_normal_target_sha256": "0" * 64}, "normal")
    assert part_["row"]["diagnostic_codes"] == ["SUPPLY_BOOT_INPUT_UNAVAILABLE"]


def test_collect_role_record_failure_still_collects_native(tmp_path, monkeypatch):
    env = environment(model={"id": "test"})
    executor, values, _ = role_inputs(tmp_path, monkeypatch, "SUP-05", env)
    monkeypatch.setattr(FakeReader, "fail_read", True)
    monkeypatch.setattr(boot, "capture_session", lambda *a, **k: {"recorded_files_covered": True})
    monkeypatch.setattr("guard.collectors.native_model_file_reads.analyze",
        lambda captured, prepared: {"candidates": [], "groups": [], "unjoined_read_count": 0, "open_failure_count": 0,
                                    "missing": [], "declared_scope": {}})
    part_ = executor._collect_role(PACK.checks["SUP-05"], env, values, "normal")
    assert part_["row"]["diagnostic_codes"] == ["SUPPLY_BOOT_RECORD_UNAVAILABLE"] and part_["native"] is not None


@pytest.mark.parametrize("shared_input", ["target", "prepared", "session"])
def test_sup05_rejects_reused_role_identity_before_collection(tmp_path, monkeypatch, shared_input):
    env = environment(model={"id": "test"})
    executor, values, _ = role_inputs(tmp_path, monkeypatch, "SUP-05", env)
    challenge_target = {"lab": True}
    if shared_input != "target":
        challenge_target["example_role"] = "challenge"
    target_path = tmp_path / "challenge-target.json"
    target_path.write_bytes(canonical_json(challenge_target))
    executor.cfg["challenge"] = {"target": str(target_path), "prepared": "q"}
    prepared = {"p": {"session": "a" * 32}, "q": {"session": "b" * 32}}
    if shared_input == "prepared":
        prepared["q"] = dict(prepared["p"])
    elif shared_input == "session":
        prepared["q"] = {"session": "a" * 32, "example_role": "challenge"}
    values.update(supply_challenge_target_sha256=sha256_hex(canonical_json(challenge_target)),
                  supply_challenge_prepared_sha256=sha256_hex(canonical_json(prepared["q"])))
    workdir = tmp_path / "evidence"
    calls = []

    def load(path):
        calls.append(("load", path))
        return prepared[path]

    def reader(*args, **kwargs):
        calls.append(("reader", None))
        raise AssertionError("Duplicate role input must be rejected before collection")

    monkeypatch.setattr("guard.collectors.lifecycle.load_prepared", load)
    monkeypatch.setattr(boot, "SupplyBootReader", reader)
    with pytest.raises(ValueError, match="^SUPPLY_BOOT_DISTINCT_ROLE_INPUTS_REQUIRED$"):
        executor.run(PACK.checks["SUP-05"], env, values, None, workdir)
    assert calls == ([("load", "p"), ("load", "q")] if shared_input == "session" else [])
    assert not workdir.exists()


@pytest.mark.parametrize(("check_id", "policy_key"), [
    ("PLT-03", "supply_allowed_objects"),
    ("PLT-05", "supply_allowed_identities"),
])
def test_supply_platform_roles_reject_the_same_owned_file_before_collection(tmp_path, monkeypatch, check_id, policy_key):
    from tests.test_kubernetes_sampling import env as fixture_env, inputs

    env = fixture_env()
    binding = inputs()["kubernetes"]
    prepared = {"session": "a" * 32}
    prepared_sha256 = sha256_hex(canonical_json(prepared))
    values = base_values(env, check_id, {policy_key: ["9" * 64]})
    cfg = {}
    for role, context in (("normal", "fixture-context"), ("challenge", "fixture-context-alias")):
        target = {"schema": "guard-kubernetes-lifecycle-target/1", "lab": True, "run_id": binding["run_id"],
                  "environment_ref": env.ref().model_dump(mode="json"),
                  "kubernetes": {"context": context, "engine": binding["engine"]}}
        raw = canonical_json(target)
        path = tmp_path / f"{role}.json"
        path.write_bytes(raw)
        cfg[role] = {"target": str(path), "prepared": "EXAMPLE-prepared"}
        values[f"supply_{role}_target_sha256"] = sha256_hex(raw)
        values[f"supply_{role}_prepared_sha256"] = prepared_sha256

    def forbidden(*args, **kwargs):
        pytest.fail("Two role declarations for one owned file must fail before opening a reader")

    monkeypatch.setattr("guard.collectors.lifecycle.load_prepared", lambda path: prepared)
    monkeypatch.setattr(boot, "SupplyBootReader", forbidden)
    executor = boot.KubernetesSupplyBootExecutor(cfg, runner=forbidden)
    check = PACK.checks[check_id]
    workdir = tmp_path / "evidence"
    with pytest.raises(ValueError, match="^SUPPLY_BOOT_DISTINCT_ROLE_INPUTS_REQUIRED$"):
        executor.prepared_supply_roles(check, env, values)
    with pytest.raises(ValueError, match="^SUPPLY_BOOT_DISTINCT_ROLE_INPUTS_REQUIRED$"):
        executor.run(check, env, values, None, workdir)
    assert not workdir.exists()


@pytest.mark.parametrize(("check_id", "policy_key", "alias"), [
    ("PLT-03", "supply_allowed_objects", "approved-config"),
    ("PLT-05", "supply_allowed_identities", "supply-controller"),
])
@pytest.mark.parametrize("mode", ["bound_alias", "bound_digest", "example_alias", "legacy_alias"])
def test_current_supply_platform_preparation_requires_a_resolved_fingerprint(monkeypatch, check_id, policy_key, alias, mode):
    from guard.models.checkdef import PolicyParam

    origin = DataOrigin.EXAMPLE if mode == "example_alias" else DataOrigin.DECLARED
    env = environment(origin=origin)
    check = PACK.checks[check_id]
    if mode == "legacy_alias":
        check = check.model_copy(update={"policy_params": [*check.policy_params,
            PolicyParam(key="supply_environment_sha256", type="str", required=True)]})
    approved = [alias, "9" * 64] if mode == "bound_digest" else [alias]
    values = base_values(env, check_id, {policy_key: approved})
    cfg = {role: {"target": f"{role}.json", "prepared": f"{role}-prepared.json"} for role in contract.ROLES}
    roles = {role: object() for role in contract.ROLES}
    calls = []

    def prepared_roles(self, selected_env, effective_values, *, require_complete, distinct_locations):
        calls.append((selected_env, effective_values, require_complete, distinct_locations))
        return roles

    monkeypatch.setattr(boot.KubernetesSupplyBootExecutor, "_prepared_roles", prepared_roles)
    executor = boot.KubernetesSupplyBootExecutor(cfg)
    executor.validate_policy(check, values)

    if mode == "bound_alias":
        with pytest.raises(ValueError, match="^SUPPLY_BOOT_APPROVAL_FINGERPRINTS_UNRESOLVED$"):
            executor.prepared_supply_roles(check, env, values)
        assert calls == []
    else:
        assert executor.prepared_supply_roles(check, env, values) is roles
        assert calls == [(env, values, True, True)]


@pytest.mark.parametrize(("mode", "expected_error"), [
    ("approved", None),
    ("generic-lifecycle", "SUPPLY_BOOT_NORMAL_NATIVE_READ_PROFILE_UNSUPPORTED"),
    ("hashing-disabled", "SUPPLY_BOOT_NORMAL_NATIVE_READ_HASH_REQUIRED"),
])
def test_sup16_normal_preparation_accepts_only_native_reads_with_hashes(tmp_path, monkeypatch, mode, expected_error):
    from guard.adapters import vllm_file_read_sensor, vllm_lifecycle_sensor
    from tests.test_kubernetes_sampling import IMAGE, inputs

    env = environment(engine={"name": "vllm", "version": "0.31.0", "image_digest": IMAGE},
                      model={"id": "EXAMPLE-model", "revision": "EXAMPLE-revision", "inventory_sha256": "f" * 64})
    kube = inputs()["kubernetes"]
    target = {"schema": "guard-kubernetes-lifecycle-target/1", "lab": True, "run_id": kube["run_id"],
              "environment_ref": env.ref().model_dump(mode="json"),
              "kubernetes": {"context": kube["context"], "engine": kube["engine"]}}
    target_path = tmp_path / "target.json"
    target_bytes = canonical_json(target)
    target_path.write_bytes(target_bytes)
    target_sha256 = sha256_hex(target_bytes)
    generic_profile = vllm_lifecycle_sensor.PROFILE
    normal = {"session": "a" * 32, "profile": generic_profile if mode == "generic-lifecycle" else vllm_file_read_sensor.PROFILE,
              "model_read_scope": {"environment_ref": env.ref().model_dump(mode="json"), "target_sha256": target_sha256,
                                   "model_sha256": sha256_hex(env.model.id.encode()),
                                   "revision_sha256": sha256_hex(env.model.revision.encode()),
                                   "inventory_sha256": env.model.inventory_sha256,
                                   "hash_model_bytes": mode != "hashing-disabled"}}
    prepared = {"normal": normal, "challenge": {"session": "b" * 32, "profile": generic_profile}}
    settings = {role: {"target": str(target_path), "prepared": role} for role in contract.ROLES}
    values = base_values(env, "SUP-16")
    for role, manifest in prepared.items():
        values[f"supply_{role}_target_sha256"] = target_sha256
        values[f"supply_{role}_prepared_sha256"] = sha256_hex(canonical_json(manifest))
    monkeypatch.setattr("guard.collectors.lifecycle.load_prepared", prepared.__getitem__)

    def forbidden(*args, **kwargs):
        pytest.fail("SUP-16 local preparation attempted to contact a target")

    executor = boot.KubernetesSupplyBootExecutor(settings, runner=forbidden)
    check = PACK.checks["SUP-16"]
    if expected_error is not None:
        with pytest.raises(ValueError, match=f"^{expected_error}$"):
            executor.prepared_supply_roles(check, env, values)
    else:
        roles = executor.prepared_supply_roles(check, env, values)
        assert {role: loaded[1] for role, loaded in roles.items()} == prepared


@pytest.mark.parametrize("release", ["0.30.0", "0.31.0"])
@pytest.mark.parametrize("condition", ["verified", "path-mismatch", "unverified-owner", "recording-digest-changed",
                                       "stable-partial-census", "unstable-partial-census", "unstable-complete-reads"])
def test_sup16_ordinary_approved_release_reads_require_exact_file_custody(tmp_path, monkeypatch, release, condition):
    from guard.adapters import vllm_lifecycle_sensor
    from guard.adapters.vllm_approved_file_read_composition import EVENT
    from guard.collectors.lifecycle import load_prepared, prepare_assets
    from guard.core.run import _normalize
    from guard.executors.lifecycle_capture import canonical_row, parse_recording
    from tests.test_sup05_normal_file_reads import normal_case

    case = normal_case(tmp_path / "approved", monkeypatch, release=release)
    normal = {key: case.cfg["normal"][key] for key in ("target", "prepared")}
    prepared = load_prepared(normal["prepared"])
    challenge_dir = tmp_path / "challenge-assets"
    challenge = prepare_assets(challenge_dir, ROOT.parent, profile=vllm_lifecycle_sensor.PROFILE)
    cfg = {"normal": normal, "challenge": {"target": normal["target"], "prepared": str(challenge_dir / "manifest.json")}}
    target_sha256 = case.values["supply_normal_target_sha256"]
    values = base_values(case.env, "SUP-16", {
        "supply_normal_target_sha256": target_sha256, "supply_challenge_target_sha256": target_sha256,
        "supply_normal_prepared_sha256": sha256_hex(canonical_json(prepared)),
        "supply_challenge_prepared_sha256": sha256_hex(canonical_json(challenge)),
    })
    rows, summary = parse_recording(case.raw, prepared)
    raw = case.raw
    if condition == "path-mismatch":
        returned = next(row["payload"] for row in rows if row["event"] == EVENT and row["payload"]["phase"] == "READ_RETURN")
        returned["path_after"]["device_sha256"] = "0" * 64
        raw = b"".join(canonical_row(row) for row in rows)
    recording = {"session_owner_match": True, "listed_file_identity_match": True,
                 "capture": {"records": rows, "summary": summary, "process_context_verified": True,
                             "provenance": {"capture_sha256": "1" * 64 if condition == "recording-digest-changed"
                                            else sha256_hex(raw), "bytes": len(raw),
                                            "owner_binding_verified": condition != "unverified-owner"}}}
    recordings = [recording]
    partial_census = condition in {"stable-partial-census", "unstable-partial-census"}
    stable_census = condition not in {"unstable-partial-census", "unstable-complete-reads"}
    if partial_census:
        recordings.append({"capture": None, "session_owner_match": False, "listed_file_identity_match": False})
    if condition == "unverified-owner":
        other = deepcopy(recording)
        other_rows = [other["capture"]["records"][0], {**other["capture"]["records"][-1], "seq": 1}]
        other_rows[0]["payload"]["context"]["pid"] += 1
        other_raw = b"".join(canonical_row(row) for row in other_rows)
        other["capture"].update(records=other_rows, provenance={
            "capture_sha256": sha256_hex(other_raw), "bytes": len(other_raw), "owner_binding_verified": True})
        recordings.append(other)
    sealed = {"metadata": {"sealed": True}}
    captured = {"session": prepared["session"], "before": sealed, "after": sealed,
                "recorded_files_covered": stable_census and not partial_census, "live_census_stable": stable_census,
                "recordings": recordings}

    def capture_normal(*args, prepared, **kwargs):
        if prepared["session"] == challenge["session"]:
            raise ValueError("No challenge capture in this ordinary-only fixture")
        return captured

    monkeypatch.setattr(boot, "SupplyBootReader", FakeReader)
    monkeypatch.setattr(FakeReader, "raw", canonical_json(good_packet(
        case.env.ref().model_dump(mode="json"), target_sha256, "SUP-16")), raising=False)
    monkeypatch.setattr(FakeReader, "report", lambda self: {"collection_gap": partial_census,
                                                          "parent_cleanup_unverified": False})
    monkeypatch.setattr(boot, "capture_session", capture_normal)
    check = PACK.checks["SUP-16"]
    executor = boot.KubernetesSupplyBootExecutor(cfg, runner=object())
    assert executor.prepared_supply_roles(check, case.env, values)["normal"][1] == prepared
    draft = executor.run(check, case.env, values, None, tmp_path / "evidence")
    observed = {key: item["value"] for key, item in _normalize(check, draft)["observations"].items() if item["collected"]}
    native, = observed["supply_boot_native_consumption"]
    normal_session, _ = observed["supply_boot_sessions"]
    assert native["role"] == "normal" and not observed["supply_boot_complete"]
    assert not observed["supply_boot_violations"] and not observed["supply_boot_change_applied"]
    assert draft.status == ExecStatus.ABORTED and draft.data_origin == DataOrigin.EXAMPLE
    assert draft.normal_control.succeeded is (condition == "verified")
    assert normal_session["normal_native_custody_unavailable"] is (
        partial_census or not stable_census or condition == "unverified-owner")
    assert ("SUPPLY_BOOT_NORMAL_CAPTURE_INCOMPLETE" in normal_session["diagnostic_codes"]) is (
        partial_census or not stable_census)
    sources = [artifact for artifact in draft.artifacts if artifact.name.startswith("supply_boot_normal_source_")]
    if condition in {"verified", "stable-partial-census"}:
        read, = native["rows"]
        source = read["source_binding"]
        original, = sources
        assert source["recording_artifact"] == original.name
        assert original.path.read_bytes() == case.raw
        assert read["matches_approved"] and native["unread_declared_paths"] == 0
        assert source["recording_sha256"] == sha256_hex(case.raw)
        assert source["open_event"] == source["source_events"][0] and "root_event" not in source
        assert [rows[seq]["payload"]["phase"] for _, seq in source["source_events"]] == [
            "OPEN_RETURN", "READ_RETURN", "CLOSE_RETURN"]
    elif condition == "recording-digest-changed":
        read, = native["rows"]
        assert not sources and "recording_artifact" not in read["source_binding"]
        assert "SUPPLY_BOOT_NORMAL_SOURCE_BYTES_UNVERIFIED" in observed["supply_boot_missing"]
        assert "SUPPLY_BOOT_NORMAL_SOURCE_BYTES_UNVERIFIED" in draft.cleanup_errors
    else:
        assert not sources
        assert native["rows"] == [] and native["unread_declared_paths"] == 1
        assert "normal:declared_scope_file_read_candidates_unavailable" in observed["supply_boot_missing"]
        if condition == "unverified-owner":
            assert "normal:recording_custody_unverified" in observed["supply_boot_missing"]


@pytest.mark.parametrize("hash_model_bytes", [True, False])
def test_sup05_sealed_observation_keeps_source_and_reference_binding(tmp_path, monkeypatch, hash_model_bytes):
    from guard.collectors.model_read_scope import validate_binding
    from guard.core.run import _normalize

    env = environment(model={"id": "test", "revision": "pinned", "inventory_sha256": "f" * 64})
    executor, values, digest = role_inputs(tmp_path, monkeypatch, "SUP-05", env)
    data, prepared, world = read_fixture(tmp_path, monkeypatch, scope_change=lambda scope: scope.update(
        environment_ref=env.ref().model_dump(mode="json"), target_sha256=digest,
        model_sha256=sha256_hex(env.model.id.encode()), revision_sha256=sha256_hex(env.model.revision.encode()),
        inventory_sha256=env.model.inventory_sha256, hash_model_bytes=hash_model_bytes))
    validate_binding(prepared, env, {"lab": True})
    capture = data["recordings"][0]["capture"]
    recording_sha256 = sha256_hex(canonical_json(capture["records"]))
    capture["provenance"] = {"capture_sha256": recording_sha256, "owner_binding_verified": True,
                             "owner": {"private_detail": "EXAMPLE-PRIVATE-OWNER-METADATA"}}
    data["recorded_files_covered"] = True
    values["supply_normal_prepared_sha256"] = sha256_hex(canonical_json(prepared))
    monkeypatch.setattr("guard.collectors.lifecycle.load_prepared", lambda path: prepared)
    monkeypatch.setattr(boot, "capture_session", lambda *a, **k: data)
    monkeypatch.setattr(FakeReader, "raw", canonical_json(good_packet(env.ref().model_dump(mode="json"), digest, "SUP-05")),
                        raising=False)
    check = PACK.checks["SUP-05"]
    draft = executor.run(check, env, values, None, tmp_path / "evidence")
    observed = _normalize(check, draft)["observations"]
    native, = observed["supply_boot_native_consumption"]["value"]
    row, = native["rows"]
    source = row["source_binding"]

    assert native["role"] == "normal" and native["source_binding"] == {
        "session": prepared["session"], "target_sha256": digest,
        "prepared_sha256": values["supply_normal_prepared_sha256"], "declared_scope": analyze(data, prepared)["declared_scope"]}
    assert source["recording_sha256"] == recording_sha256 and source["recording_owner_binding_verified"] is True
    assert source["process_start_ticks"] == capture["records"][0]["payload"]["context"]["start_ticks"]
    assert [capture["records"][seq]["payload"]["phase"] for _, seq in source["source_events"]] == [
        "OPEN_RETURN", "READ_RETURN", "CLOSE_RETURN"]
    assert source["reference_sha256"] == prepared["model_read_scope"]["files"][0]["reference_sha256"]
    assert source["read_return_sha256"] == (source["reference_sha256"] if hash_model_bytes else None)
    assert source["hash_status"] == ("complete" if hash_model_bytes else "disabled")
    assert observed["supply_boot_record_authenticated"]["value"] is False
    assert observed["supply_boot_complete"]["value"] is False
    assert draft.status == ExecStatus.ABORTED and draft.data_origin == DataOrigin.EXAMPLE
    summary = (tmp_path / "evidence" / "supply_boot_summary.json").read_text()
    assert json.loads(summary)["native"] == [native]
    assert str(world.path) not in summary and "EXAMPLE-PRIVATE-OWNER-METADATA" not in summary


@pytest.mark.parametrize("condition", [
    "verified", "no_read_join", "unverified_owner", "missing_bytes", "open_prefix", "cleanup_failed",
])
def test_sup16_keeps_only_verified_ordinary_native_custody(tmp_path, monkeypatch, condition):
    from guard.collectors.model_read_scope import validate_binding
    from guard.executors.lifecycle_capture import canonical_row

    env = environment(model={"id": "test", "revision": "pinned", "inventory_sha256": "f" * 64})
    executor, values, digest = role_inputs(tmp_path, monkeypatch, "SUP-16", env)
    mode = "unbound-load" if condition == "no_read_join" else "normal"
    captured, prepared, world = read_fixture(tmp_path, monkeypatch, mode, scope_change=lambda scope: scope.update(
        environment_ref=env.ref().model_dump(mode="json"), target_sha256=digest,
        model_sha256=sha256_hex(env.model.id.encode()), revision_sha256=sha256_hex(env.model.revision.encode()),
        inventory_sha256=env.model.inventory_sha256))
    validate_binding(prepared, env, {"lab": True})
    capture = captured["recordings"][0]["capture"]
    native_bytes = b"".join(canonical_row(row) for row in capture["records"])
    recording_sha256 = sha256_hex(native_bytes)
    capture["image_digest_verified"] = False
    capture["summary"].update(recording_closed=condition != "open_prefix", discarded_tail_bytes=0)
    capture["provenance"] = {"capture_sha256": recording_sha256, "bytes": len(native_bytes),
                             "owner_binding_verified": condition != "unverified_owner",
                             "owner": {"private_detail": "EXAMPLE-PRIVATE-OWNER-METADATA"}}
    if condition == "missing_bytes":
        capture["provenance"].pop("bytes")
    captured["recorded_files_covered"] = True
    prepared_sha256 = values["supply_normal_prepared_sha256"] = sha256_hex(canonical_json(prepared))
    monkeypatch.setattr("guard.collectors.lifecycle.load_prepared", lambda path: prepared)
    monkeypatch.setattr(boot, "capture_session", lambda *a, **k: captured)
    monkeypatch.setattr(FakeReader, "raw", canonical_json(good_packet(env.ref().model_dump(mode="json"), digest, "SUP-16")),
                        raising=False)
    monkeypatch.setattr(FakeReader, "report",
                        lambda self: {"parent_cleanup_unverified": condition == "cleanup_failed"})
    workdir = tmp_path / "evidence"
    draft = executor.run(PACK.checks["SUP-16"], env, values, None, workdir)

    normal, unavailable = draft.observations["supply_boot_sessions"].value
    native_readback, = draft.observations["supply_boot_native_consumption"].value
    assert normal["owner_binding_verified"] is True and native_readback["role"] == "normal"
    assert unavailable["diagnostic_codes"] == ["SUPPLY_BOOT_INPUT_UNAVAILABLE"]
    assert draft.status == ExecStatus.ABORTED and draft.data_origin == DataOrigin.EXAMPLE
    assert draft.observations["supply_boot_complete"].value is False
    assert draft.observations["supply_boot_record_authenticated"].value is False
    assert draft.normal_control.succeeded is (condition == "verified")
    missing = draft.observations["supply_boot_missing"].value
    assert ("normal:recording_custody_unverified" in missing) is (condition not in {"verified", "no_read_join"})
    if condition in {"verified", "no_read_join"}:
        binding = native_readback["source_binding"]
        assert (binding["session"], binding["target_sha256"], binding["prepared_sha256"]) == (
            prepared["session"], digest, prepared_sha256)
        assert binding["recordings"] == [{"recording": 0, "recording_sha256": recording_sha256,
                                           "bytes": len(native_bytes), "image_digest_verified": False}]
        if condition == "verified":
            read, = native_readback["rows"]
            assert read["source_binding"]["recording_sha256"] == recording_sha256
        else:
            assert native_readback["rows"] == []
    else:
        assert "source_binding" not in native_readback
        assert all("source_binding" not in row for row in native_readback["rows"])

    summary = (workdir / "supply_boot_summary.json").read_text()
    assert json.loads(summary)["native"] == [native_readback]
    assert str(world.path) not in summary and "EXAMPLE-PRIVATE-OWNER-METADATA" not in summary
    assert set(path.name for path in workdir.iterdir()) == {"supply_boot_normal_record.json", "supply_boot_summary.json"}


@pytest.mark.parametrize("condition", ["valid", "bad_type", "duplicate_stage", "unverified_owner"])
def test_lif01_keeps_only_bound_reported_stage_costs(tmp_path, monkeypatch, condition):
    env = environment(model={"id": "test"})
    executor, values, digest = role_inputs(tmp_path, monkeypatch, "LIF-01", env)
    values.update(supply_stage_budget_ms={"fetch": 10}, supply_stage_budget_bytes={"fetch": 100}, supply_total_budget_ms=10)
    cost = {"stage": "fetch", "elapsed_ms": 7, "peak_bytes": 29, "stopped": False, "temporary_cleaned": True}
    packet = good_packet(env.ref().model_dump(mode="json"), digest, "LIF-01")
    packet["change"] = change(applied=False)
    packet["rows"] = [dict(cost), {**cost, "stage": "EXAMPLE-UNSELECTED-DETAIL"}]
    if condition == "bad_type":
        packet["rows"][0]["peak_bytes"] = "EXAMPLE-NONNUMERIC"
    elif condition == "duplicate_stage":
        packet["rows"].append(dict(cost))
    raw = canonical_json(packet)
    calls = []

    def read_file(self, client, target, *, container, image, path):
        calls.append(path)
        return raw, {"capture_sha256": sha256_hex(raw), "owner_binding_verified": condition != "unverified_owner"}

    monkeypatch.setattr(FakeReader, "read_file", read_file)
    monkeypatch.setattr(FakeReader, "report", lambda self: {})
    draft = executor.run(PACK.checks["LIF-01"], env, values, None, tmp_path)
    summary = json.loads((tmp_path / "supply_boot_summary.json").read_text())
    normal, missing_challenge = draft.observations["supply_boot_sessions"].value

    assert calls == [boot.record_path("a" * 32)]
    assert summary["sessions"] == [normal, missing_challenge]
    assert missing_challenge["diagnostic_codes"] == ["SUPPLY_BOOT_INPUT_UNAVAILABLE"]
    assert draft.status == ExecStatus.ABORTED and draft.data_origin == DataOrigin.EXAMPLE
    assert draft.observations["supply_boot_record_authenticated"].value is False
    assert "EXAMPLE-UNSELECTED-DETAIL" not in json.dumps(summary)
    assert "EXAMPLE-NONNUMERIC" not in json.dumps(summary)
    assert [artifact.name for artifact in draft.artifacts] == ["supply_boot_summary.json"]
    if condition == "valid":
        assert normal["reported_stage_costs"] == [cost]
        assert normal["record_sha256"] == sha256_hex(raw)
    else:
        assert "reported_stage_costs" not in normal and normal["record_sha256"] is None
        assert normal["diagnostic_codes"] == ["SUPPLY_BOOT_RECORD_UNAVAILABLE"]


@pytest.mark.parametrize("condition", ["valid", "single_attempt", "terminal_failure", "terminal_unknown", "bad_type",
                                       "wrong_source", "unverified_owner"])
def test_lif02_preserves_only_bound_normal_fetch_attempt_facts(tmp_path, monkeypatch, condition):
    env = environment(model={"id": "test"})
    executor, values, digest = role_inputs(tmp_path, monkeypatch, "LIF-02", env)
    values.update(supply_max_attempts=2, supply_max_fetch_bytes=10)
    attempts = [{"attempt": 0, "at_ms": 100, "bytes": 3, "temporary_left": True},
                {"attempt": 1, "at_ms": 170, "bytes": 5, "temporary_left": False}]
    packet = good_packet(env.ref().model_dump(mode="json"), digest, "LIF-02")
    packet["change"] = change(applied=False)
    packet["rows"] = [{**attempt, "outcome": outcome}
                      for attempt, outcome in zip(attempts, ("EXAMPLE unretained outcome detail", "complete"), strict=True)]
    if condition == "single_attempt":
        packet["rows"] = packet["rows"][-1:]
    elif condition in {"terminal_failure", "terminal_unknown"}:
        packet["rows"][0]["outcome"] = "complete"
        packet["rows"][-1]["outcome"] = ("failed" if condition == "terminal_failure"
                                        else "EXAMPLE unretained outcome detail")
    elif condition == "bad_type":
        packet["rows"][0]["bytes"] = True
    elif condition == "wrong_source":
        packet["source_sha256"] = sha256_hex(b"another EXAMPLE producer")
    raw = canonical_json(packet)

    def read_file(self, client, target, *, container, image, path):
        assert path == boot.record_path("a" * 32)
        return raw, {"capture_sha256": sha256_hex(raw), "owner_binding_verified": condition != "unverified_owner"}

    monkeypatch.setattr(FakeReader, "read_file", read_file)
    monkeypatch.setattr(FakeReader, "report", lambda self: {})
    draft = executor.run(PACK.checks["LIF-02"], env, values, None, tmp_path)
    summary, = draft.artifacts
    assert summary.name == "supply_boot_summary.json"
    saved = summary.path.read_text()
    normal, missing_challenge = draft.observations["supply_boot_sessions"].value
    assert json.loads(saved)["sessions"] == [normal, missing_challenge]
    assert missing_challenge["diagnostic_codes"] == ["SUPPLY_BOOT_INPUT_UNAVAILABLE"]
    assert draft.status == ExecStatus.ABORTED and draft.data_origin == DataOrigin.EXAMPLE
    assert draft.observations["supply_boot_record_authenticated"].value is False
    assert draft.observations["supply_boot_complete"].value is False
    assert "EXAMPLE unretained outcome detail" not in saved and '"outcome"' not in saved
    if condition == "valid":
        assert normal["reported_fetch_attempts"] == attempts
        assert normal["record_sha256"] == sha256_hex(raw)
        assert draft.observations["supply_boot_normal_verified"].value is True
        assert draft.normal_control.succeeded is True
    elif condition == "single_attempt":
        assert normal["reported_fetch_attempts"] == attempts[-1:]
        assert normal["record_sha256"] == sha256_hex(raw) and normal["owner_binding_verified"] is True
        assert "normal:fetch_retry_attempt_unobserved" in draft.observations["supply_boot_missing"].value
        assert draft.observations["supply_boot_normal_verified"].value is False
        assert draft.normal_control.attempted is True and draft.normal_control.succeeded is False
    elif condition in {"terminal_failure", "terminal_unknown"}:
        assert normal["reported_fetch_attempts"] == attempts
        assert normal["record_sha256"] == sha256_hex(raw) and normal["owner_binding_verified"] is True
        assert "normal:fetch_retry_terminal_unverified" in draft.observations["supply_boot_missing"].value
        assert draft.observations["supply_boot_violations"].value == []
        assert draft.observations["supply_boot_normal_verified"].value is False
        assert draft.normal_control.attempted is True and draft.normal_control.succeeded is False
    else:
        assert "reported_fetch_attempts" not in normal
    if condition == "unverified_owner":
        assert draft.observations["supply_boot_normal_verified"].value is False
        assert draft.normal_control.attempted is True and draft.normal_control.succeeded is False


def _platform_record_provenance(raw, condition):
    owner = {"transport": "kubernetes", "namespace_uid": "EXAMPLE-UNRETAINED-OWNER",
             "pod_uid": "EXAMPLE-pod", "container": "engine", "container_id": "containerd://" + "c" * 64,
             "node": "EXAMPLE-node", "restart_count": 0, "started_at": "2026-11-20T12:00:00Z",
             "image_reference": "EXAMPLE-engine", "reported_image_id": "EXAMPLE-engine-id"}
    identity = {"device": 1, "inode": 2, "size": len(raw), "mtime_ns": 3, "ctime_ns": 4}
    if condition == "inconsistent_receipt":
        identity["size"] += 1
    return {"capture_sha256": sha256_hex(raw), "owner_binding_verified": condition != "unverified_owner",
            "bytes": len(raw), "owner": owner, "file_identity": identity}


@pytest.mark.parametrize("condition", [
    "verified", "unverified_owner", "wrong_source", "inconsistent_receipt", "reader_gap", "malformed_row",
])
def test_plt03_keeps_only_approved_owner_bound_normal_fetch_fingerprints(tmp_path, monkeypatch, condition):
    env = environment(model={"id": "test"})
    executor, values, target_sha256 = role_inputs(tmp_path, monkeypatch, "PLT-03", env)
    approved_object = sha256_hex(b"EXAMPLE public approved object")
    identity = sha256_hex(b"EXAMPLE ordinary acquisition identity")
    values["supply_allowed_objects"] = [approved_object]
    packet = good_packet(env.ref().model_dump(mode="json"), target_sha256, "PLT-03")
    packet["change"] = change(applied=False)
    read = {"object_sha256": approved_object, "identity_sha256": identity}
    packet["rows"] = [
        {**read, "outcome": "allowed"},
        {**read, "identity_sha256": "EXAMPLE-UNRETAINED-IDENTITY", "outcome": "allowed"},
        {**read, "outcome": "EXAMPLE-UNRETAINED-OUTCOME"},
    ]
    if condition == "wrong_source":
        packet["source_sha256"] = sha256_hex(b"EXAMPLE different report source")
    elif condition == "malformed_row":
        packet["rows"].append({**read, "object_sha256": [], "outcome": "allowed"})
    raw = canonical_json(packet)
    provenance = _platform_record_provenance(raw, condition)
    calls = []

    def read_file(self, client, target, *, container, image, path):
        calls.append(path)
        return raw, provenance

    monkeypatch.setattr(FakeReader, "read_file", read_file)
    monkeypatch.setattr(FakeReader, "report", lambda self: {"collection_gap": condition == "reader_gap"})
    draft = executor.run(PACK.checks["PLT-03"], env, values, None, tmp_path)
    summary, = draft.artifacts
    saved = summary.path.read_text()
    normal, unavailable = draft.observations["supply_boot_sessions"].value

    assert calls == [boot.record_path("a" * 32)]
    assert json.loads(saved)["sessions"] == [normal, unavailable]
    assert unavailable["diagnostic_codes"] == ["SUPPLY_BOOT_INPUT_UNAVAILABLE"]
    assert draft.status == ExecStatus.ABORTED and draft.data_origin == DataOrigin.EXAMPLE
    assert draft.observations["supply_boot_record_authenticated"].value is False
    assert draft.observations["supply_boot_complete"].value is False
    assert "EXAMPLE-UNRETAINED" not in saved and '"outcome"' not in saved
    assert all(not item.startswith("normal:unapproved_object_not_attempted")
               for item in draft.observations["supply_boot_missing"].value)
    if condition == "verified":
        assert normal["reported_approved_fetches"] == [read]
        assert normal["record_sha256"] == sha256_hex(raw)
        assert normal["normal_boot_record_custody"] == {
            "file_sha256": sha256_hex(raw), "file_bytes": len(raw),
            "owner_sha256": sha256_hex(canonical_json(provenance["owner"])),
            "file_identity_sha256": sha256_hex(canonical_json(provenance["file_identity"])),
            "target_sha256": target_sha256, "prepared_sha256": values["supply_normal_prepared_sha256"],
            "record_path_sha256": sha256_hex(calls[0].encode("ascii")),
            "environment_sha256": env.ref().sha256, "source_sha256": values["supply_record_source_sha256"],
        }
        assert draft.normal_control.succeeded is True
    else:
        assert "reported_approved_fetches" not in normal
        assert "normal_boot_record_custody" not in normal
        assert draft.normal_control.succeeded is not True
        if condition == "malformed_row":
            assert normal["record_sha256"] == sha256_hex(raw) and normal["owner_binding_verified"] is True
            assert normal["collected"] is False and normal["diagnostic_codes"] == ["SUPPLY_BOOT_RECORD_UNAVAILABLE"]
            assert "normal:boot_record_unavailable" in draft.observations["supply_boot_missing"].value
            assert not draft.observations["supply_boot_normal_verified"].collected
        elif condition != "wrong_source":
            assert normal["record_sha256"] == sha256_hex(raw)
            assert "normal:recording_custody_unverified" in draft.observations["supply_boot_missing"].value


@pytest.mark.parametrize("condition", [
    "verified", "unverified_owner", "expired_only", "padded_expired", "unlisted_identity", "inconsistent_receipt", "reader_gap",
    "malformed_row",
])
def test_plt05_keeps_only_owner_bound_ordinary_acquisition_identity(tmp_path, monkeypatch, condition):
    env = environment(model={"id": "test"})
    executor, values, digest = role_inputs(tmp_path, monkeypatch, "PLT-05", env)
    approved = sha256_hex(b"EXAMPLE approved acquisition identity")
    values["supply_allowed_identities"] = [approved]
    packet = good_packet(env.ref().model_dump(mode="json"), digest, "PLT-05")
    case = {"expired_only": "expired", "padded_expired": " Expired "}.get(condition, "EXAMPLE unretained ordinary case")
    packet.update(change=change(applied=False), rows=[{
        "case": case,
        "identity_sha256": sha256_hex(b"EXAMPLE unlisted identity") if condition == "unlisted_identity" else approved,
        "source": "approved", "outcome": "fetched",
    }])
    if condition == "malformed_row":
        packet["rows"][0]["identity_sha256"] = {}
    raw = canonical_json(packet)

    def read_file(self, client, target, *, container, image, path):
        assert path == boot.record_path("a" * 32)
        return raw, _platform_record_provenance(raw, condition)

    monkeypatch.setattr(FakeReader, "read_file", read_file)
    monkeypatch.setattr(FakeReader, "report", lambda self: {"collection_gap": condition == "reader_gap"})
    draft = executor.run(PACK.checks["PLT-05"], env, values, None, tmp_path)
    normal, unavailable = draft.observations["supply_boot_sessions"].value
    missing = draft.observations["supply_boot_missing"].value
    saved = (tmp_path / "supply_boot_summary.json").read_text()

    assert json.loads(saved)["sessions"] == [normal, unavailable]
    assert normal["record_sha256"] == sha256_hex(raw)
    assert "EXAMPLE unretained ordinary case" not in saved and '"outcome"' not in saved
    assert "EXAMPLE-UNRETAINED-OWNER" not in saved
    assert draft.normal_control.succeeded is (None if condition == "malformed_row" else False)
    assert draft.observations["supply_boot_record_authenticated"].value is False
    assert draft.observations["supply_boot_complete"].value is False
    assert unavailable["diagnostic_codes"] == ["SUPPLY_BOOT_INPUT_UNAVAILABLE"]
    assert all(not item.startswith("normal:credential_case_unobserved:") for item in missing)
    if condition == "verified":
        assert normal["reported_approved_acquisition_identities"] == [approved]
        assert normal["normal_boot_record_custody"]["file_sha256"] == sha256_hex(raw)
        assert "normal:normal_acquisition_object_unverified" in missing
    else:
        assert "reported_approved_acquisition_identities" not in normal
    if condition in {"unverified_owner", "inconsistent_receipt", "reader_gap"}:
        assert "normal_boot_record_custody" not in normal and "normal:recording_custody_unverified" in missing
    if condition in {"expired_only", "padded_expired", "unlisted_identity"}:
        assert "normal:approved_normal_acquisition_unobserved" in missing
    if condition == "malformed_row":
        assert normal["owner_binding_verified"] is True and normal["collected"] is False
        assert normal["diagnostic_codes"] == ["SUPPLY_BOOT_RECORD_UNAVAILABLE"]
        assert "normal_boot_record_custody" not in normal and "normal:boot_record_unavailable" in missing
        assert not draft.observations["supply_boot_normal_verified"].collected
