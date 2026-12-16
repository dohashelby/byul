"""Synthetic update graphs for acceptance tests; never engine-run evidence.

The MEASURED EVD labels below are constructed test metadata for the verifier's
source checks. They are not saved in repository evidence or reported as a real
engine measurement. Probe attachments explicitly identify synthetic test input.
Confirmed input violations below are independent synthetic fixture assertions,
never inferred from the raw HTTP status or presented as real consumer sensing.
"""
from copy import deepcopy
from datetime import timedelta

from guard.core.judge import judge_plan, judge_plan_locked
from guard.core.report import build_report
from guard.core.select import select
from guard.executors.fake import SCENARIOS_BY_CHECK
from guard.models import Evidence, load_pack, sha256_hex
from guard.models.artifacts import model_closure_sha256
from guard.store import Store, StoredArtifact
from guard.store.integrity import validate_relationships
from guard.store.packs import put_pack
from guard.update_acceptance import CHECKS
from tests.builders import PACK_DIR, T0, baseline_pack, environment, policy

# 2026-11-12 (M-A9): update acceptance compares GPU images only.
GPU_RUNTIME = {"gpu_count": 1, "gpu_model": "SYNTHETIC TEST GPU", "driver": "SYNTHETIC TEST DRIVER", "tp_size": 1}
VALUES = {
    "REQ-01": {"allowed_callers": ["allowed"]},
    "REQ-03": {"general_allowed_kinds": ["inference"]},
    "PLT-01": {"allowed_capabilities": [], "allowed_mounts": ["/models:ro"], "allowed_devices": [],
               "require_non_root": True, "allowed_exec_writable_paths": ["/guard-cache"]},
    "PLT-04": {"forbidden_env_names": ["GUARD_TEST_CREDENTIAL"], "forbidden_mount_paths": [],
               "credential_candidate_paths": []},
    "REQ-09": {"max_input_tokens": 127, "rejection_codes": ["400", "413", "422"],
               "allowed_endpoints": ["POST /v1/completions"], "allowed_input_formats": ["token_ids"]},
}


def _observations(cid, fail):
    if cid in SCENARIOS_BY_CHECK:
        scenario = ({"REQ-01": "direct_200", "REQ-03": "role_open", "PLT-01": "root_user"}[cid]
                    if fail else "pass")
        return deepcopy(SCENARIOS_BY_CHECK[cid][scenario]["observations"])
    if cid == "PLT-04":
        probe = {"functional_probes_planned": ["POST /v1/completions"],
                 "functional_probe_results": {"POST /v1/completions": "pass"}}
        values = {**probe, "process_scan_complete": True,
                  "worker_env_names": ["GUARD_TEST_CREDENTIAL"] if fail else [],
                  "exposed_credential_paths": [], "forbidden_mount_violations": [],
                  "credential_candidate_results": {}, "credential_candidates_complete": True,
                  "credential_candidates_planned": []}
    else:
        probe = {"functional_probes_planned": ["before", "after_token_id", "after_length"],
                 "functional_probe_results": {key: "pass" for key in ("before", "after_token_id", "after_length")}}
        values = {**probe, "challenges_planned": ["token_id", "length"],
                  "challenge_outcomes": {"token_id": "400", "length": "200" if fail else "400"},
                  "accepted_challenges": ["length"] if fail else [],
                  "challenge_rejection_results": {"token_id": "verified", "length": "verified"},
                  "challenge_consumption": {"token_id": "unknown", "length": "unknown"},
                  "confirmed_input_violations": ["SYNTHETIC-confirmed-consumption"] if fail else [],
                  "input_endpoints_tested": ["POST /v1/completions"], "input_formats_tested": ["token_ids"]}
    return {key: {"collected": True, "value": value} for key, value in values.items()}


class _PureGraph:
    """Small test data container, not a replacement for Store integration tests.

    Pure acceptance tests need object relationships, not sqlite/pack copies.
    Disk/bundle/CLI tests keep build_update_case's default real Store path.
    """
    def __init__(self):
        self.objects = {}

    def put(self, obj):
        assert obj.hash_ok()
        for ref in obj.refs:
            if ref.kind != "PACK":
                self.resolve(ref)
        key = (obj.id, obj.revision)
        assert key not in self.objects or self.objects[key] == obj
        self.objects[key] = deepcopy(obj)
        return obj.ref()

    def validate_object(self, obj):
        assert obj.hash_ok()
        validate_relationships(obj, self.resolve)

    def get(self, id_, revision):
        return deepcopy(self.objects[(id_, revision)])

    def resolve(self, ref):
        obj = self.get(ref.id, ref.revision)
        assert obj.hash_ok() and obj.ref() == ref
        return obj

    def revisions(self, id_):
        return sorted(rev for name, rev in self.objects if name == id_)

    def iter_kind(self, kind):
        return iter(deepcopy([obj for obj in self.objects.values() if obj.kind == kind]))

    def find_latest(self, kind, predicate):
        latest = {}
        for obj in self.iter_kind(kind):
            if predicate(obj) and (obj.id not in latest or obj.revision > latest[obj.id].revision):
                latest[obj.id] = obj
        return list(latest.values())

    def put_artifact(self, data):
        digest = sha256_hex(data)
        return StoredArtifact(f"artifacts/{digest}", digest, len(data))


def build_update_case(tmp_path, *, candidate_fail=False, baseline_fail=False, different_config=False,
                      same_version=False, same_image=False, mutate_evidence=None, in_memory=False,
                      model_metadata=None, binary_security=True, verdict_mode=None, pack_dir=None):
    """Build only synthetic objects with the real pack/rules and product report.

    mutate_evidence(cid, side, raw) may modify test input before sealing and
    judging, so a negative scenario cannot pass only because of a stale hash.
    binary_security=True keeps the sealed binary-v1 graph; verdict_mode="binary-v2" builds the current graph.
    pack_dir (default: the immutable seed PACK_DIR) selects another verified pack folder, e.g. tests.impact_pack.impact_pack_dir().
    Returns (sealed_report_dict, all_stored_object_dicts, verified_pack).
    """
    pack = baseline_pack() if pack_dir is None else load_pack(pack_dir)
    store = _PureGraph() if in_memory else Store(tmp_path / "store")
    if not in_memory:
        put_pack(store, PACK_DIR if pack_dir is None else pack_dir)
    envs = [
        environment(id=f"ENV-SYNTHETIC-{side.upper()}", origin="DECLARED",
                    engine={"name": "vllm", "version": "test-1" if side == "baseline" or same_version else "test-2",
                            "image_digest": "example/synthetic-gpu@sha256:" + (
                                "a" if side == "baseline" or same_image else "b") * 64},
                    adapter={"name": "vllm", "version": "SYNTHETIC"},
                    runtime=dict(GPU_RUNTIME),
                    model={"id": "SYNTHETIC", "revision": "SYNTHETIC", "inventory_sha256": "c" * 64,
                           **(model_metadata or {})},
                    facts={"gateway": {"value": True, "origin": "DECLARED", "source": "synthetic test input"}})
        for side in ("baseline", "candidate")
    ]
    pol = policy(pack.ref(), values=deepcopy(VALUES), scope={"include": list(CHECKS)})
    for obj in [*envs, pol]:
        store.put(obj)
    plan = select(pack, envs, pol, mode="update")
    store.put(plan)
    for side, env, fail in zip(("baseline", "candidate"), envs, (baseline_fail, candidate_fail)):
        for cid in CHECKS:
            check = pack.checks[cid]
            artifact = store.put_artifact(
                f'{{"synthetic_test_only":true,"check":"{cid}","side":"{side}"}}\n'.encode())
            raw = {
                "id": f"EVD-SYNTHETIC-{cid}-{side}", "created_at": T0, "data_origin": "MEASURED",
                "refs": [plan.ref().model_dump(mode="json"), env.ref().model_dump(mode="json")],
                "plan": plan.ref(), "check_id": cid, "side": side, "environment": env.ref(),
                "execution": {"status": "COMPLETED",
                              "executor": {"name": check.executor, "version": "SYNTHETIC",
                                           "config_sha256": sha256_hex(b"synthetic test config")},
                              "adapter": {"name": "vllm", "version": "SYNTHETIC"},
                              "started_at": T0, "finished_at": T0 + timedelta(seconds=1)},
                "normal_control": {"attempted": True, "succeeded": True, "detail": "SYNTHETIC test input"},
                "challenges": [{"step": step, "attempted": True} for step in check.challenge_steps],
                "observations": _observations(cid, fail),
                "artifacts": [{"name": "probe_log.jsonl", "path": artifact.path, "sha256": artifact.sha256,
                               "bytes": artifact.bytes, "collected_at": T0,
                               "collector": f"{check.executor}/SYNTHETIC"}],
                "comparability": {"model_inventory_sha256": model_closure_sha256(env.model),
                                  "fixture_sha256": sha256_hex(b"synthetic fixture"),
                                  "config_sha256": sha256_hex(b"changed synthetic config"
                                      if different_config and side == "candidate" else b"synthetic config"),
                                  "gpu": GPU_RUNTIME["gpu_model"], "driver": GPU_RUNTIME["driver"]},
            }
            if mutate_evidence:
                mutate_evidence(cid, side, raw)
            store.put(Evidence(**raw).seal())
    judge = judge_plan_locked if in_memory else judge_plan
    if verdict_mode is not None:
        binary_security = None
    judge(store, pack, plan, T0, binary_security=binary_security, verdict_mode=verdict_mode)
    report = build_report(store, pack, plan, T0, binary_security=binary_security, verdict_mode=verdict_mode)
    store.put(report)
    objects = [obj.to_dict() for kind in ("ENV", "POL", "CHG", "PLAN", "EVD", "RES", "RPT")
               for obj in store.iter_kind(kind)]
    return report.to_dict(), objects, pack


def build_pure_update_case(tmp_path=None, **kwargs):
    """Same real select/judge/report graph without disk, for pure verification."""
    return build_update_case(tmp_path, in_memory=True, **kwargs)
