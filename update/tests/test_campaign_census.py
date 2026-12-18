"""Census of the one all-selected campaign path, without a cluster or GPU.

The assembled campaign TOML goes through the same product entry the platform
button reaches after the lifecycle transition (`run_plan_locked` with the
recipe-bound PLAN). Only two things are replaced:

- the transition's per-side target pins (it needs kubectl), and
- each built executor's `run` (no engine I/O; it records that dispatch happened).

Sockets and subprocesses are blocked, so any check that would still reach out
before `run` shows up as its own stop. The table (check × side → status,
reason, dispatched) is written to `$BYUL_CAMPAIGN_CENSUS` when set. It is a
path census over fixture inputs, not a measurement: missing fixture policy
values or inputs appear as those checks' own reasons.
"""

from collections import Counter
import json
import os
from pathlib import Path
import socket
import subprocess
import tomllib

import pytest

from tests.test_mvp_metadata_wiring import sources  # noqa: F401 - shared paired fixture
from guard import application
from guard.configuration import REVIEWED_NORMAL_PATH_UNAVAILABLE, reviewed_normal_executors
from guard.core import run
from guard.core.execution_recipe import bind_recipe
from guard.core.select import select
from guard.executors import registry
from guard.executors.base import EvidenceDraft
from guard.models import DataOrigin, Environment, ExecStatus, Mode, Policy, canonical_json, sha256_hex
from guard.store import Store
from guard.store.packs import put_pack
from tools import campaign_config as campaign

SIDES = ("baseline", "candidate")
# Stops that come from the campaign itself rather than from one check's inputs.
CAMPAIGN_STOPS = frozenset({REVIEWED_NORMAL_PATH_UNAVAILABLE, "REVIEWED_NORMAL_CAMPAIGN_SCOPE_INVALID",
                            "REVIEWED_ALL_SELECTED_PLAN_SCOPE_MISMATCH"})


def _blocked(*_args, **_kwargs):
    raise OSError("CAMPAIGN_CENSUS_IO_BLOCKED")


def test_one_boot_campaign_scope_is_45_checks_and_43_on_a_single_gpu():
    from guard.models import load_pack
    pack = load_pack(Path(__file__).resolve().parents[1] / "packs/PACK-BASELINE")
    # 69 active - 10 restart-required - 6 supply re-boot - 8 runtime-owned = 45 (2026-12-01);
    # a single L4 also leaves out REQ-14/16.
    assert len(campaign.campaign_checks(pack)) == 45
    checks = campaign.single_gpu_checks(pack)
    assert len(checks) == 43
    assert not set(checks) & (campaign.SINGLE_GPU_EXCLUDED | campaign.UPDATE_SCOPE_EXCLUDED)
    assert set(campaign.campaign_checks(pack)) - set(checks) == campaign.SINGLE_GPU_EXCLUDED
    values, _ = campaign.enterprise_policy_values(pack, checks)
    assert values["REQ-06"]["stored_origins"] == ["direct"]
    # The fictional VE-NURI test enterprise (2026-12-02) approves exactly its running and candidate images,
    # and since 2026-12-11 also the pinned 0.32.0 and 0.33.0 release images (the non-MVP pair run), and since
    # 2026-12-13 the pinned SGLang 0.5.22 and 0.5.23 release images (the SGLang pair run). The 2026-12-18 amendment
    # adds only SGLang-scoped OBS-09 values, so these (unscoped) values are unchanged.
    assert campaign.ENTERPRISE_DECISIONS[-1].name == "mvp-enterprise-policy-20261218.json"
    assert values["OBS-09"] == {"collector_profile": "guard-vllm-native-info-v1",
                                "required_trusted_fields": ["process", "level", "source"],
                                "client_request_id_trust": "untrusted_correlation"}
    assert [d.rsplit(":", 1)[1][:8] for d in values["SUP-04"]["approved_image_digests"]] == [
        "5f5e5352", "a4a4c043", "6ee13335", "91ee972a", "5fc09edb", "f7876bef"]


def test_all_selected_campaign_census(tmp_path, monkeypatch, sources):  # noqa: F811
    pack, sides, policy_path = sources
    envs = [Environment.model_validate_json(sides[side]["environment"].read_bytes()) for side in SIDES]
    checks = campaign.single_gpu_checks(pack)
    base = Policy.model_validate_json(policy_path.read_bytes())
    # The confirmed enterprise decision chain (the single-GPU batch rule) lets the
    # census reach past the policy gate. Fixture template/image values bound to the
    # fixture targets stay. Runtime materialization rules remain absent.
    values, _ = campaign.enterprise_policy_values(pack, checks)
    values.update(base.values)
    pol = base.model_copy(update={"values": values, "scope": base.scope.model_copy(update={
        "include": checks, "exclude": sorted(campaign.SINGLE_GPU_EXCLUDED | campaign.UPDATE_SCOPE_EXCLUDED)})}).seal()
    assert campaign.selected_checks(pack, envs, pol) == checks

    candidate_target = tmp_path / "candidate-after-baseline.json"
    built = campaign.build(pack, envs, checks, {"baseline": sides["baseline"]["target"], "candidate": candidate_target})
    text = campaign.write(built, tmp_path / "campaign.toml")
    cfg = tomllib.loads(text)
    assert cfg == built and cfg["update"]["allowed_checks"] == checks

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(subprocess, "Popen", _blocked)
    monkeypatch.setattr(subprocess, "run", _blocked)

    census = {"schema": "byul-campaign-census/2", "selected": checks,
              "executors": sorted(cfg["executors"]), "rows": [], "run_error": None,
              "policy_source": [path.name for path in campaign.ENTERPRISE_DECISIONS],
              "operator_declarations": campaign.operator_declarations(pack, cfg)}
    try:
        readiness = application.update_readiness(pack, envs, pol, cfg)
        census["preparation"] = {"ready": readiness["ready"],
                                 "failed": [row for row in readiness["checks"] if not row["ok"]],
                                 "coverage": readiness.get("reviewed_dispatch_coverage")}
    except Exception as exc:  # noqa: BLE001 - recorded in the census, not hidden
        census["preparation"] = {"error": type(exc).__name__, "detail": str(exc)[:200]}

    dispatched = set()
    build_executor = registry.build_executor

    def recording(*args, **kwargs):
        executor = build_executor(*args, **kwargs)

        def no_io_run(check, env, values, adapter, workdir, **options):
            dispatched.add((check.id, env.ref().sha256))
            return EvidenceDraft(status=ExecStatus.COMPLETED, data_origin=DataOrigin.EXAMPLE,
                                 normal_control={"attempted": True, "succeeded": True})

        try:
            object.__setattr__(executor, "run", no_io_run)
        except (AttributeError, TypeError):
            pass  # Its real run stays; blocked I/O makes that visible as its own stop.
        return executor

    monkeypatch.setattr(registry, "build_executor", recording)
    evidence = []
    try:
        store = Store(tmp_path / "store")
        put_pack(store, pack.path)
        plan = bind_recipe(select(pack, envs, pol, mode=Mode.update), cfg, envs)
        store.put_many([*envs, pol, plan])
        candidate_target.write_bytes(sides["candidate"]["target"].read_bytes())
        config = application.run_config(cfg)
        for side in SIDES:
            # The transition pins the same owned workload target for every staged executor of a side.
            pin = sha256_hex(canonical_json(json.loads(sides[side]["target"].read_bytes())))
            side_cfg = config.side_configs[side]
            side_cfg.kubernetes_target_pins = dict.fromkeys(reviewed_normal_executors(side_cfg.raw), pin)
        evidence = run.run_plan_locked(store, pack, plan, config)
    except ValueError as exc:
        census["run_error"] = str(exc)[:200]

    environment_side = {env.ref().sha256: side for side, env in zip(SIDES, envs, strict=True)}
    for row in evidence:
        census["rows"].append({
            "check_id": row.check_id, "executor": pack.checks[row.check_id].executor,
            "side": row.side.value, "status": row.execution.status.value,
            "reason": row.execution.abort_reason,
            "dispatched": (row.check_id, row.environment.sha256) in dispatched})
    census["rows"].sort(key=lambda r: (r["check_id"], r["side"]))
    census["summary"] = {
        "dispatched": sum(r["dispatched"] for r in census["rows"]),
        "by_status": dict(Counter(r["status"] for r in census["rows"])),
        "by_reason": dict(Counter(r["reason"] or "-" for r in census["rows"] if not r["dispatched"]).most_common()),
    }
    out = Path(os.environ.get("BYUL_CAMPAIGN_CENSUS") or tmp_path / "campaign-census.json")
    out.write_text(json.dumps(census, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")

    assert census["run_error"] is None, census["run_error"]
    # The checks sharing one lifecycle session per version run first, in the fixed order (decision A).
    from guard.configuration import SHARED_LIFECYCLE_SESSION_ORDER
    # Members outside the update scope (REQ-05 moved to runtime, 2026-12-01) are simply absent.
    shared = [cid for cid in SHARED_LIFECYCLE_SESSION_ORDER if cid in checks]
    assert shared and shared[-1] == "LIF-14"
    for side in SIDES:
        order = [row.check_id for row in evidence if row.side.value == side]
        assert order[:len(shared)] == shared, order
    assert {(r["check_id"], r["side"]) for r in census["rows"]} == {(c, s) for c in checks for s in SIDES}
    assert not [r for r in census["rows"] if r["reason"] in CAMPAIGN_STOPS], census["summary"]
    assert set(environment_side) == {env.ref().sha256 for env in envs}
    # A generic binding stop must be explained by a missing operator declaration,
    # so the operator list is the complete to-do before a real run.
    declarations = census["operator_declarations"]
    unexplained = sorted({r["check_id"] for r in census["rows"] if r["reason"] == "RUN_BINDING_UNAVAILABLE"
                          and not (declarations.get(r["check_id"], {}).get("executor_files_missing")
                                   or declarations.get(r["check_id"], {}).get("missing"))})
    assert not unexplained, unexplained
