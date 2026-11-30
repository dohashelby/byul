"""Assemble the one all-selected campaign configuration that `guard update` runs.

The platform button (`BYUL_UPDATE_CONFIG`) and an operator run use the same
TOML, so no check is measured on a path the batch does not take
(2026-11-30 user decision). Per-check runs with `allowed_checks = [one check]`
are not a substitute for this configuration.

- `allowed_checks` is exactly the PLAN selection of the policy that will run,
  so the campaign never stops on `REVIEWED_ALL_SELECTED_PLAN_SCOPE_MISMATCH`.
- Every executor of a selected check whose Kubernetes implementation is
  registered for both sides' engine/version is selected as `kubernetes`.
- Checks with a reviewed normal entry get its mode in `[check_config.<CHECK>]`.
- Each side's owned workload target is written to every selected executor
  section except per-generation ones (`lifecycle_transition`).
- Operator declarations (`--sides FILE`, JSON) are merged unchanged: per-side
  executor sections, `check_config` and `run_binding` (e.g. LIF-10 `prepared`,
  OBS-01/PLT-12/OBS-11 record bindings).

It never fills a policy value, approval or missing input. A selected check whose
inputs are absent stays selected and stops with its own reason in the run.

    uv run python -m tools.campaign_config --pack packs/PACK-BASELINE \
      --policy policy.json --baseline baseline-env.json --candidate candidate-env.json \
      --baseline-target baseline-target.json --candidate-target candidate-target.json \
      --out campaign.toml
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import json
from pathlib import Path
import tomllib

from guard.configuration import (REVIEW_ALL_SELECTED, REVIEWED_NORMAL_CASES, REVIEWED_NORMAL_OPTION,
                                 reviewed_check_settings)
from tools.j02_run_config import SIDES, dumps_toml

# Single GPU (TP1) batch: these six need two GPUs and stay outside the selection.
SINGLE_GPU_EXCLUDED = frozenset({"LIF-08", "LIF-11", "REQ-14", "REQ-16", "REQ-21", "SUP-06"})
# Executors that bind per-generation inputs instead of one owned workload target.
PER_GENERATION_EXECUTORS = frozenset({"lifecycle_transition"})
CANDIDATE_BINDINGS = frozenset({"after_baseline", "prebound"})


ROOT = Path(__file__).resolve().parents[1]
ENTERPRISE_DECISIONS = (ROOT / "docs/dev-1/mvp-enterprise-policy-20261116.json",
                        ROOT / "docs/dev-1/mvp-enterprise-policy-20261118.json")


def enterprise_policy_values(pack, checks):
    """Policy values from the confirmed enterprise decision chain (base + amendment).

    Same rule as the single-GPU batch policy: the amendment must name the exact
    base bytes and the current pack, and runtime materialization rules are not
    scalar policy values, so they stay absent and are reported by the product.
    Returns (values, source_document_sha256).
    """
    from hashlib import sha256
    from guard.models import canonical_json
    base, amendment = [json.loads(path.read_bytes()) for path in ENTERPRISE_DECISIONS]
    if (base.get("status") != "CONFIRMED" or amendment.get("status") != "CONFIRMED"
            or amendment["base_document"]["file_sha256"] != sha256(ENTERPRISE_DECISIONS[0].read_bytes()).hexdigest()
            or amendment["pack_ref"] != pack.ref().model_dump(mode="json")):
        raise ValueError("POLICY_DECISION_CHAIN_CHANGED")
    selected = set(checks)
    runtime_keys = {(item["check_id"], item["key"]) for item in base["runtime_materialization_required"]}
    values = {}
    for item in [*base["decisions"], *amendment["decisions"]]:
        if item["check_id"] in selected and (item["check_id"], item["key"]) not in runtime_keys:
            values.setdefault(item["check_id"], {})[item["key"]] = item["value"]
    return values, sha256(canonical_json([base, amendment])).hexdigest()


def single_gpu_checks(pack):
    active = {check.id for check in pack.active_checks()}
    if not SINGLE_GPU_EXCLUDED <= active:
        raise ValueError("SINGLE_GPU_SCOPE_CHANGED")
    return sorted(active - SINGLE_GPU_EXCLUDED)


def selected_checks(pack, environments, policy):
    from guard.core.select import select
    from guard.models import Mode
    plan = select(pack, list(environments), policy, mode=Mode.update)
    return sorted(item.check_id for item in plan.items if item.selected)


def kubernetes_selection(pack, environments, checks):
    from guard.executors import registry
    names = sorted({pack.checks[cid].executor for cid in checks if pack.checks[cid].executor})
    return {name: "kubernetes" for name in names
            if all(registry.resolve_executor(name, "kubernetes", engine=env.engine.name,
                                             version=env.engine.version) is not None for env in environments)}


def build(pack, environments, checks, targets, *, sides=None, binding="after_baseline", store=".guard-campaign"):
    """guard.toml content (dict) for one all-selected campaign over `checks`."""
    if len(environments) != len(SIDES) or set(targets) != set(SIDES):
        raise ValueError("CAMPAIGN_TWO_SIDES_REQUIRED")
    if binding not in CANDIDATE_BINDINGS:
        raise ValueError("CAMPAIGN_CANDIDATE_BINDING_INVALID")
    checks = sorted(checks)
    if not checks or len(set(checks)) != len(checks) or any(cid not in pack.checks for cid in checks):
        raise ValueError("CAMPAIGN_CHECKS_INVALID")
    executors = kubernetes_selection(pack, environments, checks)
    config = {
        "store": store,
        "adapter": {"name": environments[0].engine.name},
        "executors": executors,
        "update": {"mode": "external", REVIEWED_NORMAL_OPTION: True, REVIEW_ALL_SELECTED: True,
                   "kubernetes_candidate_binding": binding, "allowed_checks": checks},
        "check_config": {cid: settings for cid in checks
                         if cid in REVIEWED_NORMAL_CASES and (settings := reviewed_check_settings(cid))},
        "sides": {},
    }
    for side in SIDES:
        declared = deepcopy((sides or {}).get(side) or {})
        out = {}
        for name in executors:
            section = declared.pop(name, None) or {}
            if name not in PER_GENERATION_EXECUTORS:
                section.setdefault("target", str(targets[side]))
            if section:
                out[name] = section
        for key in ("check_config", "run_binding"):
            if declared.get(key):
                out[key] = declared.pop(key)
        out.update(declared)  # Other operator sections are kept exactly.
        config["sides"][side] = out
    return config


def _executor_files(check, settings):
    """Executor setting fields (other than `target`) whose file hashes the run binding reads."""
    from guard.configuration import REVIEWED_PREPARED_CASES
    from guard.core.reviewed_normal_dispatch import uses_reviewed_entry
    from guard.executors import run_binding
    fields = set()
    if check.id in REVIEWED_PREPARED_CASES:
        fields.add(("prepared",))
    if not uses_reviewed_entry(check.id, settings):
        # A reviewed normal entry binds only its owned target; other files apply to the ordinary path.
        for key in run_binding.keys_for(check):
            try:
                path, _ = run_binding._source(check.id, key)
            except run_binding.RunBindingUnavailable:
                continue  # Computed from the ENV or the run, not from a configured file.
            if path != ("target",):
                fields.add(path)
    return sorted(fields)


def operator_declarations(pack, config):
    """Per selected check, what the operator must still declare per side.

    - `missing`: `[run_binding.<CHECK>]` keys (`run_binding.config_keys`)
    - `executor_files_missing`: executor setting fields the run binding hashes
      (for example `prepared`, `manifest`, `normal.target`)

    Only existing definitions are read; nothing is filled.
    """
    from guard.configuration import for_check, for_side
    from guard.executors import run_binding
    out = {}
    for cid in config["update"]["allowed_checks"]:
        check = pack.checks[cid]
        required = run_binding.config_keys(check)
        missing, files_missing, files_required = {}, {}, set()
        for side in SIDES:
            raw = for_side(config, side)
            declared = (raw.get("run_binding") or {}).get(cid)
            absent = sorted(required - set(declared if type(declared) is dict else ()))
            if absent:
                missing[side] = absent
            settings = for_check(raw, check.executor, cid).get(check.executor) if check.executor else None
            fields = _executor_files(check, settings if type(settings) is dict else {})
            files_required.update(".".join(path) for path in fields)
            lacking = []
            for path in fields:
                node = settings
                for part in path:
                    node = node.get(part) if type(node) is dict else None
                if type(node) is not str or not node:
                    lacking.append(".".join(path))
            if lacking:
                files_missing[side] = lacking
        if required or files_required:
            out[cid] = {"executor": check.executor, "required": sorted(required), "missing": missing,
                        "executor_files": sorted(files_required), "executor_files_missing": files_missing}
    return out


def write(config, path):
    text = dumps_toml(config)
    if tomllib.loads(text) != config:
        raise ValueError("CAMPAIGN_CONFIG_TOML_ROUNDTRIP_FAILED")
    Path(path).write_text(text, encoding="utf-8")
    return text


def main(argv=None):
    from guard.models import Environment, Policy, load_pack
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--pack", type=Path, default=Path(__file__).resolve().parents[1] / "packs/PACK-BASELINE")
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--baseline", type=Path, required=True, help="baseline ENV JSON")
    parser.add_argument("--candidate", type=Path, required=True, help="candidate ENV JSON")
    parser.add_argument("--baseline-target", type=Path, required=True)
    parser.add_argument("--candidate-target", type=Path, required=True,
                        help="written by the operator after baseline termination when the binding is after_baseline")
    parser.add_argument("--sides", type=Path, help="operator per-side sections (JSON)")
    parser.add_argument("--binding", choices=sorted(CANDIDATE_BINDINGS), default="after_baseline")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.out.exists():
        raise SystemExit("CAMPAIGN_OUTPUT_EXISTS")
    pack = load_pack(args.pack)
    environments = [Environment.model_validate_json(path.read_bytes()) for path in (args.baseline, args.candidate)]
    policy = Policy.model_validate_json(args.policy.read_bytes())
    sides = json.loads(args.sides.read_text(encoding="utf-8")) if args.sides else None
    checks = selected_checks(pack, environments, policy)
    config = build(pack, environments, checks,
                   {"baseline": args.baseline_target, "candidate": args.candidate_target},
                   sides=sides, binding=args.binding)
    write(config, args.out)
    excluded = sorted({check.id for check in pack.active_checks()} - set(checks))
    declarations = operator_declarations(pack, config)
    print(json.dumps({"out": str(args.out), "selected": len(checks), "executors": sorted(config["executors"]),
                      "not_selected": excluded,
                      "run_binding_missing": {cid: row["missing"] for cid, row in declarations.items() if row["missing"]},
                      "executor_files_missing": {cid: row["executor_files_missing"] for cid, row in declarations.items()
                                                 if row["executor_files_missing"]}},
                     ensure_ascii=False))


if __name__ == "__main__":
    main()
