"""Run the current product on each release sequentially on one owned L4.

Each release gets its own audit PLAN/EVD/RES/RPT. These reports are retained
separately: they are not relabelled as a paired update RPT. Only the six checks
explicitly deferred by the operator are outside the requested scope.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import signal
import traceback

from guard.application import run_config, _credentials, _validate_canary_policy
from guard.core.execution_recipe import bind_recipe
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.core.run import run_plan
from guard.core.select import select
from guard.models import DataOrigin, Mode, Policy, PolicyStatus, canonical_json, load_pack, new_id, utcnow
from guard.store import Store
from guard.store.bundle import export_bundle
from guard.store.packs import put_pack
from guard.update_validation import _plain_path
from tools.j02_run_config import _row, dumps_toml
from tools.campaign_config import decision_chain_reaches
from tools.mvp_live_readiness import audit as live_audit, SCHEMA as INDEX_SCHEMA

import stock_capture as stock
import full_supply_inputs
import obs11_capture

EXCLUDED_TP2 = frozenset({"SUP-06", "REQ-14", "REQ-16", "REQ-21", "LIF-08", "LIF-11"})
PREPARED_OWNED_CHECKS = frozenset({"LIF-03", "LIF-04", "LIF-10", "LIF-14"})


def scope(pack):
    active = {check.id for check in pack.active_checks()}
    if len(active) != 69 or not EXCLUDED_TP2 <= active:
        raise ValueError("SINGLE_GPU_SCOPE_CHANGED")
    return sorted(active - EXCLUDED_TP2)


def policy(pack, deadline, *, requested=None):
    paths = [stock.UPDATE / "docs/dev-1" / filename for filename in
             ("mvp-enterprise-policy-20261116.json", "mvp-enterprise-policy-20261118.json")]
    base, amendment = [json.loads(path.read_bytes()) for path in paths]
    if (base["status"] != amendment["status"] or amendment["status"] != "CONFIRMED"
            or amendment["base_document"]["file_sha256"] != sha256(paths[0].read_bytes()).hexdigest()
            # The amendment names the pack it was decided against; later amendments of the
            # confirmed chain carry it onto the current pack (2026-12-04 PACK-BASELINE@40).
            or not decision_chain_reaches(pack.ref().model_dump(mode="json"))):
        raise ValueError("POLICY_DECISION_CHAIN_CHANGED")
    selected = set(scope(pack))
    runtime_keys = {(item["check_id"], item["key"]) for item in base["runtime_materialization_required"]}
    values = {}
    for item in [*base["decisions"], *amendment["decisions"]]:
        if item["check_id"] in selected and (item["check_id"], item["key"]) not in runtime_keys:
            values.setdefault(item["check_id"], {})[item["key"]] = item["value"]
    # Runtime rules are not observations or scalar policy values. Missing
    # current identity mappings stay missing and are reported by the product.
    return Policy(id=new_id("POL"), data_origin=DataOrigin.DECLARED, status=PolicyStatus.DRAFT,
                  pack=pack.ref(), values=values,
                  scope={"include": sorted(selected if requested is None else requested), "exclude": sorted(EXCLUDED_TP2)},
                  valid_from=utcnow() - timedelta(minutes=1), valid_until=deadline,
                  source_document_sha256=sha256(canonical_json([base, amendment])).hexdigest()).seal()


def configuration(pack, target_path, pol, *, canary_prefix="GUARD_GPU63_CANARY"):
    names = sorted({pack.checks[cid].executor for cid in scope(pack) if pack.checks[cid].executor})
    result = {"adapter": {"name": "vllm"}, "executors": {name: "kubernetes" for name in names}}
    for name in names:
        if name == "supply_boot":
            continue
        result[name] = {"target": str(target_path)}
    allowed = pol.values.get("REQ-01", {}).get("allowed_callers")
    if type(allowed) is not list or not allowed or any(type(role) is not str for role in allowed):
        raise ValueError("DECLARED_ROUTE_PRINCIPALS_REQUIRED")
    result["direct_route"]["roles"] = {role: f"{canary_prefix}_CALLER_{index}" for index, role in enumerate(allowed)}
    result["role_route"]["roles"] = {role: f"{canary_prefix}_{role.upper()}" for role in ("general", "admin")}
    result["validation"] = {"credential_canary": True}
    return result


def audit_each_input(index, folder, pack, side, *, requested=None):
    rows = []
    for source in index["inputs"]:
        path = stock.save(folder, "preflight-source-" + source["check_id"] + ".json", {**index, "inputs": [source]})
        try:
            result = live_audit(path, pack=pack, side=side)
            row, = [row for row in result["rows"] if row["check_id"] == source["check_id"]]
        except Exception as error:
            row = {"check_id": source["check_id"], "side": side, "input_preflight_passed": False,
                   "blocking_codes": ["PRODUCT_PREFLIGHT_EXCEPTION"], "exception_type": type(error).__name__,
                   "exception_frames": [{"file": Path(frame.filename).name, "line": frame.lineno, "function": frame.name}
                                        for frame in traceback.extract_tb(error.__traceback__)],
                   "actual_results": None, "engine_executed": False}
        rows.append(row)
    wanted = scope(pack) if requested is None else requested
    return {"schema": "byul-single-gpu-per-check-input-preflight/1", "side": side, "rows": rows,
            "requested_checks": wanted, "engine_executed": False, "all_rows_preserved": len(rows) == len(wanted)}


def bind_owned_audit(cfg, pack, requested, root, prepared_path=None):
    """Keep every selected row and bind the exact dispatch scope into the recipe."""
    selected = set(requested)
    if not selected or not selected <= set(scope(pack)):
        raise ValueError("OWNED_AUDIT_SCOPE_INVALID")
    allowed = selected.intersection(full_supply_inputs.REQUESTED)
    if prepared_path is not None:
        if len(selected) != 1 or not selected <= PREPARED_OWNED_CHECKS:
            raise ValueError("OWNED_PREPARED_SINGLETON_REQUIRED")
        path = Path(prepared_path)
        if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(root.resolve(strict=True)):
            raise ValueError("OWNED_PREPARED_PATH_REQUIRED")
        check_id, = selected
        cfg[pack.checks[check_id].executor]["prepared"] = str(path.resolve())
        allowed.add(check_id)
    cfg["audit"] = {"allowed_checks": sorted(allowed)}


def run_side(root, folder, side, captured, pack, pol, *, supply_configs=(), supply_roots=None,
             prepared_path=None, verify_generation=None):
    env = captured["environment"]
    target_path = captured["target_path"]
    cfg = configuration(pack, target_path, pol, canary_prefix="GUARD_GPU63_" + root.name.replace("-", "_").upper())
    requested = list(pol.scope.include)
    bind_owned_audit(cfg, pack, requested, root, prepared_path)
    if captured.get("obs11_session"):
        cfg.setdefault("run_binding", {})["OBS-11"] = {"record_session": captured["obs11_session"]}
    if set(requested).intersection(full_supply_inputs.CHECKS):
        supply = full_supply_inputs.bind_inputs(cfg, supply_configs, pack, env, pol, side, roots=supply_roots)
        stock.save(folder, "full-supply-inputs.json", supply)
    _validate_canary_policy((cfg,), pol, "validation")
    cfg, private_keys = _credentials(cfg, "roles")
    runtime_environ = cfg.pop("_runtime_environ")
    del private_keys
    stock.save(folder, "credential-fixture-scope.json", {"memory_only_canary": True,
               "enterprise_identity_authenticated": False, "policy_status": pol.status.value,
               "purpose": "owned isolated request fixtures, no external credentials or acceptance claim"})
    cfg_path = stock.save(folder, "guard.toml", dumps_toml(cfg).encode())
    policy_path = stock.save(folder, "policy.json", pol.model_dump(mode="json"))
    index = {"schema": INDEX_SCHEMA, "pack_ref": pack.ref().model_dump(mode="json"), "inputs": []}
    for cid in requested:
        index["inputs"].append({"check_id": cid, "side": side, **{
            role: {"path": str(path), "sha256": sha256(path.read_bytes()).hexdigest()}
            for role, path in (("environment", captured["environment_path"]),
                               ("policy", policy_path), ("configuration", cfg_path))}})
    index_path = stock.save(folder, "current-input-sources.json", index)
    stock.save(folder, "live-input-preflight.json", audit_each_input(index, folder, pack, side, requested=requested))
    preparation = [_row(pack, cid, side, cfg, env, pol.values.get(cid, {}), policy_ref=pol.ref())
                   for cid in requested]
    stock.save(folder, "check-preparation.json", {"side": side, "rows": preparation,
               "requested_checks": requested, "excluded_tp2": sorted(EXCLUDED_TP2)})

    store = Store(root / "stores" / side)
    put_pack(store, pack.path)
    store.put(env)
    store.put(pol)
    plan = bind_recipe(select(pack, [env], pol, mode=Mode.audit), cfg, [env])
    store.put(plan)
    stock.save(folder, "plan.json", plan.model_dump(mode="json"))
    rc = run_config(cfg)
    rc.runtime_environ = runtime_environ
    evidence = run_plan(store, pack, plan, rc)
    attempted = {item.check_id for item in evidence}
    selected = {item.check_id for item in plan.items if item.selected}
    if attempted != selected or attempted & EXCLUDED_TP2 or not attempted <= set(requested):
        raise ValueError("EXECUTED_SCOPE_MISMATCH")
    if verify_generation is not None:
        verify_generation()
    as_of = utcnow()
    judged = judge_plan(store, pack, plan, as_of, attempt_id=rc.attempt_id,
                        evidence=evidence, verdict_mode="binary-v3")
    rpt = build_report(store, pack, plan, as_of, attempt_id=rc.attempt_id,
                       evidence=evidence, judged=judged, verdict_mode="binary-v3")
    store.put(rpt)
    rows = {item.check_id: {"check_id": item.check_id, "execution_status": item.execution.status.value,
            "abort_reason": item.execution.abort_reason, "origin": item.data_origin.value,
            "evidence_ref": item.ref().model_dump(mode="json"),
            "cleanup_errors": item.execution.cleanup_errors} for item in evidence}
    for item in plan.items:
        if item.check_id in requested and not item.selected:
            rows[item.check_id] = {"check_id": item.check_id, "execution_status": "NOT_SELECTED",
                                  "reason": str(item.not_selected_reason)}
    if set(rows) != set(requested):
        raise ValueError("ALL_REQUESTED_DISPOSITION_ROWS_REQUIRED")
    summary = {"side": side, "version": env.engine.version, "mode": "audit",
               **stock.source_provenance(), "requested": len(requested),
               "dispatch_checks": cfg["audit"]["allowed_checks"],
               "excluded_tp2": sorted(EXCLUDED_TP2), "plan_ref": plan.ref().model_dump(mode="json"),
               "report_ref": rpt.ref().model_dump(mode="json"), "official": rpt.official,
               "counts": dict(Counter(row["execution_status"] for row in rows.values())),
               "by_check": rows, "environment_ref": env.ref().model_dump(mode="json")}
    export_bundle(store.root, folder / "evidence.zip", report_ref=rpt.ref())
    stock.save(folder, "report.json", rpt.model_dump(mode="json"))
    stock.save(folder, "summary.json", summary)
    return summary


def execute(args):
    root = _plain_path(args.root).resolve(strict=True)
    if root.parent != stock.RUN_ROOT.resolve(strict=True) or os.geteuid() != 0:
        raise ValueError("EXACT_OWNED_NODE_ROOT_REQUIRED")
    supply_roots = [_plain_path(path) for path in args.supply_root]
    if any(path.resolve() == root.parent or not path.resolve().is_relative_to(root.parent)
           for path in supply_roots):
        raise ValueError("SUPPLY_HANDOFF_OWNED_SUBDIRECTORY_REQUIRED")
    signal.signal(signal.SIGTERM, stock.interrupted)
    os.environ["KUBECONFIG"] = str(args.kubeconfig)
    export = root / "export"
    export.mkdir(mode=0o700)
    captures_dir = export / "capture"
    captures_dir.mkdir(mode=0o700)
    pack = load_pack(stock.UPDATE / "packs/PACK-BASELINE")
    selected = list(full_supply_inputs.REQUESTED) if args.full_record_checks else scope(pack)
    if not set(selected) <= set(scope(pack)):
        raise ValueError("FULL_RECORD_CHECK_SCOPE_CHANGED")
    deadline = datetime.fromisoformat(os.environ["BYUL_SESSION_DEADLINE"].replace("Z", "+00:00"))
    pol = policy(pack, deadline, requested=selected)
    stock.save(export, "policy.json", pol.model_dump(mode="json"))
    approved, releases = stock.preflight(args.reference)
    model = stock.require_model(root, args.model_root, approved)
    stock.save(export, "model-inventory.json", model)
    summaries = {}
    phases = {}
    for side, release in releases.items():
        namespaces = {}
        phase = "verify-single-idle-gpu"
        try:
            context, expected_devices = stock.verify_host(args.kubeconfig, releases)
            run = root.name + "-" + side
            metadata, deployment, probe, cache = stock.render_side(root, run, release, args.model_root,
                                                                   collection_probe="OBS-11" in selected)
            cache.mkdir(mode=0o700, parents=True)
            os.chown(cache, 2000, 0)
            (cache / "home").mkdir(mode=0o700)
            os.chown(cache / "home", 2000, 0)
            namespace = stock.create(args.kubeconfig, {"apiVersion": "v1", "kind": "Namespace", "metadata": {
                "name": run, "labels": {"byul.lab/owned": "true", stock.LABEL: run, "guard.run": run}}})
            uid = namespace["metadata"]["uid"]
            namespaces[run] = uid
            account_uid = stock.default_service_account(args.kubeconfig, run, uid, wait=True)
            stock.add_network_policy(args.kubeconfig, run, "deny-all", stock.DENY_ALL)
            stock.verify_network(args.kubeconfig, run, serving=False)
            stock.create(args.kubeconfig, deployment)
            stock.create(args.kubeconfig, probe)
            phase = "start-" + release["version"]
            print(phase, flush=True)
            stock.kube(args.kubeconfig, "-n", run, "rollout", "status", "deployment/serving-engine", "--timeout=540s", timeout=545)
            stock.kube(args.kubeconfig, "-n", run, "wait", "--for=condition=Ready", f"pod/{probe['metadata']['name']}", "--timeout=60s", timeout=65)
            folder = captures_dir / side
            folder.mkdir(mode=0o700)
            captured, identities, prefix_error = stock.observe(args.kubeconfig, context, run, uid, metadata,
                                                               probe["metadata"]["name"], folder)
            if set(captured["gpu_devices"]) != expected_devices:
                raise ValueError("EXACT_SINGLE_GPU_BINDING_MISMATCH")
            for name, spec in stock.fixed_network_policies(run, serving=True).items():
                if name != "deny-all":
                    stock.add_network_policy(args.kubeconfig, run, name, spec)
            stock.save(folder, "network-isolation.json", stock.verify_network(args.kubeconfig, run, serving=True))
            stock.save(folder, "startup-prefix-status.json", {"error": prefix_error})
            supply_configs = []
            if "OBS-11" in selected:
                phase = "OBS-11-" + side
                print(phase, flush=True)
                try:
                    captured["obs11_session"] = obs11_capture.capture(args.kubeconfig, captured, folder, pol.values["OBS-11"])
                except (ValueError, RuntimeError, OSError) as exc:
                    stock.save(folder, "obs11-preparation-error.json", {"error": stock.diagnostic(exc), "frames": [
                        {"file": Path(f.filename).name, "line": f.lineno, "function": f.name}
                        for f in traceback.extract_tb(exc.__traceback__)]})
                stock.verify_generation(args.kubeconfig, run, uid, metadata, probe["metadata"]["name"],
                                        account_uid, captured, identities)
            if set(selected).intersection(full_supply_inputs.CHECKS):
                supply_configs, discovered = full_supply_inputs.inventory(supply_roots)
                stock.save(folder, "supply-file-inventory.json", discovered)
            phase = ("product-full-records-" if args.full_record_checks else "product-all-63-") + side
            print(phase, flush=True)
            def verify_current_generation():
                stock.verify_generation(args.kubeconfig, run, uid, metadata, probe["metadata"]["name"],
                                        account_uid, captured, identities)

            summaries[side] = run_side(root, folder, side, captured, pack, pol, supply_configs=supply_configs,
                                       supply_roots=supply_roots, verify_generation=verify_current_generation)
            phases[side] = {"phase": phase, "report_published": True}
        except Exception as error:
            phases[side] = {"phase": phase, "report_published": side in summaries,
                            "error_type": type(error).__name__, "diagnostic": stock.diagnostic(error),
                            "exception_frames": [{"file": Path(frame.filename).name, "line": frame.lineno, "function": frame.name}
                                                 for frame in traceback.extract_tb(error.__traceback__)]}
            print(json.dumps(phases[side]), flush=True)
        finally:
            cleanup = stock.cleanup_namespaces(args.kubeconfig, namespaces) if namespaces else {}
            phases.setdefault(side, {})["namespace_cleanup"] = cleanup
            if namespaces and set(cleanup.values()) != {"owned_namespace_removed"}:
                stock.save(export, "cleanup-unverified.json", phases)
                raise ValueError("SINGLE_GPU_RELEASE_BEFORE_NEXT_SIDE_UNVERIFIED")
            stock.save(export, side + "-phase.json", phases[side])
    result = {"schema": ("byul-single-gpu-full-records/1" if args.full_record_checks else "byul-single-gpu-63-result/1"),
              **stock.source_provenance(),
              "requested_checks": selected, "excluded_tp2": sorted(EXCLUDED_TP2),
              "sequential_single_gpu": True, "reports_are_separate_audits": True,
              "phases": phases, "sides": summaries}
    stock.save(export, "result.json", result)
    return len(summaries) == 2


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--kubeconfig", required=True, type=Path)
    parser.add_argument("--reference", required=True, type=Path)
    parser.add_argument("--model-root", required=True, type=Path)
    parser.add_argument("--full-record-checks", action="store_true",
                        help="Run OBS-11 and all twelve TP1 supply checks at their original scope")
    parser.add_argument("--supply-root", action="append", type=Path, default=[],
                        help="Owned directory containing existing guard TOML files and role manifests")
    raise SystemExit(0 if execute(parser.parse_args()) else 2)
