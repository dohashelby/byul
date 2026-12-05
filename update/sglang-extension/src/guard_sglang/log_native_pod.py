"""Collect the sealed OBS-09 native logger metadata from the selected Pod."""

from functools import partial
import re

from guard.models import canonical_json, sha256_hex
from guard.runtime.kubernetes_http import KubernetesBindingError, KubernetesHTTP

from .field_preparation import prepared_scope
from .native_b.collector import collect_native_session
from .native_b.parser_evidence import MAX_FILE_BYTES, _limits
from .native_b.supply import write_assets_bundle
from .native_c.sglang_log_integrity_collection import contract
from .native_pod_collection import _PodReaders


def collect_selected_log(store, plan_ref, side, target, receipt, *, limits, duration=120, runner=None,
                         original_directory=None, attempt_id=None):
    """Read the sealed native observer and optionally retain its protected original."""
    retain = original_directory is not None
    if retain and (type(attempt_id) is not str
                   or re.fullmatch(r"ATTEMPT-[A-Za-z0-9][A-Za-z0-9-]{0,95}", attempt_id) is None):
        raise ValueError("SGLANG_LOG_ORIGINAL_ATTEMPT_INVALID")
    if not retain and attempt_id is not None:
        raise ValueError("SGLANG_LOG_ORIGINAL_DIRECTORY_REQUIRED")
    plan, policy, env = prepared_scope(store, plan_ref, side, ("OBS-09",))
    env_ref = env.ref().model_dump(mode="json")
    comparison = target.get("comparison_config") if type(target) is dict else None
    if (type(target) is not dict or target.get("environment_ref") != env_ref
            or target.get("schema") != "guard-kubernetes-request-binding-target/1"
            or type(target.get("engine")) is not dict or type(comparison) is not dict
            or type(comparison.get("launch")) is not dict or type(comparison["launch"].get("argv")) is not list
            or type(receipt) is not dict or receipt.get("version") != env.engine.version):
        raise ValueError("SGLANG_LOG_POD_SELECTION_INVALID")
    log = contract(env, receipt, action="read")
    transport = KubernetesHTTP(target, env, duration=duration, runner=runner)
    binding = sha256_hex(canonical_json(transport.binding))
    expected = {
        "environment_ref": env_ref, "target_sha256": transport.target_sha256, "binding_sha256": binding,
        "receipt_sha256": sha256_hex(canonical_json(receipt)),
        "source_inventory_reader_sha256": log["source_profile"]["inventory_script_sha256"],
        "asset_inventory_reader_sha256": log["asset_profile"]["inventory_script_sha256"],
    }
    assess = partial(_assess, log=log, binding=binding)
    recipe = {
        "schema": "guard-sglang-live-native-capture-recipe/1", "expected": expected,
        "source_inventory": {"reader_source": log["source_profile"]["inventory_script"],
                             "reader_source_sha256": expected["source_inventory_reader_sha256"]},
        "asset_inventory": {"reader_source": log["asset_profile"]["inventory_script"],
                            "reader_source_sha256": expected["asset_inventory_reader_sha256"]},
        "frame": {"action": "read", "reader_source": log["reader_source"],
                  "reader_source_sha256": log["reader_source_sha256"]},
        "preflight": assess,
        "project": partial(_project, log=log, assess=assess, expected=expected),
    }
    readers = _LogReaders(transport, recipe, target, log["verify_launch"])
    result = collect_native_session(recipe, limits=limits, inspect_binding=readers.binding,
                                    execute_readonly=readers.read, finish=readers.finish, retain_originals=retain)
    if retain:
        original = result.pop("private_originals")
        result["original_archive"] = _retain_original(
            original, receipt, directory=original_directory, plan=plan, policy=policy, env=env, side=side,
            attempt_id=attempt_id, target_sha256=transport.target_sha256, binding_sha256=binding)
    return result


def _retain_original(original, receipt, *, directory, plan, policy, env, side, attempt_id, target_sha256, binding_sha256):
    envelope = original["envelope_raw"]
    receipt_raw = canonical_json(receipt)
    if (sha256_hex(envelope) != original["envelope_sha256"]
            or sha256_hex(receipt_raw) != original["receipt_canonical_sha256"]):
        raise ValueError("SGLANG_LOG_ORIGINAL_BYTES_CHANGED")
    private = {"observer-receipt.json": receipt_raw}
    ordered_parts = []
    for index, offset in enumerate(range(0, len(envelope), MAX_FILE_BYTES)):
        raw = envelope[offset:offset + MAX_FILE_BYTES]
        name = f"native-envelope-{index:02d}.bin"
        private[name] = raw
        ordered_parts.append({"name": name, "sha256": sha256_hex(raw), "bytes": len(raw)})
    manifest = {
        "schema": "guard-sglang-obs09-native-original-archive/1", "check_id": "OBS-09", "side": side,
        "version": env.engine.version, "attempt_id": attempt_id, "plan_sha256": plan.ref().sha256,
        "policy_sha256": policy.ref().sha256, "environment_sha256": env.ref().sha256,
        "target_sha256": target_sha256, "binding_sha256": binding_sha256,
        "observer_receipt_sha256": original["receipt_canonical_sha256"],
        "envelope_sha256": original["envelope_sha256"], "envelope_bytes": len(envelope), "ordered_parts": ordered_parts,
        "independent_delivery_verified": False, "whole_scope_complete": False,
    }
    public = {"native-original-manifest.json": canonical_json(manifest)}
    _limits({**public, **private})
    write_assets_bundle(public, private, directory)
    return {"manifest": manifest, "manifest_sha256": sha256_hex(public["native-original-manifest.json"])}


class _LogReaders(_PodReaders):
    def __init__(self, transport, recipe, launch_scope, verify_launch):
        super().__init__(transport, recipe)
        self.launch_scope = launch_scope
        self.verify_launch = verify_launch

    def binding(self, phase):
        pods = self.transport._verify()
        selected = self.transport.binding["engine"]["container"]
        containers = [x for x in pods["engine"]["spec"]["containers"] if x.get("name") == selected]
        if len(containers) != 1:
            raise KubernetesBindingError()
        self.verify_launch(self.launch_scope, containers[0])
        return sha256_hex(canonical_json(self.transport.binding))


def _assess(source, assets, binding_sha256, *, log, binding):
    gaps = []
    try:
        result = log["assess_sources"](source, log["source_profile"])
        if result["source_groups"][log["source_group"]]["source_bytes_match"] is not True:
            gaps.append("log_source_bytes_mismatch")
    except (KeyError, TypeError, ValueError):
        gaps.append("log_source_inventory_unverified")
    try:
        log["assess_assets"](assets)
    except (KeyError, TypeError, ValueError):
        gaps.append("log_observer_assets_unverified")
    if binding_sha256 != binding:
        gaps.append("log_target_binding_mismatch")
    return {"may_read_recordings": not gaps, "gaps": gaps}


def _project(envelope, *, log, assess, expected):
    gaps = []
    for phase in ("before", "after"):
        check = assess(envelope[f"source_{phase}"], envelope[f"assets_{phase}"],
                       envelope[f"binding_{phase}_sha256"])
        gaps.extend(f"{phase}_{gap}" for gap in check["gaps"])
    before, after = envelope["assets_before"], envelope["assets_after"]
    if before and after and before.get("mountinfo_sha256") != after.get("mountinfo_sha256"):
        gaps.append("log_observer_mount_namespace_changed")
    report = envelope["transport_report"]
    if not report["capture_complete"] or report["collection_gap"] or report["cleanup_errors"]:
        gaps.append("log_transport_incomplete")
    projection = None
    try:
        projection = log["project"](envelope["packet"])
        if not projection["all_current_process_contexts_verified"]:
            gaps.append("log_current_process_context_unverified")
    except (KeyError, TypeError, ValueError):
        gaps.append("log_sealed_recording_unverified")
    return {
        "schema": "guard-sglang-obs09-bound-native-projection/1", "scope": dict(expected),
        "native_logger_projection": projection, "native_collection_usable": not gaps,
        "gaps": sorted(set(gaps)), "independent_cri_collector_display_verified": False,
        "producer_authenticated": False, "whole_scope_complete": False,
    }
