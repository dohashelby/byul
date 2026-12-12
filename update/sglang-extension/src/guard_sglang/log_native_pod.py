"""Collect the sealed OBS-09 native logger metadata from the selected Pod."""

from functools import partial
import os
from pathlib import Path
import re
import stat

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_http import KubernetesBindingError, KubernetesHTTP

from .field_preparation import prepared_scope
from .native_b.collector import collect_native_session
from .native_b.parser_evidence import MAX_FILE_BYTES, MAX_FILES, MAX_TOTAL_BYTES, _limits
from .native_b.supply import write_assets_bundle
from .native_c.sglang_log_integrity_collection import contract
from .native_pod_collection import _PodReaders
from .obs11_notices import _read_regular


def _selected_policy(policy):
    values = getattr(policy, "values", None)
    return values.get("OBS-09") if type(values) is dict else None


def replay_selected_log_original(store, plan_ref, side, directory, *, attempt_id, target_sha256,
                                 binding_sha256, manifest_sha256):
    """Recheck the protected native recording from its exact selected archive."""
    if (os.name != "posix" or type(attempt_id) is not str
            or not re.fullmatch(r"ATTEMPT-[A-Za-z0-9][A-Za-z0-9-]{0,95}", attempt_id)
            or any(type(value) is not str or not re.fullmatch(r"[a-f0-9]{64}", value)
                   for value in (target_sha256, binding_sha256, manifest_sha256))):
        raise ValueError("SGLANG_OBS09_NATIVE_REPLAY_SELECTION_INVALID")
    plan, policy, env = prepared_scope(store, plan_ref, side, ("OBS-09",))
    root = Path(directory).absolute()

    def read(name, expected, modes):
        path = root / name
        before = path.lstat()
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                or stat.S_IMODE(before.st_mode) not in modes or before.st_nlink != 1):
            raise ValueError("SGLANG_OBS09_NATIVE_REPLAY_FILE_NOT_PRIVATE")
        raw, identity = _read_regular(path, MAX_FILE_BYTES)
        after = path.lstat()
        if (identity != [before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns]
                or after.st_uid != before.st_uid or after.st_mode != before.st_mode or after.st_nlink != 1
                or not raw or sha256_hex(raw) != expected):
            raise ValueError("SGLANG_OBS09_NATIVE_REPLAY_ORIGINAL_CHANGED")
        return raw

    root_before = root.lstat()
    if (not stat.S_ISDIR(root_before.st_mode) or stat.S_IMODE(root_before.st_mode) != 0o700
            or root_before.st_uid != os.geteuid()):
        raise ValueError("SGLANG_OBS09_NATIVE_REPLAY_DIRECTORY_NOT_PRIVATE")
    manifest = strict_json(read("native-original-manifest.json", manifest_sha256, (0o600, 0o644)),
                           limit=MAX_FILE_BYTES)
    expected_scope = {"schema": "guard-sglang-obs09-native-original-archive/1", "check_id": "OBS-09",
                      "side": side, "version": env.engine.version, "attempt_id": attempt_id,
                      "plan_sha256": plan.ref().sha256, "policy_sha256": policy.ref().sha256,
                      "environment_sha256": env.ref().sha256, "target_sha256": target_sha256,
                      "binding_sha256": binding_sha256, "independent_delivery_verified": False,
                      "whole_scope_complete": False}
    if (type(manifest) is not dict or set(manifest) != expected_scope.keys() |
            {"observer_receipt_sha256", "envelope_sha256", "envelope_bytes", "ordered_parts"}
            or any(type(manifest[key]) is not type(value) or manifest[key] != value
                   for key, value in expected_scope.items())):
        raise ValueError("SGLANG_OBS09_NATIVE_REPLAY_SCOPE_CHANGED")
    parts = manifest["ordered_parts"]
    if (type(parts) is not list or not 0 < len(parts) <= MAX_FILES - 2
            or type(manifest["envelope_bytes"]) is not int or not 0 < manifest["envelope_bytes"] <= MAX_TOTAL_BYTES):
        raise ValueError("SGLANG_OBS09_NATIVE_REPLAY_SIZE_INVALID")
    shards = []
    total = 0
    for index, part in enumerate(parts):
        name = f"native-envelope-{index:02d}.bin"
        if (type(part) is not dict or set(part) != {"name", "bytes", "sha256"} or part["name"] != name
                or type(part["bytes"]) is not int or not 0 < part["bytes"] <= MAX_FILE_BYTES):
            raise ValueError("SGLANG_OBS09_NATIVE_REPLAY_PART_INVALID")
        total += part["bytes"]
        if total > manifest["envelope_bytes"]:
            raise ValueError("SGLANG_OBS09_NATIVE_REPLAY_SIZE_INVALID")
        raw = read(name, part["sha256"], (0o600,))
        if len(raw) != part["bytes"]:
            raise ValueError("SGLANG_OBS09_NATIVE_REPLAY_PART_INVALID")
        shards.append(raw)
    envelope_raw = b"".join(shards)
    if total != manifest["envelope_bytes"] or sha256_hex(envelope_raw) != manifest["envelope_sha256"]:
        raise ValueError("SGLANG_OBS09_NATIVE_REPLAY_ORIGINAL_CHANGED")
    receipt = strict_json(read("observer-receipt.json", manifest["observer_receipt_sha256"], (0o600,)),
                          limit=MAX_FILE_BYTES)
    envelope = strict_json(envelope_raw, limit=MAX_TOTAL_BYTES)
    root_after = root.lstat()
    if ((root_before.st_dev, root_before.st_ino, root_before.st_mtime_ns, root_before.st_ctime_ns)
            != (root_after.st_dev, root_after.st_ino, root_after.st_mtime_ns, root_after.st_ctime_ns)):
        raise ValueError("SGLANG_OBS09_NATIVE_REPLAY_DIRECTORY_CHANGED")
    expected = {"environment_ref": env.ref().model_dump(mode="json"), "target_sha256": target_sha256,
                "binding_sha256": binding_sha256, "receipt_sha256": manifest["observer_receipt_sha256"]}
    log = contract(env, receipt, action="read")
    expected.update(source_inventory_reader_sha256=log["source_profile"]["inventory_script_sha256"],
                    asset_inventory_reader_sha256=log["asset_profile"]["inventory_script_sha256"])
    expected_keys = (expected.keys() - {"binding_sha256"}) | {
        "schema", "reader_source_sha256", "binding_before_sha256", "binding_after_sha256",
        "source_before", "source_after", "assets_before", "assets_after", "packet", "transport_report",
    }
    if (type(envelope) is not dict or envelope.get("schema") != "guard-sglang-live-native-envelope/1"
            or set(envelope) != expected_keys
            or envelope.get("reader_source_sha256") != log["reader_source_sha256"]
            or any(envelope.get(key) != value for key, value in expected.items() if key != "binding_sha256")):
        raise ValueError("SGLANG_OBS09_NATIVE_REPLAY_ENVELOPE_CHANGED")
    report = envelope["transport_report"]
    if (type(report) is not dict or set(report) != {"capture_complete", "collection_gap", "cleanup_errors"}
            or type(report["capture_complete"]) is not bool or type(report["collection_gap"]) is not bool
            or type(report["cleanup_errors"]) is not list):
        raise ValueError("SGLANG_OBS09_NATIVE_REPLAY_ENVELOPE_CHANGED")
    return {**_project(envelope, log=log, assess=partial(_assess, log=log, binding=binding_sha256),
                       expected=expected, policy_values=_selected_policy(policy)),
        "native_original_manifest_sha256": manifest_sha256}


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
        "project": partial(_project, log=log, assess=assess, expected=expected,
                           policy_values=_selected_policy(policy)),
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


def _project(envelope, *, log, assess, expected, policy_values=None):
    from .obs09_profile import profile_policy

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
    profile = profile_policy(policy_values)
    recordings = projection.get("recordings") if type(projection) is dict else None
    items = sum(len(row.get("summary", {}).get("returned_json_calls", []))
                for row in recordings or () if type(row) is dict)
    request_join = {
        "schema": "guard-sglang-obs09-same-request-join/1", "collector_item_count": items,
        "original_stdout_bound": False, "display_bound": False,
        "same_request_original_log_collector_item_display_join_verified": False,
        "required_inputs": ["actual stdout bytes for the same logged request",
            "actual display artifact for the same request",
            "approved request-ID field and trusted-field policy authority"]}
    return {
        "schema": "guard-sglang-obs09-bound-native-projection/1", "scope": dict(expected),
        "native_logger_projection": projection, "native_collection_usable": not gaps,
        "obs09_policy": profile, "same_request_join": request_join,
        "gaps": sorted(set(gaps)), "independent_cri_collector_display_verified": False,
        "producer_authenticated": False, "whole_scope_complete": False,
    }
