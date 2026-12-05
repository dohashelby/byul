"""Bind independent SUP-04 file approvals to the verified current image and worker."""

import base64
import binascii
from math import ceil
from time import monotonic

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_http import KubernetesBindingError
from guard.store.integrity import is_content_digest

from .native_b.artifact_observation import validate_input
from .native_b.native_scope import prepare_native_scope, review_native_scope
from .native_b.record_set import prepare_record_set, review_record_set


_VERSIONED_KEYS = {"schema", "version", "image_digest", "roots", "artifacts"}
_LIMIT = 2 * 1024 * 1024


def record_set_approval(original, *, version, image_digest, image_proof_sha256=None):
    """Open sealed RECORD originals and bind them to the actual image proof when available."""
    document = strict_json(original, limit=_LIMIT)
    if (type(document) is not dict or set(document) != {"schema", "version", "image_digest", "records"}
            or document["schema"] != "guard-sglang-sup04-record-set-approval/1"
            or document["version"] != version or document["image_digest"] != image_digest
            or type(document["records"]) is not list or not 1 <= len(document["records"]) <= 256
            or image_proof_sha256 is not None and not is_content_digest(image_proof_sha256)):
        raise ValueError("SGLANG_SUP04_RECORD_SET_APPROVAL_INVALID")
    records = []
    for row in document["records"]:
        if (type(row) is not dict or set(row) != {"package_ref_sha256", "config", "record_base64"}
                or type(row["config"]) is not dict or "image_proof_sha256" in row["config"]
                or row["config"].get("version") != version or type(row["record_base64"]) is not str):
            raise ValueError("SGLANG_SUP04_RECORD_SET_APPROVAL_INVALID")
        try:
            raw = base64.b64decode(row["record_base64"], validate=True)
        except (ValueError, binascii.Error):
            raise ValueError("SGLANG_SUP04_RECORD_SET_APPROVAL_INVALID") from None
        if base64.b64encode(raw).decode("ascii") != row["record_base64"]:
            raise ValueError("SGLANG_SUP04_RECORD_SET_APPROVAL_INVALID")
        records.append({
            "package_ref_sha256": row["package_ref_sha256"], "record_raw": raw,
            "config": {**row["config"], "image_proof_sha256": image_proof_sha256 or "0" * 64},
        })
    prepare_record_set(records)
    return records


def validate_native_approval(original, *, version, image_digest):
    document = strict_json(original, limit=_LIMIT)
    if (type(document) is not dict or document.keys() != _VERSIONED_KEYS
            or document["schema"] != "guard-sglang-sup04-native-approval/1"
            or document["version"] != version or document["image_digest"] != image_digest
            or type(document["artifacts"]) is not list or not 1 <= len(document["artifacts"]) <= 8192):
        raise ValueError("SGLANG_SUP04_NATIVE_APPROVAL_SCOPE_INVALID")
    # The reader's format validator also defines concrete-path and per-file limits.
    # No live context or proof is involved in these source-only checks.
    schema_context = dict.fromkeys(("environment_sha256", "target_sha256", "binding_sha256",
                                    "attempt_sha256", "image_proof_sha256"), "0" * 64)
    paths = set()
    files = document["artifacts"]
    for offset in range(0, len(files), 64):
        chunk = files[offset:offset + 64]
        validate_input({**schema_context, "schema": "guard-sglang-selected-artifact-input/1",
                        "version": version, "input_kind": "EXAMPLE", "expected_context": {},
                        "expected_mount_namespace": 1, "total_file_bytes": 2**31,
                        "roots": document["roots"], "artifacts": chunk})
        for item in chunk:
            path = document["roots"][item["root"]] + "/" + item["relative"]
            if path in paths:
                raise ValueError("SGLANG_SUP04_NATIVE_APPROVAL_DUPLICATE_PATH")
            paths.add(path)
    return document


def bind_native_selection(original, *, version, image_digest, proof):
    approval = validate_native_approval(original, version=version, image_digest=image_digest)
    if (type(proof) is not dict or proof.get("schema") != "guard-node-image-proof/1"
            or proof.get("root_digest") != image_digest.partition("@")[2]
            or not all(proof.get(key) is True for key in (
                "image_chain_verified", "snapshot_chain_verified", "live_root_mount_verified"))):
        raise ValueError("SGLANG_SUP04_NATIVE_IMAGE_PROOF_INVALID")
    return canonical_json({
        "schema": "guard-sglang-approved-artifact-selection/1", "version": version,
        "image_proof_sha256": sha256_hex(canonical_json(proof)), "roots": approval["roots"],
        "artifacts": approval["artifacts"],
    })


def collect_native_scope(probe, probe_config, selection, *, approval_sha256, budget, collect, deadline_seconds=300):
    """Follow only the batches B27 derived from the explicitly approved selection."""
    common = {"probe_config": probe_config, "approved_raw": selection,
              "approved_sha256": sha256_hex(selection), "batch_total_file_bytes": budget,
              "collection_scope": "approved_selection"}
    planned = prepare_native_scope(probe, **common)
    batches, collections, raw_artifacts = _collect_native_batches(planned, collect, deadline_seconds)
    result = review_native_scope(probe, **common, collections=collections)
    return {
        "schema": "guard-sglang-sup04-native-scope/1",
        "scope": planned["scope"], "independent_approval_sha256": approval_sha256,
        "bound_selection_sha256": sha256_hex(selection), "probe_packet_sha256": planned["probe_packet_sha256"],
        "sampled_executable_files": len(planned["sampled_executable_file_identities"]),
        "reused_probe_files": planned["reused_probe_files"], "unresolved": planned["unresolved"],
        "sampled_executable_file_details_omitted": planned["sampled_executable_file_details_omitted"],
        "planned_batches": len(planned["planned_configs"]), "batches": batches,
        "collection_scope": planned["collection_scope"],
        "approved_selection_file_count": planned["approved_selection_file_count"],
        "missing": result["missing"], "byte_mismatches": result["byte_mismatches"],
        "approved_selection_comparison_complete": result["approved_selection_comparison_complete"],
        "approved_selection_complete_file_bytes_match": result["approved_selection_complete_file_bytes_match"],
        "approval_origin_authenticated": False, "whole_scope_complete": False,
    }, raw_artifacts


def collect_native_record_set(records, probe, probe_config, *, budget, collect, deadline_seconds=300, on_collected=None):
    """Collect the finite RECORD selection with the existing bound native reader."""
    prepared = prepare_record_set(records)
    selection = prepared["approved_selection_utf8"]
    if selection is None:
        review = review_record_set(records, probe_envelope=probe, probe_config=probe_config,
                                   batch_total_file_bytes=budget, collections=[])
        return {**review, "batches": []}, []
    planned = prepare_native_scope(
        probe, probe_config=probe_config, approved_raw=selection.encode(),
        approved_sha256=prepared["approved_selection_sha256"], batch_total_file_bytes=budget,
        collection_scope="approved_selection",
    )
    batches, collections, raw_artifacts = _collect_native_batches(planned, collect, deadline_seconds)
    review = review_record_set(records, probe_envelope=probe, probe_config=probe_config,
                               batch_total_file_bytes=budget, collections=collections)
    if on_collected is not None:
        on_collected(records, probe, probe_config, collections)
    native = review["native_scope_review"]
    return {**review, "batches": batches,
            "sampled_active_dependencies": _sampled_active_dependencies(native, review["file_observations"])}, raw_artifacts


def _sampled_active_dependencies(native, observations):
    """Record which current executable mappings have measured approved bytes."""
    plan = native["preparation"]
    paths = set(plan["sampled_executable_path_sha256"])
    unresolved = {row.get("path_sha256") for row in plan["unresolved"]
                  if row["reason"] != "approved_file_limit_exceeds_batch_budget"}
    observed = {}
    for row in observations:
        if row["selected_path_sha256"] in paths:
            observed.setdefault(row["selected_path_sha256"], []).append(row)
    approved = paths - unresolved
    expected = plan["scope"]["expected_context"]
    matches, mismatches, missing = [], [], []
    for path in sorted(approved):
        current = observed.get(path, [])
        if not current or any(row["context"] != expected for row in current):
            missing.append(path)
        elif all(row["complete_file_digest_matches_record"] and row["actual_size_matches_record"]
                 for row in current):
            matches.append({"path_sha256": path, "packet_sha256": sorted({row["packet_sha256"] for row in current})})
        else:
            mismatches.append(path)
    compared = bool(paths and len(matches) + len(mismatches) == len(paths)
                    and native["sampled_scope_comparison_complete"])
    return {
        "probe_packet_sha256": plan["probe_packet_sha256"],
        "mapped_path_count": len(paths), "omitted_mapping_details": plan["sampled_executable_file_details_omitted"],
        "matched_approved_paths": matches, "mapped_paths_with_unresolved_approval": sorted(paths & unresolved),
        "approved_paths_with_record_mismatch": mismatches, "approved_paths_without_current_bytes": missing,
        "same_sample_comparison_complete": compared,
        "same_sample_all_record_bytes_match": compared and not mismatches,
        "all_runtime_dependency_loads_verified": False,
    }


def link_record_source_execution(record_review, consumption, inventory, approved_modules):
    """Join the selected file bytes and observed body from the same worker and attempt."""
    native = record_review.get("native_scope_review")
    scope = native["preparation"]["scope"] if native is not None else None
    installation = consumption["installation"]
    if scope is not None and any(scope[k] != inventory[k] for k in (
            "version", "environment_sha256", "target_sha256", "binding_sha256", "attempt_sha256",
            "expected_context", "expected_mount_namespace")):
        raise ValueError("SGLANG_SUP04_ACTIVE_SCOPE_CHANGED")
    if any(installation["packet"][k] != inventory[k] for k in (
            "version", "environment_sha256", "target_sha256", "binding_sha256", "attempt_sha256")):
        raise ValueError("SGLANG_SUP04_ACTIVE_SCOPE_CHANGED")
    roots = {row["id"]: row["path"] for row in inventory["roots"]}
    files = {}
    for row in record_review["file_observations"]:
        files.setdefault(row["selected_path_sha256"], []).append(row)
    installed_files = {(row["root"], row["relative_sha256"]): row
                       for row in installation["packet"]["source_files"]}
    links = []
    for selected in approved_modules:
        relative = selected["relative"]
        path_sha = sha256_hex((roots[selected["root"]] + "/" + relative).encode())
        current = files.get(path_sha, [])
        relative_sha = sha256_hex(relative.encode())
        installed = installed_files.get((selected["root"], relative_sha))
        if not installed or not current or any(row["observed_file_identity"] != installed["identity"] for row in current):
            continue
        for call in consumption["observations"]:
            if (call["module"] != selected["module"] or call["selected_file_root"] != selected["root"]
                    or call["selected_file_relative_sha256"] != relative_sha
                    or call["context"] != inventory["expected_context"]
                    or not call["actual_python_body_return_observed"] or not call["selected_installed_source_digest_matches"]
                    or any(row["context"] != call["context"] or not row["complete_file_digest_matches_record"]
                           or not row["actual_size_matches_record"]
                           or row["actual_complete_file_sha256"] != call["installed_file_sha256"] for row in current)
                    or not installation["collection_usable"] or not installed["approved_digest_matches"]
                    or installed["sha256"] != call["installed_file_sha256"]):
                continue
            links.append({"module": call["module"], "path_sha256": path_sha, "recording_sha256": call["recording_sha256"],
                          "file_packet_sha256": sorted({row["packet_sha256"] for row in current}),
                          "file_sha256": call["installed_file_sha256"], "body_code_sha256": call["body_code_sha256"],
                          "file_identity_sha256": sha256_hex(canonical_json(installed["identity"]))})
    return {"schema": "guard-sglang-sup04-active-record-source-links/1", "version": inventory["version"],
            "attempt_sha256": inventory["attempt_sha256"], "target_sha256": inventory["target_sha256"],
            "installation_packet_sha256": installation["packet_sha256"],
            "launch_argv_sha256": (installation["comparison"] or {}).get("launch_argv_sha256"),
            "record_comparison_sha256": sha256_hex(canonical_json(record_review)),
            "links": links, "unlinked_approved_modules": sorted({row["module"] for row in approved_modules}
                                                              - {row["module"] for row in links}),
            "whole_scope_complete": False}


def _collect_native_batches(planned, collect, deadline_seconds):
    deadline = monotonic() + deadline_seconds
    batches, collections, raw_artifacts = [], [], []
    for number, config in enumerate(planned["planned_configs"], start=1):
        duration = min(120, ceil(deadline - monotonic()))
        if duration <= 0:
            batches.append({"batch": number, "status": "COLLECTION_DEADLINE_REACHED"})
            break
        try:
            collected = collect(config, duration=duration)
        except (OSError, ValueError, KubernetesBindingError):
            batches.append({"batch": number, "status": "BATCH_COLLECTION_UNVERIFIED"})
            continue
        raw = collected["raw_stdout"]
        name = f"native-scope-batch-{number:04d}.json"
        raw_artifacts.append((name, raw))
        batches.append({"batch": number, "status": collected["status"], "stdout_sha256": sha256_hex(raw),
                        "artifact": name})
        if collected["artifact_envelope"] is not None:
            collections.append({"config": config, "envelope": collected["artifact_envelope"]})
    return batches, collections, raw_artifacts
