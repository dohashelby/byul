"""Generate product-native lifecycle assets for a later owned deployment."""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path

from guard.adapters import vllm_lifecycle_release_sensor as baseline
from guard.adapters import vllm_lifecycle_sensor as candidate
from guard.adapters import vllm_profiler_sensor as profiler
from guard.adapters import vllm_release_observation_sensor as release_observation
from guard.adapters import vllm_request_output_sensor as request_output
from guard.adapters import vllm_stream_buffer_sensor as stream
from guard.adapters import vllm_termination_sensor as termination
from guard.collectors.lifecycle import load_prepared, prepare_assets
from guard.models import canonical_json
from guard.update_validation import reserve_output


CHECKS = ("LIF-04", "LIF-03", "LIF-10", "REQ-12", "LIF-14", "OBS-02")
PROFILES = {
    "0.30.0": {
        "LIF-04": {"prepared": release_observation.STREAM_PROFILE},
        "LIF-03": {"prepared": release_observation.STREAM_PROFILE},
        "LIF-10": {"prepared": baseline.PROFILE},
        "REQ-12": {},
        "LIF-14": {"prepared": release_observation.PROFILER_PROFILE},
        "OBS-02": {"profiler_prepared": release_observation.PROFILER_PROFILE},
    },
    "0.31.0": {
        "LIF-04": {"prepared": stream.PROFILE},
        "LIF-03": {"prepared": stream.PROFILE},
        "LIF-10": {"prepared": termination.PROFILE},
        "REQ-12": {"prepared": request_output.PROFILE},
        "LIF-14": {"prepared": profiler.PROFILE},
        "OBS-02": {"identity_prepared": candidate.PROFILE, "profiler_prepared": profiler.PROFILE},
    },
}
COMMITS = {"0.30.0": baseline.COMMIT, "0.31.0": candidate.COMMIT}
PROFILE_GAPS = {
    ("0.30.0", "LIF-10"): ["baseline_25_base_lacks_consumer_modern_disconnect_and_resource_completion_path"],
    ("0.30.0", "REQ-12"): ["no_reviewed_baseline_profile_for_native_attempt_and_output_attribution"],
    ("0.30.0", "OBS-02"): ["no_reviewed_baseline_identity_profile_admitted_by_composite"],
    ("0.31.0", "LIF-10"): ["native_23_worker_resource_points_require_the_reviewed_v2_runner_path"],
}
BINDING_NEEDS = {
    "LIF-04": ["target", "owned_lab_stream_and_cgroup_capture"],
    "LIF-03": ["target", "owned_lab_request_resource_budget_capture"],
    "LIF-10": ["target", "owned_lab_request_and_worker_resource_capture"],
    "REQ-12": ["target", "owned_lab_independent_attempt_and_output_capture"],
    "LIF-14": ["target", "dedicated_owned_torch_profiler_scope", "backend_and_trace_completion_capture"],
    "OBS-02": ["identity_target", "profiler_target", "record_producer", "record_session",
               "distinct_identity_and_profiler_pod_owners", "actual_identity_audit_records"],
}
ASSET_MOUNT = "/guard-lifecycle"
TRACE_MOUNT = "/guard-profiler-traces"


def _prepare_slot(repository, output, expected_commit, profile, *, with_trace):
    output.mkdir(mode=0o700)
    assets = output / "assets"
    manifest = prepare_assets(assets, repository, profile=profile)
    manifest_path = assets / "manifest.json"
    if (load_prepared(manifest_path) != manifest or manifest["public_commit"] != expected_commit
            or manifest["profile"] != profile):
        raise ValueError("CLOUD_NATIVE_ASSET_MANIFEST_UNVERIFIED")
    session = manifest["session"]
    session_path = f"{ASSET_MOUNT}/data/{session}"
    settings = json.loads((assets / "settings.json").read_bytes())
    if (settings["session"] != session or settings["output_dir"] != session_path
            or settings["control_path"] != f"{session_path}/SEALED"):
        raise ValueError("CLOUD_NATIVE_ASSET_SETTINGS_UNVERIFIED")

    # Match the existing lifecycle deployment layout: the empty nested mount
    # point is on the RO asset volume; data lives in a distinct owned volume.
    (assets / "data").mkdir(mode=0o700)
    data = output / "data"
    data.mkdir(mode=0o700)
    (data / session).mkdir(mode=0o700)
    mounts = [
        {"local_path": str(assets), "mount_path": ASSET_MOUNT, "read_only": True},
        {"local_path": str(data), "mount_path": f"{ASSET_MOUNT}/data", "read_only": False},
    ]
    deployment = {"separate_fresh_owned_lab_pod": True, "mounts": mounts,
                  "engine_pythonpath_entry": ASSET_MOUNT, "deployment_uid_verification_pending": True,
                  "writable_session_path": session_path}
    if with_trace:
        trace = output / "trace"
        trace.mkdir(mode=0o700)
        (trace / session).mkdir(mode=0o700)
        mounts.append({"local_path": str(trace), "mount_path": TRACE_MOUNT, "read_only": False})
        deployment["torch_profiler_trace_path"] = f"{TRACE_MOUNT}/{session}"
    return {"manifest": str(manifest_path), "manifest_sha256": sha256(canonical_json(manifest)).hexdigest(),
            "manifest_file_sha256": sha256(manifest_path.read_bytes()).hexdigest(), "profile": profile,
            "session": session, "installation_assets": sorted(manifest["assets"]),
            "contains_private_request_binding_key": "request-binding-key.json" in manifest["assets"],
            "validated_by_product_load_prepared": True, "deployment": deployment}


def prepare(repository: Path, output: Path, *, version: str, checks=CHECKS):
    """Create real installation bytes outside the source tree; perform no I/O to a target."""
    selected = tuple(checks)
    if (version not in PROFILES or not selected or len(set(selected)) != len(selected)
            or any(check not in CHECKS for check in selected)):
        raise ValueError("CLOUD_NATIVE_UNSUPPORTED_SELECTION")
    repository = repository.absolute()
    if not (repository / "update" / "release" / "reviewed-source.json").is_file():
        raise ValueError("CLOUD_NATIVE_REPOSITORY_UNAVAILABLE")
    output = reserve_output(output, protected=[repository])
    output.chmod(0o700)
    receipts = {}
    seen_sessions = set()
    for check in selected:
        profiles = PROFILES[version][check]
        bundles, errors = {}, {}
        for slot, profile in profiles.items():
            try:
                receipt = _prepare_slot(repository, output / f"{check}-{slot}", COMMITS[version], profile,
                                        with_trace=(slot == "profiler_prepared" or check == "LIF-14"))
                if receipt["session"] in seen_sessions:
                    raise ValueError("CLOUD_NATIVE_ASSET_SESSION_NOT_FRESH")
                seen_sessions.add(receipt["session"])
                bundles[slot] = receipt
            except (OSError, RuntimeError, TypeError, ValueError, KeyError) as exc:
                errors[slot] = f"{type(exc).__name__}: {exc}"
        complete = {"identity_prepared", "profiler_prepared"} if check == "OBS-02" else {"prepared"}
        state = ("local_assets_validated" if set(bundles) == complete else
                 "partial_local_assets_validated" if bundles else "local_assets_unavailable")
        receipts[check] = {"state": state, "bundles": bundles, "preparation_errors": errors,
                           "missing_assets": sorted(complete - set(bundles)),
                           "known_profile_limits": PROFILE_GAPS.get((version, check), []),
                           "pending_runtime_inputs": BINDING_NEEDS[check]}
    result = {"schema": "byul-cloud-native-assets-preparation/1", "vllm_version": version,
              "public_source_commit": COMMITS[version], "prepared_uid": os.geteuid(),
              "engine_started": False, "target_bound": False, "installed_image_verified": False,
              "product_execution_performed": False, "checks": receipts}
    with (output / "preparation-receipt.json").open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, sort_keys=True)
        stream.write("\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--version", choices=PROFILES, required=True)
    parser.add_argument("--check", action="append", choices=CHECKS)
    args = parser.parse_args()
    result = prepare(args.repository, args.output, version=args.version, checks=args.check or CHECKS)
    print(json.dumps(result, sort_keys=True))
    return int(any(row["preparation_errors"] for row in result["checks"].values()))


if __name__ == "__main__":
    raise SystemExit(main())
