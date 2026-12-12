"""Collect the pinned REQ-13 source-file metadata on the selected read-only route."""

import re

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_http import KubernetesBindingError, KubernetesHTTP, RESPONSE_CONTENT_PROFILE

from .field_preparation import prepared_scope
from .native_c.response_installation import prepare_response_source_probe, review_response_source_probe
from .supply_pod import _complete_stdout, _PROCESS_ASSET, _SupplyReaders


def collect_selected_response_sources(store, plan_ref, side, target, *, attempt_id, site_packages_root,
                                      reader_context, mount_namespace, input_kind, duration=120, runner=None):
    """Use the exact installation recipe and preserve its metadata original for the caller."""
    if type(attempt_id) is not str or re.fullmatch(r"ATTEMPT-[A-Za-z0-9][A-Za-z0-9-]{0,95}", attempt_id) is None:
        raise ValueError("SGLANG_RESPONSE_SOURCE_ATTEMPT_INVALID")
    plan, policy, env = prepared_scope(store, plan_ref, side, ("REQ-13",), supported=("REQ-13",))
    config, recipe = prepare_response_source_probe(
        env, target, attempt_id=attempt_id, site_packages_root=site_packages_root, reader_context=reader_context,
        mount_namespace=mount_namespace, input_kind=input_kind)
    transport = KubernetesHTTP(target, env, duration=duration, runner=runner, profile=RESPONSE_CONTENT_PROFILE)
    binding = sha256_hex(canonical_json(transport.binding))
    if config["target_sha256"] != transport.target_sha256 or config["binding_sha256"] != binding:
        raise ValueError("SGLANG_RESPONSE_SOURCE_TARGET_CHANGED")
    reader = _SupplyReaders(transport, {"expected": {"binding_sha256": binding}})
    launch = reader.launch(target)
    expected_helper = recipe["dependency_asset"]["sha256"]
    before = reader.helper_source(_PROCESS_ASSET)
    if before != expected_helper:
        raise ValueError("SGLANG_RESPONSE_PROCESS_SOURCE_CHANGED")
    capture = reader._read_exact(recipe["source"], recipe["stdin"], 30000, recipe["stdout_byte_limit"])
    raw = _complete_stdout(capture, recipe["source"], recipe["stdin"])
    envelope = review = None
    status = "FINAL_BINDING_OR_ORIGINAL_UNVERIFIED"
    try:
        after = reader.helper_source(_PROCESS_ASSET)
        last_binding = reader.binding("response_source_final")
        last_launch = reader.launch(target)
        report = reader.finish()
        if after == before and last_launch == launch and last_binding == binding:
            candidate = {
                "source_before_sha256": capture["source_sha256"], "source_after_sha256": recipe["source_sha256"],
                "process_source_before_sha256": before, "process_source_after_sha256": after,
                "stdin_sha256": capture["stdin_sha256"], "binding_before_sha256": capture["binding_before_sha256"],
                "binding_after_sha256": last_binding, "packet": strict_json(raw, limit=recipe["stdout_byte_limit"]),
                "transport_report": report,
            }
            review = review_response_source_probe(
                env, target, attempt_id=attempt_id, config=config, envelope=candidate, launch_argv_sha256=launch)
            envelope = candidate
            status = "METADATA_MATCH" if review["selected_file_metadata_match_pinned_sources"] else "METADATA_INCOMPLETE"
    except (ValueError, KubernetesBindingError):
        # Preserve the original bounded stdout after a final probe fails.
        pass
    return {
        "schema": "guard-sglang-selected-response-source-collection/1", "status": status,
        "plan": plan.ref().model_dump(mode="json"), "policy": policy.ref().model_dump(mode="json"),
        "environment": env.ref().model_dump(mode="json"), "attempt_id": attempt_id,
        "target_sha256": transport.target_sha256, "binding_sha256": binding,
        "config": config, "installation_envelope": envelope, "raw_stdout": raw, "raw_stdout_sha256": sha256_hex(raw),
        "launch_argv_sha256": launch, "review": review, "whole_scope_complete": False,
    }
