"""Stage pinned observer assets for selected Environment S field checks."""

from pathlib import Path

from guard.models import Kind, Mode, canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.store.packs import get_pack

from .catalog import RELEASES, SAVED_USAGE_CHECKS, validate_pack_scope

ARCHIVE_LIMIT = 8 * 1024 * 1024

CHECK_INPUTS = {
    "OBS-04": (
        "fresh_process_effective_configuration",
        "actual_usage_creation_and_send_producer",
        "initial_and_periodic_capture_windows",
        "existing_report_baseline_and_independent_receiver",
    ),
    "OBS-05": (
        "approved_test_report_schema_and_fields",
        "actual_usage_sender_process_and_source",
        "owned_sink_and_independent_clock",
    ),
    "OBS-09": (
        "installed_logger_and_process_binding",
        "pre_cri_and_cri_same_event_originals",
        "independent_collector_and_display_receipts",
    ),
    "PLT-07": (
        "approved_stage_destination_and_policy_bindings",
        "source_process_and_network_policy_decision_producer",
        "dns_redirect_and_independent_delivery_records",
    ),
    "REQ-06": (
        "isolated_store_enabled_target",
        "approved_distinct_test_subject_bindings",
        "object_ownership_and_operation_decision_producer",
        "current_worker_cleanup_and_clock_records",
    ),
    "SUP-12": (
        "current_approved_reader_extension_and_locked_shard_inventory",
        "native_parser_and_parent_iterator_normal_originals",
        "required_policy_control_and_independent_effect_originals",
    ),
}


def prepared_scope(store, plan_ref, side, checks, *, supported=CHECK_INPUTS):
    checks = tuple(checks)
    if (plan_ref.kind != Kind.PLAN or side not in RELEASES or not checks
            or len(set(checks)) != len(checks) or not set(checks) <= set(supported)):
        raise ValueError("SGLANG_FIELD_PREPARATION_SCOPE_INVALID")
    plan = store.resolve(plan_ref)
    if plan.mode != Mode.update or len(plan.inputs.environments) != len(RELEASES):
        raise ValueError("SGLANG_FIELD_PREPARATION_PLAN_INVALID")
    envs = {key: store.resolve(ref) for key, ref in zip(RELEASES, plan.inputs.environments, strict=True)}
    if any(envs[key].engine.name != "sglang" or envs[key].engine.version != version
           for key, version in RELEASES.items()):
        raise ValueError("SGLANG_FIELD_PREPARATION_VERSION_MISMATCH")
    pack = get_pack(store, plan.inputs.pack)
    validate_pack_scope(pack)
    policy = store.resolve(plan.inputs.policy)
    if policy.pack != plan.inputs.pack or any(
        not plan.item(check).selected or policy.values.get(check) is None for check in checks
    ):
        raise ValueError("SGLANG_FIELD_PREPARATION_CHECK_NOT_SELECTED")
    return plan, policy, envs[side]


def read_pinned_observer_document(path, expected_sha256, limit):
    with Path(path).open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit or sha256_hex(raw) != expected_sha256:
        raise ValueError("SGLANG_OBSERVER_ARCHIVE_PIN_MISMATCH")
    return strict_json(raw, limit=limit)


def prepare_field_observers(store, plan_ref, side, checks, directory):
    """Write private Linux assets in a fresh directory; return public metadata."""
    from .native_c.sglang_combined_preparation import write_session

    checks = tuple(checks)
    plan, policy, environment = prepared_scope(store, plan_ref, side, checks)
    receipt = write_session(
        directory, environment.engine.version,
        include_usage_network=bool(set(checks) & SAVED_USAGE_CHECKS),
        include_log_integrity="OBS-09" in checks,
        include_stored_responses="REQ-06" in checks,
        include_supply="SUP-12" in checks,
        include_reader_native_monitor="SUP-12" in checks,
        include_reader_task_result_monitor="SUP-12" in checks,
    )
    return {
        "schema": "guard-sglang-field-observer-preparation/1",
        "source_plan": plan.ref().model_dump(mode="json"),
        "source_policy": policy.ref().model_dump(mode="json"),
        "environment": environment.ref().model_dump(mode="json"),
        "side": side,
        "version": environment.engine.version,
        "candidate_session_sha256": sha256_hex(canonical_json(receipt)),
        "rows": [
            {
                "check_id": check,
                "policy_values_sha256": sha256_hex(canonical_json(policy.values[check])),
                "observer_assets_prepared": True,
                "observer_installed": False,
                "required_field_inputs": list(CHECK_INPUTS[check]),
                "field_inputs_verified": False,
            }
            for check in checks
        ],
        "new_network_operation": False,
        "new_live_observation": False,
    }


def prepare_usage_receiver(store, plan_ref, side, sink_id):
    """Select a receiver only from the sealed allowed-report test policy."""
    plan, policy, environment = prepared_scope(store, plan_ref, side, ("OBS-05",))
    values = policy.values["OBS-05"]
    sinks = values.get("allowed_usage_sinks")
    fields = values.get("allowed_usage_fields")
    if (values.get("usage_allowed") is not True or type(sinks) is not list or sink_id not in sinks
            or type(sink_id) is not str or not sink_id or type(fields) is not list or not fields
            or not all(type(field) is str and field for field in fields)):
        raise ValueError("SGLANG_USAGE_RECEIVER_NOT_ALLOWED")
    scope = {
        "plan_sha256": plan.ref().sha256, "policy_sha256": policy.ref().sha256,
        "environment_sha256": environment.ref().sha256, "version": environment.engine.version,
        "sink_id_sha256": sha256_hex(sink_id.encode()), "side": side,
    }
    return {
        "schema": "guard-sglang-usage-receiver-preparation/1",
        "scope": scope, "scope_sha256": sha256_hex(canonical_json(scope)),
        "allowed_fields": list(fields), "receiver_started": False, "sender_supported": None,
        "target_transport_and_clock_pending": True,
    }


def stage_usage_settings(store, plan_ref, side, check, session, directory, *, exporter_selection=False):
    """Write the independent pre-engine observer for one selected usage check."""
    from .native_b.supply import write_assets_bundle

    if check not in ("OBS-04", "OBS-05") or type(exporter_selection) is not bool:
        raise ValueError("SGLANG_USAGE_SETTINGS_CHECK_UNSUPPORTED")
    plan, policy, env = prepared_scope(store, plan_ref, side, (check,))
    if exporter_selection:
        from .native_c.usage_selection import prepare_exporter_selection

        assets, receipt = prepare_exporter_selection(env.engine.version, session)
    else:
        from .native_c.usage_settings import prepare_usage_settings

        assets, receipt = prepare_usage_settings(env.engine.version, session)
    write_assets_bundle(assets, {}, directory)
    return {
        "schema": "guard-sglang-owned-usage-settings-preparation/1",
        "check_id": check, "side": side, "version": env.engine.version,
        "source_plan": plan.ref().model_dump(mode="json"),
        "source_policy": policy.ref().model_dump(mode="json"),
        "environment": env.ref().model_dump(mode="json"),
        "observer_receipt": receipt,
        "observer_installed": False, "actual_selected_sender_verified": False,
    }
