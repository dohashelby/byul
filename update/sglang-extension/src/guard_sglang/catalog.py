"""Frozen Environment S inventory, independent of the installed executor set."""

UPSTREAM = "478672ea46ca9cbdeba24a334cad2528a956e07a"
PACK_SHA256 = "f0b5e643361e6a0ba21fa09ecdd0f385c9b430a342882e480d4b69c1a23e97dd"
BASELINE_PACK_PINS = {
    39: PACK_SHA256,
    41: "e10944da59b70c5b2e92e7484597633ce40b0f394e02454f63c1f97ec54cc68e",
}
RELEASES = {"baseline": "0.5.22", "candidate": "0.5.23"}
CHECKS = (
    "LIF-01", "LIF-03", "LIF-04", "LIF-07", "LIF-10", "LIF-12", "LIF-14",
    "OBS-01", "OBS-02", "OBS-03", "OBS-04", "OBS-05", "OBS-09", "OBS-11",
    "PLT-01", "PLT-02", "PLT-04", "PLT-06", "PLT-07", "PLT-08", "PLT-09", "PLT-12",
    "REQ-01", "REQ-03", "REQ-05", "REQ-06", "REQ-07", "REQ-08", "REQ-09", "REQ-10",
    "REQ-11", "REQ-12", "REQ-13", "REQ-20",
    "SUP-03", "SUP-04", "SUP-05", "SUP-07", "SUP-08", "SUP-09", "SUP-10", "SUP-11",
    "SUP-12", "SUP-13",
)
SAVED_GATEWAY = {
    "REQ-01": "direct_route", "REQ-03": "role_route",
    "REQ-13": "response_content", "OBS-01": "required_event_record",
}
SAVED_GATEWAY_IMPL = "sglang-saved-gateway"
OWNED_COHORT_BUDGET_IMPL = "sglang-owned-cohort-budget"
OWNED_STORED_ORIGINALS_IMPL = "sglang-owned-stored-originals-v1"
SAVED_USAGE_CHECKS = frozenset({"OBS-04", "OBS-05", "PLT-07"})
SAVED_USAGE_IMPL = "sglang-saved-usage-metadata-v1"


def validate_pack_scope(pack):
    ref = pack.ref()
    if (ref.id != "PACK-BASELINE" or BASELINE_PACK_PINS.get(ref.revision) != ref.sha256
            or not set(CHECKS) <= {check.id for check in pack.active_checks()}):
        raise ValueError("SGLANG_ENVIRONMENT_S_PACK_MISMATCH")


def inspect(pack):
    validate_pack_scope(pack)
    from guard.executors.registry import resolve_executor

    return [{
        "version": version, "side": side, "check_id": check,
        "executor": pack.checks[check].executor,
        "saved_gateway_executor_available": (
            check in SAVED_GATEWAY and resolve_executor(
                pack.checks[check].executor, SAVED_GATEWAY_IMPL, engine="sglang", version=version,
            ) is not None
        ),
        "saved_gateway_official_execution_entry": check in SAVED_GATEWAY and check != "OBS-01",
        "saved_cohort_budget_executor_available": (
            check == "LIF-03" and resolve_executor(
                pack.checks[check].executor, OWNED_COHORT_BUDGET_IMPL, engine="sglang", version=version,
            ) is not None
        ),
        "saved_stored_response_executor_available": (
            check == "REQ-06" and resolve_executor(
                pack.checks[check].executor, OWNED_STORED_ORIGINALS_IMPL, engine="sglang", version=version,
            ) is not None
        ),
        "saved_usage_metadata_executor_available": (
            check in SAVED_USAGE_CHECKS and resolve_executor(
                pack.checks[check].executor, SAVED_USAGE_IMPL, engine="sglang", version=version,
            ) is not None
        ),
        "live_execution_qualified": False,
    } for side, version in RELEASES.items() for check in CHECKS]
