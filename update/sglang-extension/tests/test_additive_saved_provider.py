"""Installed provider integration for version-scoped saved evidence."""

import pytest

from guard.adapters.engine_provider import get_provider
from guard.executors.registry import resolve_executor
from guard_sglang.catalog import OWNED_STORED_ORIGINALS_IMPL, RELEASES


def test_retry_scope_validation_reached_through_installed_provider():
    with pytest.raises(ValueError, match="SGLANG_RETRY_SCOPE_INVALID"):
        get_provider("sglang").evidence_contract(
            "sglang_owned_retry_effective", scope={}, originals={}, original_sha256={}
        )


def test_saved_stored_factory_is_available_only_for_pinned_sglang_versions():
    def resolve(engine, version):
        return resolve_executor("stored_responses", OWNED_STORED_ORIGINALS_IMPL, engine=engine, version=version)

    for version in RELEASES.values():
        factory = resolve("sglang", version)
        assert factory is not None
        assets = {path.name for path in get_provider("sglang").execution_recipe_files(factory)}
        assert "sglang_audit_auth_sources.json" in assets
        assert "startup_bootstrap.py.txt" in assets
    assert resolve("sglang", "0.5.21") is None
    assert resolve("vllm", "0.31.0") is None


def test_usage_metadata_registry_requires_the_sglang_replay_profile():
    from guard_sglang.catalog import SAVED_USAGE_IMPL

    for version in RELEASES.values():
        factory = resolve_executor("boundary_egress", SAVED_USAGE_IMPL, engine="sglang", version=version)
        assert factory is not None
        assert factory({}).profile == "sglang-saved-usage-metadata/1"
        assets = {path.name for path in get_provider("sglang").execution_recipe_files(factory)}
        assert "sglang_usage_network_recording.py" in assets
    assert resolve_executor("boundary_egress", SAVED_USAGE_IMPL, engine="sglang", version="0.5.21") is None
    assert resolve_executor("boundary_egress", SAVED_USAGE_IMPL, engine="vllm", version="0.31.0") is None


def test_sglang_recording_capture_provider_uses_packaged_reader():
    from guard_sglang.native_b.initialization import prepare_initialization_session

    _, _, receipt = prepare_initialization_session(RELEASES["candidate"])
    provider = get_provider("sglang")
    contract = provider.evidence_contract("sglang_owned_recording_capture", receipt, action="seal")
    assert contract["action"] == "seal"
    assert contract["session"] == receipt["session"]
    assert callable(contract["project"])
    assert not contract["current_target_and_assets_verified"]
    assert not contract["producer_authenticated"]


def test_sglang_identity_source_provider_prepares_without_installing():
    provider = get_provider("sglang")
    bundle = provider.evidence_contract("sglang_owned_identity_source_bundle", include_sealed=True)
    assert "guard_sealed_session.py" in bundle["assets"]
    assert "owned_a/sglang_reuse_a_exact_asgi.py" in bundle["assets"]
    assert not bundle["engine_imported"] and not bundle["key_read"]
    assert not bundle["installed"] and not bundle["producer_authenticated"]


def test_sglang_target_capture_provider_pins_both_packaged_readers():
    from guard_sglang.native_b.initialization import prepare_initialization_session

    _, _, receipt = prepare_initialization_session(RELEASES["candidate"])
    provider = get_provider("sglang")
    contract = provider.evidence_contract(
        "sglang_owned_target_capture", receipt, target_sha256="1" * 64, binding_sha256="2" * 64,
        environment_ref={"id": "ENV-EXAMPLE", "kind": "ENV", "revision": 1, "sha256": "3" * 64},
    )
    assert len(contract["source_and_asset_template_hashes"]) == 2
    assert contract["execution_order"][0] == "inspect_target_before"
    assert callable(contract["preflight"]) and callable(contract["project"])
    assert not contract["producer_authenticated"]


def test_sglang_readiness_projection_requires_a_bound_startup_capture():
    provider = get_provider("sglang")
    with pytest.raises(ValueError, match="COLLECTION_BINDING_UNVERIFIED"):
        provider.evidence_contract(
            "sglang_owned_readiness_phases", {}, [],
            environment_ref={"id": "ENV-EXAMPLE", "kind": "ENV", "revision": 1, "sha256": "3" * 64},
            target_sha256="1" * 64, attempt_sha256="2" * 64,
        )
