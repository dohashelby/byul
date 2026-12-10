"""Replay existing private archive bytes without elevating logger metadata to delivery."""

import os
from types import SimpleNamespace

import pytest

from guard.models import canonical_json, sha256_hex
from guard_sglang import log_native_pod as native
from guard_sglang.provider import SGLangProvider


@pytest.mark.skipif(os.name != "posix", reason="requires private POSIX archive files")
@pytest.mark.parametrize(("side", "version"), [("baseline", "0.5.22"), ("candidate", "0.5.23")])
def test_pinned_native_archive_replays_and_keeps_unobserved_delivery(tmp_path, monkeypatch, side, version):
    def record(letter, **fields):
        return SimpleNamespace(ref=lambda: SimpleNamespace(sha256=letter * 64,
                                model_dump=lambda **kw: {"sha256": letter * 64}), **fields)

    plan, policy = record("a"), record("b")
    env = record("c", engine=SimpleNamespace(version=version))
    monkeypatch.setattr(native, "prepared_scope", lambda *a: (plan, policy, env))
    monkeypatch.setattr(native, "contract", lambda *a, **kw: {
        "source_profile": {"inventory_script_sha256": "1" * 64},
        "asset_profile": {"inventory_script_sha256": "2" * 64},
        "reader_source_sha256": "3" * 64,
        "source_group": "source", "assess_sources": lambda *x: {"source_groups": {"source": {"source_bytes_match": True}}},
        "assess_assets": lambda *x: {}, "project": lambda *x: {"all_current_process_contexts_verified": True},
    })
    receipt = {"version": version}
    receipt_sha = sha256_hex(canonical_json(receipt))
    envelope = {"schema": "guard-sglang-live-native-envelope/1", "environment_ref": {"sha256": "c" * 64},
        "target_sha256": "d" * 64, "receipt_sha256": receipt_sha,
        "binding_before_sha256": "e" * 64, "binding_after_sha256": "e" * 64,
        "reader_source_sha256": "3" * 64, "source_inventory_reader_sha256": "1" * 64,
        "asset_inventory_reader_sha256": "2" * 64, "packet": {}, "source_before": {}, "source_after": {},
        "assets_before": {}, "assets_after": {},
        "transport_report": {"capture_complete": True, "collection_gap": False, "cleanup_errors": []}}
    raw = canonical_json(envelope)
    directory = tmp_path / "original"
    scope = {"attempt_id": "ATTEMPT-EXAMPLE", "target_sha256": "d" * 64, "binding_sha256": "e" * 64}
    archived = native._retain_original({"envelope_raw": raw, "envelope_sha256": sha256_hex(raw),
        "receipt_canonical_sha256": receipt_sha}, receipt, directory=directory, plan=plan, policy=policy,
        env=env, side=side, **scope)
    def review(**updates):
        return SGLangProvider().evidence_contract("sglang_owned_replay_log_pod_original",
            None, plan.ref(), side, directory, manifest_sha256=archived["manifest_sha256"], **{**scope, **updates})

    result = review()
    assert result["native_collection_usable"]
    assert not result["independent_cri_collector_display_verified"]
    assert not result["producer_authenticated"] and not result["whole_scope_complete"]
    with pytest.raises(ValueError, match="SCOPE_CHANGED"):
        review(attempt_id="ATTEMPT-OTHER")
    (directory / "native-envelope-00.bin").write_bytes(raw + b" ")
    with pytest.raises(ValueError, match="ORIGINAL_CHANGED"):
        review()
