"""Only sealed source generations and exact report bytes support a log review."""

from pathlib import Path

import pytest

from guard.core.select import select
from guard.models import Evidence, Mode, canonical_json, load_pack, utcnow
from guard.store import Store
from guard.store.packs import put_pack
from guard_sglang.obs09_review import review_evidence
from tests.builders import environment, policy


@pytest.mark.parametrize("version,recorded_digest", [("0.5.22", False), ("0.5.23", True)])
def test_log_review_keeps_cri_partial_and_uses_the_saved_display_hash(tmp_path, version, recorded_digest):
    pack = load_pack(Path(__file__).resolve().parents[2] / "packs" / "PACK-BASELINE")
    store = Store(tmp_path / "store")
    e = environment(engine={"name": "sglang", "version": version})
    p = policy(pack.ref(), scope={"include": ["OBS-09"]})
    plan = select(pack, [e], p, mode=Mode.audit)
    put_pack(store, pack.path)
    store.put_many([e, p, plan])
    html = store.put_artifact(b"example display")
    summary = {
        "profile": "candidate-json-handler-log-integrity/1",
        "environment_sha256": e.ref().sha256, "whole_check_complete": False,
        "normal_observations_only": True, "capture": {"cri_window_complete": True, "source_complete": False},
        "saved_display_verified": True,
    }
    if recorded_digest:
        summary["saved_display_sha256"] = html.sha256
    saved = store.put_artifact(canonical_json(summary))
    artifacts = [
        {"name": f"log-integrity-candidate.{suffix}", "path": artifact.path, "bytes": artifact.bytes,
         "sha256": artifact.sha256, "collector": "EXAMPLE", "collected_at": utcnow()}
        for suffix, artifact in (("html", html), ("json", saved))
    ]
    evidence = Evidence(
        id="EVD-OBS09-EXAMPLE", check_id="OBS-09", side="single", data_origin="EXAMPLE",
        refs=[plan.ref(), e.ref()], plan=plan.ref(), environment=e.ref(),
        execution={"status": "COMPLETED"}, normal_control={"attempted": False}, artifacts=artifacts,
    ).seal()
    ref = store.put(evidence)
    result = review_evidence(Store.read_only(store.root), ref)
    assert result["recorded_cri_window_complete"]
    assert not result["recorded_capture_source_complete"]
    assert result["display_artifact_bound_to_projection"] is recorded_digest
    assert not result["whole_scope_complete"]
