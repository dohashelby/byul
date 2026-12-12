"""Verify that the provider and CLI agree on the saved LIF-03 scope."""

import json
from pathlib import Path

import pytest

from guard.core.select import select
from guard.models import Mode, canonical_json, load_pack, sha256_hex
from guard.store import Store
from guard.store.packs import put_pack
from guard_sglang.catalog import RELEASES
from guard_sglang.cli import main
from tests.builders import environment, policy
from tests.test_kubernetes_normal_request_latency import VALUES


@pytest.mark.parametrize("side,foreign_environment", [("baseline", False), ("candidate", False), ("candidate", True)])
def test_cli_routes_pinned_capture_through_the_optional_provider(tmp_path, side, foreign_environment):
    pack = load_pack(Path(__file__).resolve().parents[2] / "packs" / "PACK-BASELINE")
    store = Store(tmp_path / "store")
    choice = policy(pack.ref(), scope={"include": ["LIF-03"]}, values={"LIF-03": dict(VALUES)})
    environments = {name: environment(id=f"ENV-{name.upper()}", engine={"name": "sglang", "version": version})
                    for name, version in RELEASES.items()}
    plan = select(pack, list(environments.values()), choice, mode=Mode.update)
    put_pack(store, pack.path)
    store.put_many([choice, *environments.values(), plan])
    env = environments["baseline" if foreign_environment else side]
    scope = {"schema": "guard-sglang-cohort-budget-scope/1", "version": RELEASES[side],
             "cohort_sha256": "1"*64, "plan_ref": plan.ref().model_dump(mode="json"),
             "policy_ref": choice.ref().model_dump(mode="json"), "environment_ref": env.ref().model_dump(mode="json"),
             "attempt_id": "ATTEMPT-EXAMPLE", "target_sha256": "2"*64, "source_manifest_sha256": "3"*64,
             "expected_members": ["4"*64], "clock_domain_sha256": "5"*64, "window_ns": {"start_ns": 1, "end_ns": 9},
             "limits": dict.fromkeys(("max_queue_requests", "max_concurrency", "max_prompt_tokens",
                                     "max_output_tokens", "max_kv_tokens", "max_native_forward_returns"))}
    values_sha = sha256_hex(canonical_json(VALUES))
    capture = canonical_json({"schema": "guard-sglang-cohort-budget-capture/1",
                              "scope_sha256": sha256_hex(canonical_json(scope)), "policy_values_sha256": values_sha,
                              "data_origin": "EXAMPLE", "records": [], "producer_authenticated": False,
                              "whole_scope_complete": False})
    capture_path = tmp_path / "capture.json"
    capture_path.write_bytes(capture)
    inputs = tmp_path / "inputs.json"
    inputs.write_bytes(canonical_json({"scope": scope, "policy_values_sha256": values_sha,
                                       "capture_path": str(capture_path), "capture_sha256": sha256_hex(capture)}))
    output = tmp_path / "review.json"
    directory = tmp_path / "evidence"
    args = ["review-cohort-budget", "--store", str(store.root), "--inputs", str(inputs),
            "--directory", str(directory), "--out", str(output)]
    if foreign_environment:
        with pytest.raises(ValueError, match="PLAN_SCOPE_INVALID"):
            main(args)
        assert not directory.exists()
        return
    assert main(args) == 0
    report = json.loads(output.read_bytes())
    assert report["version"] == RELEASES[side] and report["source_attempt"] == scope["attempt_id"]
    assert report["evidence_draft_status"] == "COMPLETED" and report["data_origin"] == "EXAMPLE"
    assert report["gaps"] and not report["official_execution"] and not report["whole_scope_complete"]
    assert all(sha256_hex((directory / row["name"]).read_bytes()) == row["sha256"] for row in report["artifacts"])
    assert not list(store.iter_kind("EVD"))
