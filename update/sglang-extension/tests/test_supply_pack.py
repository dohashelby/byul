"""The explicit SUP-04 draft preserves the original definition and verdict semantics."""

import json
from pathlib import Path

from guard.judges.rule_table import RuleTableJudge
import pytest

from guard.adapters.engine_provider import get_provider
from guard.models import Evidence, canonical_json, load_pack, sha256_hex
from guard_sglang.cli import main
from tests.builders import evidence


def test_separate_supply_draft_can_judge_complete_missing_and_unapproved_observations(tmp_path):
    original = Path(__file__).resolve().parents[2] / "packs" / "PACK-BASELINE"
    target, receipt = (tmp_path / name for name in ("supply-pack", "receipt.json"))
    assert main(["prepare-sup04-pack", "--baseline-pack", str(original), "--directory", str(target),
                 "--out", str(receipt)]) == 0
    baseline, staged = load_pack(original), load_pack(target)
    assert json.loads(receipt.read_bytes())["pack"] == staged.ref().model_dump(mode="json")
    assert staged.manifest.engines == ["sglang"] and not staged.reviewed
    assert list(staged.checks) == list(baseline.checks)
    assert all(definition == baseline.checks[key] for key, definition in staged.checks.items() if key != "SUP-04")
    check, prior = staged.checks["SUP-04"], baseline.checks["SUP-04"]
    assert (check.question, check.challenge_steps, check.normal_control, check.satisfied_if, check.fail_criteria) == (
        prior.question, prior.challenge_steps, prior.normal_control, prior.satisfied_if, prior.fail_criteria)

    def grade(complete, unapproved):
        facts = {"running_image_identity_verified": True, "running_image_approved": True,
                 "running_image_unapproved": False, "supply_execution_scope_complete": complete,
                 "supply_execution_unapproved_used": unapproved}
        reference = evidence(check_id=check.id,
                             observations={key: {"value": v, "collected": True} for key, v in facts.items()})
        observed = Evidence.model_validate({**reference.to_dict(),
            "challenges": [{"step": step, "attempted": complete} for step in check.challenge_steps]}).seal()
        return RuleTableJudge().judge(check, observed, check.judge.params, {}).verdicts["security"].value

    assert grade(False, False) == "UNKNOWN"
    assert grade(True, False) == "PASS"
    assert grade(True, True) == "FAIL"


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
def test_installation_differences_do_not_imply_the_change_was_used(version):
    approved = {"kind": "approved", "schema": "guard-sglang-sup04-installation/1", "version": version,
                "launch_argv_sha256": "a" * 64, "package_entries": {"b" * 64: "a" * 64}, "mount_entries": {}}
    actual = {**approved, "kind": "observed", "launch_argv_sha256": "b" * 64}
    provider = get_provider("sglang")
    lhs, rhs = map(canonical_json, (approved, actual))
    outcome = provider.evidence_contract("sglang_owned_supply_installation_review", lhs, rhs, version=version,
                 approval_sha256=sha256_hex(lhs), observation_sha256=sha256_hex(rhs))
    assert outcome["changed"] == ["launch"] and not outcome["inventory_matches"]
    assert outcome["unapproved_configuration_used"] is None and not outcome["whole_scope_complete"]
    with pytest.raises(ValueError, match="ORIGINAL_CHANGED"):
        provider.evidence_contract("sglang_owned_supply_installation_review", lhs, rhs, version=version,
            approval_sha256=sha256_hex(rhs), observation_sha256=sha256_hex(rhs))
