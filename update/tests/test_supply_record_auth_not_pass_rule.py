"""2026-12-04 user decision: supply record authentication is not a PASS condition (PACK-BASELINE@40).

SUP-07·09·10·11·12·LIF-01 keep collecting `supply_boot_record_authenticated` and keep every
other PASS condition and FAIL rule. Their PASS stands on an unauthenticated producer record
inside the tested Pod, so the evidence stays at most DECLARED and the pack limitation
"기록 생산자 미인증" is carried into every report that selects them.
"""
from hashlib import sha256
import json
from pathlib import Path

import pytest

from guard.judges.rule_table import RuleTableJudge
from guard.models import Verdict, load_pack
from tests.builders import evidence
from tools import campaign_config as campaign

ROOT = Path(__file__).resolve().parents[1]
PACK = load_pack(ROOT / "packs/PACK-BASELINE")
CHANGED = {"LIF-01": 8, "SUP-07": 9, "SUP-09": 8, "SUP-10": 7, "SUP-11": 8, "SUP-12": 8}
JUDGED = tuple(sorted(CHANGED))  # rules use no policy values; input contracts are legacy for these
KEPT_PASS_RULES = [
    {"obs": "supply_boot_complete", "op": "eq", "value": True},
    {"obs": "supply_boot_normal_verified", "op": "eq", "value": True},
    {"obs": "supply_boot_change_applied", "op": "eq", "value": True},
    {"obs": "supply_boot_violations", "op": "empty"},
    {"obs": "supply_boot_missing", "op": "empty"},
]
KEPT_FAIL_RULES = [{"obs": "supply_boot_violations", "op": "nonempty"}]
LIMITATION = "기록 생산자 미인증"


def observations(**changes):
    values = {"supply_boot_sessions": [{"role": "normal"}, {"role": "challenge"}],
              "supply_boot_violations": [], "supply_boot_missing": [],
              "supply_boot_complete": True, "supply_boot_normal_verified": True,
              "supply_boot_change_applied": True, "supply_boot_record_authenticated": False,
              "supply_boot_native_consumption": [], "supply_boot_change": {"applied": True}}
    values.update(changes)
    return {key: {"value": value, "collected": True} for key, value in values.items()}


def test_pack_40_drops_only_the_record_authentication_pass_rule():
    # @41 (SUP-03, SUP-04 rules) keeps these six definitions unchanged.
    assert PACK.manifest.revision >= 40
    for cid, revision in CHANGED.items():
        check = PACK.checks[cid]
        assert check.revision == revision and check.executor == "supply_boot"
        assert check.judge.plugin == "rule_table"
        assert check.judge.params["pass_when_all"] == KEPT_PASS_RULES
        assert check.judge.params["fail_when_any"] == KEPT_FAIL_RULES
        # The observation is still required and recorded.
        assert {(row.key, row.type) for row in check.required_observations} >= {("supply_boot_record_authenticated", "bool")}
        notes = [note for note in check.limitations if note.startswith(LIMITATION)]
        assert len(notes) == 1 and "DECLARED" in notes[0] and "supply_boot_record_authenticated" in notes[0]
        assert not any("기록 생산자 인증이 없어 PASS에 도달하지 않는다" in note for note in check.limitations)


@pytest.mark.parametrize("cid", JUDGED)
def test_unauthenticated_supply_record_passes_while_authentication_false_is_recorded(cid):
    check = PACK.checks[cid]
    evd = evidence(check_id=cid, observations=observations())
    out = RuleTableJudge().judge(check, evd, check.judge.params, {})
    assert out.verdicts["security"] == Verdict.PASS
    assert evd.observations["supply_boot_record_authenticated"].collected is True
    assert evd.observations["supply_boot_record_authenticated"].value is False
    assert not any("supply_boot_record_authenticated" in reason for reason in out.reasons)
    assert any(note.startswith(LIMITATION) for note in check.limitations)


@pytest.mark.parametrize("cid", JUDGED)
def test_other_pass_conditions_and_the_fail_rule_are_unchanged(cid):
    check = PACK.checks[cid]
    judge = RuleTableJudge()
    violated = judge.judge(check, evidence(check_id=cid, observations=observations(
        supply_boot_violations=[{"reason": "unapproved_bytes_consumed"}])), check.judge.params, {})
    assert violated.verdicts["security"] == Verdict.FAIL
    for changes in ({"supply_boot_missing": ["challenge:boot_record_unavailable"]}, {"supply_boot_complete": False},
                    {"supply_boot_normal_verified": False}, {"supply_boot_change_applied": False}):
        out = judge.judge(check, evidence(check_id=cid, observations=observations(**changes)), check.judge.params, {})
        assert out.verdicts["security"] != Verdict.PASS, changes


def test_decision_chain_carries_every_amendment_onto_pack_40_without_new_values():
    current = PACK.ref().model_dump(mode="json")
    assert campaign.decision_chain_reaches(current)
    names = [path.name for path in campaign.ENTERPRISE_DECISIONS]
    index = names.index("mvp-enterprise-policy-20261204.json")
    last, before = (json.loads(campaign.ENTERPRISE_DECISIONS[i].read_bytes()) for i in (index, index - 1))
    assert last["status"] == "CONFIRMED" and last["authority"]["decided_by"] == "user"
    assert last["decisions"] == [] and last["engine_executed"] is False
    # @40 amendment; the later @41 amendment (SUP-03, SUP-04) carries the chain onto the current pack.
    assert last["pack_ref"] == {"kind": "PACK", "id": "PACK-BASELINE", "revision": 40,
                                "sha256": "b7d4aa14315506a2cdf3f2a74d871b8c968b3082a8e5abe7d1678af7e47a3197"}
    assert last["previous_pack_ref"] == before["pack_ref"]
    assert last["base_document"]["file_sha256"] == sha256(campaign.ENTERPRISE_DECISIONS[index - 1].read_bytes()).hexdigest()
    assert {row["check_id"] for row in last["pack_changes"]} == set(CHANGED)
    assert not campaign.decision_chain_reaches(before["pack_ref"])


def test_decision_chain_refuses_an_unrecorded_pack_change(tmp_path):
    old = {"kind": "PACK", "id": "PACK-EXAMPLE", "revision": 1, "sha256": "a" * 64}
    new = {**old, "revision": 2, "sha256": "b" * 64}

    def chain(*documents):
        paths, previous = [], None
        for index, document in enumerate(documents):
            if previous is not None:
                document = {**document, "base_document": {"file_sha256": sha256(previous.read_bytes()).hexdigest()}}
            path = tmp_path / f"chain-{len(list(tmp_path.iterdir()))}-{index}.json"
            path.write_text(json.dumps(document))
            paths.append(path)
            previous = path
        return tuple(paths)

    base = {"status": "CONFIRMED"}
    first = {"status": "CONFIRMED", "pack_ref": old}
    assert campaign.decision_chain_reaches(old, chain(base, first, {"status": "CONFIRMED", "pack_ref": old}))
    assert not campaign.decision_chain_reaches(new, chain(base, first, {"status": "CONFIRMED", "pack_ref": new}))
    carried = chain(base, first, {"status": "CONFIRMED", "pack_ref": new, "previous_pack_ref": old})
    assert campaign.decision_chain_reaches(new, carried)
    assert not campaign.decision_chain_reaches(old, carried)
    assert not campaign.decision_chain_reaches(new, chain(base, first, {"status": "DRAFT", "pack_ref": new,
                                                                         "previous_pack_ref": old}))
    tampered = chain(base, first, {"status": "CONFIRMED", "pack_ref": new, "previous_pack_ref": old})
    tampered[1].write_text(json.dumps({**first, "base_document": {"file_sha256": "0" * 64}}))
    assert not campaign.decision_chain_reaches(new, tampered)
