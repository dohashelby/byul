"""Source-correct Runtime phase specimens, never actual deployment receipts."""
from copy import deepcopy
from dataclasses import replace
import json
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_field_review import _normal_phase_delivery,review_field_case
from guard_sglang.native_a.sglang_reuse_a_sampling_trials import review_sampling_case
from test_native_a_field_review import trial as field_trial
from test_native_a_reused_executor import trial as reused_trial
from test_native_a_sampling_trials import setup as sampling_trial


@pytest.mark.parametrize('kind',['REQ-08','SUP-08','REQ-10'])
@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_phase_contract_consumed_without_claiming_independent_worker_or_recipient(kind,version,tmp_path):
    if kind=='REQ-10':
        plan,expected,pol,send,sent=sampling_trial(tmp_path,version);name='normal-before'
        original=send(type('Owned',(),dict(case_id=name,case_binding_sha256=plan.binding(name,expected),
            body_sha256=sha256_hex(canonical_json(plan.body(name))),body=plan.body(name),path=plan.scope['path']))())
        rows=[json.loads(line) for line in original.journal.splitlines()]
        assert _normal_phase_delivery(rows)
        reviewed=review_sampling_case(plan,name,original,expected=expected)
        assert reviewed['qualified'] and reviewed['normal_completed']
    else:
        if kind=='REQ-08':plan,expected,originals,caps,path=reused_trial(tmp_path,version)
        else:plan,expected,originals,caps=field_trial(version)
        name='0-before';rows=[json.loads(line) for line in originals[name].splitlines()]
        assert _normal_phase_delivery(rows)
        reviewed=review_field_case(plan,name,originals[name],expected=expected,capture=caps[name])
        assert reviewed['qualified'] and reviewed['decision']=='normal_completed'
    assert rows[0]['delivery']['attempted'] is False and rows[1]['delivery']['attempted'] is True


@pytest.mark.parametrize('damage',['old-true-true','both-false','integer-bools','start-response','final-response','reversed','duplicate-phase','not-allowed'])
def test_wrong_source_phase_and_delivery_do_not_qualify_normal_http_or_policy(damage,tmp_path):
    plan,expected,originals,caps,path=reused_trial(tmp_path)
    rows=[json.loads(line) for line in originals['0-before'].splitlines()]
    if damage=='old-true-true':rows[0]['delivery']['attempted']=True
    elif damage=='both-false':rows[1]['delivery']['attempted']=False
    elif damage=='integer-bools':rows[0]['delivery']['attempted']=0;rows[1]['delivery']['attempted']=1
    elif damage=='start-response':rows[0]['delivery']['response']='completed'
    elif damage=='final-response':rows[1]['delivery']['response']='none'
    elif damage=='reversed':rows.reverse()
    elif damage=='duplicate-phase':rows[0]['phase']='final'
    else:rows[0]['decision']['result']='INVALID'
    assert not _normal_phase_delivery(rows)
    raw=b'\n'.join(canonical_json(row) for row in rows)
    cap=replace(caps['0-before'],journal_sha256=sha256_hex(raw))
    result=review_field_case(plan,'0-before',raw,expected=expected,capture=cap)
    assert result['qualified'] is False and result['decision']!='normal_completed'
