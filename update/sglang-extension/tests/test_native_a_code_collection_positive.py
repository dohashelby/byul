"""Own inert callback/fork/witness composition only, no actual engine or HTTP.

Reuses the existing private EXAMPLE fixture. Source pins/reader/approval caps are
declared unit inputs; real fixed-source preflight and field admission remain
separate. No original source/evidence is relabelled as a current GPU result.
"""
import json
import pytest
from guard.models import DataOrigin
from test_native_a_reused_collection import setup
from test_native_a_field_inputs import check,values


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_sup08_live_factory_six_own_cases_once_capture_and_same_private_native_code_receipts(version,tmp_path,monkeypatch):
    plan,collector,executor,env,events=setup(tmp_path,monkeypatch,version,identifier='SUP-08')
    draft=executor.run(check('SUP-08'),env,values('SUP-08'),None,tmp_path/'draft')
    report=json.loads(draft.artifacts[0].path.read_bytes())
    assert events==['send:'+n for n in plan.cases]+['seal-once']
    assert len(collector.captures)==6 and len(collector.normal_receipts)==4
    for name,receipt in collector.normal_receipts.items():
        assert receipt['normal_code_bound_to_approval'] is True
        assert len(receipt['normal_code_receipt_sha256'])==64
        assert receipt['original_reference']['gateway_native_identity_consistent'] is True
        assert receipt['device_execution_verified'] is receipt['weight_revision_verified'] is False
    assert report['strict_scope_closed'] is True and report['resolved_fields']==plan.fields
    assert draft.normal_control.succeeded is True and draft.data_origin==DataOrigin.EXAMPLE
    assert report['whole_scope_complete'] is False
    assert report['conditional_allowed_profile']['allowed_profile_tested'] is False
    assert any(not step.attempted for step in draft.challenges)
    with pytest.raises(ValueError):executor.run(check('SUP-08'),env,values('SUP-08'),None,tmp_path/'second')
    assert events.count('seal-once')==1 and len([e for e in events if e.startswith('send:')])==6
