"""Selected missing-evidence diagnostics in original Guard artifact metadata."""
import json
import pytest
from guard.models import canonical_json
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import decode_key
from test_native_a_response_identity import observer,note,insufficient_report
from test_native_a_reused_collection import setup,original_objects
from test_native_a_field_inputs import check,values


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('mode',['missing-source','mismatch'])
def test_same_request_mismatch_and_source_missing_stay_distinct_in_Guard_report(version,mode,tmp_path,monkeypatch):
    pack,env,pol,guard_plan=original_objects(version)
    updates=dict(plan_ref=guard_plan.ref().model_dump(mode='json'),policy_ref=pol.ref().model_dump(mode='json'),
        environment_ref=env.ref().model_dump(mode='json'),attempt_id='EXAMPLE-reused-collection')
    plan,col,ex,_,events=setup(tmp_path,monkeypatch,version,scope_updates=updates)
    before=col.snapshot();assert 'engine_response_identity_cases' not in before
    _,key,_=decode_key(col.private_session_original);relay,binding,obs=observer(col.prepared,key);send=col.send_case
    def observed(request):
        original=send(request)
        if not request.case_id.endswith('challenge'):
            engine_id='own-native-'+request.case_id if mode=='missing-source' else 'OTHER-native'
            note(relay,binding,request,col.prepared['cohort_selection_scopes'][request.case_id],original.journal,engine_id)
        return original
    col.send_case=observed;col.bind_response_identity(lambda *a:canonical_json(obs.snapshot()),lambda **kw:None)
    draft=ex.run(check('REQ-08'),env,values('REQ-08'),None,tmp_path/'draft')
    report=json.loads(draft.artifacts[0].path.read_bytes());rows=report['collection']['engine_response_identity_cases']
    assert set(rows)==set(col.prepared['cohort_selection_scopes'])
    for row in rows.values():
        assert row['identity_consistent'] is (mode=='missing-source') and row['source_qualified'] is False
        gap='response_id_installed_source_process_readback_unqualified' if mode=='missing-source' else 'engine_response_id_native_membership_mismatch'
        assert row['gaps'][0]==gap
    insufficient_report(draft,ex,pack,env,pol,guard_plan,tmp_path)
    copied=col.snapshot();copied['engine_response_identity_cases'].clear()
    assert col.snapshot()['engine_response_identity_cases'] and events.count('seal-once')==1
    assert 'OTHER-native' not in str(report) and 'own-native-' not in str(report)
