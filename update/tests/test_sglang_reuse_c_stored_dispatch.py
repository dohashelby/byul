"""Approved same-owner dispatch API; EXAMPLE callbacks, no HTTP/engine/clock change."""
from copy import deepcopy
from datetime import timedelta
import subprocess

import pytest

from guard.models import canonical_json,sha256_hex
from tests.test_sglang_reuse_c_stored_lifetime import fixture,response
from tools import sglang_reuse_c_stored_lifetime as lifetime


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exact_create_response_id_to_one_get_without_changing_four_event_proof(version):
    _,env,scope,binding=fixture(version)
    obj=lifetime.OwnedNormalResponseFixture(env=env,scope=scope,api_model=env.model.id,native_observation=True)
    assert obj.preflight_create()['ready_for_create_plan'];calls=[]
    create=obj.create_request()
    def sender(plan):calls.append(deepcopy(plan));return response(create,env.model.id),200
    raw,status=obj.dispatch_once(create,sender);obj.accept_create(raw,status=status,**binding)
    get=obj.get_request();received_id=__import__('json').loads(raw)['id']
    assert get['path']=='/v1/responses/'+received_id
    raw,status=obj.dispatch_once(get,sender);proof=obj.accept_get(raw,status=status,**binding)
    assert len(calls)==2 and len(proof['history'])==4 and proof['fixture_state']=='DONE'
    assert not proof['effective_principal_verified'] and not proof['object_authorization_verified']
    diagnostic=obj.dispatch_diagnostic()
    assert diagnostic['callback_entered'] and diagnostic['outcome']=='RETURNED'
    assert not diagnostic['HTTP_effect_verified'] and not diagnostic['retry_authorized']
    assert received_id.encode() not in canonical_json(diagnostic)
    with pytest.raises(ValueError):obj.dispatch_once(get,sender)
    assert len(calls)==2


@pytest.mark.parametrize('phase',['POST','GET'])
@pytest.mark.parametrize('relation',['BEFORE_START','AFTER_END'])
def test_clock_is_rechecked_after_plan_before_transport_and_never_auto_rebased(monkeypatch,phase,relation):
    obj,env,scope,binding=fixture();create=obj.create_request()
    if phase=='GET':
        obj.accept_create(response(create,env.model.id),status=200,**binding);plan=obj.get_request()
    else:plan=create
    now=lifetime.stamp(scope['validity_start'])-timedelta(seconds=1) if relation=='BEFORE_START' else lifetime.stamp(scope['validity_end'])+timedelta(seconds=1)
    monkeypatch.setattr(lifetime,'utcnow',lambda:now);calls=[]
    with pytest.raises(ValueError,match='WINDOW_EXPIRED') as caught:obj.dispatch_once(plan,lambda p:calls.append(p))
    clock=caught.value.fixture_diagnostic;d=caught.value.fixture_dispatch_diagnostic
    assert clock['stage']==('dispatch_create' if phase=='POST' else 'dispatch_get')
    assert clock['window_relation']==relation and clock['request_plan_issued']
    assert not clock['new_fixture_candidate_before_any_plan'] and not clock['wall_clock_direction_verified']
    assert not d['callback_entered'] and d['outcome']=='ERROR' and calls==[]
    monkeypatch.setattr(lifetime,'utcnow',lambda:lifetime.stamp(scope['validity_end']))
    with pytest.raises(ValueError):obj.dispatch_once(plan,lambda p:calls.append(p))
    assert calls==[]


@pytest.mark.parametrize('phase',['POST','GET'])
def test_uncertain_original_transport_error_invalidates_without_replay_or_changed_exception(phase):
    obj,env,scope,binding=fixture();create=obj.create_request()
    if phase=='GET':obj.accept_create(response(create,env.model.id),status=200,**binding);plan=obj.get_request()
    else:plan=create
    calls=[];original=subprocess.CalledProcessError(1,['EXAMPLE-private-command'])
    def sender(p):calls.append(p);raise original
    with pytest.raises(subprocess.CalledProcessError) as caught:obj.dispatch_once(plan,sender)
    assert caught.value is original and original.returncode==1
    d=original.fixture_dispatch_diagnostic
    assert d['callback_entered'] and d['error_type']=='CalledProcessError' and not d['HTTP_effect_verified']
    assert b'EXAMPLE-private-command' not in canonical_json(d)
    with pytest.raises(ValueError):obj.dispatch_once(plan,sender)
    assert len(calls)==1
    assert obj.dispatch_diagnostic()['callback_may_have_started_in_lifetime']
    assert phase in obj.dispatch_diagnostic()['prior_callback_methods']


def test_successful_callback_cannot_be_dispatched_twice_before_capture_acceptance():
    obj,env,scope,binding=fixture();plan=obj.create_request();calls=[]
    def sender(p):calls.append(p);return response(plan,env.model.id),200
    obj.dispatch_once(plan,sender)
    with pytest.raises(ValueError,match='DISPATCH_REPLAY'):obj.dispatch_once(plan,sender)
    assert len(calls)==1


@pytest.mark.parametrize('change',['id','path','owner','scope','body'])
def test_mutated_bound_plan_never_reaches_transport(change):
    obj,env,scope,binding=fixture();plan=obj.create_request();changed=deepcopy(plan);calls=[]
    if change=='id':changed['body']['request_id']='resp_byul_req06_'+'f'*65
    elif change=='path':changed['path']='/v1/responses/other'
    elif change=='owner':changed['owner_principal_sha256']='0'*64
    elif change=='scope':changed['scope_sha256']='0'*64
    else:changed['body']['store']=False
    with pytest.raises(ValueError,match='DISPATCH_PLAN_CHANGED'):obj.dispatch_once(changed,lambda p:calls.append(p))
    assert calls==[]
    with pytest.raises(ValueError):obj.dispatch_once(plan,lambda p:calls.append(p))


@pytest.mark.parametrize('raw,status',[(b'',True),('not-bytes',200),(b'a'*131073,200)])
def test_invalid_callback_result_blocks_same_effect_retransmission(raw,status):
    obj,env,scope,binding=fixture();plan=obj.create_request();calls=[]
    def sender(p):calls.append(p);return raw,status
    with pytest.raises(ValueError,match='TRANSPORT_RESULT_INVALID'):obj.dispatch_once(plan,sender)
    with pytest.raises(ValueError):obj.dispatch_once(plan,sender)
    assert len(calls)==1


def test_failed_create_capture_never_issues_get_of_another_object():
    obj,env,scope,binding=fixture();plan=obj.create_request()
    raw,status=obj.dispatch_once(plan,lambda p:(canonical_json({'id':'other'}),200))
    with pytest.raises(ValueError,match='CREATION_UNVERIFIED'):obj.accept_create(raw,status=status,**binding)
    with pytest.raises(ValueError):obj.get_request()


def test_dispatch_diagnostic_copy_cannot_renew_or_mutate_fixture():
    obj,env,scope,binding=fixture();plan=obj.create_request();raw=response(plan,env.model.id)
    obj.dispatch_once(plan,lambda p:(raw,200));d=obj.dispatch_diagnostic();d['retry_authorized']=True
    assert not obj.dispatch_diagnostic()['retry_authorized']
    with pytest.raises(ValueError):obj.dispatch_once(plan,lambda p:(raw,200))


@pytest.mark.parametrize('cycle',['R46','R47-scope-dev'])
def test_static_operator_review_accepts_explicit_development_cycle_without_execution(tmp_path,cycle):
    from tests.test_sglang_reuse_c_stored_operator_contract import BRIDGE_SOURCE,DRIVER_SOURCE
    from tools.sglang_reuse_c_stored_operator_contract import review
    def save(name,source):
        p=tmp_path/name;p.write_text(source,encoding='utf-8');return {'path':str(p),'sha256':sha256_hex(p.read_bytes())}
    result=review({'schema':'guard-owned-stored-operator-contract-input/1','cycle_id':cycle,
        'bridge':save('bridge.py',BRIDGE_SOURCE.replace('{INPUT_REFS}','{}')),
        'driver':save('driver.py',DRIVER_SOURCE)})
    assert result['cycle_id']==cycle and not result['operator_modules_executed']
    assert result['classification']=='STATIC_SOURCE_ONLY' and not result['producer_authenticated']


@pytest.mark.parametrize('cycle',['R47-scope-admin','R47-scope-dev-extra','R47-scope-dev\n'])
def test_development_label_change_does_not_accept_arbitrary_cycle_syntax(cycle):
    from tools.sglang_reuse_c_stored_operator_contract import review
    with pytest.raises(ValueError,match='C_STORED_OPERATOR_INPUT_INVALID'):
        review({'schema':'guard-owned-stored-operator-contract-input/1','cycle_id':cycle,'bridge':{},'driver':{}})


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_dispatched_native_id_originals_reach_existing_snapshot_product_without_effect_promotion(tmp_path,monkeypatch,version):
    import json
    from pathlib import Path
    from guard.models import load_pack
    from tests.test_sglang_reuse_c_stored_stage import trial_inputs
    from tests.test_sglang_reuse_c_stored_snapshot import executor_for
    from tools.sglang_reuse_c_stored_stage import stage
    cls=lifetime.OwnedNormalResponseFixture
    init,create,get,accept_create,accept_get=cls.__init__,cls.create_request,cls.get_request,cls.accept_create,cls.accept_get
    calls=[]
    def native(self,**kwargs):init(self,**{**kwargs,'native_observation':True})
    def planned(original):
        def build(self):
            plan=original(self);self._example_pending=deepcopy(plan);return plan
        return build
    def accepted(original):
        def capture(self,raw,*,status,**binding):
            def sender(plan):calls.append(deepcopy(plan));return raw,status
            observed,code=self.dispatch_once(self._example_pending,sender)
            return original(self,observed,status=code,**binding)
        return capture
    monkeypatch.setattr(cls,'__init__',native)
    monkeypatch.setattr(cls,'create_request',planned(create));monkeypatch.setattr(cls,'get_request',planned(get))
    monkeypatch.setattr(cls,'accept_create',accepted(accept_create));monkeypatch.setattr(cls,'accept_get',accepted(accept_get))
    env,values,inputs,_=trial_inputs(tmp_path,version,source_assessment=True)
    receipt=stage(inputs,output_dir=tmp_path/'stage')
    cfg=json.loads(Path(receipt['executor_settings']['path']).read_bytes())
    executor,live_calls=executor_for(cfg,values,monkeypatch)
    check=load_pack(Path(__file__).resolve().parents[1]/'packs/PACK-BASELINE').checks['REQ-06']
    draft=executor.run(check,env,values,None,tmp_path/'product')
    assert len(calls)==2 and live_calls==[]
    assert calls[0]['body']['request_id'].startswith('resp_byul_req06_')
    assert calls[1]['path']=='/v1/responses/'+calls[0]['body']['request_id']
    assert draft.status.value=='COMPLETED' and draft.data_origin.value=='EXAMPLE'
    assert not draft.observations['stored_object_owner_verified'].value
    assert not draft.observations['stored_worker_effect_verified'].value
    assert not draft.observations['stored_scope_complete'].value
