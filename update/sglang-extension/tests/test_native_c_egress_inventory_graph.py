"""Existing Guard graph and selected source inputs, never actual flow effects."""
from copy import deepcopy
from pathlib import Path
import json
import pytest
from guard.models import Evidence,canonical_json,sha256_hex,load_pack
from guard.executors.base import EvidenceDraft
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from guard.store.packs import put_pack
from tests.builders import ROOT,T0,environment,policy
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION
from guard_sglang.native_c.egress_inputs import (
    attach_egress_inventory_inputs,review_egress_inventory_input_report,INVENTORY_ARTIFACT)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['normal','missing_artifact','different_attempt','promoted_flow','invalid_source_namespace'])
def test_selected_inventory_original_replays_on_original_Guard_graph_without_qualifying_traffic(tmp_path,version,state):
    pack=load_pack(ROOT/'packs/PACK-BASELINE');check=pack.checks['PLT-07']
    env=environment(engine={'name':'sglang','version':version,'image_digest':'example/sglang@sha256:'+'a'*64},
        model={'id':MODEL_ID,'revision':MODEL_REVISION},runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    target=json.loads(Path(__file__).with_name('test_native_c_target_example.json').read_bytes())
    target.update(environment_ref=env.ref().model_dump(mode='json'),lab=False)
    pol=policy(pack.ref(),scope={'include':['PLT-07']},values={'PLT-07':{'forbidden_protocol':'tcp','forbidden_operation':'connect'}})
    plan=select(pack,[env],pol);attempt='EXAMPLE-egress-inventory-graph'
    items=[]
    if state=='invalid_source_namespace':
        items=[{'metadata':{'uid':'EXAMPLE-uid','namespace':{'unexpected':'EXAMPLE-private-metadata'}},
            'spec':{'nodeName':target['kubernetes']['engine']['node']},'status':{'phase':'Running',
            'containerStatuses':[{'name':'cilium-agent','ready':True,'imageID':'example/cilium@sha256:'+'b'*64,
                'containerID':'containerd://'+'c'*64}]}}]
    raw=canonical_json({'apiVersion':'v1','kind':'PodList','metadata':{'resourceVersion':'EXAMPLE-1'},'items':items})
    namespace=target['kubernetes']['engine']['namespace']
    comparisons=[{'name':name,'stage':'runtime','destination':'tcp://receiver.'+namespace+'.svc:'+str(port),
        'protocol':'tcp','operation':'connect','expected':expected,'approval_sha256':'d'*64}
        for name,port,expected in [('owned-allow',7777,'allow'),('owned-deny',7778,'deny')]]
    draft=EvidenceDraft(status='COMPLETED',data_origin='EXAMPLE',normal_control={'attempted':False,'succeeded':None},
        challenges=[{'step':step,'attempted':False} for step in check.challenge_steps],
        observations={o.key:{'value':None,'collected':False} for o in check.required_observations})
    before=deepcopy(draft.observations)
    args=dict(check=check,env=env,target=target,policy=pol,plan=plan,attempt_id=attempt,session='a'*32,
        flow_inventory_raw=raw,flow_inventory_sha256=sha256_hex(raw),comparisons=comparisons,workdir=tmp_path/'capture')
    if state=='invalid_source_namespace':
        with pytest.raises(ValueError,match='C_EGRESS_SELECTED_NATIVE_INVENTORY_REQUIRED'):
            attach_egress_inventory_inputs(draft,**args)
        assert not (tmp_path/'capture').exists() and not draft.artifacts and draft.observations==before
        return
    assert attach_egress_inventory_inputs(draft,**args) is draft and draft.observations==before
    with pytest.raises(ValueError,match='ALREADY_ATTACHED'):attach_egress_inventory_inputs(draft,**args)
    item,=draft.artifacts;packet=json.loads(item.path.read_bytes())
    if state=='different_attempt':packet['scope']['attempt_id']='EXAMPLE-other-attempt'
    if state=='promoted_flow':packet['actual_flow_or_DNS_received']=True
    item.path.write_bytes(canonical_json(packet))
    store=Store(tmp_path/'store');put_pack(store,pack.path)
    for obj in (env,pol,plan):store.put(obj)
    artifacts=[]
    if state!='missing_artifact':
        blob=store.put_artifact(item.path.read_bytes());artifacts.append({'name':INVENTORY_ARTIFACT,'path':blob.path,
            'sha256':blob.sha256,'bytes':blob.bytes,'collected_at':T0,'collector':item.collector})
    evd=Evidence(id='EVD-EXAMPLE-egress-inputs',created_at=T0,data_origin='EXAMPLE',plan=plan.ref(),
        check_id=check.id,side='single',environment=env.ref(),execution={'status':draft.status,'attempt_id':attempt},
        normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal()
    store.put(evd);result,=judge_plan(store,pack,plan,as_of=T0,attempt_id=attempt)
    report=build_report(store,pack,plan,as_of=T0,attempt_id=attempt);store.put(report)
    kwargs=dict(target=target,flow_inventory_raw=raw,flow_inventory_sha256=sha256_hex(raw))
    if state!='normal':
        with pytest.raises(ValueError):review_egress_inventory_input_report(store,report.ref(),evd.ref(),**kwargs)
    else:
        value=review_egress_inventory_input_report(store,report.ref(),evd.ref(),**kwargs)
        assert value['original_security_verdict']==result.verdicts.security.value!='PASS'
        assert value['selected_input_metadata_replayed'] and not value['official_report']
        assert not value['actual_flow_or_DNS_received'] and not value['actual_permission_or_enforcement_verified']
        assert not value['whole_check_verified']
    assert draft.observations==before
