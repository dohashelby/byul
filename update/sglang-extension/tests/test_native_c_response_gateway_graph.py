"""Original collector/Guard graph + EXAMPLE actor metadata, no real requests.

    The source library and synthetic client have no actual independent socket.
    Original verdicts are replayed, not promoted by this metadata supplement.
"""
from copy import deepcopy
from pathlib import Path
import json,base64
import pytest
from guard.models import Evidence,canonical_json,sha256_hex,load_pack
from guard.adapters.openai_engine import SGLangAdapter
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from guard.store.packs import put_pack
from tests.builders import ROOT,T0
from tests.test_kubernetes_routes import GENERAL
from test_native_c_response_gateway_join import originals
from guard_sglang.native_c.response_execution import OwnedResponseContentExecutor,PROFILE
from guard_sglang.native_c.response_gateway_probe import (
    create_response_gateway_transport,attach_response_gateway_observer,review_response_gateway_report,ARTIFACT)
from guard_sglang.native_c.role_probe import read_probe_receipt


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['normal','missing_artifact','other_attempt','promoted_actor','preparation_bytes_changed'])
@pytest.mark.parametrize('full_socket',[False,True])
def test_same_case_source_and_header_originals_replay_through_original_EVD_RES_RPT(tmp_path,version,state,full_socket):
    args,descriptor,gate_prepared,gate_raw,recordings,world=originals(tmp_path,version,include_world=True,full_socket=full_socket)
    pack=load_pack(ROOT/'packs/PACK-BASELINE');env=args['env'];pol=args['policy'];plan=args['plan'];check=args['check']
    bodies={'policy':canonical_json(pol.to_dict()),'plan':canonical_json(plan.to_dict()),
        'target':canonical_json(args['target']),'route':canonical_json(args['route_target']),'protocol':args['protocol_raw']}
    for name,raw in bodies.items():(tmp_path/(name+'-original.json')).write_bytes(raw)
    cfg={'profile':PROFILE,'policy':str(tmp_path/'policy-original.json'),'policy_sha256':sha256_hex(bodies['policy']),
        'selected_plan':str(tmp_path/'plan-original.json'),'selected_plan_raw_sha256':sha256_hex(bodies['plan']),
        'target_raw_sha256':sha256_hex(bodies['target']),'target_sha256':sha256_hex(canonical_json(args['target'])),
        'protocol_source':str(tmp_path/'protocol-original.json'),'protocol_source_sha256':sha256_hex(bodies['protocol']),
        'attempt_id':args['attempt_id'],'route_target_raw_sha256':sha256_hex(bodies['route']),
        'upstream':{'target':str(tmp_path/'target-original.json'),'endpoint':args['endpoint'],'request_timeout':1,
            'route_target':str(tmp_path/'route-original.json'),'allowed_key_env':'EXAMPLE_ACTOR_KEY'}}
    draft=OwnedResponseContentExecutor(cfg,runner=world.runner,environ={'EXAMPLE_ACTOR_KEY':GENERAL}).run(
        check,env,pol.values['REQ-13'],SGLangAdapter(),tmp_path/'capture')
    before=deepcopy(draft.observations)
    transport,_=create_response_gateway_transport(selection=args,runner=world.runner)
    transport.base.receipts=[read_probe_receipt(r,descriptor['scope']) for r in recordings] # own EXAMPLE metadata only
    expected={c:'general' for c in descriptor['gateway_cases']}
    attach_response_gateway_observer(draft,transport=transport,descriptor=descriptor,gateway_raw=gate_raw,
        gateway_prepared=gate_prepared,expected_subjects=expected,selection=args,workdir=tmp_path/'capture')
    assert draft.observations==before
    actor=next(a for a in draft.artifacts if a.name==ARTIFACT);packet=json.loads(actor.path.read_bytes())
    if state=='other_attempt':packet['descriptor']['scope']['attempt_sha256']='0'*64
    if state=='promoted_actor':packet['join']['actual_organizational_issuer_verified']=True
    if state=='preparation_bytes_changed':
        changed=json.loads(base64.b64decode(packet['gateway_preparation_b64']))
        packet['gateway_preparation_b64']=base64.b64encode(canonical_json(changed)).decode()
    actor.path.write_bytes(canonical_json(packet))
    store=Store(tmp_path/'store');put_pack(store,pack.path)
    for obj in (env,pol,plan):store.put(obj)
    artifacts=[]
    for item in draft.artifacts:
        if state=='missing_artifact' and item.name==ARTIFACT:continue
        blob=store.put_artifact(item.path.read_bytes());artifacts.append({'name':item.name,'path':blob.path,
            'sha256':blob.sha256,'bytes':blob.bytes,'collected_at':T0,'collector':item.collector})
    evd=Evidence(id='EVD-EXAMPLE-response-gateway',created_at=T0,data_origin='EXAMPLE',plan=plan.ref(),
        check_id=check.id,side='single',environment=env.ref(),execution={'status':draft.status,'attempt_id':args['attempt_id']},
        normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal()
    store.put(evd);result,=judge_plan(store,pack,plan,as_of=T0,attempt_id=args['attempt_id'])
    report=build_report(store,pack,plan,as_of=T0,attempt_id=args['attempt_id']);store.put(report)
    if state!='normal':
        with pytest.raises(ValueError):review_response_gateway_report(store,report.ref(),evd.ref(),route_target=args['route_target'])
    else:
        value=review_response_gateway_report(store,report.ref(),evd.ref(),route_target=args['route_target'])
        assert value['original_security_verdict']==result.verdicts.security.value
        assert value['gateway_join']['all_selected_cases_have_gate_returns']
        assert not value['gateway_join']['all_source_pair_contexts_correlated']
        assert not value['actual_actor_authority_verified'] and not value['whole_check_verified']
        assert not value['official_report']
