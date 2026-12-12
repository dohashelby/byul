"""Original selected case runner with EXAMPLE Gateway/source callback only.

No Gateway listener, kubectl, engine, real issuer or separate reader is used.
The pure source-library events and synthetic client/reader metadata remain
EXAMPLE. This verifies callback/transport/probe/Guard graph code, not effects.
"""
from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path
import json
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
from test_native_c_response_gateway_collection import packet_for
from guard_sglang.native_c.response_execution import PROFILE
from guard_sglang.native_c.response_wire import ObservedResponseContentExecutor
from guard_sglang.native_c.response_native_execution import NativeResponseContentExecutor
from guard_sglang.native_c import response_gateway_collection as collection
from guard_sglang.native_c.response_gateway_execution import (
    GatewayObservation,bind_response_gateway,review_response_gateway_execution_report,ARTIFACT)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['normal','missing_client_key','wrong_open_scope','changed_link','missing_capture','native_missing'])
def test_selected_callback_original_probe_and_same_response_link_reach_Guard(tmp_path,version,state,monkeypatch):
    args,descriptor,prepared,raw,recordings,world=originals(tmp_path,version,include_world=True,full_socket=True)
    bodies={'policy':canonical_json(args['policy'].to_dict()),'plan':canonical_json(args['plan'].to_dict()),
        'target':canonical_json(args['target']),'route':canonical_json(args['route_target']),'protocol':args['protocol_raw']}
    for name,body in bodies.items():(tmp_path/(name+'.json')).write_bytes(body)
    cfg={'profile':PROFILE,'policy':str(tmp_path/'policy.json'),'policy_sha256':sha256_hex(bodies['policy']),
        'selected_plan':str(tmp_path/'plan.json'),'selected_plan_raw_sha256':sha256_hex(bodies['plan']),
        'target_raw_sha256':sha256_hex(bodies['target']),'target_sha256':sha256_hex(canonical_json(args['target'])),
        'protocol_source':str(tmp_path/'protocol.json'),'protocol_source_sha256':sha256_hex(bodies['protocol']),
        'attempt_id':args['attempt_id'],'route_target_raw_sha256':sha256_hex(bodies['route']),
        'upstream':{'target':str(tmp_path/'target.json'),'endpoint':args['endpoint'],'request_timeout':1,
            'route_target':str(tmp_path/'route.json'),'allowed_key_env':'OWN_EXAMPLE_KEY'}}
    selected={sha256_hex(c.encode()):r for c,r in zip(descriptor['gateway_cases'],recordings)}
    opened=[];closed=[];seen=[]
    @contextmanager
    def open_gateway(selection,description):
        assert not world.calls and not world.packets
        assert selection['route_target']==args['route_target'] and description==descriptor
        opened.append(True);current=deepcopy(prepared)
        if state=='wrong_open_scope':current['scope']['attempt_sha256']='0'*64
        try:yield GatewayObservation(current,{c:'general' for c in descriptor['gateway_cases']})
        finally:closed.append(True)
    executor=None
    def runner(argv,**kwargs):
        result=world.runner(argv,**kwargs)
        binding=executor._response_gateway_binding
        if binding.program in argv:
            assert opened and not closed
            requests=json.loads(kwargs['input_bytes'])['requests'];rows=json.loads(result['stdout_bytes'])
            for req,row in zip(requests,rows):
                recording=deepcopy(selected[sha256_hex(req['id'].encode())])
                recording['receipt']['header']['status']=row['outcome']
                recording['receipt']['returned_outcome']=row['outcome']
                if state=='missing_client_key':recording['receipt']['header']=None
                row['sglang_auth_receipt']=recording;seen.append(req['id'])
            result={**result,'stdout_bytes':canonical_json(rows)}
        return result
    def capture(transport,actual,**kwargs):
        assert actual==prepared and seen==descriptor['gateway_cases']
        packet=packet_for(raw,actual)
        if state=='missing_capture':packet['sealed_marker_verified']=False
        return packet,{},{} # attacher independently replays strict original parser
    monkeypatch.setattr(collection,'capture_gateway',capture)
    if state=='native_missing':
        executor=NativeResponseContentExecutor(cfg,collect_native=lambda _:b'',runner=runner,environ={'OWN_EXAMPLE_KEY':GENERAL})
    else:executor=ObservedResponseContentExecutor(cfg,runner=runner,environ={'OWN_EXAMPLE_KEY':GENERAL})
    bind_response_gateway(executor,open_gateway=open_gateway)
    if state=='wrong_open_scope':
        with pytest.raises(ValueError):executor.run(args['check'],args['env'],args['policy'].values['REQ-13'],SGLangAdapter(),tmp_path/'capture')
        assert not world.calls and not world.packets and closed
        with pytest.raises(ValueError):executor.run(args['check'],args['env'],args['policy'].values['REQ-13'],SGLangAdapter(),tmp_path/'capture')
        return
    draft=executor.run(args['check'],args['env'],args['policy'].values['REQ-13'],SGLangAdapter(),tmp_path/'capture')
    assert opened==closed==[True] and seen==descriptor['gateway_cases']
    assert len(world.packets)==len(seen)*2 # exact original engine+Gateway cases, no retries
    count=len(world.packets)
    with pytest.raises(ValueError):executor.run(args['check'],args['env'],args['policy'].values['REQ-13'],SGLangAdapter(),tmp_path/'capture')
    assert len(world.packets)==count
    link=next(a for a in draft.artifacts if a.name==ARTIFACT)
    if state=='changed_link':
        packet=json.loads(link.path.read_bytes());packet['rows'][0]['probe_body_utf8_sha256']='0'*64;link.path.write_bytes(canonical_json(packet))
    store=Store(tmp_path/'store');pack=load_pack(ROOT/'packs/PACK-BASELINE');put_pack(store,pack.path)
    for obj in (args['env'],args['policy'],args['plan']):store.put(obj)
    artifacts=[]
    for a in draft.artifacts:
        b=store.put_artifact(a.path.read_bytes());artifacts.append({'name':a.name,'path':b.path,'sha256':b.sha256,
            'bytes':b.bytes,'collected_at':T0,'collector':a.collector})
    evd=Evidence(id='EVD-EXAMPLE-selected-Gateway-link',created_at=T0,data_origin='EXAMPLE',plan=args['plan'].ref(),
        check_id='REQ-13',side='single',environment=args['env'].ref(),execution={'status':draft.status,'attempt_id':args['attempt_id']},
        normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal()
    store.put(evd);result,=judge_plan(store,pack,args['plan'],as_of=T0,attempt_id=args['attempt_id'])
    report=build_report(store,pack,args['plan'],as_of=T0,attempt_id=args['attempt_id']);store.put(report)
    if state not in ('normal','native_missing'):
        with pytest.raises(ValueError):review_response_gateway_execution_report(store,report.ref(),evd.ref(),route_target=args['route_target'])
        if state in ['missing_client_key','missing_capture']:assert draft.status.value=='ABORTED'
    else:
        value=review_response_gateway_execution_report(store,report.ref(),evd.ref(),route_target=args['route_target'])
        assert value['same_response_body_case_and_header_originals_verified']
        assert value['original_security_verdict']==result.verdicts.security.value
        assert not value['actual_actor_authority_verified'] and not value['whole_check_verified']
        if state=='native_missing':
            assert draft.status.value=='ABORTED'
            assert 'SGLANG_RESPONSE_NATIVE_COLLECTION_INCOMPLETE' in draft.abort_reason
