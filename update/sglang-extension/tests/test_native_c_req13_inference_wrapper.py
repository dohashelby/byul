"""Own loopback normal EXAMPLE auth gate, not a running engine/real issuer.

Actual unchanged HTTP Handler/transport/auth functions and TCP socket execute.
The rest of RequestFlow's policy/engine path is a per-instance fixture; native
hash-chain framing is in memory. Neither is protected field source evidence.
"""
from copy import deepcopy
from http.client import HTTPConnection
from http.server import HTTPServer
from pathlib import Path
from types import SimpleNamespace
import json,os,threading,time
import pytest
from serving_runtime.gateway import auth
from serving_runtime.gateway.http_handler import create_handler
from serving_runtime.gateway.request_flow import RequestFlow
from guard.adapters import vllm_lifecycle_sensor as neutral
from guard.models import canonical_json,sha256_hex
from tests.builders import environment,policy
from guard_sglang import req13_gateway_entry as entry
from guard_sglang.native_c import gateway_auth_monitor as parent
from guard_sglang.native_c import gateway_req13_inference_monitor as single
from guard_sglang.native_c.gateway_req13_inference import prepare_inference_subject,prepare_req13_inference_gateway
from guard_sglang.native_c.gateway_loaded_auth import checkpoint_loaded_auth
from guard_sglang.native_c.gateway_auth import read_gateway_auth,prepare_gateway_auth
from guard_sglang.native_c.gateway_auth_collection import gateway_reader
from guard_sglang.native_c.gateway_wrapper_origin import WrapperOriginWitness
from guard_sglang.native_c.gateway_wrapper_review import read_wrapper_origin,join_wrapper_client_receipt
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION
from prepare_req13_private_trial import issue_credential,MODEL


def fixture(tmp_path,version):
    credential=issue_credential('req13-aaaaaaaaaaaa-auth',trial_token='A'*43)
    raw=credential.verifier['data']['auth.json'].encode()
    document=json.loads(raw);pid=document['principals'][0]['principal_id']
    projection=prepare_inference_subject(auth_original=raw,auth_original_sha256=sha256_hex(raw),principal_id=pid,api_model=MODEL)
    path=tmp_path/'own-auth.json';path.write_bytes(raw);state=auth.load_auth(path)
    env=environment(engine={'name':'sglang','version':version},model={'id':MODEL_ID,'revision':MODEL_REVISION},
        runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    pol=policy(values={'REQ-13':{'allowed_fields':[]}})
    context=neutral._context() if os.name=='posix' else {'pid':os.getpid(),'start_ticks':1,'uid':0,'pid_namespace':1,
        'time_namespace':1,'boot_sha256':'a'*64,'time_offsets_sha256':'b'*64}
    stamp=time.monotonic_ns()
    _,prepared=prepare_req13_inference_gateway(env=env,policy=pol,session='6'*32,
        plan_sha256='e'*64,target_sha256='f'*64,attempt_sha256='1'*64,context=context,
        approved_auth_config_sha256=projection['approved_auth_config_sha256'],principal=projection['principal'],
        window_ns={'start_ns':stamp,'end_ns':stamp+10**10},max_calls=8)
    assert set(prepared['scope']['subjects'])=={'general'}
    assert len(document['principals'])==1 and 'admin' not in json.dumps(projection)
    return credential,state,env,pol,prepared


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_req13_registration_retains_the_sealed_option_case_labels(tmp_path, version):
    _, state, _, _, prepared = fixture(tmp_path, version)
    scope = prepared['scope']
    cls = single.monitor_class(parent, neutral.code_digest)
    monitor = cls(scope, context_provider=lambda: scope['context'], emit=lambda *_: None,
                  code_digest=neutral.code_digest)
    cases = ['normal', 'private_system', 'option:echo', 'option:prompt_logprobs',
             'option:logprobs', 'safe_error', 'after']
    subjects = dict.fromkeys(cases, 'general')
    routes = dict.fromkeys(cases, 'POST /v1/chat/completions')
    assert monitor.start()['state'] == 'INSTALLED'
    try:
        before = checkpoint_loaded_auth(monitor, state, phase='BEFORE_REQUESTS',
                                        case_subjects=subjects, case_routes=routes)
        after = checkpoint_loaded_auth(monitor, state, phase='AFTER_REQUESTS',
                                       case_subjects=subjects, case_routes=routes)
        assert {row['case'] for row in before['cases']} == set(cases)
        assert after['cases'] == before['cases']
        assert before['readiness_only'] and not before['request_decision_observed']
    finally:
        monitor.stop()


class NativeFraming:
    def __init__(self,prepared):
        from guard_sglang.native_c.gateway_auth import _recording_header
        header=(single.header(prepared['scope'],prepared['session'],prepared['assets']['gateway-auth-settings.json']['sha256'])
            if prepared['schema']=='guard-sglang-req13-inference-preparation/1' else _recording_header(prepared))
        self.lines=[];self.previous='0'*64;self.append('START',header)
    def append(self,event,payload):
        row={'seq':len(self.lines),'event':event,'payload':deepcopy(payload),'monotonic_ns':time.monotonic_ns(),'previous_sha256':self.previous}
        raw=json.dumps(row,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()+b'\n'
        self.lines.append(raw);self.previous=sha256_hex(raw)
    def close(self):self.append('END',{'reason':'SEALED'});return b''.join(self.lines)


def normal_loopback(tmp_path,version):
    credential,state,env,pol,prepared=fixture(tmp_path,version)
    native=NativeFraming(prepared);witness=WrapperOriginWitness(entry,code_digest=neutral.code_digest)
    cls=single.monitor_class(parent,neutral.code_digest)
    monitor=cls(prepared['scope'],context_provider=lambda:prepared['scope']['context'],
        emit=witness.emitter(native.append),code_digest=neutral.code_digest)
    witness.monitor=monitor
    # Initialize the production request path, including its timing state. Only
    # dependencies beyond the authentication gate are unused by this fixture.
    flow = RequestFlow(
        backend=None, policy_state=None, revocation_state=None,
        records=SimpleNamespace(set_auth=lambda value: None), auth_state=lambda: state,
        engine_client=None, relay=None, concurrency=None,
    )
    def prepare(call):
        # Fixture stops after the genuine gate; never calls an engine.
        assert flow._authenticate_request(call.response,call.request_id,call.route) is not None
        original=object.__getattribute__(call.response,'__dict__')['original']
        original._send(200,'application/json',b'{}',request_id=call.request_id)
        return None
    flow._prepare_request=prepare
    wrapped=entry._BoundFlow(flow,None,None)
    deps=SimpleNamespace(chat=wrapped.chat,completions=wrapped.completions,
        request_header_timeout_s=2,request_body_timeout_s=2,record_transport_error=lambda *args:None)
    server=HTTPServer(('127.0.0.1',0),create_handler(deps));server.timeout=2
    assert monitor.start()['state']=='INSTALLED'
    worker=threading.Thread(target=server.handle_request)
    client=None
    try:
        worker.start();client=HTTPConnection('127.0.0.1',server.server_port,timeout=3)
        client.request('POST','/v1/chat/completions',body=b'{}',headers={'Authorization':'Bearer '+credential.token,'Content-Type':'application/json'})
        response=client.getresponse();assert response.status==200 and response.read()==b'{}'
        request_id=response.getheader('X-Request-ID');assert request_id
        receipt=canonical_json({'gateway_request_ids':[request_id],'observed_at':'2026-12-09T00:00:00+09:00',
            'response_body_bytes':2,'response_body_sha256':sha256_hex(b'{}'),'status':200})
    finally:
        if client is not None:client.close()
        worker.join(timeout=3);server.server_close();assert not worker.is_alive()
        summary=monitor.stop();assert summary['metadata_failures']==0 and summary['source_code_unchanged']
    raw=native.close();companion=witness.seal(raw)
    return env,pol,prepared,raw,companion,receipt,witness


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_single_existing_inference_config_and_exact_wrapper_HTTP_gate_socket_are_correlated(version,tmp_path):
    env,pol,prepared,raw,companion,receipt,witness=normal_loopback(tmp_path,version)
    review=read_gateway_auth(raw,prepared,env=env,policy=pol)
    assert review['bounded_accounting_consistent'] and len(review['decisions'])==1
    assert review['decisions'][0]['approved_subject']=='general'
    assert not review['decisions'][0]['request_connection_observed'] # old source unchanged
    joined=join_wrapper_client_receipt(companion,raw,prepared,receipt,env=env,policy=pol,wrapper_raw=Path(entry.__file__).read_bytes())
    assert joined['selected_wrapper_original_handler_socket_correlated']
    assert not joined['native_client_join']['actual_socket_connection_observed']
    assert not any(joined[k] for k in ('producer_authenticated','actual_actor_authority_verified','independent_clock_verified','whole_check_verified'))
    assert b'A'*43 not in raw+companion and b'token_sha256' not in raw+companion
    assert b'req13-aaaaaaaaaaaa-inference' not in raw+companion
    assert gateway_reader(prepared,env=env,policy=pol)
    # Replaying a captured payload later cannot recreate active native frames.
    prior=witness.failures;witness.closed=False
    event=next(json.loads(line)['payload'] for line in raw.splitlines() if json.loads(line)['event']=='GATEWAY_AUTH_DECISION')
    witness.observe(event);assert witness.failures==prior+1


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_companion_scope_native_event_or_duplicate_rows_cannot_be_substituted(version,tmp_path):
    env,pol,prepared,raw,companion,receipt,witness=normal_loopback(tmp_path,version)
    for field in ('scope_sha256','native_original_sha256','witness_source_sha256'):
        packet=json.loads(companion);packet[field]='0'*64
        with pytest.raises(ValueError):read_wrapper_origin(canonical_json(packet),raw,prepared,env=env,policy=pol,wrapper_raw=Path(entry.__file__).read_bytes())
    packet=json.loads(companion);packet['wrapper_source']['code_sha256']['original_selected_handler']='0'*64
    with pytest.raises(ValueError,match='C_WRAPPER_ORIGIN_SCOPE_OR_SOURCE_CHANGED'):
        read_wrapper_origin(canonical_json(packet),raw,prepared,env=env,policy=pol,wrapper_raw=Path(entry.__file__).read_bytes())
    packet=json.loads(companion);packet['rows'].append(deepcopy(packet['rows'][0]))
    with pytest.raises(ValueError):read_wrapper_origin(canonical_json(packet),raw,prepared,env=env,policy=pol,wrapper_raw=Path(entry.__file__).read_bytes())
    packet=json.loads(companion);packet['rows'][1]['gate_payload_sha256']='0'*64
    with pytest.raises(ValueError):read_wrapper_origin(canonical_json(packet),raw,prepared,env=env,policy=pol,wrapper_raw=Path(entry.__file__).read_bytes())
    packet=json.loads(companion);packet['rows']=packet['rows'][:1]
    missing=read_wrapper_origin(canonical_json(packet),raw,prepared,env=env,policy=pol,wrapper_raw=Path(entry.__file__).read_bytes())
    assert not missing['all_recorded_pairs_correlated']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_legacy_two_subject_scope_and_new_single_contract_are_separate(version,tmp_path):
    credential,state,env,pol,prepared=fixture(tmp_path,version)
    with pytest.raises(ValueError):prepare_gateway_auth(env=env,policy=pol,session=prepared['session'],
        subjects=prepared['scope']['subjects'],**{k:prepared['scope'][k] for k in ('plan_sha256','target_sha256','attempt_sha256',
            'context','approved_auth_config_sha256','window_ns','max_calls')})
    wrong=deepcopy(prepared['scope']);wrong['check_id']='REQ-03'
    with pytest.raises(ValueError):single.monitor_class(parent,neutral.code_digest)(wrong,
        context_provider=lambda:wrong['context'],emit=lambda *args:None,code_digest=neutral.code_digest)
    wrong=deepcopy(prepared['scope']);wrong['subjects']['general']['roles']=['admin']
    with pytest.raises(ValueError):single.validate_scope(wrong)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_legacy_original_two_subject_native_reader_keeps_its_original_header_and_decisions(version,tmp_path):
    from test_native_c_gateway_auth_monitor import setup,post,KEY
    state,_,_,old_scope=setup(tmp_path,version)
    env=environment(engine={'name':'sglang','version':version},model={'id':MODEL_ID,'revision':MODEL_REVISION},
        runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1});pol=policy(values={'REQ-03':{}})
    _,prepared=prepare_gateway_auth(env=env,policy=pol,session='7'*32,subjects=old_scope['subjects'],
        **{k:old_scope[k] for k in ('plan_sha256','target_sha256','attempt_sha256','context','approved_auth_config_sha256','window_ns','max_calls')})
    native=NativeFraming(prepared);monitor=parent.GatewayAuthMonitor(prepared['scope'],
        context_provider=lambda:prepared['scope']['context'],emit=native.append,code_digest=neutral.code_digest)
    assert monitor.start()['state']=='INSTALLED'
    try:assert post(state,KEY,'2'*32)[0] is not None
    finally:monitor.stop()
    raw=native.close();review=read_gateway_auth(raw,prepared,env=env,policy=pol)
    assert review['bounded_accounting_consistent'] and review['decisions'][0]['approved_subject']=='general'
    assert json.loads(raw.splitlines()[0])['payload']['schema']=='guard-sglang-gateway-auth-recording/1'
    assert set(prepared['scope']['subjects'])=={'general','admin'}
