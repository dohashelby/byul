"""Actual unchanged Runtime auth gate functions with own EXAMPLE inputs.

No Gateway server/request, engine, network or live identity is created. Pure
library calls have no connection witness and cannot become live-role proof.
"""
from pathlib import Path
from types import SimpleNamespace
import email.message,hashlib,json,os,sys,time
import pytest
from serving_runtime.gateway import auth
from serving_runtime.gateway.request_flow import RequestFlow
from serving_runtime.gateway.http_handler import Handler
from guard.models import canonical_json,sha256_hex
from guard.adapters import vllm_lifecycle_sensor as neutral
from guard_sglang.native_c.gateway_auth_monitor import GatewayAuthMonitor

KEY='EXAMPLE-private-valid-key-001'
VIEW='EXAMPLE-private-viewer-key-002'
BAD='EXAMPLE-private-invalid-key-003'


def setup(tmp_path,version='0.5.23'):
    document={'schema_version':'runtime-auth/1.0','auth_ref':'EXAMPLE-approved-testbed',
        'principals':[{'principal_id':'inference-subject','roles':['inference'],'token_sha256':auth.token_digest(KEY)},
            {'principal_id':'viewer-subject','roles':['viewer'],'token_sha256':auth.token_digest(VIEW)}],
        'route_roles':{'POST /v1/chat/completions':['inference'],'GET /api/*':['viewer']}}
    p=tmp_path/'owned-auth.json';p.write_bytes(canonical_json(document));state=auth.load_auth(p);assert state.state=='ok'
    # Synthetic process metadata is deliberate on Windows; never a live target.
    context={'pid':os.getpid(),'start_ticks':1,'uid':0,'pid_namespace':1,'time_namespace':1,'boot_sha256':'a'*64,'time_offsets_sha256':'b'*64}
    stamp=time.monotonic_ns();scope={'schema':'guard-sglang-gateway-auth-scope/1','engine_version':version,
        'environment_sha256':'c'*64,'policy_sha256':'d'*64,'plan_sha256':'e'*64,'target_sha256':'f'*64,'attempt_sha256':'1'*64,
        'context':context,'approved_auth_config_sha256':state.sha256,
        'subjects':{'general':{'principal_sha256':sha256_hex(b'inference-subject'),'roles':['inference']},
            'admin':{'principal_sha256':sha256_hex(b'viewer-subject'),'roles':['viewer']}},
        'window_ns':{'start_ns':stamp,'end_ns':stamp+10**10},'max_calls':16}
    events=[];monitor=GatewayAuthMonitor(scope,context_provider=lambda:context,emit=lambda event,row:events.append((event,row)),code_digest=neutral.code_digest)
    return state,monitor,events,scope


def post(state,key,nonce):
    records=[];refusals=[];flow=RequestFlow.__new__(RequestFlow)
    flow._auth_state=lambda:state;flow._records=SimpleNamespace(set_auth=lambda row:records.append(row))
    flow.finish_without_relay=lambda *a,**kw:refusals.append(a[2].http_status)
    response=SimpleNamespace(request_header=lambda name:'Bearer '+key if key is not None else None)
    result=flow._authenticate_request(response,nonce,auth.CHAT_ROUTE)
    return result,records,refusals


def read(state,key,nonce):
    header=email.message.Message();header['X-Request-ID']=nonce
    if key is not None:header['Authorization']='Bearer '+key
    sent=[];handler=SimpleNamespace(path='/api/status',headers=header,
        dependencies=SimpleNamespace(authorize_read=state.authorize_read,status=lambda:{'EXAMPLE':True}),
        request_header=lambda name:header.get(name),_send_json=lambda status,body:sent.append(status),
        _known_path=lambda:True,_send_read_refusal=lambda status,code,msg:sent.append(status))
    # Exercise the same management helpers as the current HTTP handler.
    handler._authorize_get=Handler._authorize_get.__get__(handler)
    handler._send_management=Handler._send_management.__get__(handler)
    Handler.do_GET(handler);return sent


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_real_gate_returns_principal_and_loaded_config_are_observed_without_modifying_Runtime(version,tmp_path):
    state,monitor,events,scope=setup(tmp_path,version)
    functions=[RequestFlow._auth_rejection,RequestFlow._authenticate_request,auth.AuthState.authorize_read,
               auth.AuthState._authorize_api_role,Handler.do_GET,Handler._authorize_get]
    before=[(fn,fn.__code__) for fn in functions]
    assert monitor.start()['state']=='INSTALLED'
    try:
        assert post(state,KEY,'2'*32)[0] is not None
        assert post(state,VIEW,'3'*32)[2]==[403]
        assert post(state,None,'4'*32)[2]==[401]
        assert post(state,BAD,'5'*32)[2]==[401]
        assert read(state,VIEW,'6'*32)==[200]
        assert read(state,KEY,'7'*32)==[403]
    finally:summary=monitor.stop()
    assert summary['calls']==6 and summary['returns']==6 and summary['raises']==0 and summary['metadata_failures']==0
    assert summary['source_code_unchanged'] and summary['open_calls']==0
    assert all(fn is current and code is current.__code__ for (fn,code),current in zip(before,functions))
    returned=[r for event,r in events if event=='GATEWAY_AUTH_DECISION' and r['phase']=='RETURN']
    assert len(returned)==6
    assert returned[0]['gate_outcome']=='NO_REJECTION' and returned[0]['approved_subject']=='general'
    assert returned[1]['gate_status']==403 and returned[1]['gate_reason']=='ROLE_NOT_ALLOWED'
    assert returned[-2]['approved_subject']=='admin' and returned[-1]['gate_status']==403
    assert all(r['approved_config_matches'] and not r['request_connection_observed'] for r in returned)
    blob=canonical_json(events)
    for value in [KEY,VIEW,BAD,auth.token_digest(KEY),auth.token_digest(VIEW),'inference-subject','viewer-subject']:
        assert value.encode() not in blob
    assert sys.monitoring.get_tool(monitor.tool) is None


def test_shared_api_role_helper_alone_is_not_an_observed_read(tmp_path):
    state, monitor, events, _ = setup(tmp_path)
    assert monitor.start()['state'] == 'INSTALLED'
    try:
        assert state._authorize_api_role(None, auth.READ_API_ROUTE)[0] == 401
    finally:
        summary = monitor.stop()
    assert summary['unbound_calls'] == 1 and summary['calls'] == 0
    assert not any(name == 'GATEWAY_AUTH_DECISION' for name, _ in events)


def test_tool_ownership_and_changed_scope_do_not_replace_or_steal_other_observers(tmp_path):
    state,monitor,events,scope=setup(tmp_path)
    assert sys.monitoring.get_tool(4) is None
    sys.monitoring.use_tool_id(4,'EXAMPLE-other-owner')
    try:assert monitor.start()=={'state':'UNAVAILABLE','reason':'MONITORING_TOOL_ALREADY_OWNED'}
    finally:sys.monitoring.free_tool_id(4)
    assert monitor.start()['state']=='INSTALLED'
    try:
        monitor.scope['approved_auth_config_sha256']='9'*64
        post(state,KEY,'8'*32)
    finally:summary=monitor.stop()
    assert summary['metadata_failures']>0
    assert not any(e=='GATEWAY_AUTH_DECISION' for e,_ in events)


def test_unrelated_direct_function_calls_or_unidentified_reads_are_not_bound_HTTP_subjects(tmp_path):
    state,monitor,events,scope=setup(tmp_path);assert monitor.start()['state']=='INSTALLED'
    try:
        assert RequestFlow._auth_rejection(state,state.authenticate('Bearer '+KEY),auth.CHAT_ROUTE) is None
        assert read(state,VIEW,'not-a-source-nonce')==[200]
    finally:summary=monitor.stop()
    assert summary['calls']==0 and summary['unbound_calls']==2
    assert not any(e=='GATEWAY_AUTH_DECISION' for e,_ in events)


@pytest.mark.parametrize("gate", ["_auth_rejection", "_authenticate_request"])
def test_inherited_gate_override_invalidates_observation(tmp_path, monkeypatch, gate):
    _, monitor, _, _ = setup(tmp_path)
    monitor._sources()
    assert monitor._unchanged()
    monkeypatch.setattr(RequestFlow, gate, staticmethod(lambda *args: None))
    assert not monitor._unchanged()
    _, replaced, _, _ = setup(tmp_path)
    with pytest.raises(ValueError, match="C_GATEWAY_AUTH_RUNTIME_CODE_CHANGED"):
        replaced._sources()
