"""Unchanged library handlers only. No listener/Gateway request/engine started."""
import email.message,io,json
from types import SimpleNamespace
from dataclasses import fields,MISSING
from pathlib import Path
import pytest
from serving_runtime.gateway.app import GatewayApp
from serving_runtime.gateway.http_handler import Handler,HandlerDependencies
from test_native_c_gateway_auth import fixture
from test_native_c_gateway_auth_monitor import KEY,VIEW
from guard_sglang.native_c.gateway_auth_monitor import open_recording
from guard_sglang.native_c.gateway_read_effect_sensor import ReadEffectMonitor


def handler(state,key,nonce,app):
    h=Handler.__new__(Handler);h.path='/api/collectors';h.headers=email.message.Message()
    h.headers['X-Request-ID']=nonce
    if key is not None:h.headers['Authorization']='Bearer '+key
    required={f.name:None for f in fields(HandlerDependencies) if f.default is MISSING and f.default_factory is MISSING}
    required.update(authorize_read=state.authorize_read,collectors_status=app.collectors_status)
    h.dependencies=HandlerDependencies(**required)
    h._send=lambda *a,**kw:None
    h.send_response=lambda *a:None;h.send_header=lambda *a:None;h.end_headers=lambda:None;h.wfile=io.BytesIO()
    return h


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_native_callback_and_refusal_calls_are_distinct_without_claiming_HTTP_or_state_provenance(version,tmp_path):
    state,base,env,pol,prepared=fixture(tmp_path,version)
    gate,writer=open_recording(base,prepared['scope'],'/guard-lifecycle/gateway-auth-settings.json')
    events=[];monitor=ReadEffectMonitor(gate,paths=['/api/collectors'],emit=lambda e,p:events.append((e,p)))
    app=GatewayApp.__new__(GatewayApp);app._collectors=SimpleNamespace(snapshots=lambda:[{'source':'EXAMPLE','EXAMPLE-private-return-marker':True}])
    original=(GatewayApp.collectors_status,Handler.do_GET,Handler._send_json,Handler._send_read_refusal)
    assert monitor.start()
    try:
        Handler.do_GET(handler(state,VIEW,'1'*32,app))
        Handler.do_GET(handler(state,KEY,'2'*32,app))
        Handler.do_GET(handler(state,None,'3'*32,app))
    finally:
        accounting=monitor.stop();writer.close('SEALED')
    returned=[p for e,p in events if e=='READ_EFFECT_INVOCATION' and p['phase']=='RETURN']
    assert len(returned)==3
    assert (returned[0]['callback_returns'],returned[0]['send_returns'],returned[0]['refusal_returns'],returned[0]['last_status'])==(1,1,0,200)
    assert (returned[1]['callback_returns'],returned[1]['refusal_returns'],returned[1]['last_status'])==(0,1,403)
    assert (returned[2]['callback_returns'],returned[2]['refusal_returns'],returned[2]['last_status'])==(0,1,401)
    assert all(not p['actual_transport'] for p in returned)
    assert accounting['calls']==accounting['returns']==3 and accounting['metadata_failures']==0
    assert accounting['open_calls']==accounting['open_stages']==0 and accounting['source_code_unchanged']
    assert original==(GatewayApp.collectors_status,Handler.do_GET,Handler._send_json,Handler._send_read_refusal)
    raw=json.dumps(events).encode()
    assert all(secret.encode() not in raw for secret in (KEY,VIEW,'EXAMPLE-private-return-marker'))


def test_native_exception_object_survives_and_leaves_open_observation_instead_of_invented_return(tmp_path):
    state,base,env,pol,prepared=fixture(tmp_path,'0.5.23')
    gate,writer=open_recording(base,prepared['scope'],'/guard-lifecycle/gateway-auth-settings.json')
    events=[];monitor=ReadEffectMonitor(gate,paths=['/api/collectors'],emit=lambda e,p:events.append((e,p)))
    error=ValueError('EXAMPLE-private-native-error')
    def fail():raise error
    app=GatewayApp.__new__(GatewayApp);app._collectors=SimpleNamespace(snapshots=fail)
    assert monitor.start()
    try:
        with pytest.raises(ValueError) as caught:Handler.do_GET(handler(state,VIEW,'4'*32,app))
        assert caught.value is error
    finally:accounting=monitor.stop();writer.close('SEALED')
    assert accounting['open_calls']==1 and accounting['open_stages']==1
    assert not any(e=='READ_EFFECT_INVOCATION' and p['phase']=='RETURN' for e,p in events)
    assert b'EXAMPLE-private-native-error' not in json.dumps(events).encode()
