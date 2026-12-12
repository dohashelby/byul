"""Exact source family selection; pure normal/role refusal library calls only."""
import json,os,time,types
from pathlib import Path
import pytest
from guard.models import canonical_json,sha256_hex
from tests.builders import environment,policy
from test_native_c_gateway_auth_monitor import setup,post,KEY,VIEW
from guard_sglang.native_c import gateway_auth_monitor as sensor
from guard_sglang.native_c.gateway_auth import prepare_gateway_auth,read_gateway_auth
from guard_sglang.native_c.gateway_auth_collection import gateway_reader
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION
from guard_sglang.native_c.asset_sources import asset_bytes
from guard_sglang.native_c.sglang_response_recording import canonical


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_selected_exact_source_family_reaches_original_gate_and_strict_reader(tmp_path,version):
    mode=os.environ['C_AUTH_RUNTIME_VARIANT'];chosen=sensor.RUNTIME_SOURCE_VARIANTS['reviewed_lf' if mode=='lf' else 'reviewed_main_crlf']
    state,_,_,scope=setup(tmp_path,version)
    raw=asset_bytes('vllm_lifecycle_sensor.py');base=types.ModuleType('_own_source_context');base.__file__=str(tmp_path/'context.py')
    Path(base.__file__).write_bytes(raw);exec(compile(raw,base.__file__,'exec'),vars(base))
    scope['context']=base._context()
    env=environment(engine={'name':'sglang','version':version},model={'id':MODEL_ID,'revision':MODEL_REVISION},
        runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    pol=policy(values={'REQ-03':{'general_allowed_kinds':['inference']}})
    args={k:scope[k] for k in ('plan_sha256','target_sha256','attempt_sha256','context','approved_auth_config_sha256','subjects','window_ns','max_calls')}
    assets,prepared=prepare_gateway_auth(env=env,policy=pol,session='9'*32,runtime_source=chosen,**args)
    scope=prepared['scope'];events=[]
    def emit(event,payload):events.append((event,payload,time.monotonic_ns()))
    monitor=sensor.GatewayAuthMonitor(scope,context_provider=base._context,emit=emit,code_digest=base.code_digest,runtime_source=chosen)
    if mode in ('mixed','unknown'):
        with pytest.raises(ValueError,match='RUNTIME_SOURCE_CHANGED'):monitor.start()
        assert not monitor.started and not events
        return
    # An explicit CRLF selection is required; the old/default LF contract is not broadened.
    if mode=='crlf':
        wrong=sensor.GatewayAuthMonitor(scope,context_provider=base._context,emit=emit,code_digest=base.code_digest)
        with pytest.raises(ValueError,match='RUNTIME_SOURCE_CHANGED'):wrong.start()
    start=time.monotonic_ns();assert monitor.start()['state']=='INSTALLED'
    try:
        assert post(state,KEY,'2'*32)[0] is not None
        assert post(state,VIEW,'3'*32)[2]==[403]
    finally:summary=monitor.stop()
    assert summary['source_code_unchanged'] and summary['metadata_failures']==0
    assert next(p for e,p,t in events if e=='GATEWAY_AUTH_SOURCE')['modules']==chosen
    header={'schema':'guard-sglang-gateway-auth-recording/1','session':prepared['session'],'scope_sha256':prepared['scope_sha256'],
        'settings_sha256':prepared['assets']['gateway-auth-settings.json']['sha256'],
        'monitor_sha256':prepared['assets']['gateway-auth-monitor.py']['sha256'],'context':scope['context'],'producer_authenticated':False}
    chain=[('START',header,start),*events,('END',{'reason':'SEALED'},time.monotonic_ns())]
    wire=b'';previous='0'*64
    for seq,(event,payload,stamp) in enumerate(chain):
        line=canonical({'seq':seq,'event':event,'payload':payload,'monotonic_ns':stamp,'previous_sha256':previous});previous=sha256_hex(line);wire+=line
    prepared=json.loads(canonical_json(prepared))
    review=read_gateway_auth(wire,prepared,env=env,policy=pol)
    assert review['bounded_accounting_consistent'] and len(review['decisions'])==2
    assert not review['whole_check_verified']
    assert all(secret.encode() not in wire for secret in (KEY,VIEW))
    assert 'runtime_source=' in assets['gateway-auth-bootstrap.py'].decode()
    assert gateway_reader(prepared,env=env,policy=pol)
    changed=dict(prepared);changed['runtime_source']=sensor.RUNTIME_SOURCE_VARIANTS['reviewed_main_crlf' if mode=='lf' else 'reviewed_lf']
    with pytest.raises(ValueError,match='SOURCE_INVALID|PREPARATION_CHANGED'):read_gateway_auth(wire,changed,env=env,policy=pol)


def test_unreviewed_mixed_catalog_cannot_be_selected_even_when_every_individual_pin_is_known():
    value=dict(sensor.RUNTIME_SOURCE);value['serving_runtime.gateway.auth']=sensor.RUNTIME_SOURCE_VARIANTS['reviewed_main_crlf']['serving_runtime.gateway.auth']
    with pytest.raises(ValueError,match='SOURCE_COMBINATION_REQUIRED'):sensor.checked_runtime_sources(value)
