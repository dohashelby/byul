"""Own EXAMPLE header metadata + real pure Runtime auth calls, no server.

    Library auth events have no live Handler/socket; they remain unqualified.
"""
from pathlib import Path
from copy import deepcopy
import time,types
import pytest
from guard.models import canonical_json,sha256_hex
from test_native_c_response_gateway_probe import selection
from test_native_c_gateway_auth_monitor import setup,post,KEY
from guard_sglang.native_c.response_gateway_probe import prepare_response_gateway_observer,review_response_gateway_join
from guard_sglang.native_c.gateway_auth import prepare_gateway_auth
from guard_sglang.native_c.gateway_auth_monitor import GatewayAuthMonitor
from guard_sglang.native_c.asset_sources import asset_bytes
from guard_sglang.native_c.sglang_response_recording import canonical
from guard_sglang.native_c.role_probe import PROBE_SHA256


def originals(tmp_path,version,*,include_world=False,first_normal_only=False,full_socket=False):
    args,world=selection(tmp_path,version,gateway_only=first_normal_only)
    if first_normal_only:args['observe_closing_socket']=True
    if full_socket:args.update(observe_closing_socket=True,full_request_scope=True)
    descriptor=prepare_response_gateway_observer(**args)
    state,_,_,old=setup(tmp_path,version)
    raw=asset_bytes('vllm_lifecycle_sensor.py');base=types.ModuleType('_owned_response_gateway_base')
    base.__file__=str(tmp_path/'base.py');Path(base.__file__).write_bytes(raw)
    exec(compile(raw,base.__file__,'exec'),vars(base));context=base._context()
    now=time.monotonic_ns()
    _,prepared=prepare_gateway_auth(env=args['env'],policy=args['policy'],session='7'*32,
        **{k:descriptor['scope'][k] for k in ('plan_sha256','target_sha256','attempt_sha256')},
        context=context,approved_auth_config_sha256=state.sha256,subjects=old['subjects'],
        window_ns={'start_ns':now,'end_ns':now+120*10**9},max_calls=32)
    events=[];monitor=GatewayAuthMonitor(prepared['scope'],context_provider=base._context,
        emit=lambda event,payload:events.append((event,payload,time.monotonic_ns())),code_digest=base.code_digest)
    start=time.monotonic_ns();monitor.start();recordings=[]
    try:
        cases=['normal'] if first_normal_only else descriptor['gateway_cases']
        for i,case in enumerate(cases,1):
            nonce=format(i,'032x');post(state,KEY,nonce)
            status=400 if case=='safe_error' else 200
            recordings.append({'monitor_installed':True,'accounting':{'calls':1,'returns':1,'open_calls':0,
                'metadata_losses':0,'function_code_unchanged':True,'producer_authenticated':False},
                'receipt':{'schema':'guard-sglang-role-probe-receipt/1','scope_sha256':descriptor['scope_sha256'],
                    'source_sha256':PROBE_SHA256,'context':context,'logical_id_sha256':sha256_hex(case.encode()),
                    'started_ns':100,'finished_ns':200,'management_request_id_sha256':None,
                    'header':{'request_header_sha256':sha256_hex(nonce.encode()),'response_header_sha256':sha256_hex(nonce.encode()),
                        'request_id_origin':'RESPONSE_HEADER','header_id_count':1,'status':status,
                        'received_monotonic_ns':150,'received_wall_ns':1000000,'local_endpoint_sha256':None,
                        'peer_endpoint_sha256':None,'channel_kind':None},'returned_outcome':status,
                    'producer_authenticated':False,'independent_clock_calibrated':False,'whole_check_verified':False}})
    finally:monitor.stop()
    header={'schema':'guard-sglang-gateway-auth-recording/1','session':prepared['session'],'scope_sha256':prepared['scope_sha256'],
        'settings_sha256':prepared['assets']['gateway-auth-settings.json']['sha256'],
        'monitor_sha256':prepared['assets']['gateway-auth-monitor.py']['sha256'],'context':prepared['scope']['context'],
        'producer_authenticated':False}
    wire=b'';previous='0'*64
    for seq,(event,payload,stamp) in enumerate([('START',header,start),*events,('END',{'reason':'SEALED'},time.monotonic_ns())]):
        line=canonical({'seq':seq,'event':event,'payload':payload,'monotonic_ns':stamp,'previous_sha256':previous})
        wire+=line;previous=sha256_hex(line)
    assert not world.calls and KEY.encode() not in wire
    result=(args,descriptor,prepared,wire,recordings)
    return (*result,world) if include_world else result


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['normal_safe_error','missing_header','wrong_key','duplicate_case','wrong_subject','metadata_loss'])
def test_exact_case_gate_join_retains_safe_error_and_rejects_missing_ambiguous_inputs(tmp_path,version,state):
    args,descriptor,prepared,wire,recordings=originals(tmp_path,version)
    expected={c:'general' for c in descriptor['gateway_cases']}
    if state=='missing_header':recordings[0]['receipt']['header']=None
    if state=='wrong_key':
        recordings[0]['receipt']['header'].update(request_header_sha256='f'*64,response_header_sha256='f'*64)
    if state=='duplicate_case':recordings.append(deepcopy(recordings[0]))
    if state=='wrong_subject':expected[descriptor['gateway_cases'][0]]='admin'
    before=deepcopy(recordings)
    if state=='duplicate_case':
        with pytest.raises(ValueError,match='CASE_NOT_UNIQUE'):
            review_response_gateway_join(recordings,wire,prepared,descriptor=descriptor,expected_subjects=expected,selection=args)
    else:
        result=review_response_gateway_join(recordings,wire,prepared,descriptor=descriptor,expected_subjects=expected,
            selection=args,transport_metadata_losses=1 if state=='metadata_loss' else 0)
        assert result['all_selected_cases_have_gate_returns'] is (state in ('normal_safe_error','wrong_subject'))
        assert result['all_expected_subject_inputs_matched'] is (state=='normal_safe_error')
        if state=='normal_safe_error':
            row=next(b for b in result['bindings'] if b['case']=='safe_error')
            assert row['client_status']==400 and row['source_gate_decision']['gate_outcome']=='NO_REJECTION'
            assert not row['gate_was_authorization_refusal'] and row['approved_subject_input_matches']
        assert not result['all_source_pair_contexts_correlated'] # pure calls lack real Handler/socket
        assert not result['actual_organizational_issuer_verified'] and not result['producer_authenticated']
        assert not result['whole_check_verified']
    assert recordings==before
