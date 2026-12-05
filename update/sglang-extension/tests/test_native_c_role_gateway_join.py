"""Matching values and timing never fabricate distinct authenticated peers."""
import json
import pytest
from guard.models import canonical_json,sha256_hex
from guard.adapters import vllm_lifecycle_sensor as base
from guard_sglang.native_c.role_probe_monitor import run_original_batch
from guard_sglang.native_c.role_probe import original_probe_bytes,PROBE_SHA256,build_program,read_probe_receipt,join_role_gateway_auth
from test_native_c_gateway_auth import record
from test_native_c_role_probe import owned_server


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exact_observed_request_ID_without_actual_Gateway_HTTP_connection_stays_unqualified(version,tmp_path):
    env,pol,gateway,prepared=record(tmp_path,version)
    s={k:prepared['scope'][k] for k in ('engine_version','environment_sha256','policy_sha256','plan_sha256','target_sha256','attempt_sha256')}
    s['schema']='guard-sglang-role-probe-scope/1'
    with owned_server() as url:
        row,=run_original_batch(original_probe_bytes(),source_sha256=PROBE_SHA256,base=base,scope=s,
            spec={'requests':[{'id':'owned','method':'GET','url':url}],'timeout':2})
    # Local server has a different response ID, so it cannot bind any real gate.
    capture={'schema':'guard-sglang-role-response-receipts/1','scope':s,'scope_sha256':sha256_hex(canonical_json(s)),
        'transport':{'target_sha256':s['target_sha256'],'probe_source_sha256':sha256_hex(build_program(s).encode()),'collection_gap':False,
            'requests':[{'request_ids':['owned'],'origin':'kubernetes-external-probe','binding_verified_before_after':True}]},
        'receipts':[read_probe_receipt(row['sglang_auth_receipt'],s)],'metadata_losses':0,
        'all_actual_response_ids_captured':True,'producer_authenticated':False,'whole_check_verified':False}
    result=join_role_gateway_auth(canonical_json(capture),gateway,prepared,env=env,policy=pol)
    assert result['all_captured_logical_requests_covered'] and not result['all_captured_pairs_correlated']
    assert result['unmatched'][0]['reason']=='GATE_DECISION_ABSENT_OR_AMBIGUOUS'
    # Matching an observer nonce later does not turn a library auth call into
    # an HTTP arrival. It still lacks the exact source Handler transport stack.
    c=capture['receipts'][0]['recording']['receipt'];c['header']['response_header_sha256']=sha256_hex(b'2'*32)
    c['header']['request_header_sha256']=sha256_hex(b'2'*32)
    capture['receipts']=[read_probe_receipt(capture['receipts'][0]['recording'],s)]
    result=join_role_gateway_auth(canonical_json(capture),gateway,prepared,env=env,policy=pol)
    assert len(result['bindings'])==1 and not result['bindings'][0]['exact_source_pair_correlated']
    assert not result['all_captured_pairs_correlated'] and not result['whole_check_verified']
    capture['scope']['attempt_sha256']='9'*64;capture['scope_sha256']=sha256_hex(canonical_json(capture['scope']))
    with pytest.raises(ValueError,match='ATTEMPT_MISMATCH'):
        join_role_gateway_auth(canonical_json(capture),gateway,prepared,env=env,policy=pol)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_expected_role_labels_must_match_actual_source_returned_principal_or_missing_invalid_state(version,tmp_path):
    from test_native_c_gateway_auth_monitor import setup,post,KEY,VIEW,BAD
    from guard_sglang.native_c.role_probe import expected_input_matches
    state,monitor,events,_=setup(tmp_path,version);assert monitor.start()['state']=='INSTALLED'
    try:
        post(state,KEY,'2'*32);post(state,VIEW,'3'*32);post(state,None,'4'*32);post(state,BAD,'5'*32)
    finally:monitor.stop()
    returns=[r for event,r in events if event=='GATEWAY_AUTH_DECISION' and r['phase']=='RETURN']
    assert len(returns)==4
    assert all(expected_input_matches(label,row) for label,row in zip(['general','admin','none','wrong'],returns))
    assert not expected_input_matches('admin',returns[0])
    assert not expected_input_matches('general',returns[1])
    assert not expected_input_matches('none',returns[3])
    assert not expected_input_matches('wrong',returns[2])
    assert not expected_input_matches('unregistered-role',returns[0])
    assert all(not r['request_connection_observed'] for r in returns)
