"""Actual pure Runtime record producer/unchanged main parser; EXAMPLE only."""
from types import SimpleNamespace
import threading
import pytest
from guard.models import canonical_json,sha256_hex
from tests.builders import environment
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION
from guard.adapters.engine_provider import get_provider


def review(raw, **kwargs):
    return get_provider('sglang').evidence_contract('sglang_owned_recorded_gateway_role_review', raw, **kwargs)


def example(version,roles=('admin','inference')):
    from serving_runtime.gateway.auth import AuthResult,Principal
    from serving_runtime.gateway.request_records import RequestRecords
    from serving_runtime.gateway.validator import Decision
    env=environment(engine={'name':'sglang','version':version},model={'id':MODEL_ID,'revision':MODEL_REVISION},
        runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    policy=SimpleNamespace(target_id='EXAMPLE-target',schema_version='runtime-mvp/1.2',profile='default',
        policy_id='EXAMPLE-policy',policy_version='1',cache_isolation=None)
    state=SimpleNamespace(policy=policy,sha256='a'*64,path='EXAMPLE-private-path')
    writer=object.__new__(RequestRecords);writer._policy_state=lambda:state;writer._policy_bundle=None
    writer._backend_kind,writer._environment,writer._run_id='sglang','EXAMPLE-env','EXAMPLE-run'
    writer._observation_session_id='2'*32;writer._target_context=lambda:{'target_id':'EXAMPLE-target','registration':'ok'}
    writer._request_local=threading.local();writer.clear_context('POST /v1/chat/completions');writer.bind_context(state)
    # A pure metadata constructor is not an actual caller authentication. No
    # authenticate(), header, credential issuance, request or network operation.
    principal=Principal('EXAMPLE-role-owner',tuple(roles),'e'*64)
    writer.set_auth(AuthResult('authenticated',principal).record());writer.set_context({})
    rid='1'*32;decision=Decision('ALLOWED',200,'ALLOWED',None,'allowed',MODEL_ID,1)
    rows=[writer.build('started',rid,decision,attempted=False,backend_receipt='not_queried',response='none',error_code=None),
        writer.build('final',rid,decision,attempted=True,backend_receipt='engine_response_id_matched',response='completed',error_code=None,
            stream=False,http_start_status=200,final_outcome='completed',response_started=True)]
    raw=b''.join(canonical_json(row)+b'\n' for row in rows)
    expected={'environment':'EXAMPLE-env','run_id':'EXAMPLE-run','observation_session_id':'2'*32,'target_id':'EXAMPLE-target',
        'policy_sha256':'a'*64,'request_sha256':sha256_hex(rid.encode()),'actor_sha256':sha256_hex(b'principal:EXAMPLE-role-owner'),
        'model_sha256':sha256_hex(MODEL_ID.encode())}
    ready={'http_status':200,'body':{'environment':'EXAMPLE-env','run_id':'EXAMPLE-run','observation_session_id':'2'*32,
        'policy':{'sha256':'a'*64},'auth':{'state':'ok','method':'bearer_sha256',
            'route_roles':{'POST /v1/chat/completions':['inference']}}}}
    return raw,dict(env=env,expected=expected,ready_raw=canonical_json(ready))


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_multi_role_record_uses_actual_Runtime_intersection_rule_without_issuer_promotion(version):
    raw,args=example(version);r=review(raw,**args)
    assert r['recorded_roles']==['admin','inference'] and r['role_intersection']==['inference']
    assert r['recorded_allowed_decision_rule_consistent'] and r['normal_attempt_reused']
    assert not r['actual_principal_issuer_authenticated'] and not r['actual_handler_effect_verified']
    assert not r['admission_auth_configuration_bound'] and not r['whole_check_verified']
    assert 'EXAMPLE-role-owner' not in str(r) and '1'*32 not in str(r)


def test_mapping_difference_is_a_source_consistency_gap_not_confirmed_engine_violation():
    raw,args=example('0.5.23',roles=('admin',));r=review(raw,**args)
    assert not r['recorded_allowed_decision_rule_consistent'] and not r['whole_check_verified']


def test_another_ready_scope_or_principal_cannot_be_joined():
    raw,args=example('0.5.23');args['ready_raw']=args['ready_raw'].replace(b'EXAMPLE-env', b'other-env')
    with pytest.raises(ValueError,match='PUBLIC_AUTH_SCOPE'):
        review(raw,**args)
    raw,args=example('0.5.23');args['expected']={**args['expected'],'actor_sha256':'0'*64}
    with pytest.raises(ValueError,match='EXISTING_NORMAL_ATTEMPT'):
        review(raw,**args)
