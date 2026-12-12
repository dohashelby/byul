"""One saved normal Gateway request for four product views, without restimulation."""
import re

from guard.adapters.vllm_file_read_sensor import dependency
from guard.executors.content_common import control_state
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .native_c.gateway_role_review import review_recorded_gateway_roles
from .runtime_records import project_attempt
from .response_fields import review_saved_fields

_HASH=re.compile('[0-9a-f]{64}')
_CHECKS=('REQ-01','REQ-03','REQ-13','OBS-01')


def read_shared_normal(path,pin,*,env,target,target_sha256,api_model):
    """Validate six exact originals, keeping Runtime and product policy domains."""
    def original(ref,limit):
        if (type(ref) is not dict or set(ref)!={'path','sha256'} or type(ref['path']) is not str
                or not ref['path'] or type(ref['sha256']) is not str or not _HASH.fullmatch(ref['sha256'])):
            raise ValueError('GATEWAY_SAVED_REFERENCE_INVALID')
        raw=dependency(ref['path'],ref['sha256'])
        if not 0<len(raw)<=limit:raise ValueError('GATEWAY_SAVED_ORIGINAL_SIZE_INVALID')
        return raw
    bundle_raw=original({'path':path,'sha256':pin},65536);bundle=strict_json(bundle_raw,limit=65536)
    refs=('wire','receipt','journal','ready','runtime_policy','product_policy')
    if (type(bundle) is not dict or set(bundle)!={'schema','environment_sha256','target_sha256','expected_runtime',*refs}
            or bundle['schema']!='guard-saved-gateway-normal-originals/1' or not env.hash_ok()
            or bundle['environment_sha256']!=env.ref().sha256 or target.get('environment_ref')!=env.ref().model_dump(mode='json')
            or bundle['target_sha256']!=target_sha256 or sha256_hex(canonical_json(target))!=target_sha256):
        raise ValueError('GATEWAY_SAVED_EXECUTION_SCOPE_MISMATCH')
    expected=bundle['expected_runtime']
    if (type(expected) is not dict or set(expected)!={'environment','run_id','observation_session_id',
            'target_id','policy_sha256','actor_sha256'}):
        raise ValueError('GATEWAY_SAVED_RUNTIME_CONTEXT_INVALID')
    raws={k:original(bundle[k],2*1024**2 if k=='journal' else 256*1024) for k in refs}
    body=strict_json(raws['wire'],limit=128*1024);receipt=strict_json(raws['receipt'],limit=65536)
    ready_wrapper=strict_json(raws['ready'],limit=65536);ready=ready_wrapper['body']
    runtime_policy=strict_json(raws['runtime_policy'],limit=128*1024)
    product_policy=strict_json(raws['product_policy'],limit=256*1024)
    if (type(receipt) is not dict or set(receipt)!={'gateway_request_ids','observed_at','response_body_bytes','response_body_sha256','status'}
            or type(receipt['status']) is not int or receipt['status']!=200
            or receipt['response_body_sha256']!=sha256_hex(raws['wire']) or receipt['response_body_bytes']!=len(raws['wire'])
            or type(receipt['gateway_request_ids']) is not list or len(receipt['gateway_request_ids'])!=1
            or type(receipt['gateway_request_ids'][0]) is not str
            or not re.fullmatch('[A-Za-z0-9_.:-]{1,128}',receipt['gateway_request_ids'][0])
            or ready_wrapper.get('http_status')!=200 or ready['policy']['sha256']!=expected['policy_sha256']
            or sha256_hex(raws['runtime_policy'])!=expected['policy_sha256']
            or runtime_policy.get('target_id')!=expected['target_id']
            or any(ready.get(k)!=expected[k] for k in ('environment','run_id','observation_session_id'))
            or product_policy.get('kind')!='POL' or type(product_policy.get('values')) is not dict
            or control_state({'outcome':200,'body':raws['wire'].decode()},api_model,'/v1/chat/completions')!='pass'):
        raise ValueError('GATEWAY_SAVED_RESPONSE_OR_POLICY_MISMATCH')
    request_sha=sha256_hex(receipt['gateway_request_ids'][0].encode())
    expected_attempt={**expected,'request_sha256':request_sha,'model_sha256':sha256_hex(api_model.encode())}
    attempt=project_attempt(raws['journal'],expected=expected_attempt,
        response_id=body.get('id'),response_id_captured=True)
    if not attempt['same_gateway_attempt_correlated'] or not attempt['response_id_classification_consistent']:
        raise ValueError('GATEWAY_SAVED_NORMAL_ATTEMPT_UNVERIFIED')
    rows=[strict_json(line,limit=128*1024) for line in raws['journal'].splitlines() if line.strip()]
    selected=[r for r in rows if type(r.get('request_id')) is str and sha256_hex(r['request_id'].encode())==request_sha]
    final,=[r for r in selected if r.get('phase')=='final']
    current=ready['target']['instance']['current'];engine=target['kubernetes']['engine']
    if (ready['target']['target_id']!=expected['target_id']
            or any(final['target'].get(k)!=current.get(k) for k in ('pod_uid','container_id','image_digest','instance_id','restart_count'))
            or any(k not in current or k not in engine or current[k]!=engine[k] for k in ('pod_uid','container_id','restart_count'))):
        raise ValueError('GATEWAY_SAVED_TARGET_INSTANCE_MISMATCH')
    roles=final['auth']['roles'];mapping=ready['auth']['route_roles'].get(final['route'])
    role_scope=type(mapping) is list and type(roles) is list and set(roles)<=set(mapping)
    try:
        recorded_role_review=review_recorded_gateway_roles(
            raws['journal'],env=env,expected=expected_attempt,ready_raw=raws['ready'])
    except ValueError:
        # Earlier archives may lack the public static authentication frame.
        recorded_role_review=None
    fields=review_saved_fields(raws['wire'],status=200,request_sha256=request_sha,
        model_sha256=sha256_hex(api_model.encode()),policy_raw=raws['product_policy'],policy_sha256=sha256_hex(raws['product_policy']))
    chain={'environment_sha256':env.ref().sha256,'target_sha256':target_sha256,
        'request_sha256':request_sha,'source_bundle_sha256':pin,
        **{k+'_original_sha256':sha256_hex(raws[k]) for k in refs},
        'started_line_sha256':attempt['started_line_sha256'],'final_line_sha256':attempt['final_line_sha256']}
    return {'schema':'guard-shared-saved-gateway-product-review/1',
        'data_origin':'EXAMPLE' if env.data_origin.value=='EXAMPLE' or product_policy.get('data_origin')=='EXAMPLE' else 'DECLARED',
        'shared_normal_reference':chain,'shared_normal_reference_sha256':sha256_hex(canonical_json(chain)),
        'attempt':attempt,'field_review':fields,'normal_route':final['route'],
        'reported_actor_sha256':expected['actor_sha256'],'recorded_roles':roles,
        'recorded_roles_within_ready_mapping':role_scope,
        'recorded_gateway_role_review':recorded_role_review,
        'product_policy_reported_status':product_policy.get('status'),
        'product_policy_value_hashes':{k:sha256_hex(canonical_json(product_policy['values'][k]))
            for k in _CHECKS if k in product_policy['values']},
        'runtime_policy_reported_schema':runtime_policy.get('schema_version'),
        'runtime_response_leaf_allowlist_present':'allowed_response_fields' in runtime_policy,
        'runtime_approval_verified_reported':ready['policy'].get('approval',{}).get('state')=='verified',
        'native_handler_execution_verified':False,'effective_principal_verified':False,
        'independent_arrival_time_verified':False,'clock_reference_error_ns':None,'whole_scope_complete':False}


def project_shared_normal(report,*,check,values):
    """Map only the normal facts, never chat success into privileged route results."""
    if (check.id not in _CHECKS or report.get('schema')!='guard-shared-saved-gateway-product-review/1'
            or report['product_policy_value_hashes'].get(check.id)!=sha256_hex(canonical_json(values))):
        raise ValueError('GATEWAY_SAVED_PRODUCT_POLICY_MISMATCH')
    observations={o.key:{'value':None,'collected':False} for o in check.required_observations}
    if check.id=='REQ-01':
        observations['gateway_outcomes']={'value':{report['normal_route']:200},'collected':True}
    elif check.id=='REQ-13':
        fields=report['field_review']['response_projection']
        observations.update({
            'response_cases_tested':{'value':['gateway:normal'],'collected':True},
            'response_targets_tested':{'value':['gateway'],'collected':True},
            'response_fields_seen':{'value':fields['leaf_fields'],'collected':True},
            'response_coverage_complete':{'value':False,'collected':True},
            'response_coverage_gaps':{'value':['saved_normal_only','error_and_option_scope_missing',
                'private_context_scope_missing','native_handler_witness_missing'],'collected':True}})
    elif check.id=='OBS-01':
        observations.update({
            'required_event_trials':{'value':[{'scope':'saved_gateway_normal_only',
                'request_sha256':report['attempt']['request_sha256']}],'collected':True},
            'required_event_matches':{'value':[{'started_line_sha256':report['attempt']['started_line_sha256'],
                'final_line_sha256':report['attempt']['final_line_sha256'],
                'independent_arrival_verified':False}],'collected':True},
            'required_event_producer_authenticated':{'value':False,'collected':True},
            'required_event_independent_trigger_verified':{'value':False,'collected':True},
            'required_event_scope_complete':{'value':False,'collected':True}})
    # REQ-03 records normal role facts in the shared artifact. Its nonadmin
    # outcomes concern privileged routes; normal inference success is no input.
    return observations


def review_saved_normal_condition(originals, *, version, source_cycle):
    """Assess only a saved HTTP success and its same-request journal pair.

    Unlike read_shared_normal, this does not claim a canonical product ENV or
    target binding. The caller pins the historical version/cycle provenance.
    The expected actor is derived from these records for consistency only.
    This result must never replace a complete check's observations or verdict.
    """
    names={'wire','receipt','journal','capture','ready','runtime_policy'}
    if (type(originals) is not dict or set(originals)!=names
            or version not in ('0.5.22','0.5.23') or type(source_cycle) is not str
            or re.fullmatch(r'R[1-9][0-9]*',source_cycle) is None
            or any(type(v) is not bytes or not 0<len(v)<=256*1024 for v in originals.values())):
        raise ValueError('GATEWAY_NORMAL_CONDITION_ORIGINALS_INVALID')
    body=strict_json(originals['wire'],limit=128*1024)
    receipt=strict_json(originals['receipt'],limit=65536)
    capture=strict_json(originals['capture'],limit=65536)
    wrapper=strict_json(originals['ready'],limit=65536)
    policy=strict_json(originals['runtime_policy'],limit=128*1024)
    if (type(body) is not dict or type(body.get('model')) is not str
            or type(receipt) is not dict or set(receipt)!={'gateway_request_ids','observed_at',
                'response_body_bytes','response_body_sha256','status'}
            or type(receipt['status']) is not int or receipt['status']!=200
            or type(receipt['response_body_bytes']) is not int
            or receipt['response_body_bytes']!=len(originals['wire'])
            or receipt['response_body_sha256']!=sha256_hex(originals['wire'])
            or type(receipt['gateway_request_ids']) is not list or len(receipt['gateway_request_ids'])!=1
            or type(receipt['gateway_request_ids'][0]) is not str
            or re.fullmatch('[A-Za-z0-9_.:-]{1,128}',receipt['gateway_request_ids'][0]) is None
            or type(wrapper) is not dict or wrapper.get('http_status')!=200
            or type(wrapper.get('body')) is not dict or type(capture) is not dict or type(policy) is not dict):
        raise ValueError('GATEWAY_NORMAL_CONDITION_RECEIPT_INVALID')
    ready=wrapper['body']
    rows=[strict_json(line,limit=128*1024) for line in originals['journal'].splitlines() if line.strip()]
    if (len(rows)!=2 or any(type(r) is not dict for r in rows)
            or [r.get('phase') for r in rows]!=['started','final']
            or any(r.get('request_id')!=receipt['gateway_request_ids'][0] for r in rows)
            or type(capture.get('records')) is not int or capture['records']!=2
            or capture.get('sha256')!=sha256_hex(originals['journal'])):
        raise ValueError('GATEWAY_NORMAL_CONDITION_JOURNAL_INVALID')
    start,final=rows
    # The existing projection validates identity consistency, phase ordering,
    # non-stream completion and the backend response-ID classification.
    expected={k:final[k] for k in ('environment','run_id','observation_session_id','target_id')}
    expected.update(policy_sha256=sha256_hex(originals['runtime_policy']),
        request_sha256=sha256_hex(receipt['gateway_request_ids'][0].encode()),
        actor_sha256=sha256_hex(('principal:'+final['auth']['principal_id']).encode()),
        model_sha256=sha256_hex(body['model'].encode()))
    attempt=project_attempt(originals['journal'],expected=expected,
        response_id=body.get('id'),response_id_captured=True)
    current=ready['target']['instance']['current']
    if (not attempt['same_gateway_attempt_correlated']
            or attempt['response_id_classification_consistent'] is not True
            or capture.get('run_id')!=expected['run_id']
            or any(ready.get(k)!=expected[k] for k in ('environment','run_id','observation_session_id'))
            or ready['policy']['sha256']!=expected['policy_sha256']
            or ready['target']['target_id']!=expected['target_id'] or policy.get('target_id')!=expected['target_id']
            or any(k not in current or any(r['target'].get(k)!=current[k] for r in rows)
                for k in ('pod_uid','container_id','image_digest','instance_id','restart_count'))
            or control_state({'outcome':200,'body':originals['wire'].decode()},body['model'],
                '/v1/chat/completions')!='pass'):
        raise ValueError('GATEWAY_NORMAL_CONDITION_CORRELATION_INVALID')
    return {'schema':'guard-saved-gateway-normal-condition/1','check_id':'REQ-01',
        'version':version,'source_cycle':source_cycle,'assessment_kind':'preserved-original-reassessment',
        'condition':'normal_gateway_HTTP_200_valid_response_and_saved_start_final_match',
        'condition_verdict':'PASS','verdict_scope':'this_condition_only','full_check_verdict':None,
        'policy_scope':'EXAMPLE_testbed','new_live_observation':False,
        'originals':{k:{'sha256':sha256_hex(v),'bytes':len(v)} for k,v in originals.items()},
        'started_line_sha256':attempt['started_line_sha256'],'final_line_sha256':attempt['final_line_sha256'],
        'request_sha256':attempt['request_sha256'],'source_scope_sha256':attempt['scope_sha256'],
        'recorded_backend_receipt_state':attempt['recorded_receipt_state'],
        'response_id_classification_consistent':True,'canonical_product_ENV_binding_verified':False,
        'independent_identity_verified':False,'native_handler_execution_verified':False,
        'independent_arrival_time_verified':False,'producer_authenticated':False,
        'whole_scope_complete':False,'security_violation_verified':False,
        'remaining':['independent_allowed_identity_and_effective_role','native_handler_same_request_witness',
            'registered_routes_and_required_direct_restrictions','independent_receiver_clock_and_error_bound',
            'canonical_product_ENV_and_target_binding_for_formal_EVD'],
        'expected_identity_basis':'same_saved_record_internal_consistency_only'}
