"""Exact AUTH + case-links originals -> native client-header correlation.

The auth-required probe program is a distinct source profile. Never relabel
its recording as the header-only program or infer a Gateway actor decision.
"""
import base64
from pathlib import Path
from guard.models import canonical_json,sha256_hex,Environment,Policy
from guard.runtime.bounded import strict_json
from .role_probe import build_program,read_probe_receipt,validate_scope,PROBE_SHA256

SCHEMA='guard-sglang-response-gateway-client-header-links/1'
AUTH='sglang-response-gateway-auth-originals.json'
LINKS='sglang-response-gateway-case-links.json'
HEADER='sglang-response-client-header-links.json'
REQUIRED='sglang-response-native-gateway-header-required.json'
FIRST_NORMAL_SCOPE='candidate_gateway_first_normal_only'
FIRST_NORMAL_SCOPES={'0.5.23':FIRST_NORMAL_SCOPE,'0.5.22':'baseline_gateway_first_normal_only'}

def _program(descriptor):
    kwargs={'require_monitor':True}
    if 'observe_closing_socket' in descriptor:
        if type(descriptor['observe_closing_socket']) is not bool:
            raise ValueError('C_RESPONSE_GATEWAY_HEADER_SOURCE_PROGRAM_CHANGED')
        kwargs['observe_closing_socket']=descriptor['observe_closing_socket']
    return build_program(descriptor['scope'],**kwargs)

def gateway_client_headers(auth_raw,links_raw,*,prepared,wire_packet,env,policy):
    if (not env.hash_ok() or not policy.hash_ok() or env.ref().model_dump(mode='json')!=prepared['environment_ref']
            or policy.ref().model_dump(mode='json')!=prepared['policy_ref']):
        raise ValueError('C_RESPONSE_GATEWAY_HEADER_ENV_POLICY_CHANGED')
    auth=strict_json(auth_raw,limit=4*1024**2);links=strict_json(links_raw,limit=256*1024)
    auth_fields={'schema','descriptor','client_recordings','gateway_original_b64','gateway_preparation_b64',
        'gateway_preparation_bytes_sha256','expected_subjects','transport_metadata_losses','transport_program_sha256',
        'embedded_original_probe_sha256','join'}
    link_fields={'schema','preparation_sha256','scope_sha256','rows','metadata_failures','collection_complete',
        'actual_actor_authority_verified','whole_check_verified'}
    if (type(auth) is not dict or set(auth)!=auth_fields or auth['schema']!='guard-sglang-response-gateway-originals/1'
            or type(links) is not dict or set(links)!=link_fields or links['schema']!='guard-sglang-response-gateway-case-links/1'
            or links['preparation_sha256']!=sha256_hex(canonical_json(prepared))
            or links['metadata_failures']!=0 or type(links['collection_complete']) is not bool
            or links['actual_actor_authority_verified'] is not False or links['whole_check_verified'] is not False
            or auth['transport_metadata_losses']!=0 or auth['embedded_original_probe_sha256']!=PROBE_SHA256
            or type(auth['descriptor']) is not dict or type(auth['client_recordings']) is not list
            or type(links['rows']) is not list):
        raise ValueError('C_RESPONSE_GATEWAY_HEADER_ORIGINALS_REQUIRED')
    desc=auth['descriptor'];scope=desc.get('scope')
    all_cases=[c['case'] for c in prepared['cases'] if c['target']=='gateway']
    request_scope=desc.get('request_scope')
    first_normal=request_scope is not None and request_scope==FIRST_NORMAL_SCOPES.get(prepared['version'])
    if ('request_scope' in desc and not first_normal
            or first_normal and (prepared['endpoint']!='/v1/chat/completions'
                or desc.get('observe_closing_socket') is not True or 'normal' not in all_cases
                or any(c['target']!='gateway' for c in prepared['cases']))
            or links['collection_complete'] is first_normal):
        raise ValueError('C_RESPONSE_GATEWAY_HEADER_CASE_SET_INCOMPLETE')
    selected_cases=['normal'] if first_normal else all_cases
    if (desc.get('schema')!='guard-sglang-response-gateway-observer/1'
            or desc.get('response_preparation_sha256')!=links['preparation_sha256']
            or desc.get('response_target_sha256')!=prepared['target_sha256']
            or validate_scope(scope)!=desc.get('scope_sha256') or desc['scope_sha256']!=links['scope_sha256']
            or auth['transport_program_sha256']!=sha256_hex(_program(desc).encode())
            or desc.get('endpoint')!=prepared['endpoint']
            or desc.get('gateway_cases')!=all_cases
            or len(auth['client_recordings'])!=len(selected_cases) or len(links['rows'])!=len(selected_cases)
            or type(auth['expected_subjects']) is not dict or set(auth['expected_subjects'])!=set(desc['gateway_cases'])
            or any(v not in ('general','admin') for v in auth['expected_subjects'].values())):
        raise ValueError('C_RESPONSE_GATEWAY_HEADER_SOURCE_PROGRAM_CHANGED')
    try:
        source_prepared=base64.b64decode(auth['gateway_preparation_b64'],validate=True)
        source_original=base64.b64decode(auth['gateway_original_b64'],validate=True)
    except (ValueError,TypeError):raise ValueError('C_RESPONSE_GATEWAY_HEADER_SOURCE_BYTES_CHANGED') from None
    if (sha256_hex(source_prepared)!=auth['gateway_preparation_bytes_sha256'] or type(auth['join']) is not dict
            or auth['join'].get('scope_sha256')!=desc['scope_sha256']
            or auth['join'].get('gateway_original_sha256')!=sha256_hex(source_original)):
        raise ValueError('C_RESPONSE_GATEWAY_HEADER_SOURCE_BYTES_CHANGED')
    from .gateway_auth import read_gateway_auth
    gate_prepared=strict_json(source_prepared,limit=256*1024)
    gate=read_gateway_auth(source_original,gate_prepared,env=env,policy=policy)
    if (not gate['bounded_accounting_consistent'] or any(gate_prepared['scope'].get(k)!=v
            for k,v in scope.items() if k!='schema')):
        raise ValueError('C_RESPONSE_GATEWAY_HEADER_NATIVE_SOURCE_CHANGED')
    if first_normal and sum(d['route']=='POST '+prepared['endpoint'] for d in gate['decisions'])!=1:
        raise ValueError('C_RESPONSE_GATEWAY_HEADER_CASE_SET_INCOMPLETE')
    rows=[];seen=set();requests_seen=set()
    for link in links['rows']:
        if (type(link) is not dict or set(link)!={'case','request_fixture_sha256','probe_body_utf8_sha256','request_sha256','receipt_recording_sha256'}
                or type(link['case']) is not str or link['case'] in seen):
            raise ValueError('C_RESPONSE_GATEWAY_HEADER_CASE_CHANGED')
        case=link['case'];seen.add(case)
        wire=[w for w in wire_packet['rows'] if w.get('case')==case and w.get('target')=='gateway']
        receipts=[r for r in auth['client_recordings'] if sha256_hex(canonical_json(r))==link['receipt_recording_sha256']]
        if len(wire)!=1 or len(receipts)!=1 or any(link[k]!=wire[0][k] for k in ('request_fixture_sha256','probe_body_utf8_sha256')):
            raise ValueError('C_RESPONSE_GATEWAY_HEADER_CASE_CHANGED')
        parsed=read_probe_receipt(receipts[0],scope);receipt=parsed['receipt'];header=receipt['header'] if receipt else None
        if (not parsed['source_receipt_closed'] or header is None or header['request_id_origin']!='RESPONSE_HEADER'
                or receipt['logical_id_sha256']!=sha256_hex(case.encode())
                or header['response_header_sha256']!=link['request_sha256'] or header['status']!=wire[0]['outcome']):
            raise ValueError('C_RESPONSE_GATEWAY_HEADER_RECEIPT_CHANGED')
        if link['request_sha256'] in requests_seen:raise ValueError('C_RESPONSE_GATEWAY_HEADER_REQUEST_KEY_REUSED')
        requests_seen.add(link['request_sha256'])
        decisions=[d for d in gate['decisions'] if d['request_sha256']==link['request_sha256']
            and d['route']=='POST '+prepared['endpoint']]
        if (len(decisions)!=1 or decisions[0]['loaded_auth_state']!='ok'
                or decisions[0]['auth_result_state']!='authenticated' or not decisions[0]['approved_config_matches']
                or decisions[0]['approved_subject']!=auth['expected_subjects'][case]):
            raise ValueError('C_RESPONSE_GATEWAY_HEADER_GATE_DECISION_CHANGED')
        rows.append({'case':case,'request_fixture_sha256':link['request_fixture_sha256'],
            'request_header_sha256':link['request_sha256'],'outcome':header['status'],
            'receipt_recording_sha256':link['receipt_recording_sha256'],'receipt_recording':receipts[0]})
    if seen!=set(selected_cases) or len(wire_packet['rows'])!=len(rows):
        raise ValueError('C_RESPONSE_GATEWAY_HEADER_CASE_SET_INCOMPLETE')
    return {'schema':SCHEMA,'preparation_sha256':links['preparation_sha256'],'scope':scope,'scope_sha256':desc['scope_sha256'],
        'probe_program_sha256':auth['transport_program_sha256'],'rows':rows,'metadata_failures':0,'collection_complete':not first_normal,
        **({'request_scope':request_scope} if first_normal else {}),
        'gateway_decision_observed':False,'actual_actor_authority_verified':False,'whole_check_verified':False,
        'source_originals':{'auth_b64':base64.b64encode(auth_raw).decode(),'case_links_b64':base64.b64encode(links_raw).decode()},
        'source_environment':env.model_dump(mode='json'),'source_policy':policy.model_dump(mode='json'),
        'gateway_auth_artifact_sha256':sha256_hex(auth_raw),'gateway_case_links_sha256':sha256_hex(links_raw)}

def validate_gateway_headers(value,*,prepared,wire_packet):
    try:
        auth=base64.b64decode(value['source_originals']['auth_b64'],validate=True)
        links=base64.b64decode(value['source_originals']['case_links_b64'],validate=True)
    except (KeyError,TypeError,ValueError):raise ValueError('C_RESPONSE_GATEWAY_HEADER_ORIGINALS_REQUIRED') from None
    env=Environment.model_validate(value.get('source_environment'));policy=Policy.model_validate(value.get('source_policy'))
    if value!=gateway_client_headers(auth,links,prepared=prepared,wire_packet=wire_packet,env=env,policy=policy):
        raise ValueError('C_RESPONSE_GATEWAY_HEADER_DERIVATION_CHANGED')

def _resolve(artifacts,read,*,prepared,wire_packet,require_gateway=False,env=None,policy=None):
    names=[a.name for a in artifacts]
    gateway=any(n in names for n in (AUTH,LINKS,REQUIRED)) or require_gateway
    if gateway:
        if HEADER in names:raise ValueError('C_RESPONSE_GATEWAY_HEADER_SOURCE_AMBIGUOUS')
        if names.count(AUTH)!=1 or names.count(LINKS)!=1:
            raise ValueError('C_RESPONSE_GATEWAY_HEADER_ORIGINALS_REQUIRED')
        if REQUIRED in names:
            marker=strict_json(read(REQUIRED,1024*1024),limit=1024*1024)
            if type(marker) is not dict:raise ValueError('C_RESPONSE_GATEWAY_HEADER_MODE_CHANGED')
            env=Environment.model_validate(marker.get('environment'));policy=Policy.model_validate(marker.get('policy'))
            if marker!={'schema':'guard-sglang-response-native-gateway-header-required/1',
                    'preparation_sha256':sha256_hex(canonical_json(prepared)),'program_profile':'AUTH_REQUIRED',
                    'environment':env.model_dump(mode='json'),'policy':policy.model_dump(mode='json'),
                    'producer_authenticated':False,'whole_check_verified':False}:
                raise ValueError('C_RESPONSE_GATEWAY_HEADER_MODE_CHANGED')
        if env is None or policy is None:raise ValueError('C_RESPONSE_GATEWAY_HEADER_ENV_POLICY_REQUIRED')
        return gateway_client_headers(read(AUTH,4*1024**2),read(LINKS,256*1024),prepared=prepared,wire_packet=wire_packet,env=env,policy=policy)
    if names.count(HEADER)>1:raise ValueError('C_RESPONSE_NATIVE_HEADER_NOT_UNIQUE')
    return strict_json(read(HEADER,256*1024),limit=256*1024) if HEADER in names else None

def draft_headers(draft,*,prepared,wire_packet,require_gateway=False,env=None,policy=None):
    def read(name,limit):
        rows=[a for a in draft.artifacts if a.name==name]
        if len(rows)!=1:raise ValueError('C_RESPONSE_NATIVE_DRAFT_INPUT_NOT_UNIQUE')
        with rows[0].path.open('rb') as stream:return stream.read(limit+1)
    return _resolve(draft.artifacts,read,prepared=prepared,wire_packet=wire_packet,require_gateway=require_gateway,env=env,policy=policy)

def evidence_headers(store,evd,*,prepared,wire_packet):
    from .field_originals import _original
    plan=store.resolve(evd.plan)
    return _resolve(evd.artifacts,lambda name,limit:_original(store,evd,name,limit)[0],prepared=prepared,wire_packet=wire_packet,
        env=store.resolve(evd.environment),policy=store.resolve(plan.inputs.policy))

def recipe_files():
    from .response_gateway_collection import recipe_files as parent
    return parent()|{Path(__file__)}
