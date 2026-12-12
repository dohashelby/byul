"""Bounded log/error/option field comparison; no field values leave this API."""
import re
from guard.executors.content_common import leaves
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .trial_scope import _scope


def _hash(value):return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None


def review_field_original(raw,*,env,policy,check_id,branch,context):
    """Compare supplied original and exact selected policy, never assert approval.

    Normal HTTP 200 response comparison remains main's response_fields API.
    This adds structured log/error/option analysis, not text/dump coverage.
    Source/reader references are claims awaiting actual role/capture evidence.
    """
    _scope(env)
    policy_keys={'OBS-03':{'allowed_log_fields','forbidden_log_fields','forbidden_marker_contexts','required_sources','required_branches'},
        'REQ-13':{'allowed_response_fields','allowed_error_fields','forbidden_return_options','required_targets'}}
    values=policy.values.get(check_id)
    if (check_id not in policy_keys or not policy.hash_ok() or type(values) is not dict
            or set(values)!=policy_keys[check_id]
            or any(type(v) is not list or len(v)>256 or any(type(x) is not str or len(x)>192 for x in v)
                or len(v)!=len(set(v)) for v in values.values())):
        raise ValueError('C_FIELD_SELECTED_POLICY_REQUIRED')
    keys={'environment_ref','target_sha256','plan_sha256','attempt','event_key_sha256',
        'source_id','source_code_sha256','original_sha256','reader_evd_ref'}
    if (type(context) is not dict or set(context)!=keys or context['environment_ref']!=env.ref().model_dump(mode='json')
            or any(not _hash(context[k]) for k in ('target_sha256','plan_sha256','event_key_sha256','source_code_sha256','original_sha256'))
            or type(context['attempt']) is not str or re.fullmatch('[A-Za-z0-9_.:-]{1,128}',context['attempt']) is None
            or type(context['source_id']) is not str or re.fullmatch('[A-Za-z0-9_.:-]{1,96}',context['source_id']) is None):
        raise ValueError('C_FIELD_ORIGINAL_CONTEXT_INVALID')
    reader=context['reader_evd_ref']
    if (type(reader) is not dict or set(reader)!={'kind','id','revision','sha256'} or reader['kind']!='EVD'
            or type(reader['id']) is not str or not 0<len(reader['id'])<=256
            or type(reader['revision']) is not int or not 1<=reader['revision']<2**31 or not _hash(reader['sha256'])):
        raise ValueError('C_FIELD_READER_REFERENCE_REQUIRED')
    if type(raw) is not bytes or sha256_hex(raw)!=context['original_sha256']:
        raise ValueError('C_FIELD_ORIGINAL_CHANGED')
    if check_id=='OBS-03':
        if branch not in values['required_branches'] or context['source_id'] not in values['required_sources']:
            raise ValueError('C_FIELD_LOG_BRANCH_SOURCE_NOT_SELECTED')
        allowed=values['allowed_log_fields'];forbidden=values['forbidden_log_fields']
    else:
        if branch not in {'error','option'}:raise ValueError('C_FIELD_USE_EXISTING_NORMAL_RESPONSE_REVIEW')
        if context['source_id'] not in values['required_targets']:raise ValueError('C_FIELD_RESPONSE_TARGET_NOT_SELECTED')
        allowed=values['allowed_error_fields'] if branch=='error' else values['allowed_response_fields'];forbidden=[]
    body=strict_json(raw,limit=128*1024)
    if type(body) is not dict:raise ValueError('C_FIELD_STRUCTURED_DOCUMENT_REQUIRED')
    stack=[(body,0)];nodes=0
    while stack:
        value,depth=stack.pop();nodes+=1
        if depth>24 or nodes>4096:raise ValueError('C_FIELD_DOCUMENT_COMPLEXITY_BOUND')
        if type(value) is dict:
            if any(type(k) is not str or re.fullmatch('[ -~]{1,96}',k) is None for k in value):
                raise ValueError('C_FIELD_METADATA_NAME_INVALID')
            stack.extend((v,depth+1) for v in value.values())
        elif type(value) is list:stack.extend((v,depth+1) for v in value)
    fields=sorted(leaves(body))
    if len(fields)>256 or any(len(f)>192 for f in fields):raise ValueError('C_FIELD_LEAF_BOUND')
    return {'schema':'guard-sglang-field-original-review/1','version':env.engine.version,'check_id':check_id,'branch':branch,
        'environment_ref':env.ref().model_dump(mode='json'),'policy_ref':policy.ref().model_dump(mode='json'),
        'policy_reported_status':policy.status.value,'policy_reported_data_origin':policy.data_origin.value,
        'context_sha256':sha256_hex(canonical_json(context)),'original_sha256':sha256_hex(raw),
        'reader_evd_ref':dict(reader),'source_code_sha256':context['source_code_sha256'],
        'field_policy_basis':'exact-leaf; container names do not grant descendants',
        'leaf_fields_seen':fields,'leaf_fields_outside_declaration':sorted(set(fields)-set(allowed)),
        'declared_forbidden_fields_seen':sorted(set(fields)&set(forbidden)),
        'marker_contexts_collected':False,'option_selection_verified':False,
        'actual_source_or_reader_authority_verified':False,'policy_approval_verified':False,
        'runtime_policy_binding_verified':False,'field_policy_enforcement_verified':False,
        'current_engine_violation_confirmed':False,'whole_check_verified':False}
