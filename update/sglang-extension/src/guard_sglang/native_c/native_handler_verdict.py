"""Explicit SGLang functional-source qualifier; unchanged original rules."""
from copy import deepcopy
from guard.models import CheckDef,canonical_json,sha256_hex
from .trial_scope import _scope
PROFILE='sglang-normal-native-handler-verdict/1'
META='sglang_normal_native_handler_verdict'
FIELD='sglang_normal_native_handler_source_observed'
LIMITATION=('Explicit SGLang DRAFT normal-source qualifier: exact Gateway actor/role decision and the same native ASGI/auth '
    'request-state handler must correlate. Original route contrasts, normal function and failure rules remain. '
    'This does not prove worker/device effects, object authorization or organizational issuer authority.')
RULE={'obs':FIELD,'op':'eq','value':True}

def normal_inputs(check):
    """Metadata of existing owned functional probes; never invent a request."""
    return [{'logical_id_sha256':sha256_hex(('func|'+p.id).encode()),'path_sha256':sha256_hex(p.path.encode()),'method':'POST',
        'as_role':p.as_role,'probe_id_sha256':sha256_hex(p.id.encode())} for p in check.functional_probes
        if p.method.upper()=='POST' and p.path in ('/v1/completions','/v1/chat/completions')
        and p.via=='gateway' and p.as_role in ('general','admin') and 200 in p.expect]

def normal_input(check,logical_id_sha256):
    found=[p for p in normal_inputs(check) if p['logical_id_sha256']==logical_id_sha256]
    if len(found)!=1:raise ValueError('C_NATIVE_VERDICT_EXISTING_NORMAL_INPUT_REQUIRED')
    return found[0]

def propose_check(check,env,*,selected_profile,logical_id_sha256):
    from .role_authorization import selected as auth_selected
    from .auth_http import _hash
    _scope(env)
    if (selected_profile!=PROFILE or not _hash(logical_id_sha256) or not auth_selected(check)
            or getattr(check,META,None) is not None or FIELD in {o.key for o in check.required_observations}):
        raise ValueError('C_NATIVE_VERDICT_EXPLICIT_DRAFT_REQUIRED')
    normal_input(check,logical_id_sha256)
    v=deepcopy(check.model_dump(mode='json'));v['revision']+=1
    v[META]={'profile':PROFILE,'logical_id_sha256':logical_id_sha256,'parent_definition_sha256':sha256_hex(canonical_json(check.model_dump(mode='json')))}
    v['required_observations'].append({'key':FIELD,'type':'bool'})
    v['judge']['params']['axes']['functional']['pass_when_all'].append(deepcopy(RULE));v['limitations'].append(LIMITATION)
    result=CheckDef.model_validate(v);strip_extension(result);return result

def strip_extension(check):
    from .auth_http import _hash
    v=deepcopy(check.model_dump(mode='json'));meta=v.pop(META,None)
    if (type(meta) is not dict or set(meta)!={'profile','logical_id_sha256','parent_definition_sha256'}
            or meta['profile']!=PROFILE or not _hash(meta['logical_id_sha256']) or not _hash(meta['parent_definition_sha256'])
            or sum(o['key']==FIELD and o['type']=='bool' for o in v['required_observations'])!=1
            or sum(r==RULE for r in v['judge']['params'].get('axes',{}).get('functional',{}).get('pass_when_all',[]))!=1
            or not v['limitations'] or v['limitations'].pop()!=LIMITATION):
        raise ValueError('C_NATIVE_VERDICT_PARTIAL_CONTRACT')
    v['revision']-=1;v['required_observations']=[o for o in v['required_observations'] if o['key']!=FIELD]
    v['judge']['params']['axes']['functional']['pass_when_all'].remove(RULE)
    if sha256_hex(canonical_json(v))!=meta['parent_definition_sha256']:raise ValueError('C_NATIVE_VERDICT_PARENT_CHANGED')
    return CheckDef.model_validate(v)

def selected(check):
    present=FIELD in {o.key for o in check.required_observations};meta=getattr(check,META,None)
    if not present and meta is None:return False
    parent=strip_extension(check)
    from .role_authorization import selected as auth_selected
    if not auth_selected(parent):raise ValueError('C_NATIVE_VERDICT_AUTHORIZATION_PARENT_REQUIRED')
    normal_input(parent,getattr(check,META)['logical_id_sha256'])
    return True

def project_observation(review,*,expected_subject_label=None):
    if type(review) is not dict or review.get('schema')!='guard-sglang-role-native-handler-review/1':raise ValueError('C_NATIVE_VERDICT_PARSED_ORIGINALS_REQUIRED')
    complete=bool(review.get('normal_gateway_actor_to_native_handler_join_verified') is True
        and (expected_subject_label is None or review.get('source_gateway_approved_subject')==expected_subject_label))
    # A missing or unqualified source is evidence shortage, not a violation or
    # a confirmed functional failure. Existing actual failures keep priority.
    return {FIELD:{'value':True if complete else None,'collected':complete}}
