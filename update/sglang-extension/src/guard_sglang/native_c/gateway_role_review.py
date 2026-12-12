"""Recorded normal-role rule consistency; not issuer or handler authentication."""
import re
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .trial_scope import _scope


def review_recorded_gateway_roles(raw,*,env,expected,ready_raw):
    # Reuse main's existing exact normal-attempt reader. No shared parser copy
    # or alternate decoder is installed by this contribution.
    from guard_sglang.runtime_records import project_attempt
    attempt=project_attempt(raw,expected=expected)
    return _review(raw,env=env,expected=expected,ready_raw=ready_raw,attempt=attempt)


def _review(raw,*,env,expected,ready_raw,attempt):
    _scope(env)
    if (type(attempt) is not dict or attempt.get('same_gateway_attempt_correlated') is not True
            or attempt.get('request_sha256')!=expected['request_sha256']):
        raise ValueError('C_ROLE_EXISTING_NORMAL_ATTEMPT_REQUIRED')
    ready_wrapper=strict_json(ready_raw,limit=128*1024)
    if (type(ready_wrapper) is not dict or ready_wrapper.get('http_status')!=200 or type(ready_wrapper.get('body')) is not dict):
        raise ValueError('C_ROLE_READY_ORIGINAL_REQUIRED')
    ready=ready_wrapper['body'];auth=ready.get('auth')
    if (any(ready.get(k)!=expected[k] for k in ('environment','run_id','observation_session_id'))
            or type(ready.get('policy')) is not dict or ready['policy'].get('sha256')!=expected['policy_sha256']
            or type(auth) is not dict or auth.get('state')!='ok' or auth.get('method')!='bearer_sha256'
            or type(auth.get('route_roles')) is not dict):raise ValueError('C_ROLE_PUBLIC_AUTH_SCOPE_UNVERIFIED')
    selected=[]
    for line in raw.splitlines():
        if not line.strip():continue
        value=strict_json(line,limit=128*1024)
        if (type(value) is dict and type(value.get('request_id')) is str
                and sha256_hex(value['request_id'].encode())==expected['request_sha256'] and value.get('phase')=='final'):
            selected.append((value,sha256_hex(line)))
    if len(selected)!=1 or selected[0][1]!=attempt['final_line_sha256']:raise ValueError('C_ROLE_FINAL_ORIGINAL_CHANGED')
    final=selected[0][0];recorded=final.get('auth');route=final.get('route');required=auth['route_roles'].get(route)
    roles=recorded.get('roles') if type(recorded) is dict else None
    valid=lambda x:type(x) is list and 0<len(x)<=64 and all(type(r) is str and re.fullmatch('[a-z][a-z0-9_-]{0,63}',r) for r in x) and len(x)==len(set(x))
    if (not valid(roles) or not valid(required) or recorded.get('state')!='authenticated'
            or recorded.get('method')!='bearer_sha256'
            or sha256_hex(('principal:'+recorded['principal_id']).encode())!=expected['actor_sha256']):
        raise ValueError('C_ROLE_RECORDED_STATIC_PRINCIPAL_FRAME_REQUIRED')
    # Runtime RequestFlow uses intersection, not a subset requirement. Multiple
    # actual roles do not become disallowed merely because one grants this route.
    intersection=sorted(set(roles)&set(required));allows=bool(intersection)
    return {'schema':'guard-sglang-recorded-gateway-role-review/1','version':env.engine.version,
        'environment_ref':env.ref().model_dump(mode='json'),'runtime_scope_sha256':sha256_hex(canonical_json(expected)),
        'journal_original_sha256':sha256_hex(raw),'ready_original_sha256':sha256_hex(ready_raw),
        'started_line_sha256':attempt['started_line_sha256'],'final_line_sha256':attempt['final_line_sha256'],
        'request_sha256':expected['request_sha256'],'actor_sha256':expected['actor_sha256'],
        'recorded_roles':roles,'route_required_roles':required,'role_intersection':intersection,
        'recorded_route_allowed_by_public_Runtime_rule':allows,'recorded_allowed_decision_rule_consistent':allows,
        'role_rule_basis':'Runtime static bearer LAB frame: nonempty route/principal role intersection',
        'normal_attempt_reused':True,'all_registered_routes_covered':False,
        'actual_principal_issuer_authenticated':False,'admission_auth_configuration_bound':False,
        'actual_handler_effect_verified':False,'independent_receiver_verified':False,'whole_check_verified':False,
        'gaps':['actual Gateway writer source/process/generation and original admission auth-file binding',
            'existing approved static test-principal issuance and same-request caller receipt',
            'native same-request handler/effect and required exposed-route comparison',
            'public ready mapping may not establish admission-time auth config; no current violation is inferred from mismatch']}
