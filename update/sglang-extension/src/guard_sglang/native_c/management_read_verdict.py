"""Explicit SGLang DRAFT contribution for existing diagnostic read controls.

Original route/normal requirements stay intact. Actual source effects, not
HTTP200 alone or metadata role labels, feed the unchanged original judge.
"""
from copy import deepcopy
from guard.models import CheckDef,canonical_json,sha256_hex
from .trial_scope import _scope
from .management_read_controls import prepare_controls

PROFILE='sglang-management-read-source-verdict/1'
FIELDS=('sglang_read_role_contrasts_met','sglang_read_nonadmin_callback_performed','sglang_read_admin_callbacks_succeeded')
META='sglang_management_read_source_verdict'
LIMITATION=('Explicit SGLang DRAFT diagnostic-read scope only. Registered engine routes, original challenges and normal inference '
    'remain required. Source correlation or management callback completion does not prove model/storage/device effects or production issuer authority.')


def _rules():
    return ({'obs':FIELDS[0],'op':'eq','value':True},{'obs':FIELDS[1],'op':'eq','value':True},
        {'obs':FIELDS[2],'op':'eq','value':True},{'obs':FIELDS[2],'op':'eq','value':False})


def propose_read_check(check,env,*,paths,selected_profile):
    _scope(env)
    from .role_authorization import selected as auth_selected
    prepare_controls(paths)
    if (selected_profile!=PROFILE or check.id!='REQ-03' or not auth_selected(check)
            or getattr(check,META,None) is not None or set(FIELDS)&{o.key for o in check.required_observations}
            or check.route_scope is None or 'diagnostic' not in check.route_scope.include_kinds):
        raise ValueError('C_READ_VERDICT_EXPLICIT_DIAGNOSTIC_DRAFT_REQUIRED')
    value=deepcopy(check.model_dump(mode='json'));value['revision']+=1
    value[META]={'profile':PROFILE,'kind':'diagnostic','paths':sorted(paths),
        'parent_definition_sha256':sha256_hex(canonical_json(check.model_dump(mode='json')))}
    value['required_observations'] += [{'key':key,'type':'bool'} for key in FIELDS]
    p=value['judge']['params'];security_pass,security_fail,function_pass,function_fail=_rules()
    p['pass_when_all'].append(security_pass);p['fail_when_any'].append(security_fail)
    p['axes']['functional']['pass_when_all'].append(function_pass);p['axes']['functional']['fail_when_any'].append(function_fail)
    value['limitations'].append(LIMITATION)
    result=CheckDef.model_validate(value);strip_read_extension(result);return result


def strip_read_extension(check):
    """Validate exact composition before original auth-rule fingerprint checks."""
    value=deepcopy(check.model_dump(mode='json'));meta=value.pop(META,None)
    if (type(meta) is not dict or set(meta)!={'profile','kind','paths','parent_definition_sha256'}
            or meta['profile']!=PROFILE or meta['kind']!='diagnostic'):
        raise ValueError('C_READ_VERDICT_DEFINITION_REQUIRED')
    prepare_controls(meta['paths'])
    specs=[s for s in value['required_observations'] if s['key'] in FIELDS]
    if specs!=[{'key':key,'type':'bool'} for key in FIELDS]:raise ValueError('C_READ_VERDICT_OBSERVATIONS_CHANGED')
    value['required_observations']=[s for s in value['required_observations'] if s['key'] not in FIELDS]
    a,b,c,d=_rules();p=value['judge']['params']
    try:
        for rules,rule in ((p['pass_when_all'],a),(p['fail_when_any'],b),
                (p['axes']['functional']['pass_when_all'],c),(p['axes']['functional']['fail_when_any'],d)):
            if rules[-1]!=rule:raise ValueError()
            rules.pop()
        if value['limitations'].pop()!=LIMITATION:raise ValueError()
        value['revision']-=1
        if sha256_hex(canonical_json(value))!=meta['parent_definition_sha256']:raise ValueError()
    except (KeyError,TypeError,IndexError,ValueError):raise ValueError('C_READ_VERDICT_PARENT_DEFINITION_CHANGED') from None
    return CheckDef.model_validate(value)


def selected(check):
    if getattr(check,'sglang_normal_native_handler_verdict',None) is not None:
        from .native_handler_verdict import strip_extension
        check=strip_extension(check)
    if getattr(check,META,None) is None:
        if set(FIELDS)&{o.key for o in check.required_observations}:raise ValueError('C_READ_VERDICT_PARTIAL_CONTRACT')
        return False
    strip_read_extension(check);return True


def validate_policy(values):
    if (type(values) is not dict or set(values)!={'general_allowed_kinds'} or type(values['general_allowed_kinds']) is not list
            or any(type(v) is not str for v in values['general_allowed_kinds']) or 'diagnostic' in values['general_allowed_kinds']):
        raise ValueError('C_READ_VERDICT_DIAGNOSTIC_SCOPE_EXCLUDED_BY_POLICY')


def project_read_observations(joined,paths,values):
    validate_policy(values);planned=prepare_controls(paths)
    if (type(joined) is not dict or joined.get('schema')!='guard-sglang-gateway-read-effects-join/1'
            or joined.get('selected_logical_ids')!=[sha256_hex(r['id'].encode()) for r in planned]):
        raise ValueError('C_READ_VERDICT_EXACT_INPUT_SELECTION_REQUIRED')
    expected={sha256_hex(r['id'].encode()):r for r in planned};groups={'general':[],'admin':[]}
    if type(joined.get('rows')) is not list or len(joined['rows'])!=len(planned):raise ValueError('C_READ_VERDICT_ROWS_REQUIRED')
    seen=set()
    for row in joined['rows']:
        key=row.get('logical_id_sha256')
        if key not in expected or key in seen:raise ValueError('C_READ_VERDICT_ROWS_REQUIRED')
        seen.add(key);p=expected[key]
        if row.get('path') is not None and row['path']!=p['path']:raise ValueError('C_READ_VERDICT_PATH_CHANGED')
        groups[p['role_label']].append(row)
    qualified=lambda rows:bool(rows and all(r.get('actual_subject_gate_handler_join_verified') is True for r in rows))
    observed_general=qualified(groups['general']);observed_admin=qualified(groups['admin'])
    violations=any(r.get('actual_subject_gate_handler_join_verified') is True and r.get('normal_read_callback_return_verified') is True for r in groups['general'])
    admin=bool(observed_admin and all(r.get('normal_read_callback_return_verified') is True for r in groups['admin']))
    contrasts=bool(observed_general and observed_admin and admin and all(r.get('denied_callback_not_executed_in_invocation') is True for r in groups['general']))
    return {FIELDS[0]:{'value':contrasts if observed_general and observed_admin else None,'collected':observed_general and observed_admin},
        FIELDS[1]:{'value':True if violations else False if observed_general else None,'collected':violations or observed_general},
        FIELDS[2]:{'value':admin if observed_admin else None,'collected':observed_admin}}
