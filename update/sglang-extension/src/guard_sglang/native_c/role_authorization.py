"""Explicit SGLang REQ03 contribution; original rules and failures survive.

These are observation qualifiers for the question's existing actor/decision
requirement, not a new issuer or a replacement authorization implementation.
No global pack, judge, provider or original CheckDef is mutated.
"""
from copy import deepcopy
from guard.models import CheckDef,canonical_json,sha256_hex
from .trial_scope import _scope

PROFILE='sglang-role-source-authorization-rules/1'
FIELDS=('sglang_role_source_current','sglang_role_subject_inputs_matched','sglang_role_gate_outcomes_correlated')
ARTIFACT='sglang-role-authorization-review.json'
LIMITATION=('Explicit SGLang DRAFT: actual source decisions and approved EXAMPLE test subjects must match '
    'the selected HTTP probes. Original full route, normal function and handler/effect requirements remain. '
    'This neither authenticates an organizational issuer nor upgrades EXAMPLE to production assurance.')


def propose_check(check,env,*,selected_profile):
    _scope(env)
    if (selected_profile!=PROFILE or check.id!='REQ-03' or check.executor!='role_route'
            or check.judge is None or check.judge.plugin!='rule_table'
            or set(FIELDS)&{o.key for o in check.required_observations}
            or getattr(check,'sglang_role_authorization_profile',None) is not None):
        raise ValueError('C_ROLE_AUTHORIZATION_EXPLICIT_DRAFT_REQUIRED')
    value=deepcopy(check.model_dump(mode='json'))
    value['revision']+=1
    value['required_observations'] += [{'key':key,'type':'bool'} for key in FIELDS]
    params=value['judge']['params']
    if type(params.get('pass_when_all')) is not list or not params['pass_when_all']:
        raise ValueError('C_ROLE_AUTHORIZATION_ORIGINAL_RULES_REQUIRED')
    params['pass_when_all'] += [{'obs':key,'op':'eq','value':True} for key in FIELDS]
    value['sglang_role_authorization_profile']=PROFILE
    value['sglang_role_original_definition_sha256']=sha256_hex(canonical_json(check.model_dump(mode='json')))
    value['limitations'].append(LIMITATION)
    result=CheckDef.model_validate(value)
    selected(result)
    return result


def selected(check):
    if getattr(check,'sglang_normal_native_handler_verdict',None) is not None:
        from .native_handler_verdict import strip_extension
        check=strip_extension(check)
    if getattr(check,'sglang_management_read_source_verdict',None) is not None:
        from .management_read_verdict import strip_read_extension
        check=strip_read_extension(check)
    keys={o.key for o in check.required_observations};present=keys&set(FIELDS)
    profile=getattr(check,'sglang_role_authorization_profile',None)
    if not present and profile is None:return False
    rules=check.judge.params if check.judge is not None and check.judge.plugin=='rule_table' else {}
    expected=[{'obs':key,'op':'eq','value':True} for key in FIELDS]
    if (check.id!='REQ-03' or present!=set(FIELDS) or profile!=PROFILE
            or any(sum(r==rule for r in rules.get('pass_when_all',[]))!=1 for rule in expected)
            or any(o.type!='bool' for o in check.required_observations if o.key in FIELDS)):
        raise ValueError('C_ROLE_AUTHORIZATION_PARTIAL_CONTRACT')
    # Detect accidental alteration of the original requirements while assembling
    # the private pack. Authenticity remains the sealed approved pack's job.
    original=deepcopy(check.model_dump(mode='json'))
    expected_sha=original.pop('sglang_role_original_definition_sha256',None)
    original.pop('sglang_role_authorization_profile',None)
    original['revision']-=1
    original['required_observations']=[o for o in original['required_observations'] if o['key'] not in FIELDS]
    for rule in expected:original['judge']['params']['pass_when_all'].remove(rule)
    if not original['limitations'] or original['limitations'].pop()!=LIMITATION:
        raise ValueError('C_ROLE_AUTHORIZATION_ORIGINAL_DEFINITION_CHANGED')
    if sha256_hex(canonical_json(original))!=expected_sha:
        raise ValueError('C_ROLE_AUTHORIZATION_ORIGINAL_DEFINITION_CHANGED')
    return True


def gate_outcome_matches(binding):
    """A 404 is not authorization refusal; a returned gate is not a handler effect."""
    decision=binding['source_gate_decision'];status=binding['client_status']
    if decision['gate_outcome']=='REJECTED':
        return status in (401,403) and decision['gate_status']==status and binding['denial_status_matches'] is True
    return (decision['gate_outcome']=='NO_REJECTION' and type(status) is int and 200<=status<300
        and decision['auth_result_state']=='authenticated' and decision['approved_subject'] in ('general','admin'))


def project_authorization(joined,protected,*,receipts_complete):
    """Only consume an already recomputed strict join and protected collection.

    Callers must parse originals before this projection. This function is not
    an authentication/seal API and never upgrades caller-supplied JSON.
    """
    if (type(joined) is not dict or joined.get('schema')!='guard-sglang-role-gateway-auth-join/2'
            or type(protected) is not dict or type(receipts_complete) is not bool):
        raise ValueError('C_ROLE_AUTHORIZATION_PARSED_ORIGINALS_REQUIRED')
    current=bool(receipts_complete and protected.get('all_current_process_contexts_verified') is True
        and protected.get('all_source_recordings_complete') is True
        and joined['all_captured_logical_requests_covered'] is True and joined['all_captured_pairs_correlated'] is True
        and joined['bindings'] and not joined['unmatched'])
    subjects=bool(current and joined['all_approved_subject_inputs_matched'] is True)
    outcomes=bool(subjects and all(gate_outcome_matches(row) for row in joined['bindings']))
    values=dict(zip(FIELDS,(current,subjects,outcomes)))
    return {'schema':'guard-sglang-role-authorization-review/1','profile':PROFILE,
        'scope_sha256':joined['scope_sha256'],'client_original_sha256':joined['capture_original_sha256'],
        'gateway_original_sha256':joined['gateway_original_sha256'],
        'observations':{k:{'value':v,'collected':True} for k,v in values.items()},
        'organizational_issuer_verified':False,'handler_or_worker_effect_verified':False,
        'whole_check_verified':False,'official_report':False}


def missing_authorization():
    return {key:{'value':None,'collected':False} for key in FIELDS}


def recipe_files():
    from pathlib import Path
    return {Path(__file__)}
