"""Explicit two-normal model observation, preserving the original exact receipt.

Preparation is not permit issuance, request authorization or final identity.
One original model session/key/install serves the finite before/after scopes.
"""
from copy import deepcopy
from pathlib import Path
from guard.models import canonical_json,sha256_hex
from guard.adapters.vllm_file_read_sensor import dependency
from .sglang_reuse_a_case_cohort import _cases
from .sglang_reuse_a_model_selection_sensor import KEY_FILE

SCHEMA='guard-sglang-owned-a-model-session/2'
TARGET='owned_a/sglang_reuse_a_model_cohort_target.py'


def _receipt(parent,scopes):
    from .sglang_reuse_a_model_preparation import validate_session
    if type(parent) is not dict or parent.get('schema')!='guard-sglang-owned-a-model-session/1':
        raise ValueError('SGLANG_MODEL_COHORT_PARENT_INVALID')
    assets=validate_session(parent)
    scopes=_cases(scopes)
    before=scopes.get('0-before');after=scopes.get('0-after')
    if (set(scopes)!={'0-before','0-after'} or before!=parent['exact_selection_scope']
            or not before['attempt_id'].endswith('/allowed-before')
            or after['attempt_id']!=before['attempt_id'].removesuffix('/allowed-before')+'/allowed-after'
            or any(s['version']!=parent['version'] or s['identity_session_sha256']!=
                parent['private_files'][KEY_FILE]['sha256'] for s in scopes.values())):
        raise ValueError('SGLANG_MODEL_COHORT_SCOPE_UNMATCHED')
    raw=dependency(Path(__file__).with_name(Path(TARGET).name),None)
    assets={**assets,TARGET:raw}
    result={**deepcopy(parent),'schema':SCHEMA,'exact_selection_scope':None,
        'assets':{name:dict(bytes=len(value),sha256=sha256_hex(value)) for name,value in assets.items()},
        'cohort_selection_scopes':scopes,'parent_prepared_sha256':sha256_hex(canonical_json(parent))}
    return assets,result


def validate_model_cohort(prepared):
    try:
        if type(prepared) is not dict or prepared['schema']!=SCHEMA:
            raise ValueError
        parent=deepcopy(prepared);scopes=parent.pop('cohort_selection_scopes')
        parent.pop('parent_prepared_sha256');parent['assets'].pop(TARGET)
        parent['schema']='guard-sglang-owned-a-model-session/1'
        parent['exact_selection_scope']=scopes['0-before']
        assets,expected=_receipt(parent,scopes)
        if prepared!=expected:raise ValueError
        return assets
    except (KeyError,TypeError,ValueError):
        raise ValueError('SGLANG_MODEL_COHORT_SESSION_UNVERIFIED') from None


def prepare_model_input_cohort(plan):
    from .sglang_reuse_a_model_inputs import SglangReuseAModelInputPlan
    if type(plan) is not SglangReuseAModelInputPlan:
        raise ValueError('SGLANG_MODEL_COHORT_INPUT_PLAN_REQUIRED')
    original_assets,private,parent=plan.bootstrap('allowed-before')
    assets,prepared=_receipt(parent,{'0-before':plan.case_scope('allowed-before'),
                                   '0-after':plan.case_scope('allowed-after')})
    # Preserve the existing request bindings and parent receipt, not a relabel
    # of earlier evidence. The denied input never obtains an engine permit.
    if any(assets[k]!=v for k,v in original_assets.items()):
        raise ValueError('SGLANG_MODEL_COHORT_PARENT_ASSET_CHANGED')
    return assets,private,prepared


def model_cohort_bootstrap(prepared):
    validate_model_cohort(prepared)
    return dict(schema='guard-sglang-model-cohort-bootstrap/1',version=prepared['version'],
        session=prepared['session'],prepared_sha256=sha256_hex(canonical_json(prepared)),
        parent_prepared_sha256=prepared['parent_prepared_sha256'],
        scopes=deepcopy(prepared['cohort_selection_scopes']),
        required_assets=deepcopy(prepared['assets']),
        private_key_sha256=prepared['private_files'][KEY_FILE]['sha256'],
        case_permit_directory='/guard-lifecycle/owned_a_case_permits/'+prepared['session'])
