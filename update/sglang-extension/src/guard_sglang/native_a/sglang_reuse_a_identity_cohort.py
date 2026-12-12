"""Finite basic lifetime observation; no retry/cancel/receiver authority."""
from copy import deepcopy
from pathlib import Path
from guard.models import canonical_json,sha256_hex
from guard.adapters.vllm_file_read_sensor import dependency
from .sglang_reuse_a_case_cohort import _cases
from .sglang_reuse_a_identity_sensor import session_paths

SCHEMA='guard-sglang-owned-a-identity-session/2'
TARGET='owned_a/sglang_reuse_a_identity_cohort_target.py'


def _receipt(parent,scopes):
    from .sglang_reuse_a_identity_preparation import validate_session
    if (type(parent) is not dict or parent.get('schema')!='guard-sglang-owned-a-identity-session/1'
            or parent.get('slot') not in {'lif12','req12'} or parent.get('asgi_send_wait_enabled') is not False
            or parent.get('request_options_enabled') is not False):
        raise ValueError('SGLANG_IDENTITY_COHORT_PARENT_MODE_UNSUPPORTED')
    assets=validate_session(parent);scopes=_cases(scopes);first=next(iter(scopes.values()))
    key=parent['private_files'][session_paths(parent['slot'])[1]]['sha256']
    if (first!=parent['exact_selection_scope'] or any(s['version']!=parent['version']
            or s['identity_session_sha256']!=key for s in scopes.values())):
        raise ValueError('SGLANG_IDENTITY_COHORT_SCOPE_UNMATCHED')
    assets={**assets,TARGET:dependency(Path(__file__).with_name(Path(TARGET).name),None)}
    result={**deepcopy(parent),'schema':SCHEMA,'exact_selection_scope':None,
        'assets':{name:dict(bytes=len(raw),sha256=sha256_hex(raw)) for name,raw in assets.items()},
        'cohort_selection_scopes':scopes,'parent_prepared_sha256':sha256_hex(canonical_json(parent))}
    return assets,result


def bind_identity_cohort(parent,scopes):
    return _receipt(parent,scopes)[1]


def validate_identity_cohort(prepared):
    try:
        if type(prepared) is not dict or prepared['schema']!=SCHEMA:raise ValueError
        parent=deepcopy(prepared);scopes=parent.pop('cohort_selection_scopes');parent.pop('parent_prepared_sha256')
        parent['assets'].pop(TARGET);parent['schema']='guard-sglang-owned-a-identity-session/1'
        parent['exact_selection_scope']=next(iter(_cases(scopes).values()))
        assets,expected=_receipt(parent,scopes)
        if prepared!=expected:raise ValueError
        return assets
    except (KeyError,TypeError,ValueError,StopIteration):
        raise ValueError('SGLANG_IDENTITY_COHORT_SESSION_UNVERIFIED') from None


def identity_cohort_bootstrap(prepared):
    assets=validate_identity_cohort(prepared)
    return dict(schema='guard-sglang-identity-cohort-bootstrap/1',assets=assets,
        recipe=dict(schema='guard-sglang-identity-cohort-target/1',version=prepared['version'],slot=prepared['slot'],
            session=prepared['session'],prepared_sha256=sha256_hex(canonical_json(prepared)),
            parent_prepared_sha256=prepared['parent_prepared_sha256'],
            native_flow_enabled=prepared['native_flow_enabled'],native_scheduler_flow_enabled=prepared['native_scheduler_flow_enabled'],
            scopes=deepcopy(prepared['cohort_selection_scopes']),required_assets=deepcopy(prepared['assets']),
            private_key_sha256=prepared['private_files'][session_paths(prepared['slot'])[1]]['sha256'],
            case_permit_directory='/guard-lifecycle/owned_a_case_permits/'+prepared['session']),
        installed=False,automatic_retry_generated=False,independent_receiver_verified=False,whole_scope_complete=False)
