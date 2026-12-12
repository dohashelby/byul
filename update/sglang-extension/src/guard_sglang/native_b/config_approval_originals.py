"""Recompute independent source-selection inputs from protected originals.

No stored preparation/assessment can replace these bytes. Static approval
documents are distinct from authentic authority, current loaded source and
actual import/policy effects. Existing native/parent gates stay unchanged.
"""
from copy import deepcopy
from guard.models import canonical_json,sha256_hex
from .config_replay import _original,MAX_ENVELOPE
from .config_decision_approval import prepare_approved_config_decision

PAIRS=('probe_config','probe_envelope','approved','modules')
LIMITS=('batch_total_file_bytes','total_file_bytes')


def select_config_approval_originals(bundle,*,environment_ref,target_sha256,binding_sha256,
        capture_attempt_sha256,version,decision_policy=None):
    fields={n+s for n in PAIRS for s in ('_raw','_sha256')}|set(LIMITS)
    if type(bundle) is not dict or set(bundle)!=fields:
        raise ValueError('SGLANG_CONFIG_SOURCE_ORIGINAL_BUNDLE_UNVERIFIED')
    docs={n:_original(bundle[n+'_raw'],bundle[n+'_sha256'],MAX_ENVELOPE if n=='probe_envelope' else 2097152) for n in PAIRS}
    c=docs['probe_config']
    if (c.get('version')!=version or c.get('environment_sha256')!=environment_ref['sha256']
            or c.get('target_sha256')!=target_sha256 or c.get('binding_sha256')!=binding_sha256
            or c.get('attempt_sha256')!=capture_attempt_sha256 or c.get('input_kind')!='EXAMPLE'):
        raise ValueError('SGLANG_CONFIG_SOURCE_ORIGINAL_SCOPE_UNVERIFIED')
    review=prepare_approved_config_decision(docs['probe_envelope'],probe_config=c,
        approved_raw=bundle['approved_raw'],approved_sha256=bundle['approved_sha256'],
        modules_raw=bundle['modules_raw'],modules_sha256=bundle['modules_sha256'],
        **{n:bundle[n] for n in LIMITS})
    if decision_policy is not None and canonical_json(decision_policy)!=canonical_json(review['policy']):
        raise ValueError('SGLANG_CONFIG_SOURCE_SELECTED_POLICY_MISMATCH')
    public=deepcopy(review)
    # Controller bootstrap bytes are neither an observation nor an original
    # approval document. Preserve their existing pins; code remains selected
    # by the installed package, never by this stored assessment.
    public['bootstrap'].pop('assets');public['bootstrap'].pop('policy_raw')
    return {'schema':'guard-sglang-config-source-original-selection/1','version':version,
        'original_sha256':{n:bundle[n+'_sha256'] for n in PAIRS},
        'limits_sha256':sha256_hex(canonical_json({n:bundle[n] for n in LIMITS})),
        'policy':deepcopy(review['policy']),'preparation':public,'missing':deepcopy(review['missing']),
        'current_selection_is_not_approval_authority':True,'actual_import_or_policy_effect_verified':False,
        'whole_check_verified':False}


def attach_config_approval_originals(result,selected):
    """Only retain diagnostics/provenance; never qualify a native call."""
    if selected is None:return result
    result['decision_source_originals']=selected
    result['original_sha256']['decision_source_approval']={**selected['original_sha256'],'limits':selected['limits_sha256']}
    missing={'decision_source_approval:'+g for g in selected['missing']}
    result['collection_gaps']=sorted(set(result['collection_gaps'])|missing)
    result['observations']['supply_boot_missing']['value']=sorted(set(result['observations']['supply_boot_missing']['value'])|missing)
    return result


def config_approval_original_payloads(bundle):
    if bundle is None:return {}
    fields={n+s for n in PAIRS for s in ('_raw','_sha256')}|set(LIMITS)
    if type(bundle) is not dict or set(bundle)!=fields:raise ValueError('SGLANG_CONFIG_SOURCE_ORIGINAL_BUNDLE_UNVERIFIED')
    return {**{'decision_source_'+n+'_raw':bundle[n+'_raw'] for n in PAIRS},
        'decision_source_limits':canonical_json({n:bundle[n] for n in LIMITS})}
