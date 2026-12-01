"""Explicit REQ06 policy and declared HTTP effects; no fabricated principal gate."""
from datetime import datetime
import re
from guard.adapters.vllm_stored_responses import REVIEWED_SOURCES
from guard.runtime.kubernetes_stored_response_scope import normalize_scope

PROFILE='kubernetes-stored-response-ownership-v1'
POLICY_TYPES={'stored_environment_sha256':'str','stored_target_sha256':'str','stored_session':'str',
 'stored_identity_policy_sha256':'str','stored_api_router_source_sha256':'str','stored_serving_source_sha256':'str','stored_protocol_source_sha256':'str',
 'stored_validity_start':'str','stored_validity_end':'str','stored_origins':'list[str]','stored_operations':'list[str]','stored_retention':'str'}
OBSERVATIONS={'stored_trials':'list','stored_objects':'list','stored_effects':'list','stored_missing':'list','stored_conflict_candidates':'list',
 'stored_cleanup':'list','stored_producer_authenticated':'bool','stored_object_owner_verified':'bool','stored_worker_effect_verified':'bool','stored_scope_complete':'bool'}


def stamp(v):
    if type(v) is not str or len(v)>40:raise ValueError
    value=datetime.fromisoformat(v.replace('Z','+00:00'))
    if value.tzinfo is None or value.utcoffset() is None:raise ValueError
    return value


def validate_policy_shape(values,roles):
    try:
        if type(values) is not dict or set(values)!=set(POLICY_TYPES):raise ValueError
        if any(type(values[k]) is not str or re.fullmatch('[0-9a-f]{64}',values[k]) is None for k in POLICY_TYPES if k.endswith('_sha256')):raise ValueError
        if values['stored_retention']!='retain-owned-lab-objects':raise ValueError
        start,end=stamp(values['stored_validity_start']),stamp(values['stored_validity_end'])
        if not 0<(end-start).total_seconds()<=600:raise ValueError
        scope=normalize_scope({'session':values['stored_session'],'origins':values['stored_origins'],'operations':values['stored_operations'],'roles':roles})
        return start,end,scope
    except (ValueError,TypeError,KeyError):raise ValueError('STORED_RESPONSE_POLICY_INVALID') from None


def reviewed_sources(env):
    from guard.adapters.engine_provider import get_provider
    contract = get_provider(env.engine.name).evidence_contract('stored_response_http', env)
    if (type(contract) is not dict or type(contract.get('sources')) is not dict
            or set(contract['sources']) != {'api_router', 'serving', 'protocol'}):
        raise ValueError('STORED_RESPONSE_SOURCE_PROFILE_UNAVAILABLE')
    return dict(contract['sources'])


def binding_source_claims(env):
    """Preserve legacy stage-3 declarations before an engine is admitted.

    Unknown providers historically received the frozen CheckDef's source claims.
    Such a binding grants no executor or runtime support. Known providers must
    supply their own contract; an unreviewed release never falls back here.
    Runtime policy/transport validation uses reviewed_sources, not this helper.
    """
    from guard.adapters.engine_provider import get_provider
    try:
        get_provider(env.engine.name)
    except ValueError as exc:
        if str(exc).startswith('ENGINE_PROVIDER_UNAVAILABLE:'):
            return dict(REVIEWED_SOURCES)
        raise
    return reviewed_sources(env)


def normalize_policy(values, roles, *, source_pins=REVIEWED_SOURCES):
    result = validate_policy_shape(values, roles)
    if (type(source_pins) is not dict or set(source_pins) != {'api_router', 'serving', 'protocol'}
            or any(values['stored_' + key + '_source_sha256'] != sha for key, sha in source_pins.items())):
        raise ValueError('STORED_RESPONSE_POLICY_INVALID')
    return result
