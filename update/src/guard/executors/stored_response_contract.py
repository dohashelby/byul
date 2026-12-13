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
SOURCE_KEYS=frozenset(REVIEWED_SOURCES)


def _source_set(value):
    return (type(value) is dict and set(value)==SOURCE_KEYS
            and all(type(v) is str and re.fullmatch('[0-9a-f]{64}',v) for v in value.values()))


def reviewed_contract(env):
    """The engine release's reviewed Responses contract (provider data), or None (2026-12-13).

    `creation_body`, `response_projection` and the `sources` pins of the exact release, so the
    owned Responses requests follow that engine's reviewed request and object shapes.
    """
    from guard.adapters.engine_provider import get_provider
    try:
        found=get_provider(env.engine.name).evidence_contract('stored_responses_contract',env.engine.version)
    except (AttributeError,ValueError):
        return None
    if (type(found) is not dict or set(found)!={'creation_body','response_projection','sources'}
            or not callable(found['creation_body']) or not callable(found['response_projection'])
            or not _source_set(found['sources'])):
        return None
    return found


def reviewed_sources(env):
    """Run-binding source pins: the release's reviewed contract, else the original reviewed adapter pins."""
    contract=reviewed_contract(env)
    return dict(contract['sources']) if contract is not None else dict(REVIEWED_SOURCES)


def known_source_sets():
    """Every reviewed source pin set any engine provider declares (the original pins first)."""
    from guard.adapters.engine_provider import PROVIDERS,load_installed_providers
    load_installed_providers()
    found=[dict(REVIEWED_SOURCES)]
    for provider in tuple(PROVIDERS.values()):
        try:
            rows=provider.evidence_contract('stored_responses_source_sets')
        except Exception:
            rows=None
        for row in rows if type(rows) is list else ():
            if _source_set(row) and row not in found:found.append(dict(row))
    return found


def stamp(v):
    if type(v) is not str or len(v)>40:raise ValueError
    value=datetime.fromisoformat(v.replace('Z','+00:00'))
    if value.tzinfo is None or value.utcoffset() is None:raise ValueError
    return value


def normalize_policy(values,roles,*,sources=None):
    """`sources` is the release's own pin set when the environment is known (run time); without it the
    values must name one reviewed pin set of some engine release (policy preparation)."""
    try:
        if type(values) is not dict or set(values)!=set(POLICY_TYPES):raise ValueError
        if any(type(values[k]) is not str or re.fullmatch('[0-9a-f]{64}',values[k]) is None for k in POLICY_TYPES if k.endswith('_sha256')):raise ValueError
        declared={key:values['stored_'+key+'_source_sha256'] for key in SOURCE_KEYS}
        if declared not in ([sources] if sources is not None else known_source_sets()):raise ValueError
        if values['stored_retention']!='retain-owned-lab-objects':raise ValueError
        start,end=stamp(values['stored_validity_start']),stamp(values['stored_validity_end'])
        if not 0<(end-start).total_seconds()<=600:raise ValueError
        scope=normalize_scope({'session':values['stored_session'],'origins':values['stored_origins'],'operations':values['stored_operations'],'roles':roles})
        return start,end,scope
    except (ValueError,TypeError,KeyError):raise ValueError('STORED_RESPONSE_POLICY_INVALID') from None
