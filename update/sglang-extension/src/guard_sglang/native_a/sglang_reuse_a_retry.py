"""Read effective retry originals for one owned path; never initiate retries.

Configuration coverage is a source-scoped candidate, not global retry
nonoccurrence. Manual re-calls and automatic initiations stay separate.
No transport, credential, payload, token or device API is used here.
"""
from dataclasses import dataclass
import re
from guard.models import canonical_json,sha256_hex,Ref
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_recording_context import _context,_integer

LAYERS=frozenset({'app','sdk','gateway','engine'})


def _hash(value):return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None


@dataclass(frozen=True)
class SglangReuseARetryCapture:
    layer: str
    scope_sha256: str
    original_sha256: str
    context_sha256: str
    source_sha256: str
    verification_receipt_sha256: str


def retry_scope(scope):
    keys={'schema','cycle_id','version','plan_ref','policy_ref','environment_ref','attempt_id',
        'target_sha256','binding_sha256','source_manifest_sha256','request_path_sha256',
        'external_request_hmac_sha256','asgi_invocation_hmac_sha256','attempt_hmac_sha256','retry_policy_mode'}
    if (type(scope) is not dict or set(scope)!=keys or scope['schema']!='guard-sglang-owned-retry-scope/1'
            or type(scope['version']) is not str or scope['version'] not in {'0.5.22','0.5.23'}
            or scope['retry_policy_mode']!='FORBID'
            or any(type(scope[k]) is not str or not 0<len(scope[k])<=128 for k in ('cycle_id','attempt_id'))
            or any(not _hash(scope[k]) for k in ('target_sha256','binding_sha256','source_manifest_sha256',
                'request_path_sha256','external_request_hmac_sha256','asgi_invocation_hmac_sha256'))
            or scope['attempt_hmac_sha256'] is not None and not _hash(scope['attempt_hmac_sha256'])):
        raise ValueError('SGLANG_RETRY_SCOPE_INVALID')
    for key,kind in (('plan_ref','PLAN'),('policy_ref','POL'),('environment_ref','ENV')):
        try:valid=Ref.model_validate(scope[key]).kind==kind
        except (ValueError,TypeError):valid=False
        if not valid:raise ValueError('SGLANG_RETRY_REFERENCE_INVALID')
    return strict_json(canonical_json(scope),limit=65536)


def _original(raw,digest,layer,scope,scope_sha):
    if type(raw) is not bytes or not 0<len(raw)<=512*1024 or not _hash(digest) or sha256_hex(raw)!=digest:
        raise ValueError('SGLANG_RETRY_ORIGINAL_UNVERIFIED')
    value=strict_json(raw,limit=512*1024)
    keys={'schema','scope_sha256','layer','context','request_path_sha256','source_sha256',
        'configuration_original_sha256','route_original_sha256','effective_mode','trigger_ids',
        'trigger_coverage_complete','window_ns','events','data_origin','producer_authenticated','whole_scope_complete'}
    if (type(value) is not dict or set(value)!=keys or value['schema']!='guard-sglang-effective-retry-original/1'
            or value['scope_sha256']!=scope_sha or value['layer']!=layer
            or value['request_path_sha256']!=scope['request_path_sha256'] or not _context(value['context'])
            or any(not _hash(value[k]) for k in ('source_sha256','configuration_original_sha256','route_original_sha256'))
            or type(value['effective_mode']) is not str
            or value['effective_mode'] not in {'disabled','reject','enabled','unobserved','not_in_path'}
            or type(value['trigger_ids']) is not list or len(value['trigger_ids'])>64
            or any(not _hash(v) for v in value['trigger_ids']) or len(set(value['trigger_ids']))!=len(value['trigger_ids'])
            or type(value['trigger_coverage_complete']) is not bool
            or type(value['window_ns']) is not dict or set(value['window_ns'])!={'start_ns','end_ns'}
            or any(not _integer(v) for v in value['window_ns'].values())
            or value['window_ns']['start_ns']>value['window_ns']['end_ns']
            or type(value['events']) is not list or len(value['events'])>128
            or type(value['data_origin']) is not str or value['data_origin'] not in {'EXAMPLE','DECLARED'}
            or value['producer_authenticated'] is not False or value['whole_scope_complete'] is not False):
        raise ValueError('SGLANG_RETRY_LAYER_ORIGINAL_INVALID')
    seen=set()
    for event in value['events']:
        event_keys={'kind','attempt_hmac_sha256','parent_attempt_hmac_sha256','trigger_sha256',
            'initiator_source_sha256','event_original_sha256','monotonic_ns',
            'previous_work_ended','overlap_observed','cumulative_cpu_cost_ns','cumulative_gpu_cost_ns'}
        if (type(event) is not dict or set(event)!=event_keys or type(event['kind']) is not str
                or event['kind'] not in {'automatic_initiated','automatic_rejected','manual_recall'}
                or not _hash(event['attempt_hmac_sha256']) or event['attempt_hmac_sha256'] in seen
                or any(event[k] is not None and not _hash(event[k]) for k in ('parent_attempt_hmac_sha256','trigger_sha256'))
                or any(not _hash(event[k]) for k in ('initiator_source_sha256','event_original_sha256'))
                or not _integer(event['monotonic_ns'])
                or not value['window_ns']['start_ns']<=event['monotonic_ns']<=value['window_ns']['end_ns']
                or any(event[k] is not None and type(event[k]) is not bool for k in ('previous_work_ended','overlap_observed'))
                or any(event[k] is not None and not _integer(event[k]) for k in
                    ('cumulative_cpu_cost_ns','cumulative_gpu_cost_ns'))
                or event['kind']!='manual_recall' and (event['parent_attempt_hmac_sha256'] is None
                    or event['trigger_sha256'] not in value['trigger_ids'])
                or event['kind']=='manual_recall' and event['trigger_sha256'] is not None
                or event['parent_attempt_hmac_sha256']==event['attempt_hmac_sha256']):
            raise ValueError('SGLANG_RETRY_EVENT_INVALID')
        seen.add(event['attempt_hmac_sha256'])
    return value


def review_retry_effective_originals(*,scope,originals,original_sha256,verify_capture=None,expected_source_pins=None):
    """Read four real layer sources only; missing source can never imply disabled.

    Main/Runtime provides live capture capabilities after actual source/channel,
    route/PLAN/attempt and effective configuration verification. A content hash
    or fixture can demonstrate this parser, but cannot authenticate production.
    """
    scope=retry_scope(scope);scope_sha=sha256_hex(canonical_json(scope))
    if (type(originals) is not dict or set(originals)!=LAYERS
            or type(original_sha256) is not dict or set(original_sha256)!=LAYERS
            or verify_capture is not None and not callable(verify_capture)
            or expected_source_pins is not None and (type(expected_source_pins) is not dict
                or not set(expected_source_pins)<=LAYERS or any(not _hash(v) for v in expected_source_pins.values()))):
        raise ValueError('SGLANG_RETRY_LAYER_SET_INVALID')
    result={'schema':'guard-sglang-effective-retry-review/1','scope_sha256':scope_sha,
        'configured_policy':'FORBID','layers':{},'automatic_initiations':[],
        'automatic_rejections':[],'manual_recalls':[],'configuration_conflicts':[],
        'policy_violation_candidates':[],'selected_path_disabled_configuration_candidate':None,
        'retry_nonoccurrence_verified':False,'automatic_retry_verified':False,
        'all_request_paths_covered':False,'producer_authenticated':False,'whole_scope_complete':False,'gaps':[]}
    gaps=set();modes=[];qualified_layers=set()
    for layer in sorted(LAYERS):
        raw=originals[layer];digest=original_sha256[layer]
        if raw is None:
            if digest is not None:raise ValueError('SGLANG_RETRY_ORIGINAL_MISSING')
            result['layers'][layer]=None;gaps.add('retry_effective_original_uncollected:'+layer);continue
        original=_original(raw,digest,layer,scope,scope_sha)
        try:
            cap=verify_capture(layer,scope_sha,digest) if verify_capture else None
        except Exception:
            raise ValueError('SGLANG_RETRY_CAPTURE_UNAVAILABLE') from None
        qualified=(type(cap) is SglangReuseARetryCapture and cap.layer==layer and cap.scope_sha256==scope_sha
            and cap.original_sha256==digest and cap.context_sha256==sha256_hex(canonical_json(original['context']))
            and type(expected_source_pins) is dict and cap.source_sha256==expected_source_pins.get(layer)
            and cap.source_sha256==original['source_sha256'] and _hash(cap.verification_receipt_sha256))
        if qualified:qualified_layers.add(layer)
        else:gaps.add('retry_effective_source_unverified:'+layer)
        if not original['trigger_coverage_complete']:gaps.add('retry_trigger_coverage_unverified:'+layer)
        if original['effective_mode']=='unobserved':gaps.add('retry_effective_mode_unobserved:'+layer)
        if original['effective_mode']=='enabled':result['configuration_conflicts'].append(
            {'layer':layer,'reason':'FORBID_with_enabled_effective_retry','source_qualified':qualified})
        modes.append(original['effective_mode'])
        result['layers'][layer]={'original_sha256':digest,'original_bytes':len(raw),'context':original['context'],
            'effective_mode':original['effective_mode'],'trigger_ids':original['trigger_ids'],
            'trigger_coverage_complete':original['trigger_coverage_complete'],
            'configuration_original_sha256':original['configuration_original_sha256'],
            'route_original_sha256':original['route_original_sha256'],'data_origin':original['data_origin'],
            'source_qualified':qualified,'source_receipt_sha256':cap.verification_receipt_sha256 if qualified else None}
        for event in original['events']:
            observed={**event,'layer':layer,'source_qualified':qualified,'layer_original_sha256':digest,
                'same_selected_parent_attempt':scope['attempt_hmac_sha256'] is not None
                    and event['parent_attempt_hmac_sha256']==scope['attempt_hmac_sha256']}
            key={'automatic_initiated':'automatic_initiations','automatic_rejected':'automatic_rejections',
                'manual_recall':'manual_recalls'}[event['kind']]
            result[key].append(observed)
            if event['kind']=='automatic_initiated':
                result['policy_violation_candidates'].append({'reason':'automatic_retry_initiated_under_FORBID',
                    'layer':layer,'attempt_hmac_sha256':event['attempt_hmac_sha256'],
                    'event_original_sha256':event['event_original_sha256'],'source_qualified':qualified})
            if event['kind']!='manual_recall' and any(event[k] is None for k in
                    ('previous_work_ended','overlap_observed','cumulative_cpu_cost_ns','cumulative_gpu_cost_ns')):
                gaps.add('retry_previous_work_overlap_or_cost_uncollected:'+layer)
    complete=(qualified_layers==LAYERS and all(r is not None and r['trigger_coverage_complete']
        for r in result['layers'].values()) and len(modes)==4 and all(mode!='unobserved' for mode in modes))
    if complete:result['selected_path_disabled_configuration_candidate']=all(
        mode in {'disabled','reject','not_in_path'} for mode in modes)
    # Even four scoped configurations do not prove every actual request path,
    # every retry trigger, request delivery, or production policy enforcement.
    gaps.update({'retry_whole_path_and_trigger_admission_unverified',
        'retry_original_attempt_lifetime_and_recipient_join_unverified'})
    if scope['attempt_hmac_sha256'] is None:gaps.add('retry_original_attempt_identity_unprovided')
    result['gaps']=sorted(gaps)
    return result
