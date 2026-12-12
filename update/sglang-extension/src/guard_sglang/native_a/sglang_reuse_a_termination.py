"""Existing independent termination receipt consumer, privately relocated.

No device calls, synchronization, synthesized completion or lease producer.
"""
from collections import Counter
from dataclasses import dataclass
import re
from guard.models import canonical_json,sha256_hex
from .sglang_reuse_a_recording_context import _context
from .sglang_reuse_a_scheduler_recording import parse_client_close_clock_receipt

@dataclass(frozen=True)
class SglangReuseATerminationCapture:
    """Internal result of current source/channel checks, never a JSON flag."""
    role: str
    scope_sha256: str
    original_sha256: str
    context_sha256: str
    source_sha256: str
    verification_receipt_sha256: str


TERMINATION_REQUIRED_SCOPES = frozenset({'asgi_transport','engine_core','frontend_request',
    'gpu_transfers','kv_references','scheduler_state','worker_batch'})


def sglang_reuse_a_validate_termination_scope(scope):
    """Validate the existing closed termination scope; return its canonical SHA-256."""
    from guard.models import Ref
    def fail(): raise ValueError('SGLANG_TERMINATION_PROVIDER_INPUT_INVALID')
    def hashed(v): return type(v) is str and re.fullmatch('[0-9a-f]{64}',v) is not None
    keys = {'schema','cycle_id','version','plan_ref','policy_ref','environment_ref','attempt_id','case_id',
        'event_kind','protocol','target_sha256','binding_sha256','source_manifest_sha256','native_packet_sha256',
        'external_request_hmac_sha256','asgi_invocation_hmac_sha256','native_request_hmac_sha256',
        'attempt_hmac_sha256','worker_context','device_uuid_sha256','termination_max_delay_ms','termination_required_scopes'}
    if (type(scope) is not dict or set(scope) != keys or scope['schema'] != 'guard-sglang-owned-termination-scope/1'
            or scope['version'] not in {'0.5.22','0.5.23'} or scope['protocol'] not in {'plain','sse'}
            or scope['event_kind'] not in {'normal','disconnect','timeout','cancel'}
            or type(scope['termination_max_delay_ms']) is not int or scope['termination_max_delay_ms'] != 1000
            or type(scope['termination_required_scopes']) is not list or len(scope['termination_required_scopes']) != 7
            or any(type(s) is not str for s in scope['termination_required_scopes'])
            or set(scope['termination_required_scopes']) != TERMINATION_REQUIRED_SCOPES or not _context(scope['worker_context'])
            or any(not hashed(scope[k]) for k in ('target_sha256','binding_sha256','source_manifest_sha256',
                'native_packet_sha256','external_request_hmac_sha256','asgi_invocation_hmac_sha256',
                'native_request_hmac_sha256','device_uuid_sha256'))
            or scope['attempt_hmac_sha256'] is not None and not hashed(scope['attempt_hmac_sha256'])
            or any(type(scope[k]) is not str or not 0 < len(scope[k]) <= 128 for k in ('cycle_id','attempt_id','case_id'))): fail()
    try:
        if any(Ref.model_validate(scope[k]).kind != kind for k,kind in
            (('plan_ref','PLAN'),('policy_ref','POL'),('environment_ref','ENV'))): fail()
    except (ValueError,TypeError): fail()
    return sha256_hex(canonical_json(scope))


def _termination_elapsed_bounds(anchor, end, anchor_error_ns, end_error_ns, limit_ms):
    """Shared interval arithmetic; each caller owns the meaning of its limit."""
    from .sglang_reuse_a_recording_context import _integer
    for value in (anchor, end):
        if (type(value) is not dict or set(value) != {'lower_ns','upper_ns'}
                or any(v is not None and not _integer(v) for v in value.values())
                or all(v is not None for v in value.values()) and value['lower_ns'] > value['upper_ns']):
            raise ValueError('SGLANG_TERMINATION_INTERVAL_INVALID')
    if type(limit_ms) is not int or not 0 < limit_ms <= 600000:
        raise ValueError('SGLANG_TERMINATION_DEADLINE_INVALID')
    if any(v is not None and not _integer(v) for v in (anchor_error_ns,end_error_ns)):
        raise ValueError('SGLANG_TERMINATION_UNCERTAINTY_INVALID')
    result = {'minimum_ns':None,'maximum_ns':None,'within_delay':None,'ended_before_anchor':None}
    if anchor_error_ns is None or end_error_ns is None: return result
    error = anchor_error_ns + end_error_ns
    if end['lower_ns'] is not None and anchor['upper_ns'] is not None:
        result['minimum_ns'] = end['lower_ns'] - anchor['upper_ns'] - error
    if end['upper_ns'] is not None and anchor['lower_ns'] is not None:
        result['maximum_ns'] = end['upper_ns'] - anchor['lower_ns'] + error
    low, high = result['minimum_ns'], result['maximum_ns']
    result['within_delay'] = (True if high is not None and high <= limit_ms*1_000_000
        else False if low is not None and low > limit_ms*1_000_000 else None)
    result['ended_before_anchor'] = (True if high is not None and high < 0
        else False if low is not None and low >= 0 else None)
    return result


def sglang_reuse_a_termination_elapsed_bounds(anchor, end, anchor_error_ns, end_error_ns, limit_ms):
    """Unknown bounds/error stay unknown. A late upper bound is not a violation."""
    if type(limit_ms) is not int or limit_ms != 1000:
        raise ValueError('SGLANG_TERMINATION_EXAMPLE_LIMIT_INVALID')
    return _termination_elapsed_bounds(anchor,end,anchor_error_ns,end_error_ns,limit_ms)


def sglang_reuse_a_termination_elapsed_within(anchor, end, anchor_error_ns, end_error_ns, limit_ms):
    """Apply one explicit per-scope deadline without changing the EXAMPLE limit contract."""
    return _termination_elapsed_bounds(anchor,end,anchor_error_ns,end_error_ns,limit_ms)


def sglang_reuse_a_close_receipt_anchor(transport, *, scope, request_sha256, clock_uncertainty_ns=None):
    """Preserve the existing close receipt; do not assume a missing clock error is zero."""
    if scope.get('event_kind') != 'disconnect' or scope.get('protocol') != 'sse':
        raise ValueError('SGLANG_TERMINATION_CLOSE_ANCHOR_SCOPE_INVALID')
    receipt = parse_client_close_clock_receipt(transport, binding_sha256=scope['binding_sha256'],
        request_sha256=request_sha256)
    if receipt is None: return None
    return {'schema':'guard-sglang-termination-anchor/1','scope_sha256':sha256_hex(canonical_json(scope)),
        'kind':'client_disconnect','context':receipt['context_before'],
        'interval_ns':{'lower_ns':receipt['close_started_monotonic_ns'],'upper_ns':receipt['close_finished_monotonic_ns']},
        'uncertainty_ns':clock_uncertainty_ns,'source_original_sha256':sha256_hex(canonical_json(transport)),
        'source_receipt_sha256':receipt['receipt_sha256']}

def sglang_reuse_a_review_termination_provider_receipts(*, scope, anchor_raw=None, anchor_sha256=None,
        provider_raw=None, provider_sha256=None, verify_capture=None, expected_source_pins=None):
    """Consume independent device/lease receipts; never query or synchronize a device.

    B/main must qualify actual native work generations, exclusive lease events,
    clock bounds and the uninstrumented control. Python returns, copy queries
    and logical KV absence are not accepted as this receipt's evidence basis.
    All seven policy scopes and producer admission remain separate requirements.
    """
    from guard.runtime.bounded import strict_json
    from .sglang_reuse_a_recording_context import _integer
    required = set(TERMINATION_REQUIRED_SCOPES)
    def fail(): raise ValueError('SGLANG_TERMINATION_PROVIDER_INPUT_INVALID')
    def hashed(v): return type(v) is str and re.fullmatch('[0-9a-f]{64}',v) is not None
    scope_sha = sglang_reuse_a_validate_termination_scope(scope)
    result = {'schema':'guard-sglang-termination-provider-review/1','scope_sha256':scope_sha,'data_origin':'EXAMPLE',
        'anchor_collected':anchor_raw is not None,'provider_collected':provider_raw is not None,
        'condition_candidates':{'all_device_work_completed_within_delay':None,'exclusive_resources_returned_within_delay':None},
        'qualified_conditions':None,'device_timing':None,'lease_timings':[],'shared_resources':[],
        'source_qualified':False,'verified_capture_receipts':{},'violation_candidates':[],'gaps':[],
        'required_scope_status':[{'scope':s,'required':True,'termination_verified':False} for s in sorted(required)],
        'device_completion_verified':False,'allocator_return_verified':False,'termination_deadline_verified':False,
        'producer_authenticated':False,'native_producer_admitted':False,'whole_scope_complete':False}
    parsed = {}
    for name, raw, expected in (('anchor',anchor_raw,anchor_sha256),('provider',provider_raw,provider_sha256)):
        if raw is None:
            if expected is not None: fail()
            result['gaps'].append('termination_anchor_unprovided' if name=='anchor'
                else 'independent_device_and_lease_receipt_unprovided')
        else:
            if type(raw) is not bytes or not 0 < len(raw) <= 262144 or not hashed(expected) or sha256_hex(raw) != expected: fail()
            parsed[name] = strict_json(raw,limit=262144)
            if type(parsed[name]) is not dict: fail()
    if result['gaps']: return result
    anchor, provider = parsed['anchor'], parsed['provider']
    if (set(anchor) != {'schema','scope_sha256','kind','context','interval_ns','uncertainty_ns',
            'source_original_sha256','source_receipt_sha256'}
            or anchor['schema'] != 'guard-sglang-termination-anchor/1' or anchor['scope_sha256'] != scope_sha
            or anchor['kind'] != {'normal':'client_response_eof','disconnect':'client_disconnect',
                'timeout':'client_timeout','cancel':'cancel_accepted'}[scope['event_kind']]
            or not _context(anchor['context']) or not hashed(anchor['source_original_sha256'])
            or not hashed(anchor['source_receipt_sha256'])): fail()
    fields = {'schema','scope_sha256','context','device_uuid_sha256','uncertainty_ns','completion',
        'resource_inventory_sha256','resource_inventory_complete','expected_exclusive_counts','leases',
        'added_synchronization','observer_added_wait_ns','uninstrumented_control_sha256'}
    if (set(provider) != fields or provider['schema'] != 'guard-sglang-request-termination-provider/1'
            or provider['scope_sha256'] != scope_sha or provider['context'] != scope['worker_context']
            or provider['device_uuid_sha256'] != scope['device_uuid_sha256']
            or provider['added_synchronization'] is not False or type(provider['observer_added_wait_ns']) is not int
            or provider['observer_added_wait_ns'] != 0 or not hashed(provider['resource_inventory_sha256'])
            or type(provider['resource_inventory_complete']) is not bool
            or type(provider['expected_exclusive_counts']) is not dict
            or set(provider['expected_exclusive_counts']) != {'kv','transfer','output'}
            or any(v is not None and not _integer(v) for v in provider['expected_exclusive_counts'].values())
            or type(provider['leases']) is not list or len(provider['leases']) > 256
            or provider['uninstrumented_control_sha256'] is not None and not hashed(provider['uninstrumented_control_sha256'])): fail()
    # Validate arithmetic inputs even if the clock domains cannot be compared.
    sglang_reuse_a_termination_elapsed_bounds(anchor['interval_ns'],{'lower_ns':None,'upper_ns':None},
        anchor['uncertainty_ns'],provider['uncertainty_ns'],1000)
    same_clock = all(anchor['context'][k] == provider['context'][k]
        for k in ('boot_sha256','time_namespace','time_offsets_sha256'))
    def timing(interval):
        value = sglang_reuse_a_termination_elapsed_bounds(anchor['interval_ns'],interval,
            anchor['uncertainty_ns'],provider['uncertainty_ns'],1000)
        return value if same_clock else {k:None for k in value}
    if not same_clock: result['gaps'].append('anchor_provider_clock_domain_unverified')
    if anchor['uncertainty_ns'] is None or provider['uncertainty_ns'] is None:
        result['gaps'].append('termination_clock_uncertainty_unprovided')
    completion = provider['completion']
    if completion is None: result['gaps'].append('all_request_device_work_completion_unobserved')
    else:
        if (type(completion) is not dict or set(completion) != {'basis','interval_ns','coverage','generation_sha256'}
                or completion['basis'] != 'independent_request_device_completion' or not hashed(completion['generation_sha256'])
                or type(completion['coverage']) is not dict
                or set(completion['coverage']) != {'all_request_work','all_transfers','all_output_work'}
                or any(type(v) is not bool for v in completion['coverage'].values())): fail()
        result['device_timing'] = timing(completion['interval_ns'])
        if all(completion['coverage'].values()):
            result['condition_candidates']['all_device_work_completed_within_delay'] = result['device_timing']['within_delay']
        else: result['gaps'].append('request_device_work_generation_coverage_incomplete')
    counts, seen, returned = Counter(), set(), []
    for lease in provider['leases']:
        if (type(lease) is not dict or set(lease) != {'kind','lease_hmac_sha256','ownership','disposition',
                'return_interval_ns','references_remaining','deferred_flush_pending','source_event_sha256'}
                or lease['kind'] not in {'kv','transfer','output'} or not hashed(lease['lease_hmac_sha256'])
                or lease['lease_hmac_sha256'] in seen or not hashed(lease['source_event_sha256'])
                or lease['ownership'] not in {'request_exclusive','shared','unknown'}
                or lease['disposition'] not in {'returned','retained','unobserved'}
                or lease['references_remaining'] is not None and not _integer(lease['references_remaining'])
                or lease['deferred_flush_pending'] is not None and type(lease['deferred_flush_pending']) is not bool): fail()
        seen.add(lease['lease_hmac_sha256'])
        if lease['return_interval_ns'] is not None:
            sglang_reuse_a_termination_elapsed_bounds(anchor['interval_ns'],lease['return_interval_ns'],
                anchor['uncertainty_ns'],provider['uncertainty_ns'],1000)
        if lease['ownership'] == 'shared':
            result['shared_resources'].append(lease);continue
        if lease['ownership'] != 'request_exclusive':
            result['gaps'].append('lease_ownership_unverified');continue
        counts[lease['kind']] += 1
        value = None
        if (lease['disposition']=='returned' and lease['references_remaining']==0
                and lease['deferred_flush_pending'] is False and lease['return_interval_ns'] is not None):
            value = timing(lease['return_interval_ns'])
        returned.append(value['within_delay'] if value is not None else None)
        result['lease_timings'].append({'lease_hmac_sha256':lease['lease_hmac_sha256'],'kind':lease['kind'],
            'source_event_sha256':lease['source_event_sha256'],'timing':value})
    inventory = provider['resource_inventory_complete'] and 'lease_ownership_unverified' not in result['gaps'] and all(
        v is not None and counts[k] == v for k,v in provider['expected_exclusive_counts'].items())
    if not inventory: result['gaps'].append('request_exclusive_lease_inventory_incomplete')
    # A definitely late known request-exclusive terminal event already refutes
    # "all exclusive resources returned within the deadline". Unknown OTHER
    # leases withhold success, but cannot erase this observed lower bound.
    if False in returned:
        result['condition_candidates']['exclusive_resources_returned_within_delay'] = False
    elif not inventory:
        pass
    elif not returned:
        result['gaps'].append('exclusive_lease_terminal_event_unobserved')
    else:
        result['condition_candidates']['exclusive_resources_returned_within_delay'] = (
            False if False in returned else True if all(v is True for v in returned) else None)
    if provider['uninstrumented_control_sha256'] is None:
        result['gaps'].append('uninstrumented_normal_control_original_unprovided')
    if verify_capture is not None and not callable(verify_capture): fail()
    for role, raw_sha, context in (('anchor',anchor_sha256,anchor['context']),('provider',provider_sha256,provider['context'])):
        cap = verify_capture(role,scope_sha,raw_sha) if verify_capture else None
        if (type(cap) is not SglangReuseATerminationCapture or cap.role != role or cap.scope_sha256 != scope_sha
                or cap.original_sha256 != raw_sha or cap.context_sha256 != sha256_hex(canonical_json(context))
                or type(expected_source_pins) is not dict or not hashed(expected_source_pins.get(role))
                or cap.source_sha256 != expected_source_pins[role] or not hashed(cap.verification_receipt_sha256)):
            result['gaps'].append('termination_capture_unverified:'+role)
        else: result['verified_capture_receipts'][role] = cap.verification_receipt_sha256
    result['source_qualified'] = len(result['verified_capture_receipts']) == 2
    if result['source_qualified']: result['qualified_conditions'] = dict(result['condition_candidates'])
    for condition, value in result['condition_candidates'].items():
        if value is False: result['violation_candidates'].append({'condition':condition,
            'reason':'independent_terminal_boundary_lower_bound_exceeds_limit','source_qualified':result['source_qualified']})
        elif value is None: result['gaps'].append('physical_condition_unverified:'+condition)
    result['gaps'] = sorted(set(result['gaps']))
    return result
