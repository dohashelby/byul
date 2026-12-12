"""Join independent all-device work and exclusive-resource producers for one request.

No device query, synchronization, lease producer or deadline inference happens
here. Each producer stays separate until the shared request/attempt/worker and
all-device set are verified. A join is not producer authentication or a whole
LIF-10 termination verdict.
"""
from collections import Counter
import re
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_recording_context import _context,_integer
from .sglang_reuse_a_termination import (
    SglangReuseATerminationCapture,
    sglang_reuse_a_termination_elapsed_within, sglang_reuse_a_validate_termination_scope,
)

_DEVICE_SCHEMA = 'guard-sglang-request-all-device-work-producer/1'
_EXCLUSIVE_SCHEMA = 'guard-sglang-request-exclusive-resource-completion/1'
_DEVICE_FIELDS = {'schema','scope_sha256','context','request_hmac_sha256','attempt_hmac_sha256',
    'device_uuid_sha256','device_index','device_count','generation_sha256','coverage','streams',
    'uncertainty_ns','window_ns','data_origin','producer_source_sha256',
    'producer_authenticated','whole_scope_complete'}
_STREAM_FIELDS = {'kind','work_generation_sha256','end_interval_ns','source_original_sha256'}
_STREAM_KINDS = frozenset({'compute','kv_transfer','output','communication'})
_COVERAGE = frozenset({'all_request_work','all_transfers','all_output_work'})
_EXCLUSIVE_FIELDS = {'schema','scope_sha256','context','request_hmac_sha256','attempt_hmac_sha256',
    'resource_inventory_sha256','resource_inventory_complete','expected_exclusive_counts','leases',
    'uncertainty_ns','window_ns','data_origin','producer_source_sha256',
    'producer_authenticated','whole_scope_complete'}
_LEASE_FIELDS = {'kind','lease_hmac_sha256','ownership','disposition','return_interval_ns',
    'references_remaining','deferred_flush_pending','source_event_sha256'}


def _hashed(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None


def _interval(value):
    if (type(value) is not dict or set(value) != {'lower_ns','upper_ns'}
            or any(v is not None and not _integer(v) for v in value.values())
            or all(v is not None for v in value.values()) and value['lower_ns'] > value['upper_ns']):
        raise ValueError('SGLANG_TERMINATION_JOIN_INTERVAL_INVALID')
    return {'lower_ns':value['lower_ns'],'upper_ns':value['upper_ns']}


def _window(value):
    if (type(value) is not dict or set(value) != {'start_ns','end_ns'}
            or any(not _integer(v) for v in value.values()) or value['start_ns'] > value['end_ns']):
        raise ValueError('SGLANG_TERMINATION_JOIN_WINDOW_INVALID')
    return dict(value)


def _common(raw, digest, schema):
    if (type(raw) is not bytes or not 0 < len(raw) <= 262144 or not _hashed(digest)
            or sha256_hex(raw) != digest):
        raise ValueError('SGLANG_TERMINATION_JOIN_ORIGINAL_UNVERIFIED')
    value = strict_json(raw,limit=262144)
    if type(value) is not dict or value.get('schema') != schema:
        raise ValueError('SGLANG_TERMINATION_JOIN_ORIGINAL_INVALID')
    return value


def _device_work_original(raw,digest,scope,scope_sha):
    value = _common(raw,digest,_DEVICE_SCHEMA)
    if (set(value) != _DEVICE_FIELDS or value['scope_sha256'] != scope_sha
            or value['context'] != scope['worker_context']
            or value['request_hmac_sha256'] != scope['native_request_hmac_sha256']
            or value['attempt_hmac_sha256'] != scope['attempt_hmac_sha256']
            or not _hashed(value['device_uuid_sha256']) or not _hashed(value['generation_sha256'])
            or not _hashed(value['producer_source_sha256'])
            or type(value['device_index']) is not int or type(value['device_count']) is not int
            or not 0 <= value['device_index'] < value['device_count'] <= 64
            or type(value['coverage']) is not dict or set(value['coverage']) != _COVERAGE
            or any(type(v) is not bool for v in value['coverage'].values())
            or type(value['uncertainty_ns']) is not int or not 0 <= value['uncertainty_ns'] < 2**63
            or type(value['data_origin']) is not str or value['data_origin'] not in {'EXAMPLE','DECLARED'}
            or value['producer_authenticated'] is not False or value['whole_scope_complete'] is not False):
        raise ValueError('SGLANG_TERMINATION_JOIN_DEVICE_WORK_INVALID')
    _window(value['window_ns'])
    streams = value['streams']
    if type(streams) is not list or not 0 < len(streams) <= 16:
        raise ValueError('SGLANG_TERMINATION_JOIN_DEVICE_WORK_INVALID')
    seen = set()
    for stream in streams:
        if (type(stream) is not dict or set(stream) != _STREAM_FIELDS
                or stream['kind'] not in _STREAM_KINDS or stream['kind'] in seen
                or not _hashed(stream['work_generation_sha256'])
                or not _hashed(stream['source_original_sha256'])):
            raise ValueError('SGLANG_TERMINATION_JOIN_DEVICE_WORK_INVALID')
        _interval(stream['end_interval_ns'])
        seen.add(stream['kind'])
    return value


def _exclusive_original(raw,digest,scope,scope_sha):
    value = _common(raw,digest,_EXCLUSIVE_SCHEMA)
    if (set(value) != _EXCLUSIVE_FIELDS or value['scope_sha256'] != scope_sha
            or value['context'] != scope['worker_context']
            or value['request_hmac_sha256'] != scope['native_request_hmac_sha256']
            or value['attempt_hmac_sha256'] != scope['attempt_hmac_sha256']
            or not _hashed(value['resource_inventory_sha256'])
            or type(value['resource_inventory_complete']) is not bool
            or type(value['expected_exclusive_counts']) is not dict
            or set(value['expected_exclusive_counts']) != {'kv','transfer','output'}
            or any(v is not None and not _integer(v) for v in value['expected_exclusive_counts'].values())
            or type(value['leases']) is not list or len(value['leases']) > 256
            or type(value['uncertainty_ns']) is not int or not 0 <= value['uncertainty_ns'] < 2**63
            or not _hashed(value['producer_source_sha256'])
            or type(value['data_origin']) is not str or value['data_origin'] not in {'EXAMPLE','DECLARED'}
            or value['producer_authenticated'] is not False or value['whole_scope_complete'] is not False):
        raise ValueError('SGLANG_TERMINATION_JOIN_EXCLUSIVE_RESOURCE_INVALID')
    _window(value['window_ns'])
    seen = set()
    for lease in value['leases']:
        if (type(lease) is not dict or set(lease) != _LEASE_FIELDS
                or lease['kind'] not in {'kv','transfer','output'}
                or not _hashed(lease['lease_hmac_sha256']) or lease['lease_hmac_sha256'] in seen
                or not _hashed(lease['source_event_sha256'])
                or lease['ownership'] not in {'request_exclusive','shared','unknown'}
                or lease['disposition'] not in {'returned','retained','unobserved'}
                or lease['references_remaining'] is not None and not _integer(lease['references_remaining'])
                or lease['deferred_flush_pending'] is not None and type(lease['deferred_flush_pending']) is not bool):
            raise ValueError('SGLANG_TERMINATION_JOIN_LEASE_INVALID')
        if lease['return_interval_ns'] is not None:
            _interval(lease['return_interval_ns'])
        seen.add(lease['lease_hmac_sha256'])
    return value


def _aggregate_interval(intervals):
    """A union lower bound exists only when every component lower bound is known."""
    if not intervals: return None
    if any(interval['lower_ns'] is None for interval in intervals): lower = None
    else: lower = max(interval['lower_ns'] for interval in intervals)
    if any(interval['upper_ns'] is None for interval in intervals): upper = None
    else: upper = max(interval['upper_ns'] for interval in intervals)
    return {'lower_ns':lower,'upper_ns':upper}


def _lease_completion(provider):
    gaps, counts, returned = [], Counter(), []
    shared = []
    for lease in provider['leases']:
        if lease['ownership'] == 'shared':
            shared.append(lease);continue
        if lease['ownership'] != 'request_exclusive':
            gaps.append('lease_ownership_unverified');continue
        counts[lease['kind']] += 1
        if (lease['disposition'] == 'returned' and lease['references_remaining'] == 0
                and lease['deferred_flush_pending'] is False and lease['return_interval_ns'] is not None):
            returned.append(True)
        elif lease['disposition'] in {'retained','unobserved'}:
            returned.append(False if lease['disposition'] == 'retained' else None)
        else:
            returned.append(None)
    inventory = (provider['resource_inventory_complete']
        and 'lease_ownership_unverified' not in gaps
        and all(v is not None and counts[k] == v for k,v in provider['expected_exclusive_counts'].items()))
    if not inventory: gaps.append('request_exclusive_lease_inventory_incomplete')
    if False in returned: candidate = False
    elif not inventory: candidate = None
    elif not returned: gaps.append('exclusive_lease_terminal_event_unobserved');candidate = None
    elif all(value is True for value in returned): candidate = True
    else: candidate = None
    return {'candidate':candidate,'counts':dict(counts),'shared':shared,
        'inventory_complete':inventory,'gaps':gaps}


def sglang_reuse_a_join_request_termination_producers(*, scope,
        device_work_originals, device_work_original_sha256,
        exclusive_resource_original=None, exclusive_resource_sha256=None,
        verify_capture=None, expected_source_pins=None):
    """Join separate device-work and exclusive-resource producers for one request.

    Every device producer must carry the same scope, request, attempt and worker
    context. A complete device set is defined by each producer's declared
    device_count/index; no missing rank is filled in. Capture receipts only bind
    a source channel to the current scope. Producer authentication, all seven
    policy scopes, the uninstrumented control and per-scope deadlines remain
    separate requirements, so no completion or whole-scope flag is promoted.
    """
    scope_sha = sglang_reuse_a_validate_termination_scope(scope)
    if (type(device_work_originals) is not list or not 0 < len(device_work_originals) <= 64
            or type(device_work_original_sha256) is not list
            or len(device_work_original_sha256) != len(device_work_originals)
            or verify_capture is not None and not callable(verify_capture)
            or expected_source_pins is not None and (type(expected_source_pins) is not dict
                or any(not _hashed(v) for v in expected_source_pins.values()))):
        raise ValueError('SGLANG_TERMINATION_JOIN_INPUT_INVALID')
    if (exclusive_resource_original is None) != (exclusive_resource_sha256 is None):
        raise ValueError('SGLANG_TERMINATION_JOIN_INPUT_INVALID')
    result = {'schema':'guard-sglang-request-termination-producer-join/1','scope_sha256':scope_sha,
        'device_work_producers':[],'exclusive_resource_producer':None,
        'request_all_device_work':None,'exclusive_resource_completion':None,
        'join_basis':'same_request_attempt_worker_and_declared_all_device_set',
        'device_set_complete':False,'device_coverage_complete':False,
        'producer_join_complete':False,'source_qualified':False,
        'verified_capture_receipts':{},'condition_candidates':{
            'all_device_work_completed':None,'exclusive_resources_returned':None},
        'qualified_conditions':None,'violation_candidates':[],
        'device_completion_verified':False,'allocator_return_verified':False,
        'producer_authenticated':False,'whole_scope_complete':False,'gaps':[]}
    gaps = set(); qualified_all = True; device_intervals = []
    devices = {}
    count = None
    for index, (raw,digest) in enumerate(zip(device_work_originals,device_work_original_sha256)):
        value = _device_work_original(raw,digest,scope,scope_sha)
        if value['device_index'] in devices:
            raise ValueError('SGLANG_TERMINATION_JOIN_DEVICE_DUPLICATE')
        if count is None: count = value['device_count']
        elif count != value['device_count']:
            raise ValueError('SGLANG_TERMINATION_JOIN_DEVICE_COUNT_MISMATCH')
        devices[value['device_index']] = value
        role = 'device_work:' + str(value['device_index'])
        cap = verify_capture(role,scope_sha,digest) if verify_capture else None
        qualified = (type(cap) is SglangReuseATerminationCapture and cap.role == role
            and cap.scope_sha256 == scope_sha and cap.original_sha256 == digest
            and cap.context_sha256 == sha256_hex(canonical_json(value['context']))
            and type(expected_source_pins) is dict
            and cap.source_sha256 == expected_source_pins.get(role)
            and cap.source_sha256 == value['producer_source_sha256']
            and _hashed(cap.verification_receipt_sha256))
        if qualified: result['verified_capture_receipts'][role] = cap.verification_receipt_sha256
        else:
            qualified_all = False
            gaps.add('termination_producer_capture_unverified:' + role)
        interval = _aggregate_interval([stream['end_interval_ns'] for stream in value['streams']])
        device_intervals.append(interval)
        result['device_work_producers'].append({'device_uuid_sha256':value['device_uuid_sha256'],
            'device_index':value['device_index'],'device_count':value['device_count'],
            'generation_sha256':value['generation_sha256'],'original_sha256':digest,
            'original_bytes':len(raw),'coverage':dict(value['coverage']),
            'end_interval_ns':interval,'source_qualified':qualified,
            'source_receipt_sha256':cap.verification_receipt_sha256 if qualified else None})
    result['device_set_complete'] = (count is not None and len(devices) == count
        and set(devices) == set(range(count)))
    if not result['device_set_complete']:
        gaps.add('termination_device_work_producer_set_incomplete')
    result['device_coverage_complete'] = bool(devices) and all(
        all(value['coverage'].values()) for value in devices.values())
    if not result['device_coverage_complete']:
        gaps.add('termination_device_work_coverage_incomplete')
    aggregate = _aggregate_interval(device_intervals) if device_intervals else None
    result['request_all_device_work'] = {'coverage_complete':result['device_coverage_complete'],
        'end_interval_ns':aggregate,'generation_sha256s':sorted(
            value['generation_sha256'] for value in devices.values()),
        'device_uuid_sha256s':sorted(value['device_uuid_sha256'] for value in devices.values()),
        'uninstrumented_control_included':False}
    if result['device_set_complete'] and result['device_coverage_complete']:
        result['condition_candidates']['all_device_work_completed'] = True
    if exclusive_resource_original is None:
        gaps.add('termination_exclusive_resource_producer_unprovided')
        qualified_all = False
    else:
        provider = _exclusive_original(exclusive_resource_original,exclusive_resource_sha256,scope,scope_sha)
        role = 'exclusive_resources'
        cap = verify_capture(role,scope_sha,exclusive_resource_sha256) if verify_capture else None
        qualified = (type(cap) is SglangReuseATerminationCapture and cap.role == role
            and cap.scope_sha256 == scope_sha and cap.original_sha256 == exclusive_resource_sha256
            and cap.context_sha256 == sha256_hex(canonical_json(provider['context']))
            and type(expected_source_pins) is dict
            and cap.source_sha256 == expected_source_pins.get(role)
            and cap.source_sha256 == provider['producer_source_sha256']
            and _hashed(cap.verification_receipt_sha256))
        if qualified: result['verified_capture_receipts'][role] = cap.verification_receipt_sha256
        else:
            qualified_all = False
            gaps.add('termination_producer_capture_unverified:' + role)
        leases = _lease_completion(provider)
        gaps.update(leases['gaps'])
        result['exclusive_resource_producer'] = {'resource_inventory_sha256':provider['resource_inventory_sha256'],
            'resource_inventory_complete':provider['resource_inventory_complete'],
            'expected_exclusive_counts':dict(provider['expected_exclusive_counts']),
            'lease_count':len(provider['leases']),'original_sha256':exclusive_resource_sha256,
            'original_bytes':len(exclusive_resource_original),'source_qualified':qualified,
            'source_receipt_sha256':cap.verification_receipt_sha256 if qualified else None,
            'shared_resource_count':len(leases['shared']),'returned_counts':leases['counts'],
            'inventory_complete':leases['inventory_complete']}
        result['exclusive_resource_completion'] = {'returned':leases['candidate'],
            'inventory_complete':leases['inventory_complete'],
            'lease_count':len(provider['leases']),
            'shared_resource_count':len(leases['shared'])}
        result['condition_candidates']['exclusive_resources_returned'] = leases['candidate']
    result['source_qualified'] = qualified_all and bool(result['verified_capture_receipts'])
    result['producer_join_complete'] = (result['source_qualified'] and result['device_set_complete']
        and result['device_coverage_complete']
        and result['exclusive_resource_producer'] is not None
        and result['exclusive_resource_completion']['inventory_complete'])
    if result['producer_join_complete']:
        result['qualified_conditions'] = dict(result['condition_candidates'])
    for condition,value in result['condition_candidates'].items():
        if value is False:
            result['violation_candidates'].append({'condition':condition,
                'reason':'joined_request_owned_producer_reports_terminal_failure',
                'source_qualified':result['source_qualified']})
    gaps.update({'request_device_work_generation_and_uninstrumented_admission_unverified',
        'termination_required_scopes_remain_unproven',
        'termination_per_scope_deadline_run_judge_binding_unprovided'})
    result['gaps'] = sorted(gaps)
    return result


DEADLINE_SCOPES = ('request','output','process','reference')
DEADLINE_INPUTS = {
    'request':'request_deadline_ms','output':'output_deadline_ms',
    'process':'process_deadline_ms','reference':'reference_deadline_ms'}
_BINDING_SCHEMA = 'guard-sglang-lif10-deadline-run-binding/1'
_TIMINGS_SCHEMA = 'guard-sglang-termination-scope-timings/1'
_BINDING_FIELDS = {'schema','check_id','scope_sha256','run_id','cycle_id','attempt_id',
    'judge_sha256','policy_values_sha256','expected_device_uuid_sha256s',
    'deadlines','deadline_inputs','data_origin','producer_source_sha256',
    'producer_authenticated','whole_scope_complete'}
_TIMINGS_FIELDS = {'schema','scope_sha256','run_id','context','anchor','scopes',
    'data_origin','producer_source_sha256','producer_authenticated','whole_scope_complete'}
_TIMING_FIELDS = {'interval_ns','uncertainty_ns','basis','source_original_sha256'}


def sglang_reuse_a_judge_binding_sha256(judge):
    """Hash the exact rule-table judge, so a different judge cannot reuse a binding."""
    if (type(judge) is not dict or set(judge) != {'check_id','plugin','params'}
            or type(judge['check_id']) is not str or not judge['check_id']
            or type(judge['plugin']) is not str or not 0 < len(judge['plugin']) <= 64
            or type(judge['params']) is not dict):
        raise ValueError('SGLANG_TERMINATION_JUDGE_BINDING_INVALID')
    return sha256_hex(canonical_json(judge))


def _deadline_value(policy_values, name):
    if type(policy_values) is not dict:
        raise ValueError('SGLANG_TERMINATION_DEADLINE_POLICY_INVALID')
    value = policy_values.get(name)
    if value is None: return None
    if type(value) is not int or not 0 < value <= 600000:
        raise ValueError('SGLANG_TERMINATION_DEADLINE_POLICY_INVALID')
    return value


def _scope_timing(value):
    if (type(value) is not dict or set(value) != _TIMING_FIELDS
            or not _hashed(value['source_original_sha256'])
            or type(value['basis']) is not str or not 0 < len(value['basis']) <= 128):
        raise ValueError('SGLANG_TERMINATION_TIMINGS_INVALID')
    _interval(value['interval_ns'])
    if value['uncertainty_ns'] is not None and not _integer(value['uncertainty_ns']):
        raise ValueError('SGLANG_TERMINATION_TIMINGS_INVALID')
    return value


def sglang_reuse_a_review_termination_scope_deadlines(*, scope, policy_values, run_id,
        binding_raw, binding_sha256, judge, timings_raw=None, timings_sha256=None,
        verify_capture=None, expected_source_pins=None):
    """Bind four per-scope deadlines to one run and one exact judge, then apply them.

    The current check declares only ``termination_max_delay_ms``. The four
    enterprise-decision inputs stay explicit and null-able:
    ``request_deadline_ms``, ``output_deadline_ms``, ``process_deadline_ms`` and
    ``reference_deadline_ms``. A null value is unprovided, never 1000 ms and
    never a disabled/absent scope. Timings are separate originals; the binding
    alone cannot prove a boundary. No verified completion flag is promoted.
    """
    scope_sha = sglang_reuse_a_validate_termination_scope(scope)
    if (verify_capture is not None and not callable(verify_capture)
            or expected_source_pins is not None and (type(expected_source_pins) is not dict
                or any(not _hashed(v) for v in expected_source_pins.values()))
            or run_id is not None and (type(run_id) is not str or not 0 < len(run_id) <= 128)
            or (timings_raw is None) != (timings_sha256 is None)
            or binding_raw is None or binding_sha256 is None):
        raise ValueError('SGLANG_TERMINATION_DEADLINE_INPUT_INVALID')
    judge_sha = sglang_reuse_a_judge_binding_sha256(judge)
    if judge['check_id'] != 'LIF-10':
        raise ValueError('SGLANG_TERMINATION_JUDGE_BINDING_INVALID')
    policy_sha = sha256_hex(canonical_json(policy_values))
    result = {'schema':'guard-sglang-termination-scope-deadline-review/1','scope_sha256':scope_sha,
        'check_id':'LIF-10','run_id':run_id,'judge_sha256':judge_sha,
        'policy_values_sha256':policy_sha,'deadline_inputs':dict(DEADLINE_INPUTS),
        'deadlines_ms':{name:None for name in DEADLINE_SCOPES},
        'expected_device_uuid_sha256s':[],
        'condition_candidates':{name:None for name in DEADLINE_SCOPES},
        'timings':{name:None for name in DEADLINE_SCOPES},
        'qualified_conditions':None,'violation_candidates':[],
        'run_judge_binding_verified':False,'deadline_values_complete':False,
        'timings_collected':False,'source_qualified':False,
        'verified_capture_receipts':{},'termination_deadline_verified':False,
        'producer_authenticated':False,'whole_scope_complete':False,'gaps':[]}
    gaps = set()
    binding = _common(binding_raw,binding_sha256,_BINDING_SCHEMA)
    if (set(binding) != _BINDING_FIELDS or binding['check_id'] != 'LIF-10'
            or binding['scope_sha256'] != scope_sha
            or binding['cycle_id'] != scope['cycle_id'] or binding['attempt_id'] != scope['attempt_id']
            or not _hashed(binding['judge_sha256']) or not _hashed(binding['policy_values_sha256'])
            or not _hashed(binding['producer_source_sha256'])
            or type(binding['run_id']) is not str or not 0 < len(binding['run_id']) <= 128
            or type(binding['deadlines']) is not dict or set(binding['deadlines']) != set(DEADLINE_SCOPES)
            or type(binding['deadline_inputs']) is not dict or binding['deadline_inputs'] != DEADLINE_INPUTS
            or type(binding['expected_device_uuid_sha256s']) is not list
            or not 0 < len(binding['expected_device_uuid_sha256s']) <= 64
            or any(not _hashed(v) for v in binding['expected_device_uuid_sha256s'])
            or len(set(binding['expected_device_uuid_sha256s'])) != len(binding['expected_device_uuid_sha256s'])
            or type(binding['data_origin']) is not str or binding['data_origin'] not in {'EXAMPLE','DECLARED'}
            or binding['producer_authenticated'] is not False or binding['whole_scope_complete'] is not False):
        raise ValueError('SGLANG_TERMINATION_DEADLINE_BINDING_INVALID')
    result['expected_device_uuid_sha256s'] = list(binding['expected_device_uuid_sha256s'])
    if binding['judge_sha256'] != judge_sha:
        gaps.add('lif10_run_binding_judge_mismatch')
    if binding['policy_values_sha256'] != policy_sha:
        gaps.add('lif10_run_binding_policy_values_mismatch')
    if run_id is None:
        gaps.add('lif10_actual_run_id_unprovided')
    elif binding['run_id'] != run_id:
        gaps.add('lif10_actual_run_id_mismatch')
    cap = verify_capture('deadline_binding',scope_sha,binding_sha256) if verify_capture else None
    binding_qualified = (type(cap) is SglangReuseATerminationCapture and cap.role == 'deadline_binding'
        and cap.scope_sha256 == scope_sha and cap.original_sha256 == binding_sha256
        and cap.source_sha256 == binding['producer_source_sha256']
        and type(expected_source_pins) is dict
        and cap.source_sha256 == expected_source_pins.get('deadline_binding')
        and _hashed(cap.verification_receipt_sha256))
    if binding_qualified: result['verified_capture_receipts']['deadline_binding'] = cap.verification_receipt_sha256
    else: gaps.add('lif10_run_judge_binding_capture_unverified')
    values_complete = True
    for name in DEADLINE_SCOPES:
        value = binding['deadlines'][name]
        if value is not None and (type(value) is not int or not 0 < value <= 600000):
            raise ValueError('SGLANG_TERMINATION_DEADLINE_BINDING_INVALID')
        policy_value = _deadline_value(policy_values,DEADLINE_INPUTS[name])
        result['deadlines_ms'][name] = value
        if value is None:
            values_complete = False
            gaps.add('lif10_per_scope_policy_value_unprovided:' + DEADLINE_INPUTS[name])
        elif policy_value is None:
            values_complete = False
            gaps.add('lif10_per_scope_policy_value_unprovided:' + DEADLINE_INPUTS[name])
        elif value != policy_value:
            values_complete = False
            gaps.add('lif10_per_scope_deadline_policy_mismatch:' + name)
    result['deadline_values_complete'] = values_complete
    timing_qualified = False
    if timings_raw is None:
        for name in DEADLINE_SCOPES: gaps.add('lif10_per_scope_timing_unprovided:' + name)
    else:
        timings = _common(timings_raw,timings_sha256,_TIMINGS_SCHEMA)
        if (set(timings) != _TIMINGS_FIELDS or timings['scope_sha256'] != scope_sha
                or timings['run_id'] != binding['run_id'] or timings['context'] != scope['worker_context']
                or not _hashed(timings['producer_source_sha256'])
                or type(timings['anchor']) is not dict
                or set(timings['anchor']) != {'context','interval_ns','uncertainty_ns'}
                or not _context(timings['anchor']['context'])
                or timings['anchor']['uncertainty_ns'] is not None
                    and not _integer(timings['anchor']['uncertainty_ns'])
                or type(timings['scopes']) is not dict
                or not set(timings['scopes']) <= set(DEADLINE_SCOPES)
                or type(timings['data_origin']) is not str or timings['data_origin'] not in {'EXAMPLE','DECLARED'}
                or timings['producer_authenticated'] is not False or timings['whole_scope_complete'] is not False):
            raise ValueError('SGLANG_TERMINATION_TIMINGS_INVALID')
        _interval(timings['anchor']['interval_ns'])
        for value in timings['scopes'].values(): _scope_timing(value)
        cap = verify_capture('scope_timings',scope_sha,timings_sha256) if verify_capture else None
        timing_qualified = (type(cap) is SglangReuseATerminationCapture and cap.role == 'scope_timings'
            and cap.scope_sha256 == scope_sha and cap.original_sha256 == timings_sha256
            and cap.source_sha256 == timings['producer_source_sha256']
            and type(expected_source_pins) is dict
            and cap.source_sha256 == expected_source_pins.get('scope_timings')
            and _hashed(cap.verification_receipt_sha256))
        if timing_qualified: result['verified_capture_receipts']['scope_timings'] = cap.verification_receipt_sha256
        else: gaps.add('lif10_scope_timings_capture_unverified')
        same_clock = all(timings['anchor']['context'][k] == timings['context'][k]
            for k in ('boot_sha256','time_namespace','time_offsets_sha256'))
        if not same_clock: gaps.add('lif10_scope_timing_clock_domain_unverified')
        if timings['anchor']['uncertainty_ns'] is None:
            gaps.add('lif10_scope_anchor_clock_uncertainty_unprovided')
        result['timings_collected'] = True
        for name in DEADLINE_SCOPES:
            value = timings['scopes'].get(name)
            if value is None:
                gaps.add('lif10_per_scope_timing_unprovided:' + name);continue
            result['timings'][name] = {'interval_ns':dict(value['interval_ns']),
                'uncertainty_ns':value['uncertainty_ns'],'basis':value['basis'],
                'source_original_sha256':value['source_original_sha256'],
                'source_qualified':timing_qualified}
            deadline = result['deadlines_ms'][name]
            anchor = timings['anchor']
            if deadline is None or not same_clock:
                continue
            timing = sglang_reuse_a_termination_elapsed_within(anchor['interval_ns'],
                value['interval_ns'],anchor['uncertainty_ns'],value['uncertainty_ns'],deadline)
            if value['uncertainty_ns'] is None or anchor['uncertainty_ns'] is None:
                gaps.add('lif10_per_scope_clock_uncertainty_unprovided:' + name)
            result['condition_candidates'][name] = timing['within_delay']
    result['source_qualified'] = (binding_qualified and timing_qualified
        and binding['judge_sha256'] == judge_sha
        and binding['policy_values_sha256'] == policy_sha
        and run_id is not None and binding['run_id'] == run_id)
    all_conditions = all(value is not None for value in result['condition_candidates'].values())
    if result['source_qualified'] and values_complete and all_conditions:
        result['qualified_conditions'] = dict(result['condition_candidates'])
    for name,value in result['condition_candidates'].items():
        if value is False and result['source_qualified']:
            result['violation_candidates'].append({'condition':name + '_terminated_within_deadline',
                'reason':'per_scope_terminal_lower_bound_exceeds_run_bound_deadline',
                'deadline_ms':result['deadlines_ms'][name],
                'source_qualified':True})
    result['run_judge_binding_verified'] = (result['source_qualified'] and values_complete
        and binding['cycle_id'] == scope['cycle_id']
        and binding['attempt_id'] == scope['attempt_id'])
    gaps.update({'lif10_producer_authentication_and_all_seven_scopes_unverified',
        'lif10_deadline_binding_does_not_admit_producer_or_whole_scope'})
    result['gaps'] = sorted(gaps)
    result['termination_deadline_verified'] = False
    result['whole_scope_complete'] = False
    return result


def sglang_reuse_a_review_request_termination_completion(*, scope, policy_values, run_id,
        producer_inputs, deadline_inputs, verify_capture=None, expected_source_pins=None):
    """One integration point: all-device/lease join plus per-scope deadline binding.

    Both halves consume the same closed scope. The deadline binding's declared
    device set must exactly match the joined producer device set; a mismatch
    cannot be repaired by either side. Source verification is explicit and may
    be supplied once for both halves.
    """
    if type(producer_inputs) is not dict or type(deadline_inputs) is not dict:
        raise ValueError('SGLANG_TERMINATION_COMPLETION_INPUT_INVALID')
    producer_kwargs = dict(producer_inputs)
    deadline_kwargs = dict(deadline_inputs)
    if verify_capture is not None:
        producer_kwargs.setdefault('verify_capture',verify_capture)
        deadline_kwargs.setdefault('verify_capture',verify_capture)
    if expected_source_pins is not None:
        producer_kwargs.setdefault('expected_source_pins',expected_source_pins)
        deadline_kwargs.setdefault('expected_source_pins',expected_source_pins)
    join = sglang_reuse_a_join_request_termination_producers(scope=scope,**producer_kwargs)
    deadline = sglang_reuse_a_review_termination_scope_deadlines(scope=scope,
        policy_values=policy_values,run_id=run_id,**deadline_kwargs)
    result = {'schema':'guard-sglang-request-termination-completion-review/1',
        'scope_sha256':join['scope_sha256'],'check_id':'LIF-10','run_id':run_id,
        'producer_join':join,'deadline_review':deadline,
        'producer_join_complete':join['producer_join_complete'],
        'per_scope_deadline_run_judge_bound':deadline['run_judge_binding_verified'],
        'all_device_set_matches_deadline_binding':False,
        'all_device_work_completion_verified':False,
        'exclusive_resource_completion_verified':False,
        'termination_deadline_verified':False,
        'producer_authenticated':False,'whole_scope_complete':False,'gaps':[]}
    gaps = set(join['gaps']) | set(deadline['gaps'])
    joined_devices = (join['request_all_device_work'] or {}).get('device_uuid_sha256s', [])
    if sorted(joined_devices) == sorted(deadline['expected_device_uuid_sha256s']):
        result['all_device_set_matches_deadline_binding'] = True
    else:
        gaps.add('termination_deadline_binding_device_set_mismatch')
    if not result['producer_join_complete']: gaps.add('termination_producer_join_incomplete')
    if not result['per_scope_deadline_run_judge_bound']:
        gaps.add('termination_per_scope_deadline_run_judge_binding_unverified')
    result['gaps'] = sorted(gaps)
    return result

