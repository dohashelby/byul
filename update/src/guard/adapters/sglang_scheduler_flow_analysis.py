"""Candidate RID associations across physically bound engine processes.

Shared PID/time namespace and process identity checks are necessary. They do
not authenticate a producer, prove exact worker consumption or remove the
ambiguity of repeated native/external IDs.
"""

from collections import Counter, defaultdict
from dataclasses import dataclass
import re
from guard.models import canonical_json, sha256_hex
from .candidate_recording_files import _context
from .sglang_scheduler_flow_recording import parse_client_close_clock_receipt
from .sglang_scheduler_flow_sensor import KV_FREE_POINT


_RESULT_POINTS = {
    'SchedulerBatchResultProcessor.process_batch_result_prefill',
    'SchedulerBatchResultProcessor.process_batch_result_decode',
}
_CLOCK = ('uid', 'boot_sha256', 'pid_namespace', 'time_namespace', 'time_offsets_sha256')


@dataclass(frozen=True)
class SglangReuseATerminationCapture:
    """Internal result of current source/channel checks, never a JSON flag."""
    role: str
    scope_sha256: str
    original_sha256: str
    context_sha256: str
    source_sha256: str
    verification_receipt_sha256: str


def sglang_reuse_a_termination_elapsed_bounds(anchor, end, anchor_error_ns, end_error_ns, limit_ms):
    """Unknown bounds/error stay unknown. A late upper bound is not a violation."""
    from .candidate_recording_files import _integer
    for value in (anchor, end):
        if (type(value) is not dict or set(value) != {'lower_ns','upper_ns'}
                or any(v is not None and not _integer(v) for v in value.values())
                or all(v is not None for v in value.values()) and value['lower_ns'] > value['upper_ns']):
            raise ValueError('SGLANG_TERMINATION_INTERVAL_INVALID')
    if type(limit_ms) is not int or limit_ms != 1000:
        raise ValueError('SGLANG_TERMINATION_EXAMPLE_LIMIT_INVALID')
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
    from guard.models import Ref
    from guard.runtime.bounded import strict_json
    from .candidate_recording_files import _integer
    required = {'asgi_transport','engine_core','frontend_request','gpu_transfers',
        'kv_references','scheduler_state','worker_batch'}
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
            or set(scope['termination_required_scopes']) != required or not _context(scope['worker_context'])
            or any(not hashed(scope[k]) for k in ('target_sha256','binding_sha256','source_manifest_sha256',
                'native_packet_sha256','external_request_hmac_sha256','asgi_invocation_hmac_sha256',
                'native_request_hmac_sha256','device_uuid_sha256'))
            or scope['attempt_hmac_sha256'] is not None and not hashed(scope['attempt_hmac_sha256'])
            or any(type(scope[k]) is not str or not 0 < len(scope[k]) <= 128 for k in ('cycle_id','attempt_id','case_id'))): fail()
    try:
        if any(Ref.model_validate(scope[k]).kind != kind for k,kind in
            (('plan_ref','PLAN'),('policy_ref','POL'),('environment_ref','ENV'))): fail()
    except (ValueError,TypeError): fail()
    scope_sha = sha256_hex(canonical_json(scope))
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


def _request_clock(native_request, context):
    return native_request, tuple(context[key] for key in _CLOCK)


def _source_reference(record, **positions):
    """Reference already collected wire rows; a reference is not admission."""
    context = record['summary']['context']
    if (record['summary'].get('recording_closed') is not True
            or not _context(context) or record.get('name') != f"pid-{context['pid']}-{context['start_ticks']}.jsonl"
            or type(record.get('sha256')) is not str or re.fullmatch('[0-9a-f]{64}',record['sha256']) is None
            or type(record.get('bytes')) is not int or not 0 < record['bytes'] <= 2*1024**2
            or set(positions) not in ({'seq'},{'call_seq','return_seq'})
            or any(type(v) is not int or not 0 <= v < 2**63 for v in positions.values())
            or 'call_seq' in positions and positions['call_seq'] >= positions['return_seq']):
        return None
    return {'recording_name':record['name'],'recording_sha256':record['sha256'],
        'recording_bytes':record['bytes'],**positions}


def _request_lifetime_evidence(records, trial, rows, invocation=None, *, external_unique=True):
    """Preserve exact request/record references, without a completion verdict."""
    result = {'schema':'guard-sglang-request-lifetime-evidence/1','candidate_only':True,
        'case_id':trial['case_id'],'external_request_hmac_sha256':trial['external_request_hmac_sha256'],
        'asgi_invocation_hmac_sha256':None,'native_request_hmac_sha256':None,
        'assignment':None,'asgi_events':[],'scheduler_events':[],'gaps':[], 'truncated':False,
        'producer_authenticated':False,'actual_worker_consumption_verified':False,
        'device_completion_verified':False,'allocator_return_verified':False,'termination_deadline_verified':False}
    def finish():
        result['gaps'] = sorted(set(result['gaps']))
        return {**result,'evidence_sha256':sha256_hex(canonical_json(result))}
    if not trial['attempted'] or trial['external_request_hmac_sha256'] is None:
        result['gaps'].append('request_not_attempted_or_identity_unavailable')
        return finish()
    if trial.get('expected_attempt_hmac_sha256') is not None and invocation is None:
        result['gaps'].append('request_lifetime_attempt_unbound')
        return finish()
    if not external_unique and invocation is None:
        result['gaps'].append('request_lifetime_invocation_ambiguous')
        return finish()
    matches = [(a,record) for record in records if record['summary'].get('physical_process_binding_verified') is True
        for a in record['summary']['assignments'] if a.get('source_verified') is True
        and a.get('scope_identity_matched') is True and a['asgi_request_hmac_sha256'] == trial['external_request_hmac_sha256']
        and (invocation is None or a['asgi_invocation_hmac_sha256'] == invocation)]
    if len(matches) != 1:
        result['gaps'].append('request_lifetime_assignment_ambiguous_or_unobserved')
        return finish()
    assignment,record = matches[0]
    inv,native = assignment['asgi_invocation_hmac_sha256'],assignment['native_request_hmac_sha256']
    reference = _source_reference(record,call_seq=assignment.get('call_seq'),return_seq=assignment.get('return_seq'))
    result.update(asgi_invocation_hmac_sha256=inv,native_request_hmac_sha256=native,
        assignment={'operation':assignment['operation'],'process_context':record['summary']['context'],
                    'source_reference':reference})
    if reference is None:result['gaps'].append('request_lifetime_source_reference_unavailable')
    asgi = [e for e in record['summary'].get('asgi',[]) if e['asgi_invocation_hmac_sha256'] == inv
        and e['asgi_request_hmac_sha256'] == trial['external_request_hmac_sha256']]
    selected = [r for r in rows if r.get('source_pair_verified') is True and r.get('phase') == 'RETURN'
        and r['native_request_hmac_sha256'] == native
        and r['assignment_invocation_hmac_sha256'] == [inv]]
    if len(asgi)>256 or len(selected)>256:
        result['truncated']=True;result['gaps'].append('request_lifetime_reference_bound_reached')
    for event in asgi[:256]:
        ref = _source_reference(record,seq=event.get('seq'))
        result['asgi_events'].append({'phase':event['phase'],'monotonic_ns':event['monotonic_ns'],'source_reference':ref})
        if ref is None:result['gaps'].append('request_lifetime_source_reference_unavailable')
    for row in selected[:256]:
        result['scheduler_events'].append({'point':row['point'],'operation':row['operation'],
            'parent_operation':row['parent_operation'],'process_context':row['process_context'],
            'request_object_hmac_sha256':row['state_after']['request_object_hmac_sha256'],
            'kv_object_hmac_sha256':row['state_after']['kv_object_hmac_sha256'],
            'source_reference':row.get('source_reference')})
        if row.get('source_reference') is None:result['gaps'].append('request_lifetime_source_reference_unavailable')
    if not result['scheduler_events']:result['gaps'].append('request_lifetime_scheduler_unobserved')
    if not result['asgi_events']:result['gaps'].append('request_lifetime_asgi_unobserved')
    return finish()


def normal_collection_attribution(native, trials, analysis):
    """Attribute one initial collection; retain file-local gaps and policy limits."""
    from .sglang_request_identity_collection import observation_scope

    projection = (native or {}).get('projection', {})
    records = projection.get('recordings', [])
    result = {'schema': 'guard-sglang-normal-request-collection-attribution/1',
        'case_id': None, 'stages': {}, 'first_unobserved_stage': 'normal_initial_request',
        'all_normal_boundaries_observed': False, 'file_local_absence_gaps': [],
        'legacy_gap_union_preserved': True, 'candidate_only': True,
        'producer_authenticated': False, 'automatic_retry_verified': False,
        'actual_client_receipt_verified': False, 'device_completion_verified': False,
        'allocator_return_verified': False, 'whole_scope_complete': False}
    if len(trials) != 1:
        return result
    trial, = trials
    result['case_id'] = trial['case_id']
    if (trial['case_id'] != 'before' or trial.get('attempted') is not True
            or trial.get('normal_shape_verified') is not True or trial.get('capture_complete') is not True
            or trial.get('binding_verified_before_after') is not True or trial.get('outcome') != 200
            or not trial.get('expected_attempt_hmac_sha256')):
        return result
    result['first_unobserved_stage'] = 'closed_collection'
    if (not records or projection.get('action') != 'seal'
            or projection.get('sealed_observer_files_collected') is not True
            or (native or {}).get('container_identity_stable') is not True
            or any(r['summary'].get('recording_closed') is not True
                   or r['summary'].get('physical_process_binding_verified') is not True for r in records)):
        return result
    case = trial['case_id']
    invocation = analysis.get('trial_invocations', {}).get(case)
    lifetime = analysis.get('request_lifetime_evidence', {}).get(case) or {}
    result['first_unobserved_stage'] = 'asgi_attempt'
    if (not invocation or lifetime.get('truncated') is not False
            or lifetime.get('asgi_invocation_hmac_sha256') != invocation):
        return result
    if not lifetime.get('assignment'):
        result['first_unobserved_stage'] = 'tokenizer_assignment'
        return result
    reference = lifetime['assignment']['source_reference']
    matching = [r for r in records if reference and r['name'] == reference['recording_name']
                and r['sha256'] == reference['recording_sha256'] and r['bytes'] == reference['recording_bytes']]
    if len(matching) != 1:
        return result
    frontend, = matching
    context = frontend['summary']['context']
    external, native_id = trial['external_request_hmac_sha256'], lifetime['native_request_hmac_sha256']
    events = [e for e in frontend['summary'].get('asgi', [])
        if e['asgi_invocation_hmac_sha256'] == invocation and e['asgi_request_hmac_sha256'] == external]
    starts = [e for e in events if e['phase'] == 'APP_ENTER'
              and e.get('asgi_attempt_hmac_sha256') == trial['expected_attempt_hmac_sha256']]
    ends = [e for e in events if e['phase'] == 'APP_RETURN']
    if len(starts) != 1 or len(ends) != 1 or any(e['phase'] == 'APP_RAISE' for e in events):
        return result
    start, end = starts[0], ends[0]
    refs = [_source_reference(frontend, seq=e['seq']) for e in (start, end)]
    if any(r is None for r in refs) or start['monotonic_ns'] > end['monotonic_ns']:
        return result
    result['stages']['asgi_attempt'] = {'candidate_boundary_observed': True, 'source_references': refs}
    result['first_unobserved_stage'] = 'tokenizer_assignment'
    assigned = [a for a in frontend['summary']['assignments'] if a['source_verified'] is True
        and a['scope_identity_matched'] is True and a['operation'] == lifetime['assignment']['operation']
        and a['asgi_request_hmac_sha256'] == external and a['asgi_invocation_hmac_sha256'] == invocation
        and a['native_request_hmac_sha256'] == native_id
        and start['monotonic_ns'] <= a['started_ns'] <= a['finished_ns'] <= end['monotonic_ns']]
    if len(assigned) != 1:
        return result
    assignment, = assigned
    result['stages']['tokenizer_assignment'] = {'candidate_boundary_observed': True,
        'source_references': [reference]}
    result['first_unobserved_stage'] = 'worker_runner'
    rows = [r for r in analysis.get('trials', {}).get(case, []) if r['phase'] == 'RETURN'
        and r['source_pair_verified'] is True and r.get('source_reference') is not None
        and r['native_request_hmac_sha256'] == native_id and r['assignment_invocation_hmac_sha256'] == [invocation]
        and all(r['process_context'][k] == context[k] for k in _CLOCK)
        and assignment['finished_ns'] <= r['started_ns'] <= r['finished_ns'] <= end['monotonic_ns']]
    pairs = [(worker, runner) for worker in rows if worker['point'] == 'TpModelWorker.forward_batch_generation'
        for runner in rows if runner['point'] == 'ModelRunner.forward' and runner['parent_encloses_call'] is True
        and runner['parent_operation'] == worker['operation'] and runner['process_context'] == worker['process_context']
        and worker['started_ns'] <= runner['started_ns'] <= runner['finished_ns'] <= worker['finished_ns']]
    if not pairs:
        return result
    result['stages']['worker_runner'] = {'candidate_boundary_observed': True,
        'source_references': [r['source_reference'] for pair in pairs for r in pair],
        'actual_device_consumption_verified': False}
    result['first_unobserved_stage'] = 'native_output_processing'
    outputs = [f for f in frontend['summary'].get('native_flow', [])
        if f['point'] == 'TokenizerManager._handle_batch_output' and f['phase'] == 'RETURN'
        and f['source_pair_verified'] is True and f['selection_complete'] is True
        and f['native_owner_hmac_sha256'] == assignment['native_owner_hmac_sha256']
        and f['asgi_invocation_hmac_sha256'] in (None, invocation)
        and assignment['finished_ns'] <= f['started_ns'] <= f['finished_ns'] <= end['monotonic_ns']
        and any(r['native_request_hmac_sha256'] == native_id for r in f['requests'])]
    refs = [_source_reference(frontend, call_seq=f['call_seq'], return_seq=f['return_seq']) for f in outputs]
    if not refs or any(r is None for r in refs):
        return result
    result['stages']['native_output_processing'] = {'candidate_boundary_observed': True,
        'source_references': refs, 'exact_asgi_message_or_recipient_verified': False}
    result.update(first_unobserved_stage=None, all_normal_boundaries_observed=True,
        external_request_hmac_sha256=external, asgi_invocation_hmac_sha256=invocation,
        native_request_hmac_sha256=native_id)
    scope = observation_scope(records)
    for gap, kind in [('request_assignment_unobserved', 'assignments'), ('request_native_flow_unobserved', 'native_flow')]:
        names = scope['recording_gap_sources'].get(gap, [])
        empty = [f for f in scope['files'] if f['name'] in names]
        if names and scope['qualified_candidate_counts'][kind] > 0 and all(
                f['qualified_candidate_counts'][kind] == 0 for f in empty):
            result['file_local_absence_gaps'].append(gap)
    return result


def _client_close_comparison(receipt, context, anchor, boundaries, max_delay_ms):
    """Conservative signed intervals on one Linux monotonic clock domain.

    A close call is an interval, not a physical FIN or a causal receipt. Never
    choose its latest edge to turn an uncertain deadline into a success.
    PID namespaces and UIDs can differ while the monotonic domain is the same.
    """
    result = {'temporal_comparison_available':False, 'candidate_only':True,
        'receipt_sha256':receipt['receipt_sha256'], 'request_sha256':receipt['request_sha256'],
        'connection_id':receipt['connection_id'], 'probe_context':receipt['context_before'],
        'engine_context':context, 'close_started_monotonic_ns':receipt['close_started_monotonic_ns'],
        'close_finished_monotonic_ns':receipt['close_finished_monotonic_ns'], 'boundaries':[], 'gaps':[],
        'producer_authenticated':False, 'client_close_cause_verified':False,
        'termination_deadline_verified':False, 'device_completion_verified':False, 'allocator_return_verified':False}
    clock = ('boot_sha256', 'time_namespace', 'time_offsets_sha256')
    if not _context(context) or any(receipt['context_before'][k] != context[k] for k in clock):
        result['gaps'].append('client_close_engine_clock_domain_unverified')
        return result
    result['temporal_comparison_available'] = True
    start,end = receipt['close_started_monotonic_ns'],receipt['close_finished_monotonic_ns']
    for boundary in [{'kind':'engine_asgi_disconnect_received', 'monotonic_ns':anchor, 'operation':None}, *boundaries]:
        stamp = boundary['monotonic_ns']
        lower,upper = stamp-end,stamp-start
        after = True if lower >= 0 else False if upper < 0 else None
        within = (True if upper <= max_delay_ms*1_000_000 else False if lower > max_delay_ms*1_000_000 else None
                  ) if after is True else None
        result['boundaries'].append({'kind':boundary['kind'],'operation':boundary['operation'],
            'monotonic_ns':stamp,'elapsed_from_client_close_ns':{'minimum':lower,'maximum':upper},
            'at_or_after_client_close':after, 'within_declared_delay_from_client_close':within,
            'device_completion_verified':False,'allocator_return_verified':False})
    if anchor < start:
        result['gaps'].append('engine_disconnect_precedes_client_close_interval')
    return result


def _disconnect_boundary_timing(records, trial, rows, chains, invocation=None, *,
                                client_close_input=None, native_binding_sha256=None):
    """Time distinct observed returns from the engine's disconnect receipt.

    This anchor is not a client clock receipt. A returned model call, cleared
    request row or ASGI app return cannot establish device/allocator completion.
    No wait, device query or additional engine call is issued by this analysis.
    """
    result = {'anchor_kind': 'engine_asgi_disconnect_received', 'anchor': None,
        'declared_max_delay_ms': trial.get('termination_max_delay_ms'), 'boundaries': [], 'gaps': [],
        'client_close_clock_comparison':None,
        'client_close_clock_bound': False, 'termination_deadline_verified': False,
        'device_completion_verified': False, 'allocator_return_verified': False}
    delay = result['declared_max_delay_ms']
    if type(delay) is not int or not 0 < delay <= 600000:
        result['gaps'].append('termination_delay_input_unavailable')
        return result
    if trial.get('expected_client_close') is not True:
        result['gaps'].append('client_close_control_unverified')
        return result
    selected = [(a, s) for r in records for s in (r['summary'],)
        if s.get('physical_process_binding_verified') is True for a in s['assignments']
        if a['asgi_request_hmac_sha256'] == trial['external_request_hmac_sha256']
        and (invocation is None or a['asgi_invocation_hmac_sha256'] == invocation)]
    if len(selected) != 1:
        result['gaps'].append('disconnect_assignment_ambiguous_or_unobserved')
        return result
    assignment, summary = selected[0]
    native, context = assignment['native_request_hmac_sha256'], summary['context']
    inv = assignment['asgi_invocation_hmac_sha256']
    events = [e for e in summary.get('asgi', []) if e['asgi_invocation_hmac_sha256'] == inv
        and e['asgi_request_hmac_sha256'] == trial['external_request_hmac_sha256']]
    anchors = [e for e in events if e['phase'] == 'DISCONNECT_RECEIVED'
        and e['monotonic_ns'] >= assignment['finished_ns']]
    if len(anchors) != 1:
        result['gaps'].append('engine_disconnect_anchor_ambiguous_or_unobserved')
        return result
    anchor = anchors[0]['monotonic_ns']
    result['anchor'] = {'process_context': context, 'monotonic_ns': anchor,
        'asgi_invocation_hmac_sha256': inv, 'native_request_hmac_sha256': native}

    def boundary(kind, candidates):
        if len(candidates) != 1:
            result['gaps'].append(kind + '_ambiguous_or_unobserved')
            return
        stamp, owner, operation = candidates[0]
        if _request_clock(native, context) != _request_clock(native, owner):
            result['gaps'].append(kind + '_clock_unverified')
            return
        elapsed = stamp - anchor
        result['boundaries'].append({'kind': kind, 'process_context': owner, 'operation': operation,
            'monotonic_ns': stamp, 'elapsed_from_engine_disconnect_ns': elapsed,
            'at_or_after_engine_disconnect': elapsed >= 0,
            'within_declared_delay_from_engine_disconnect': elapsed <= delay * 1_000_000 if elapsed >= 0 else None,
            'device_completion_verified': False, 'allocator_return_verified': False})

    boundary('asgi_app_end', [(e['monotonic_ns'], context, None) for e in events
        if e['phase'] in {'APP_RETURN', 'APP_RAISE'} and e['monotonic_ns'] >= anchor])
    removed = []
    for flow in summary.get('native_flow', []):
        if (flow['point'] != 'TokenizerManager._handle_batch_output' or flow['phase'] != 'RETURN'
                or flow['source_pair_verified'] is not True or flow['selection_complete'] is not True
                or flow['native_owner_hmac_sha256'] != assignment['native_owner_hmac_sha256']
                or flow['asgi_invocation_hmac_sha256'] not in (None, inv) or flow['started_ns'] < anchor):
            continue
        before = [s for s in flow['requests_before'] if s['native_request_hmac_sha256'] == native]
        after = [s for s in flow['requests'] if s['native_request_hmac_sha256'] == native]
        if (len(before) == len(after) == 1 and before[0]['state_present'] is True
                and after[0]['state_present'] is False and after[0]['output_finished'] is True):
            removed.append((flow['finished_ns'], context, flow['operation']))
    boundary('frontend_state_removed', removed)
    for kind, point, key in (('scheduler_abort_return', 'Scheduler.abort_request', 'abort_operation'),
            ('request_kv_row_absent_return', 'common.release_kv_cache', 'kv_release_operation')):
        selected_rows = [r for chain in chains if chain['native_request_hmac_sha256'] == native for r in rows
            if r['point'] == point and r['operation'] == chain[key] and r['process_context'] == chain['process_context']]
        boundary(kind, [(r['finished_ns'], r['process_context'], r['operation']) for r in selected_rows])
    queried = [r for chain in chains if chain['native_request_hmac_sha256'] == native for r in rows
        if r['point'] in _RESULT_POINTS and r['operation'] == chain['batch_result_operation']
        and r['process_context'] == chain['process_context'] and r.get('native_completion', {}).get('status') == 'observed'
        and r['native_completion']['initialized_handle_observed'] is True
        and r['native_completion']['query_result'] is True]
    boundary('native_copy_event_query_true', [(r['native_completion']['query_finished_ns'],
        r['process_context'], r['operation']) for r in queried])
    recorded_copies = [r['copy_record_generation_candidate']
        for chain in chains if chain['native_request_hmac_sha256'] == native for r in rows
        if r['point'] in _RESULT_POINTS and r['operation'] == chain['batch_result_operation']
        and r['process_context'] == chain['process_context'] and r.get('copy_record_generation_candidate')]
    boundary('normal_copy_function_return', [(copy['finished_ns'],copy['process_context'],copy['copy_operation'])
        for copy in recorded_copies])
    host = [r for chain in chains if chain['native_request_hmac_sha256'] == native for r in rows
        if r['point'] in _RESULT_POINTS and r['operation'] == chain['batch_result_operation']
        and r['process_context'] == chain['process_context']
        and r.get('native_completion', {}).get('kind') == 'existing_host_copy_done_query'
        and r['native_completion']['status'] == 'observed'
        and r['native_completion']['query_result'] is True
        and r['native_completion']['host_copy_error_present'] is False]
    if any(r.get('native_completion', {}).get('kind') == 'existing_host_copy_done_query' for r in rows):
        boundary('host_copy_done_query_true_without_recorded_error', [(r['native_completion']['query_finished_ns'],
            r['process_context'], r['operation']) for r in host])
    close_gap = 'client_close_clock_receipt_unavailable'
    try:
        receipt = parse_client_close_clock_receipt(client_close_input, binding_sha256=native_binding_sha256,
            request_sha256=trial.get('expected_http_request_sha256'))
    except ValueError as exc:
        result['gaps'].append(str(exc))
        close_gap = 'client_close_clock_receipt_invalid'
    else:
        if receipt is not None:
            comparison = _client_close_comparison(receipt,context,anchor,result['boundaries'],delay)
            result['client_close_clock_comparison'] = {**comparison,
                'asgi_invocation_hmac_sha256':inv, 'native_request_hmac_sha256':native,
                'external_request_hmac_sha256':trial['external_request_hmac_sha256']}
            result['gaps'].extend(comparison['gaps'])
            close_gap = 'client_close_clock_receipt_producer_unverified'
    result['gaps'].extend((close_gap, 'device_completion_unobserved',
                          'allocator_return_unobserved'))
    return result


def _trial_invocations(records, trials):
    """Assign a marked probe call only to a unique physically bound APP_ENTER and assignment."""
    markers = defaultdict(list)
    for record in records:
        summary = record['summary']
        if summary.get('physical_process_binding_verified') is not True:
            continue
        for event in summary.get('asgi', []):
            marker = event.get('asgi_attempt_hmac_sha256')
            if event['phase'] == 'APP_ENTER' and marker is not None:
                markers[marker].append((event, summary['assignments']))
    expected = Counter(t['expected_attempt_hmac_sha256'] for t in trials
                       if t['attempted'] and t.get('expected_attempt_hmac_sha256') is not None)
    links = {}
    for trial in trials:
        marker = trial.get('expected_attempt_hmac_sha256')
        if not trial['attempted'] or expected[marker] != 1 or len(markers.get(marker, ())) != 1:
            continue
        (event, assignments), = markers[marker]
        external, invocation = event['asgi_request_hmac_sha256'], event['asgi_invocation_hmac_sha256']
        if external != trial['external_request_hmac_sha256']:
            continue
        matches = [a for a in assignments if a['asgi_request_hmac_sha256'] == external
                   and a['asgi_invocation_hmac_sha256'] == invocation
                   and event['monotonic_ns'] <= a['started_ns'] <= a['finished_ns']]
        if len(matches) == 1:
            links[trial['case_id']] = invocation
    return links


def _request_families(records, trials, trial_invocations=None):
    """External ID reuse is a family, never an automatic retry/attempt ID.

    Native IDs and process/owner identity can separate frontend work even when
    client trials repeat an external ID. A reused native ID remains ambiguous;
    ASGI send returns name an invocation, not the recipient of native output.
    """
    trial_invocations = _trial_invocations(records, trials) if trial_invocations is None else trial_invocations
    marked_cases = {trial['case_id'] for trial in trials if trial.get('expected_attempt_hmac_sha256') is not None}
    by_external = defaultdict(list)
    for trial in trials:
        external = trial.get('external_request_hmac_sha256')
        if trial['attempted'] and external is not None:
            by_external[external].append(trial['case_id'])
    bound = [r['summary'] for r in records if r['summary'].get('physical_process_binding_verified') is True]
    assignments = [(a, s) for s in bound for a in s['assignments']]
    families = []
    for external, cases in by_external.items():
        selected = [(a, s) for a, s in assignments if a['asgi_request_hmac_sha256'] == external]
        members = []
        for assignment, summary in selected:
            context = summary['context']
            native, invocation = assignment['native_request_hmac_sha256'], assignment['asgi_invocation_hmac_sha256']
            owner = assignment.get('native_owner_hmac_sha256')
            # Across all external IDs, reject reuse of the same native RID in
            # this clock domain. IPC has no immutable message/attempt identity.
            related = [(a, s) for a, s in assignments if _request_clock(a['native_request_hmac_sha256'], s['context'])
                       == _request_clock(native, context)]
            unique = len(related) == 1 and owner is not None
            frontend, scheduler, conflicts = [], [], []
            for observed in bound:
                current = observed['context']
                if current == context:
                    for flow in observed.get('native_flow', []):
                        if (not unique or flow['source_pair_verified'] is not True or flow['phase'] != 'RETURN'
                                or flow['selection_complete'] is not True or flow['native_owner_hmac_sha256'] != owner
                                or type(flow.get('started_ns')) is not int
                                or flow['started_ns'] < assignment['finished_ns']):
                            continue
                        after = [r for r in flow['requests'] if r['native_request_hmac_sha256'] == native]
                        before = [r for r in flow['requests_before'] if r['native_request_hmac_sha256'] == native]
                        if len(after) != 1 or len(before) != 1:
                            continue
                        if flow['asgi_invocation_hmac_sha256'] not in (None, invocation):
                            conflicts.append(flow['operation'])
                            continue
                        frontend.append({'point': flow['point'], 'operation': flow['operation'],
                            'started_ns': flow['started_ns'], 'finished_ns': flow['finished_ns'],
                            'state_before': before[0], 'state_after': after[0],
                            'finished_output_observed': after[0].get('output_finished') is True,
                            'frontend_state_removed': before[0].get('state_present') is True and after[0].get('state_present') is False,
                            'native_output_to_asgi_send_verified': False, 'output_recipient_verified': False})
                if not unique or _request_clock(native, current) != _request_clock(native, context):
                    continue
                for flow in observed.get('scheduler_flow', []):
                    if (flow['source_pair_verified'] is not True or flow['phase'] != 'RETURN'
                            or flow['selection_complete'] is not True or flow['started_ns'] < assignment['finished_ns']):
                        continue
                    states = [r for r in flow['requests'] or [] if r['native_request_hmac_sha256'] == native]
                    if len(states) != 1:
                        continue
                    scheduler.append({'point': flow['point'], 'operation': flow['operation'],
                        'process_context': current, 'started_ns': flow['started_ns'], 'finished_ns': flow['finished_ns'],
                        'request_object_hmac_sha256': states[0]['request_object_hmac_sha256'],
                        'actual_worker_consumption_verified': False, 'gpu_completion_verified': False})
            events = [e for e in summary.get('asgi', []) if e['asgi_request_hmac_sha256'] == external
                      and e['asgi_invocation_hmac_sha256'] == invocation]
            members.append({'process_context': context, 'assignment_operation': assignment.get('operation'),
                'assignment_started_ns': assignment['started_ns'], 'assignment_finished_ns': assignment['finished_ns'],
                'asgi_invocation_hmac_sha256': invocation, 'native_request_hmac_sha256': native,
                'native_owner_hmac_sha256': owner, 'native_assignment_unique_in_clock': unique,
                'asgi_events': events, 'frontend_flow_candidates': frontend, 'scheduler_flow_candidates': scheduler,
                'flow_invocation_conflicts': conflicts, 'automatic_retry_verified': False,
                'previous_work_termination_verified': False, 'late_output_delivery_verified': False})
        member_ids = {m['asgi_invocation_hmac_sha256'] for m in members}
        trial_links = [{'case_id': case, 'asgi_invocation_hmac_sha256': trial_invocations[case]}
                       for case in cases if trial_invocations.get(case) in member_ids]
        verified = (len(trial_links) == len(cases) == len(members)
                    and len({link['asgi_invocation_hmac_sha256'] for link in trial_links}) == len(cases))
        if not (marked_cases & set(cases)):
            verified = len(cases) == len(members) == 1
        families.append({'external_request_hmac_sha256': external, 'client_case_ids': cases,
            'frontend_invocation_candidates': members, 'trial_invocation_links': trial_links,
            'trial_to_invocation_verified': verified,
            'automatic_retry_verified': False, 'retry_nonoccurrence_verified': False,
            'manual_controls_only': True, 'whole_scope_complete': False})
    return families


def _attempt_output_boundaries(families, trial_invocations):
    """Use existing attempt markers; native output origin/actual receipt stay separate."""
    result = {}
    for family in families:
        for case in family['client_case_ids']:
            invocation = trial_invocations.get(case)
            members = [m for m in family['frontend_invocation_candidates']
                if invocation is not None and m['asgi_invocation_hmac_sha256'] == invocation]
            rows = []
            if len(members) == 1:
                member = members[0]
                events = member['asgi_events']
                ends = [e['monotonic_ns'] for e in events if e['phase'] in {'APP_RETURN','APP_RAISE'}]
                disconnects = [e['monotonic_ns'] for e in events if e['phase'] == 'DISCONNECT_RECEIVED']
                for flow in member['frontend_flow_candidates']:
                    if flow['point'] != 'TokenizerManager._handle_batch_output':
                        continue
                    stamp = flow['finished_ns']
                    rows.append({'native_request_hmac_sha256':member['native_request_hmac_sha256'],
                        'native_state_hmac_sha256':flow['state_before'].get('native_state_hmac_sha256'),
                        'process_context':member['process_context'], 'output_operation':flow['operation'],
                        'output_return_ns':stamp, 'asgi_invocation_hmac_sha256':invocation,
                        'after_asgi_app_end':stamp > ends[0] if len(ends)==1 else None,
                        'after_engine_disconnect':stamp > disconnects[0] if len(disconnects)==1 else None,
                        'asgi_send_return_candidates':[{'seq':e['seq'],'monotonic_ns':e['monotonic_ns'],
                            'more_body':e['more_body']} for e in events
                            if e['phase']=='BODY_SEND_RETURN' and e['monotonic_ns'] >= stamp],
                        'native_output_origin_attempt_verified':False,
                        'native_output_to_asgi_send_verified':False, 'actual_client_recipient_verified':False})
            result[case] = {'manual_control_attempt_invocation':invocation,
                'native_output_boundary_candidates':rows, 'automatic_retry_initiator_verified':False,
                'actual_client_receipt_verified':False, 'observation_coverage_complete':False}
    return result


def _tokenizer_dispatches(summary):
    calls = {row['operation']: row for row in summary.get('native_flow', [])
             if row['source_pair_verified'] is True and row['phase'] == 'RETURN'
             and row['selection_complete'] is True and row['abort_all'] is False
             and len(row['requests']) == len(row['requests_before']) == 1}
    for row in calls.values():
        if row['point'] != 'TokenizerManager._dispatch_to_scheduler' or row['parent_encloses_call'] is not True:
            continue
        parent = calls.get(row['parent_operation'])
        if (parent is None or parent['point'] != 'TokenizerManager.abort_request'
                or parent['native_owner_hmac_sha256'] != row['native_owner_hmac_sha256']
                or parent['asgi_invocation_hmac_sha256'] != row['asgi_invocation_hmac_sha256']):
            continue
        states = (parent['requests_before'][0], row['requests_before'][0], row['requests'][0], parent['requests'][0])
        request_id, state_id = states[0]['native_request_hmac_sha256'], states[0]['native_state_hmac_sha256']
        if (state_id is not None
                and all(s['native_request_hmac_sha256'] == request_id and s['native_state_hmac_sha256'] == state_id for s in states)
                and [s['abort_sent'] for s in states] == [False, True, True, True]):
            yield request_id, row


def _abort_dispatch_candidates(rows, assignments, dispatches):
    linked, ambiguous = [], False
    for receiver in rows:
        if (receiver['point'] != 'Scheduler.abort_request' or receiver['abort_all'] is not False
                or receiver['abort_prefix_hmac_sha256'] != receiver['native_request_hmac_sha256']
                or receiver['state_after']['matches_abort_target'] is not True):
            continue
        key = _request_clock(receiver['native_request_hmac_sha256'], receiver['process_context'])
        invocation, = receiver['assignment_invocation_hmac_sha256']
        eligible = [(sender, context) for sender, context in dispatches.get(key, ())
                    if sender['started_ns'] <= receiver['started_ns']
                    and sender['asgi_invocation_hmac_sha256'] in (None, invocation)
                    and any(a['asgi_invocation_hmac_sha256'] == invocation and context == owner_context
                            and a['native_owner_hmac_sha256'] == sender['native_owner_hmac_sha256']
                            and a['finished_ns'] <= sender['started_ns']
                            for a, owner_context in assignments[key])]
        if len(eligible) != 1:
            ambiguous |= len(eligible) > 1
            continue
        sender, sender_context = eligible[0]
        linked.append({
            'request_hmac_sha256': receiver['native_request_hmac_sha256'],
            'assignment_invocation_hmac_sha256': invocation,
            'tokenizer_process_context': sender_context,
            'tokenizer_abort_operation': sender['parent_operation'],
            'tokenizer_dispatch_operation': sender['operation'],
            'scheduler_process_context': receiver['process_context'],
            'scheduler_abort_operation': receiver['operation'],
            'dispatch_start_to_scheduler_abort_start_ns': receiver['started_ns'] - sender['started_ns'],
            'dispatch_return_precedes_scheduler_abort': sender['finished_ns'] <= receiver['started_ns'],
            'tokenizer_asgi_invocation_observed': sender['asgi_invocation_hmac_sha256'] is not None,
            'ipc_message_identity_verified': False,
            'client_disconnect_cause_verified': False,
        })
    return linked, ambiguous


def _allocator_boundary_candidates(release, processor):
    """Shared allocator metadata around request release and enclosing batch only.

    Counts are page identifiers/queued fragments, not returned GPU bytes. Other
    activity on the allocator is not excluded by these two call boundaries.
    """
    snapshots = [row.get(key) for row in (release, processor)
        for key in ('allocator_observation_before', 'allocator_observation')]
    if any(type(s) is not dict for s in snapshots): return None
    first = snapshots[0]
    identity = ('allocator_hmac_sha256', 'allocator_kind', 'page_size', 'need_sort')
    if any(any(s[k] != first[k] for k in identity) for s in snapshots[1:]): return None
    metrics = ('queued_fragment_count', 'queued_page_id_fragment_count', 'free_page_id_count',
               'release_page_id_count', 'staged_page_id_count')
    def delta(before, after):
        return {k: after[k] - before[k] if type(before[k]) is int and type(after[k]) is int else None
                for k in metrics}
    return {**{k:first[k] for k in identity},
        'request_release_delta':delta(*snapshots[:2]), 'enclosing_result_batch_delta':delta(*snapshots[2:]),
        'request_release_free_group_open_before':snapshots[0]['free_group_open'],
        'request_release_free_group_open_after':snapshots[1]['free_group_open'],
        'counter_scope':'shared_allocator_batch', 'concurrent_allocator_activity_excluded':False,
        'request_exclusive_resource_return_verified':False, 'device_completion_verified':False,
        'allocator_return_verified':False}


def _request_free_range_candidates(release, operations):
    """Exact request/KV/cache argument lineage, never physical return proof."""
    result = []
    kv = (release.get('state_before') or {}).get('kv_object_hmac_sha256')
    owner = release.get('native_owner_hmac_sha256')
    if kv is None or owner is None: return result
    for row in operations.values():
        ranges = row.get('request_free_ranges')
        if (row['point'] != KV_FREE_POINT or row.get('phase') != 'RETURN'
                or row.get('source_pair_verified') is not True or not ranges or row['parent_operation'] != release['operation']
                or row['parent_encloses_call'] is not True or row['native_owner_hmac_sha256'] != owner
                or row['process_context'] != release['process_context']
                or not release['started_ns'] <= row['started_ns'] <= row['finished_ns'] <= release['finished_ns']
                or row['native_request_hmac_sha256'] != release['native_request_hmac_sha256']
                or ranges['kv_object_hmac_sha256'] != kv
                or row['state_before']['kv_object_hmac_sha256'] != kv
                or row['state_after']['kv_object_hmac_sha256'] != kv): continue
        snapshots = [item.get(key) for item in (release,row)
            for key in ('allocator_observation_before','allocator_observation')]
        same_allocator = (all(s['allocator_hmac_sha256'] == snapshots[0]['allocator_hmac_sha256'] for s in snapshots)
            if all(type(s) is dict for s in snapshots) else None)
        result.append({'kv_release_operation':release['operation'], 'kv_free_operation':row['operation'],
            'kv_object_hmac_sha256':kv, 'ranges_hmac_sha256':ranges['ranges_hmac_sha256'],
            'range_count':ranges['range_count'],'range_span_tokens_sum':ranges['range_span_tokens_sum'],
            'ranges_disjoint_and_ascending':ranges['ranges_disjoint_and_ascending'],
            'started_ns':row['started_ns'],'finished_ns':row['finished_ns'],
            'native_free_method_return_observed':True, 'same_allocator_object_as_release':same_allocator,
            'device_completion_verified':False,'allocator_return_verified':False,
            'request_exclusive_resource_return_verified':False})
    return result


def _disconnect_candidates(rows):
    by_request = defaultdict(dict)
    for row in rows:
        context = row['process_context']
        state = row['state_after']
        key = (tuple(sorted(context.items())), row['native_request_hmac_sha256'],
               state['request_object_hmac_sha256'], tuple(row['assignment_invocation_hmac_sha256']))
        by_request[key][row['operation']] = row

    candidates = []
    for operations in by_request.values():
        cancellations = []
        for row in operations.values():
            if row['point'] != 'Scheduler.collect_inflight_reqs' or row['parent_encloses_call'] is not True:
                continue
            abort = operations.get(row['parent_operation'])
            if (abort is not None and abort['point'] == 'Scheduler.abort_request'
                    and abort['selection_basis'] == 'waiting_and_native_inflight'
                    and abort['abort_all'] is False
                    and abort['abort_prefix_hmac_sha256'] == row['native_request_hmac_sha256']
                    and abort['scheduler_owner_hmac_sha256'] is not None
                    and row['scheduler_owner_hmac_sha256'] == abort['scheduler_owner_hmac_sha256']
                    and row['state_after']['matches_abort_target'] is True
                    and row['state_after']['to_finish_present'] is False
                    and abort['state_after']['to_finish_present'] is True):
                cancellations.append((abort, row))
        if len(cancellations) != 1:
            continue
        abort, inflight = cancellations[0]

        for release in operations.values():
            before, after = release['state_before'], release['state_after']
            if (release['point'] != 'common.release_kv_cache' or release['parent_encloses_call'] is not True
                    or before is None or before['kv_row_present'] is not True
                    or after['kv_row_present'] is not False or after['finished_reason_present'] is not True):
                continue
            processor = operations.get(release['parent_operation'])
            owner = abort['scheduler_owner_hmac_sha256']
            if (processor is None or processor['point'] not in _RESULT_POINTS
                    or processor['batch_hmac_sha256'] is None
                    or processor['scheduler_owner_hmac_sha256'] != owner
                    or release['scheduler_owner_hmac_sha256'] != owner
                    or processor['started_ns'] < abort['finished_ns']):
                continue
            forwards = []
            result_step = processor.get('forward_step_hmac_sha256')
            for runner in operations.values():
                if runner['point'] != 'ModelRunner.forward' or runner['parent_encloses_call'] is not True:
                    continue
                worker = operations.get(runner['parent_operation'])
                if (worker is None or worker['point'] != 'TpModelWorker.forward_batch_generation'
                        or worker['batch_hmac_sha256'] != runner['batch_hmac_sha256']
                        or worker['finished_ns'] > processor['started_ns']):
                    continue
                worker_step = worker.get('forward_step_hmac_sha256')
                if result_step is not None or worker_step is not None:
                    if result_step is None or worker_step != result_step or runner.get('forward_step_hmac_sha256') != result_step:
                        continue
                    basis = 'native_forward_step'
                elif worker['batch_hmac_sha256'] == processor['batch_hmac_sha256']:
                    basis = 'same_batch_object'
                else:
                    continue
                forwards.append({'worker_operation': worker['operation'], 'runner_operation': runner['operation'],
                                 'worker_ranks': worker['ranks'], 'runner_ranks': runner['ranks'],
                                 'batch_association_basis': basis})
            if result_step is not None and len(forwards) != 1:
                forwards = []
            candidates.append({
                'process_context': release['process_context'],
                'native_request_hmac_sha256': release['native_request_hmac_sha256'],
                'request_object_hmac_sha256': after['request_object_hmac_sha256'],
                'scheduler_owner_hmac_sha256': owner,
                'abort_operation': abort['operation'], 'inflight_operation': inflight['operation'],
                'batch_result_operation': processor['operation'], 'kv_release_operation': release['operation'],
                'scheduler_abort_return_to_kv_release_return_ns': release['finished_ns'] - abort['finished_ns'],
                'request_kv_row_absent_after_return': True,
                'native_copy_event_observation': processor.get('native_completion'),
                'allocator_boundary_candidate': _allocator_boundary_candidates(release, processor),
                'request_kv_free_range_candidates': _request_free_range_candidates(release,operations),
                'same_batch_forward_candidates': forwards,
                'gpu_completion_verified': False,
                'worker_gpu_resource_release_verified': False,
                'client_disconnect_cause_verified': False,
            })
    return candidates


def _join_copy_record_returns(records, rows):
    """Link only a unique normal copy call after this forward, without device claims."""
    copies = [(copy, record) for record in records
        if record['summary'].get('physical_process_binding_verified') is True
        and record['summary'].get('recording_closed') is True
        for copy in record['summary'].get('scheduler_copy_records', [])
        if copy['phase'] == 'RETURN' and copy['source_pair_verified'] is True]
    for row in rows:
        completion = row.get('native_completion')
        if completion is None: continue
        result_id, event_id = completion.get('result_hmac_sha256'), completion.get('event_hmac_sha256')
        step, context = row.get('forward_step_hmac_sha256'), row['process_context']
        forwards = [r for r in rows if step is not None and r.get('forward_step_hmac_sha256') == step
            and r['point'] in {'TpModelWorker.forward_batch_generation','ModelRunner.forward'}
            and r['source_pair_verified'] is True and r['phase'] == 'RETURN' and r['process_context'] == context]
        lower = max((r['finished_ns'] for r in forwards), default=None)
        upper = completion.get('query_started_ns')
        selected = [(copy, record) for copy, record in copies
            if result_id is not None and event_id is not None
            and copy['result_hmac_sha256'] == result_id and copy['event_hmac_sha256'] == event_id
            and record['summary']['context'] == context and type(lower) is int and type(upper) is int
            and lower <= copy['started_ns'] <= copy['finished_ns'] <= upper]
        row['copy_record_generation_candidate'] = None
        row['copy_record_generation_gap'] = ('copy_result_identity_unobserved' if result_id is None
            else 'copy_forward_step_unverified' if lower is None else 'copy_record_return_unobserved')
        if len(selected) == 1:
            copy, record = selected[0]
            reference = _source_reference(record,call_seq=copy['call_seq'],return_seq=copy['return_seq'])
            if reference is not None:
                row['copy_record_generation_candidate'] = {
                    'copy_operation':copy['operation'], 'copy_generation_hmac_sha256':copy['copy_generation_hmac_sha256'],
                    'result_hmac_sha256':result_id, 'event_hmac_sha256':event_id,
                    'started_ns':copy['started_ns'],'finished_ns':copy['finished_ns'],
                    'process_context':context,'source_reference':reference,
                    'association_basis':'same_result_event_and_forward_interval',
                    'copy_function_return_observed':True,'native_event_record_verified':False,
                    'all_request_streams_covered':False,'device_completion_verified':False,
                    'allocator_return_verified':False}
                row['copy_record_generation_gap'] = None
        elif len(selected) > 1:
            row['copy_record_generation_gap'] = 'copy_record_generation_ambiguous'


def passive_resource_boundaries(rows):
    """Scope existing normal observations; never query or wait on a device.

    An object HMAC can recur across result operations (event reuse or Python
    identity reuse). A recording boundary ID distinguishes observations, not
    native event record generations or device/allocator completion.
    """
    copies, allocators, identities, gaps = [], [], defaultdict(set), set()
    selected = [row for row in rows if row['phase'] == 'RETURN' and row['source_pair_verified']
                and (row.get('native_completion') is not None or row.get('allocator_observation') is not None)]
    for row in selected[:256]:
        reference, context = row.get('source_reference'), row['process_context']
        if reference is None or not _context(context):
            gaps.add('resource_record_reference_unavailable')
            continue
        identity = {'process_context': context, 'point': row['point'], 'operation': row['operation'],
            'forward_step_hmac_sha256': row.get('forward_step_hmac_sha256'), 'source_reference': reference}
        boundary_id = sha256_hex(canonical_json(identity))
        completion = row.get('native_completion')
        if completion is not None:
            event = completion['event_hmac_sha256']
            key = (tuple(context[k] for k in ('pid', 'start_ticks', *_CLOCK)), event)
            if event is not None: identities[key].add(boundary_id)
            copies.append({**identity, 'observation_boundary_sha256': boundary_id,
                'native_request_hmac_sha256': row['native_request_hmac_sha256'],
                'copy_record_generation_candidate': row.get('copy_record_generation_candidate'),
                'copy_record_generation_gap': row.get('copy_record_generation_gap'),
                **({'original_copy_dispatch':dict(row['copy_dispatch'])}
                   if row.get('copy_dispatch') is not None else {}),
                'query': dict(completion), 'event_record_generation_verified': False,
                'all_request_streams_covered': False, 'device_completion_verified': False})
        allocation = row.get('allocator_observation')
        if allocation is not None:
            allocators.append({**identity, 'observation_boundary_sha256': boundary_id,
                'native_request_hmac_sha256': row['native_request_hmac_sha256'],
                'before': row.get('allocator_observation_before'), 'after': dict(allocation),
                'counter_scope': 'shared_allocator_boundary', 'allocation_identities_observed': False,
                'request_exclusive_return_verified': False, 'allocator_return_verified': False})
    for copy in copies:
        context = copy['process_context']
        key = (tuple(context[k] for k in ('pid', 'start_ticks', *_CLOCK)), copy['query']['event_hmac_sha256'])
        copy['same_event_hmac_other_observation_boundaries'] = max(0, len(identities.get(key, ())) - 1)
        if copy['same_event_hmac_other_observation_boundaries']:
            gaps.add('copy_event_hmac_does_not_identify_record_generation')
    gaps.update({'event_record_and_request_stream_lineage_unobserved',
        'request_exclusive_allocation_return_unobserved', 'selected_model_revision_binding_unverified',
        'client_termination_clock_and_resource_deadline_unverified'})
    if len(selected) > 256: gaps.add('passive_resource_observation_limit')
    return {'schema': 'guard-sglang-passive-resource-boundaries/1', 'copy_observations': copies,
        'allocator_observations': allocators, 'truncated': len(selected) > 256, 'gaps': sorted(gaps),
        'observation_identity_is_record_boundary': True, 'event_record_generation_verified': False,
        'device_completion_verified': False, 'allocator_return_verified': False,
        'request_exclusive_return_verified': False, 'selected_model_revision_verified': False,
        'client_termination_deadline_verified': False, 'producer_authenticated': False,
        'added_device_query': False, 'added_synchronization': False, 'whole_scope_complete': False}


def analyze(prepared, native, trials, slot, client_close_input=None, termination_provider_inputs=None):
    identity = prepared['request_identity'][slot]
    if identity.get('native_scheduler_flow_enabled') is not True:
        raise ValueError('SGLANG_SCHEDULER_ANALYSIS_NOT_SELECTED')
    projection = (native or {}).get('projection', {})
    records = projection.get('recordings', []) if projection.get('session') == identity['session'] else []
    assignments, dispatches, observed = defaultdict(list), defaultdict(list), []
    for record in records:
        summary = record['summary']
        if summary.get('physical_process_binding_verified') is not True: continue
        for entry in summary['assignments']:
            assignments[_request_clock(entry['native_request_hmac_sha256'], summary['context'])].append(
                (entry, summary['context']))
        if slot == 'lif10':
            for request_id, sender in _tokenizer_dispatches(summary):
                dispatches[_request_clock(request_id, summary['context'])].append((sender, summary['context']))
        observed.extend((entry, summary['context'], record) for entry in summary.get('scheduler_flow', []))
    result, disconnect_candidates, abort_dispatches, timing, gaps = {}, {}, {}, {}, []
    trial_invocations = _trial_invocations(records, trials)
    trial_counts = Counter(trial['external_request_hmac_sha256'] for trial in trials if trial['attempted'])
    for trial in trials:
        case = trial['case_id']
        result[case] = rows = []
        if not trial['attempted']:
            continue
        external = trial['external_request_hmac_sha256']
        if external is None:
            gaps.append('CANDIDATE_SCHEDULER_FLOW_UNBOUND:' + case)
            continue
        invocation = trial_invocations.get(case)
        if trial.get('expected_attempt_hmac_sha256') is not None and invocation is None:
            gaps.append('CANDIDATE_REQUEST_ATTEMPT_UNBOUND:' + case)
            continue
        if trial_counts[external] > 1 and invocation is None:
            gaps.append('CANDIDATE_SCHEDULER_FLOW_TRIAL_AMBIGUOUS:' + case)
            continue
        ambiguous = False
        for flow, context, recording in observed:
            if flow['source_pair_verified'] is not True or flow['phase'] != 'RETURN' or not flow['selection_complete']:
                continue
            if flow['point'] == 'ModelRunner.forward' and flow['parent_encloses_call'] is not True:
                continue
            for row in flow['requests'] or []:
                # A scheduler call can use a RID only after its frontend assignment.
                # A different invocation already underway makes the attribution ambiguous.
                related = [(a, c) for a, c in assignments[_request_clock(row['native_request_hmac_sha256'], context)]
                           if a['started_ns'] <= flow['finished_ns']]
                matching = [(a, c) for a, c in related if a['asgi_request_hmac_sha256'] == external
                            and (invocation is None or a['asgi_invocation_hmac_sha256'] == invocation)
                            and a['finished_ns'] <= flow['started_ns']]
                if not matching:
                    continue
                if len({a['asgi_invocation_hmac_sha256'] for a, _ in related}) != 1:
                    ambiguous = True
                    continue
                before = next((r for r in flow['requests_before'] or []
                    if r['request_object_hmac_sha256'] == row['request_object_hmac_sha256']), None)
                rows.append({'point': flow['point'], 'operation': flow['operation'],
                    'source_reference':_source_reference(recording,call_seq=flow.get('call_seq'),return_seq=flow.get('return_seq')),
                    'phase':flow['phase'],'source_pair_verified':flow['source_pair_verified'],
                    'parent_operation': flow['parent_operation'], 'parent_encloses_call': flow['parent_encloses_call'],
                    'process_context': context, 'started_ns': flow['started_ns'], 'finished_ns': flow['finished_ns'],
                    'native_request_hmac_sha256': row['native_request_hmac_sha256'],
                    'native_owner_hmac_sha256':flow['native_owner_hmac_sha256'],
                    'assignment_invocation_hmac_sha256': sorted({a['asgi_invocation_hmac_sha256'] for a, _ in matching}),
                    'assignment_process_contexts': [c for _, c in matching],
                    'assignment_finished_ns': sorted({a['finished_ns'] for a, _ in matching}),
                    'batch_hmac_sha256': flow['batch_hmac_sha256'], 'scheduler_owner_hmac_sha256': flow['scheduler_owner_hmac_sha256'],
                    **({'forward_step_hmac_sha256': flow['forward_step_hmac_sha256']}
                       if 'forward_step_hmac_sha256' in flow else {}),
                    **({'native_completion': flow['native_completion']} if 'native_completion' in flow else {}),
                    **{key:flow[key] for key in ('allocator_observation_before', 'allocator_observation') if key in flow},
                    **({'request_free_ranges':flow['request_free_ranges']} if 'request_free_ranges' in flow else {}),
                    'abort_prefix_hmac_sha256': flow['abort_prefix_hmac_sha256'], 'abort_all': flow['abort_all'],
                    'ranks': flow['ranks'],
                    'selection_basis': flow['selection_basis'], 'state_before': before, 'state_after': row,
                    'same_native_object_in_call': before is not None,
                    'request_kv_object_changed': before['kv_object_hmac_sha256'] != row['kv_object_hmac_sha256'] if before else None,
                    'actual_worker_consumption_verified': False, 'gpu_completion_verified': False,
                    'output_delivery_verified': False, 'candidate_only': True})
        _join_copy_record_returns(records, rows)
        if ambiguous:
            gaps.append('CANDIDATE_SCHEDULER_FLOW_ASSIGNMENT_AMBIGUOUS:' + case)
        elif not rows:
            gaps.append('CANDIDATE_SCHEDULER_FLOW_UNBOUND:' + case)
        elif slot == 'lif10' and case == 'disconnect' and trial.get('expected_client_close') is True:
            disconnect_candidates[case] = _disconnect_candidates(rows)
            senders, send_ambiguous = _abort_dispatch_candidates(rows, assignments, dispatches)
            abort_dispatches[case] = {'links': senders, 'ambiguous': send_ambiguous}
            timing[case] = _disconnect_boundary_timing(records, trial, rows, disconnect_candidates[case], invocation,
                client_close_input=client_close_input, native_binding_sha256=(native or {}).get('binding_sha256'))
    families = _request_families(records, trials, trial_invocations)
    lifetimes = {t['case_id']:_request_lifetime_evidence(records,t,result[t['case_id']],
        trial_invocations.get(t['case_id']),external_unique=trial_counts[t['external_request_hmac_sha256']] == 1)
        for t in trials}
    analysis = {'trials': result, 'disconnect_candidates': disconnect_candidates, 'abort_dispatches': abort_dispatches,
            'passive_resource_boundaries': {case: passive_resource_boundaries(rows) for case, rows in result.items()},
            'request_lifetime_evidence':lifetimes,
            'request_families': families, 'attempt_output_observations': _attempt_output_boundaries(families, trial_invocations),
            'automatic_retry_observation': {'producer_selected':False,
                'required_scope_schema':'guard-automatic-retry-scope/1',
                'required_records_schema':'guard-automatic-retry-records/1',
                'required_evidence':['source/code/image-bound producer', 'native initiator and trigger',
                    'family/attempt/parent IDs', 'previous work termination', 'overlap and cost samples'],
                'manual_attempt_header_is_automatic_retry_proof':False,
                'retry_nonoccurrence_verified':False, 'automatic_retry_verified':False},
            'trial_invocations': trial_invocations, 'gaps': gaps,
            'disconnect_boundary_timing': timing,
            'actual_worker_consumption_verified': False, 'gpu_completion_verified': False}
    analysis['normal_collection_attribution'] = normal_collection_attribution(native, trials, analysis)
    if termination_provider_inputs is not None:
        if (slot != 'lif10' or type(termination_provider_inputs) is not dict or len(termination_provider_inputs) > 5
                or not set(termination_provider_inputs) <= set(result)):
            raise ValueError('SGLANG_TERMINATION_PROVIDER_CASE_SCOPE_INVALID')
        physical = {}
        for case, inputs in termination_provider_inputs.items():
            if type(inputs) is not dict:
                raise ValueError('SGLANG_TERMINATION_PROVIDER_CASE_INPUT_INVALID')
            review = sglang_reuse_a_review_termination_provider_receipts(**inputs)
            scope, lifetime = inputs['scope'], lifetimes[case]
            matching_trials = [t for t in trials if t['case_id'] == case]
            workers = [r for r in result[case] if r['point'] == 'ModelRunner.forward'
                and r['phase'] == 'RETURN' and r['source_pair_verified'] is True
                and r.get('source_reference') is not None and r['process_context'] == scope['worker_context']]
            linked = (len(matching_trials) == 1 and scope['case_id'] == case
                and scope['external_request_hmac_sha256'] == matching_trials[0]['external_request_hmac_sha256']
                and scope['attempt_hmac_sha256'] == matching_trials[0].get('expected_attempt_hmac_sha256')
                and scope['native_request_hmac_sha256'] == lifetime['native_request_hmac_sha256']
                and scope['asgi_invocation_hmac_sha256'] == lifetime['asgi_invocation_hmac_sha256']
                and scope['native_packet_sha256'] == (native or {}).get('packet_sha256')
                and all(scope[k] == (native or {}).get(k) for k in ('target_sha256','binding_sha256','environment_ref'))
                and scope['version'] == prepared['version'] and lifetime['assignment'] is not None
                and lifetime['assignment']['source_reference'] is not None and bool(workers))
            review['existing_request_worker_lineage_matched'] = linked
            if not linked:
                review['gaps'] = sorted(set(review['gaps']) | {'existing_request_worker_lineage_unverified'})
                review['qualified_conditions'] = None
                review['source_qualified'] = False
                for violation in review['violation_candidates']: violation['source_qualified'] = False
            else:
                review['request_lifetime_evidence'] = lifetime
            physical[case] = review
        analysis['independent_termination_evidence'] = physical
    return analysis
