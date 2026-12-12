"""Join four-layer retry sources, aggregate attempts/costs and bind one run/judge.

The reviewer in ``sglang_reuse_a_retry`` still owns the closed scope, layer
originals, event contract and FORBID conflict candidates. This module adds the
missing producer-side joins without initiating, replaying or forcing a retry.
A declared EXAMPLE join never becomes production configuration/trigger proof.
"""
from dataclasses import dataclass
import re
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_recording_context import _context,_integer
from .sglang_reuse_a_retry import (
    LAYERS, _original, retry_scope,
)
from .sglang_reuse_a_retry_preparation import ROLES

_SOURCE_SCHEMA = 'guard-sglang-effective-retry-source-producer/1'
_SOURCE_FIELDS = {'schema','scope_sha256','layer','context','source_sha256',
    'configuration_original_sha256','route_original_sha256','trigger_ids',
    'trigger_coverage_complete','request_path_sha256','producer_source_sha256',
    'source_original_sha256','data_origin','producer_authenticated','whole_scope_complete'}
_COST_SCHEMA = 'guard-sglang-retry-attempt-cost-counter/1'
_COST_FIELDS = {'schema','scope_sha256','counter_source_sha256','epoch_id','attempts',
    'data_origin','producer_source_sha256','producer_authenticated','whole_scope_complete'}
_COST_ATTEMPT_FIELDS = {'attempt_hmac_sha256','cpu_cost_ns','gpu_cost_ns','output_tokens','counter_sha256'}
_BINDING_SCHEMA = 'guard-sglang-lif12-run-judge-binding/1'
_BINDING_FIELDS = {'schema','check_id','scope_sha256','run_id','cycle_id','attempt_id',
    'judge_sha256','input_manifest_sha256','policy_values_sha256','limits',
    'layer_source_pins','data_origin','producer_source_sha256',
    'producer_authenticated','whole_scope_complete'}


def _hashed(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None


@dataclass(frozen=True)
class SglangReuseARetrySourceProducerCapture:
    """Current source/channel verification for one layer producer, never a flag."""
    role: str
    layer: str
    scope_sha256: str
    original_sha256: str
    producer_original_sha256: str
    producer_source_sha256: str
    context_sha256: str
    verification_receipt_sha256: str


@dataclass(frozen=True)
class SglangReuseARetryCostCounterCapture:
    role: str
    scope_sha256: str
    original_sha256: str
    producer_source_sha256: str
    verification_receipt_sha256: str


@dataclass(frozen=True)
class SglangReuseARetryRunBindingCapture:
    """Current source/channel verification for one LIF-12 run/judge binding."""
    role: str
    scope_sha256: str
    original_sha256: str
    producer_source_sha256: str
    verification_receipt_sha256: str


def _original_pair(originals,original_sha256):
    if (type(originals) is not dict or set(originals) != LAYERS
            or type(original_sha256) is not dict or set(original_sha256) != LAYERS):
        raise ValueError('SGLANG_RETRY_JOIN_LAYER_SET_INVALID')


def _producer_original(raw,digest,layer,scope_sha,original):
    if (type(raw) is not bytes or not 0 < len(raw) <= 262144 or not _hashed(digest)
            or sha256_hex(raw) != digest):
        raise ValueError('SGLANG_RETRY_SOURCE_PRODUCER_UNVERIFIED')
    value = strict_json(raw,limit=262144)
    if (type(value) is not dict or set(value) != _SOURCE_FIELDS or value['schema'] != _SOURCE_SCHEMA
            or value['scope_sha256'] != scope_sha or value['layer'] != layer
            or type(value['trigger_ids']) is not list or len(value['trigger_ids']) > 64
            or any(not _hashed(v) for v in value['trigger_ids'])
            or len(set(value['trigger_ids'])) != len(value['trigger_ids'])
            or value['context'] != original['context']
            or value['source_sha256'] != original['source_sha256']
            or value['configuration_original_sha256'] != original['configuration_original_sha256']
            or value['route_original_sha256'] != original['route_original_sha256']
            or value['request_path_sha256'] != original['request_path_sha256']
            or sorted(value['trigger_ids']) != sorted(original['trigger_ids'])
            or value['trigger_coverage_complete'] is not original['trigger_coverage_complete']
            or not _hashed(value['producer_source_sha256']) or not _hashed(value['source_original_sha256'])
            or type(value['data_origin']) is not str or value['data_origin'] not in {'EXAMPLE','DECLARED'}
            or value['producer_authenticated'] is not False or value['whole_scope_complete'] is not False):
        raise ValueError('SGLANG_RETRY_SOURCE_PRODUCER_INVALID')
    return value


def join_retry_source_producers(*, scope, originals, original_sha256,
        producers, producer_sha256, verify_capture=None, expected_source_pins=None):
    """Join app/SDK/Gateway/engine source producers to the already parsed originals.

    A producer must carry exactly the original's source/config/route/path hashes
    and trigger ids. Missing producers are gaps, never a disabled or absent
    layer. Capture receipts bind a current source channel; producer
    authentication and whole request-path/trigger coverage stay false.
    """
    scope = retry_scope(scope)
    scope_sha = sha256_hex(canonical_json(scope))
    _original_pair(originals,original_sha256)
    if (type(producers) is not dict or set(producers) != LAYERS
            or type(producer_sha256) is not dict or set(producer_sha256) != LAYERS
            or verify_capture is not None and not callable(verify_capture)
            or expected_source_pins is not None and (type(expected_source_pins) is not dict
                or any(not _hashed(v) for v in expected_source_pins.values()))):
        raise ValueError('SGLANG_RETRY_SOURCE_JOIN_INPUT_INVALID')
    result = {'schema':'guard-sglang-effective-retry-source-producer-join/1',
        'scope_sha256':scope_sha,'layers':{layer:None for layer in sorted(LAYERS)},
        'all_four_layer_source_producers_bound':False,
        'all_layer_trigger_coverage_complete':False,
        'source_producer_join_complete':False,'source_qualified':False,
        'verified_capture_receipts':{},
        'producer_authenticated':False,'whole_scope_complete':False,'gaps':[]}
    gaps = set(); bound = set(); coverage = set()
    for layer in sorted(LAYERS):
        raw,digest = originals[layer],original_sha256[layer]
        if raw is None:
            if digest is not None or producers[layer] is not None or producer_sha256[layer] is not None:
                raise ValueError('SGLANG_RETRY_SOURCE_JOIN_ORIGINAL_MISSING')
            gaps.add('retry_effective_original_uncollected:' + layer)
            gaps.add('retry_source_producer_unprovided:' + layer)
            continue
        original = _original(raw,digest,layer,scope,scope_sha)
        producer_raw = producers[layer];producer_digest = producer_sha256[layer]
        if producer_raw is None:
            if producer_digest is not None: raise ValueError('SGLANG_RETRY_SOURCE_PRODUCER_MISSING')
            gaps.add('retry_source_producer_unprovided:' + layer)
            continue
        producer = _producer_original(producer_raw,producer_digest,layer,scope_sha,original)
        role = 'source:' + layer
        cap = verify_capture(role,scope_sha,producer_digest) if verify_capture else None
        qualified = (type(cap) is SglangReuseARetrySourceProducerCapture and cap.role == role
            and cap.layer == layer and cap.scope_sha256 == scope_sha
            and cap.original_sha256 == digest and cap.producer_original_sha256 == producer_digest
            and cap.context_sha256 == sha256_hex(canonical_json(producer['context']))
            and cap.producer_source_sha256 == producer['producer_source_sha256']
            and type(expected_source_pins) is dict
            and cap.producer_source_sha256 == expected_source_pins.get(role)
            and _hashed(cap.verification_receipt_sha256))
        if qualified:
            result['verified_capture_receipts'][role] = cap.verification_receipt_sha256
            bound.add(layer)
        else: gaps.add('retry_source_producer_capture_unverified:' + layer)
        if producer['trigger_coverage_complete']: coverage.add(layer)
        result['layers'][layer] = {'source_sha256':producer['source_sha256'],
            'configuration_original_sha256':producer['configuration_original_sha256'],
            'route_original_sha256':producer['route_original_sha256'],
            'trigger_ids':list(producer['trigger_ids']),
            'trigger_coverage_complete':producer['trigger_coverage_complete'],
            'producer_source_sha256':producer['producer_source_sha256'],
            'source_original_sha256':producer['source_original_sha256'],
            'original_sha256':digest,'producer_original_sha256':producer_digest,
            'data_origin':producer['data_origin'],'source_qualified':qualified,
            'source_receipt_sha256':cap.verification_receipt_sha256 if qualified else None}
    result['all_four_layer_source_producers_bound'] = bound == LAYERS
    result['all_layer_trigger_coverage_complete'] = coverage == LAYERS
    result['source_qualified'] = result['all_four_layer_source_producers_bound']
    result['source_producer_join_complete'] = (result['source_qualified']
        and result['all_layer_trigger_coverage_complete'])
    gaps.update({'retry_source_producer_authentication_unverified',
        'retry_whole_request_path_and_trigger_admission_unverified'})
    result['gaps'] = sorted(gaps)
    return result


def _attempt_join(review,scope_attempt):
    attempts = {}
    for key in ('automatic_initiations','automatic_rejections','manual_recalls'):
        for event in review.get(key,[]):
            attempt = event['attempt_hmac_sha256']
            entry = attempts.setdefault(attempt,{'attempt_hmac_sha256':attempt,'parents':set(),
                'layers':set(),'kinds':set(),'triggers':set(),'source_qualified':True,
                'events':[]})
            entry['parents'].add(event.get('parent_attempt_hmac_sha256'))
            entry['layers'].add(event['layer'])
            entry['kinds'].add(event['kind'])
            if event.get('trigger_sha256') is not None: entry['triggers'].add(event['trigger_sha256'])
            if event.get('source_qualified') is not True: entry['source_qualified'] = False
            entry['events'].append({'layer':event['layer'],'kind':event['kind'],
                'monotonic_ns':event['monotonic_ns'],
                'source_qualified':event.get('source_qualified') is True,
                'event_original_sha256':event['event_original_sha256']})
    conflicts = []
    rows = []
    for attempt,entry in sorted(attempts.items()):
        non_null = {value for value in entry['parents'] if value is not None}
        if None in entry['parents'] and non_null: conflicts.append({'attempt_hmac_sha256':attempt,
            'reason':'attempt_parent_missing_in_some_layers'})
        if len(non_null) > 1: conflicts.append({'attempt_hmac_sha256':attempt,'reason':'attempt_parent_conflict'})
        if len(entry['triggers']) > 1: conflicts.append({'attempt_hmac_sha256':attempt,'reason':'attempt_trigger_conflict'})
        if 'automatic_initiated' in entry['kinds'] and 'manual_recall' in entry['kinds']:
            conflicts.append({'attempt_hmac_sha256':attempt,'reason':'attempt_kind_conflict'})
        rows.append({'attempt_hmac_sha256':attempt,
            'parent_attempt_hmac_sha256':next(iter(non_null)) if len(non_null) == 1 else None,
            'layers':sorted(entry['layers']),'kinds':sorted(entry['kinds']),
            'trigger_ids':sorted(entry['triggers']),
            'same_selected_parent_attempt':scope_attempt is not None and non_null == {scope_attempt},
            'source_qualified':entry['source_qualified'] and len(entry['layers']) > 0,
            'events':entry['events']})
    counts = {kind:sum(1 for row in rows if kind in row['kinds']) for kind in
        ('automatic_initiated','automatic_rejected','manual_recall')}
    return rows, counts, conflicts


def _cost_original(raw,digest,scope_sha):
    if (type(raw) is not bytes or not 0 < len(raw) <= 262144 or not _hashed(digest)
            or sha256_hex(raw) != digest):
        raise ValueError('SGLANG_RETRY_COST_COUNTER_UNVERIFIED')
    value = strict_json(raw,limit=262144)
    if (type(value) is not dict or set(value) != _COST_FIELDS or value['schema'] != _COST_SCHEMA
            or value['scope_sha256'] != scope_sha or not _hashed(value['counter_source_sha256'])
            or type(value['epoch_id']) is not str or not 0 < len(value['epoch_id']) <= 128
            or type(value['attempts']) is not list or len(value['attempts']) > 256
            or not _hashed(value['producer_source_sha256'])
            or type(value['data_origin']) is not str or value['data_origin'] not in {'EXAMPLE','DECLARED'}
            or value['producer_authenticated'] is not False or value['whole_scope_complete'] is not False):
        raise ValueError('SGLANG_RETRY_COST_COUNTER_INVALID')
    seen = set()
    for attempt in value['attempts']:
        if (type(attempt) is not dict or set(attempt) != _COST_ATTEMPT_FIELDS
                or not _hashed(attempt['attempt_hmac_sha256'])
                or attempt['attempt_hmac_sha256'] in seen
                or attempt['cpu_cost_ns'] is not None and not _integer(attempt['cpu_cost_ns'])
                or attempt['gpu_cost_ns'] is not None and not _integer(attempt['gpu_cost_ns'])
                or attempt['output_tokens'] is not None and not _integer(attempt['output_tokens'])
                or not _hashed(attempt['counter_sha256'])):
            raise ValueError('SGLANG_RETRY_COST_COUNTER_INVALID')
        seen.add(attempt['attempt_hmac_sha256'])
    return value


def join_retry_attempt_costs(*, scope, review, cost_counter_raw=None, cost_counter_sha256=None,
        verify_capture=None, expected_source_pins=None):
    """Aggregate layer attempts and join one separate cost counter to the same attempt set.

    The counter must cover exactly the selected initial attempt (when provided by
    the scope) plus every observed retry/manual attempt. A missing attempt or a
    counter-only attempt is a gap, not zero cost. Cross-layer parent/trigger/kind
    conflicts are preserved. Producer authentication and whole-path coverage do
    not follow from this join.
    """
    scope = retry_scope(scope)
    scope_sha = sha256_hex(canonical_json(scope))
    if (type(review) is not dict or review.get('schema') != 'guard-sglang-effective-retry-review/1'
            or review.get('scope_sha256') != scope_sha
            or (cost_counter_raw is None) != (cost_counter_sha256 is None)
            or verify_capture is not None and not callable(verify_capture)
            or expected_source_pins is not None and (type(expected_source_pins) is not dict
                or any(not _hashed(v) for v in expected_source_pins.values()))):
        raise ValueError('SGLANG_RETRY_COST_JOIN_INPUT_INVALID')
    rows, counts, conflicts = _attempt_join(review,scope['attempt_hmac_sha256'])
    expected = {row['attempt_hmac_sha256'] for row in rows}
    if scope['attempt_hmac_sha256'] is not None: expected.add(scope['attempt_hmac_sha256'])
    result = {'schema':'guard-sglang-retry-attempt-cost-join/1','scope_sha256':scope_sha,
        'attempts':rows,'attempt_count':len(rows),
        'initial_attempt_hmac_sha256':scope['attempt_hmac_sha256'],
        'automatic_initiated_count':counts['automatic_initiated'],
        'automatic_rejected_count':counts['automatic_rejected'],
        'manual_recall_count':counts['manual_recall'],
        'cross_layer_conflicts':conflicts,
        'cost_counter_joined':False,'cost_values_complete':False,
        'automatic_attempt_cost':{'attempt_count':0,'cpu_cost_ns':None,'gpu_cost_ns':None},
        'manual_recall_cost':{'attempt_count':0,'cpu_cost_ns':None,'gpu_cost_ns':None},
        'total_cost':{'attempt_count':None,'cpu_cost_ns':None,'gpu_cost_ns':None},
        'cost_counter_epoch_id':None,'cost_counter_source_sha256':None,
        'attempt_cost_join_complete':False,'producer_authenticated':False,
        'whole_scope_complete':False,'gaps':[]}
    gaps = set()
    if conflicts: gaps.add('retry_cross_layer_attempt_conflict')
    if scope['attempt_hmac_sha256'] is None:
        gaps.add('retry_original_attempt_identity_unprovided')
        result['total_cost']['attempt_count'] = len(rows)
    else:
        result['total_cost']['attempt_count'] = len(expected)
    if cost_counter_raw is None:
        gaps.add('retry_attempt_cost_counter_unprovided')
    else:
        counter = _cost_original(cost_counter_raw,cost_counter_sha256,scope_sha)
        role = 'attempt_cost_counter'
        cap = verify_capture(role,scope_sha,cost_counter_sha256) if verify_capture else None
        qualified = (type(cap) is SglangReuseARetryCostCounterCapture and cap.role == role
            and cap.scope_sha256 == scope_sha and cap.original_sha256 == cost_counter_sha256
            and cap.producer_source_sha256 == counter['producer_source_sha256']
            and type(expected_source_pins) is dict
            and cap.producer_source_sha256 == expected_source_pins.get(role)
            and _hashed(cap.verification_receipt_sha256))
        if not qualified: gaps.add('retry_attempt_cost_counter_capture_unverified')
        counter_attempts = {row['attempt_hmac_sha256']:row for row in counter['attempts']}
        if set(counter_attempts) != expected:
            gaps.add('retry_attempt_cost_counter_attempt_set_mismatch')
            if expected - set(counter_attempts): gaps.add('retry_attempt_cost_counter_attempt_missing')
            if set(counter_attempts) - expected: gaps.add('retry_attempt_cost_counter_attempt_unobserved')
        values = [row for row in counter_attempts.values()]
        complete = (all(row['cpu_cost_ns'] is not None and row['gpu_cost_ns'] is not None
            for row in values) and bool(values))
        result['cost_counter_joined'] = qualified and set(counter_attempts) == expected
        result['cost_values_complete'] = result['cost_counter_joined'] and complete
        result['cost_counter_epoch_id'] = counter['epoch_id']
        result['cost_counter_source_sha256'] = counter['counter_source_sha256']
        automatic = {row['attempt_hmac_sha256'] for row in rows if 'automatic_initiated' in row['kinds']}
        manual = {row['attempt_hmac_sha256'] for row in rows if 'manual_recall' in row['kinds']}
        def total(selected):
            chosen = [counter_attempts[a] for a in selected if a in counter_attempts]
            if not chosen: return {'attempt_count':len(selected),'cpu_cost_ns':None,'gpu_cost_ns':None}
            cpu = None if any(row['cpu_cost_ns'] is None for row in chosen) else sum(
                row['cpu_cost_ns'] for row in chosen)
            gpu = None if any(row['gpu_cost_ns'] is None for row in chosen) else sum(
                row['gpu_cost_ns'] for row in chosen)
            return {'attempt_count':len(selected),'cpu_cost_ns':cpu,'gpu_cost_ns':gpu}
        result['automatic_attempt_cost'] = total(automatic)
        result['manual_recall_cost'] = total(manual)
        if result['cost_values_complete']:
            result['total_cost']['cpu_cost_ns'] = sum(row['cpu_cost_ns'] for row in values)
            result['total_cost']['gpu_cost_ns'] = sum(row['gpu_cost_ns'] for row in values)
        if not complete: gaps.add('retry_attempt_cost_values_incomplete')
    gaps.update({'retry_attempt_cost_counter_authentication_unverified',
        'retry_whole_request_path_aggregate_cost_unverified'})
    result['gaps'] = sorted(gaps)
    return result


def _judge_sha(judge):
    if (type(judge) is not dict or set(judge) != {'check_id','plugin','params'}
            or judge['check_id'] != 'LIF-12' or type(judge['plugin']) is not str
            or not 0 < len(judge['plugin']) <= 64 or type(judge['params']) is not dict):
        raise ValueError('SGLANG_RETRY_JUDGE_BINDING_INVALID')
    return sha256_hex(canonical_json(judge))


def _manifest(plan_manifest,scope,policy_values):
    required = {'schema','check_id','version','scope_sha256','policy_values_sha256',
        'policy_mode','limits','logical_to_native_case','sequence','case_bindings',
        'planned_initiator_is_actual','automatic_retry_generated','requests_sent',
        'four_layer_effective_retry_verified','automatic_retry_nonoccurrence_verified',
        'previous_work_or_cost_verified','whole_scope_complete'}
    policy_sha = sha256_hex(canonical_json(policy_values))
    if (type(plan_manifest) is not dict or not required <= set(plan_manifest)
            or plan_manifest['schema'] != 'guard-sglang-owned-retry-input-plan/1'
            or plan_manifest['check_id'] != 'LIF-12' or plan_manifest['version'] != scope['version']
            or plan_manifest['scope_sha256'] != sha256_hex(canonical_json(scope))
            or plan_manifest['policy_values_sha256'] != policy_sha
            or plan_manifest['policy_mode'] != 'FORBID'
            or plan_manifest['limits'] != policy_values.get('retry_limits')
            or plan_manifest['logical_to_native_case'] != ROLES
            or plan_manifest['sequence'] != list(ROLES)
            or type(plan_manifest['case_bindings']) is not dict
            or set(plan_manifest['case_bindings']) != set(ROLES)
            or any(not _hashed(v) for v in plan_manifest['case_bindings'].values())
            or any(plan_manifest[k] is not False for k in ('planned_initiator_is_actual',
                'automatic_retry_generated','requests_sent','four_layer_effective_retry_verified',
                'automatic_retry_nonoccurrence_verified','previous_work_or_cost_verified',
                'whole_scope_complete'))):
        raise ValueError('SGLANG_RETRY_RUN_BINDING_MANIFEST_INVALID')
    return policy_sha


def sglang_reuse_a_review_retry_run_binding(*, scope, plan_manifest, policy_values, judge,
        run_id, binding_raw, binding_sha256, expected_layer_source_pins=None,
        verify_capture=None, expected_source_pins=None):
    """Bind the selected check input, one actual run id and the exact judge to LIF-12.

    The selected input manifest carries the three manual control bindings and
    FORBID limits. The binding must add an external run id that the enclosing
    execution observed; a fixture run id is not an actual selected run. Even a
    verified binding does not prove the actual four retry layers or a trigger.
    """
    scope = retry_scope(scope)
    scope_sha = sha256_hex(canonical_json(scope))
    if (type(policy_values) is not dict or (run_id is not None and (type(run_id) is not str
                or not 0 < len(run_id) <= 128))
            or binding_raw is None or binding_sha256 is None
            or verify_capture is not None and not callable(verify_capture)
            or expected_source_pins is not None and (type(expected_source_pins) is not dict
                or any(not _hashed(v) for v in expected_source_pins.values()))
            or expected_layer_source_pins is not None and (type(expected_layer_source_pins) is not dict
                or set(expected_layer_source_pins) != LAYERS
                or any(not _hashed(v) for v in expected_layer_source_pins.values()))):
        raise ValueError('SGLANG_RETRY_RUN_BINDING_INPUT_INVALID')
    judge_sha = _judge_sha(judge);policy_sha = _manifest(plan_manifest,scope,policy_values)
    manifest_sha = sha256_hex(canonical_json(plan_manifest))
    result = {'schema':'guard-sglang-lif12-run-judge-binding-review/1','scope_sha256':scope_sha,
        'check_id':'LIF-12','run_id':run_id,'judge_sha256':judge_sha,
        'input_manifest_sha256':manifest_sha,'policy_values_sha256':policy_sha,
        'run_judge_binding_verified':False,'input_run_judge_bound':False,
        'layer_source_pins_complete':False,'source_qualified':False,
        'verified_capture_receipts':{},'producer_authenticated':False,
        'whole_scope_complete':False,'gaps':[]}
    gaps = set()
    if (type(binding_raw) is not bytes or not 0 < len(binding_raw) <= 262144
            or not _hashed(binding_sha256) or sha256_hex(binding_raw) != binding_sha256):
        raise ValueError('SGLANG_RETRY_RUN_BINDING_UNVERIFIED')
    binding = strict_json(binding_raw,limit=262144)
    if (type(binding) is not dict or set(binding) != _BINDING_FIELDS
            or binding['schema'] != _BINDING_SCHEMA or binding['check_id'] != 'LIF-12'
            or binding['scope_sha256'] != scope_sha
            or binding['cycle_id'] != scope['cycle_id'] or binding['attempt_id'] != scope['attempt_id']
            or not _hashed(binding['judge_sha256']) or not _hashed(binding['input_manifest_sha256'])
            or not _hashed(binding['policy_values_sha256']) or not _hashed(binding['producer_source_sha256'])
            or type(binding['run_id']) is not str or not 0 < len(binding['run_id']) <= 128
            or type(binding['limits']) is not dict
            or type(binding['layer_source_pins']) is not dict
            or set(binding['layer_source_pins']) != LAYERS
            or any(not _hashed(v) for v in binding['layer_source_pins'].values())
            or type(binding['data_origin']) is not str or binding['data_origin'] not in {'EXAMPLE','DECLARED'}
            or binding['producer_authenticated'] is not False or binding['whole_scope_complete'] is not False):
        raise ValueError('SGLANG_RETRY_RUN_BINDING_INVALID')
    if binding['judge_sha256'] != judge_sha: gaps.add('lif12_run_binding_judge_mismatch')
    if binding['input_manifest_sha256'] != manifest_sha: gaps.add('lif12_input_manifest_mismatch')
    if binding['policy_values_sha256'] != policy_sha: gaps.add('lif12_policy_values_mismatch')
    if binding['limits'] != policy_values.get('retry_limits'): gaps.add('lif12_retry_limits_mismatch')
    if expected_layer_source_pins is not None and binding['layer_source_pins'] != expected_layer_source_pins:
        gaps.add('lif12_layer_source_pins_mismatch')
    result['layer_source_pins_complete'] = True
    if run_id is None: gaps.add('lif12_actual_run_id_unprovided')
    elif binding['run_id'] != run_id: gaps.add('lif12_actual_run_id_mismatch')
    cap = verify_capture('retry_run_binding',scope_sha,binding_sha256) if verify_capture else None
    qualified = (type(cap) is SglangReuseARetryRunBindingCapture and cap.role == 'retry_run_binding'
        and cap.scope_sha256 == scope_sha and cap.original_sha256 == binding_sha256
        and cap.producer_source_sha256 == binding['producer_source_sha256']
        and type(expected_source_pins) is dict
        and cap.producer_source_sha256 == expected_source_pins.get('retry_run_binding')
        and _hashed(cap.verification_receipt_sha256))
    if qualified: result['verified_capture_receipts']['retry_run_binding'] = cap.verification_receipt_sha256
    else: gaps.add('lif12_run_binding_capture_unverified')
    result['source_qualified'] = qualified
    result['run_judge_binding_verified'] = (qualified and binding['judge_sha256'] == judge_sha
        and binding['input_manifest_sha256'] == manifest_sha
        and binding['policy_values_sha256'] == policy_sha
        and binding['limits'] == policy_values.get('retry_limits')
        and (expected_layer_source_pins is None
            or binding['layer_source_pins'] == expected_layer_source_pins)
        and run_id is not None and binding['run_id'] == run_id)
    result['input_run_judge_bound'] = result['run_judge_binding_verified']
    gaps.update({'lif12_input_run_judge_binding_does_not_prove_actual_retry_layers',
        'lif12_actual_app_sdk_gateway_engine_trigger_coverage_unverified'})
    result['gaps'] = sorted(gaps)
    return result


def review_retry_effective_join(*, scope, originals, original_sha256,
        producers, producer_sha256, plan_manifest, policy_values, judge, run_id,
        binding_raw, binding_sha256, cost_counter_raw=None, cost_counter_sha256=None,
        verify_capture=None, expected_source_pins=None,
        expected_layer_source_pins=None):
    """One integration point for LIF-12 source, attempt/cost and input/run/judge joins."""
    from .sglang_reuse_a_retry import review_retry_effective_originals
    layer_pins = ({key:value for key,value in expected_source_pins.items() if key in LAYERS}
        if expected_source_pins is not None else None)
    review = review_retry_effective_originals(scope=scope,originals=originals,
        original_sha256=original_sha256,verify_capture=verify_capture,
        expected_source_pins=layer_pins)
    source = join_retry_source_producers(scope=scope,originals=originals,
        original_sha256=original_sha256,producers=producers,producer_sha256=producer_sha256,
        verify_capture=verify_capture,expected_source_pins=expected_source_pins)
    cost = join_retry_attempt_costs(scope=scope,review=review,
        cost_counter_raw=cost_counter_raw,cost_counter_sha256=cost_counter_sha256,
        verify_capture=verify_capture,expected_source_pins=expected_source_pins)
    binding = sglang_reuse_a_review_retry_run_binding(scope=scope,plan_manifest=plan_manifest,
        policy_values=policy_values,judge=judge,run_id=run_id,binding_raw=binding_raw,
        binding_sha256=binding_sha256,expected_layer_source_pins=expected_layer_source_pins,
        verify_capture=verify_capture,expected_source_pins=expected_source_pins)
    result = {'schema':'guard-sglang-effective-retry-join-review/1',
        'check_id':'LIF-12','scope_sha256':review['scope_sha256'],
        'effective_retry_review':review,'source_producer_join':source,
        'attempt_cost_join':cost,'run_judge_binding':binding,
        'source_producer_join_complete':source['source_producer_join_complete'],
        'attempt_cost_join_complete':False,
        'input_run_judge_bound':binding['input_run_judge_bound'],
        'four_layer_effective_retry_verified':False,
        'automatic_retry_verified':False,'retry_nonoccurrence_verified':False,
        'producer_authenticated':False,'whole_scope_complete':False,
        'gaps':sorted(set(review['gaps']) | set(source['gaps'])
            | set(cost['gaps']) | set(binding['gaps']))}
    return result
