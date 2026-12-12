"""Stage-local startup accounting and explicit abort/temp-cleanup originals.

The existing candidate capture already samples host RSS/CPU at each observed
stage boundary.  Those samples are stage-interval facts, not a true peak; a
dedicated interval sampler or an authenticated abort/cleanup producer is an
explicit field input.  Nothing here applies a budget, stops a loader or
declares a temporary-resource cleanup effect.
"""
from copy import deepcopy

from guard.models import canonical_json, sha256_hex

from . import startup_budget

SCHEMA = 'guard-sglang-startup-stage-accounting/1'
SAMPLE_SCHEMA = 'guard-sglang-startup-resource-samples/1'
CLEANUP_SCHEMA = 'guard-sglang-startup-abort-cleanup-originals/1'
CLOCK_KEYS = ('pid', 'start_ticks', 'uid', 'boot_sha256', 'pid_namespace',
              'time_namespace', 'time_offsets_sha256')
FIELD_INPUTS = ('stage_interval_resource_samples_original',
                'stage_abort_producer_original',
                'temporary_cleanup_consumer_original',
                'authenticated_startup_log_sink_original',
                'independent_termination_original',
                'actual_cleanup_effect_original')
SAMPLE_KEYS = {'monotonic_ns', 'rss_bytes', 'source_module', 'source_sha256'}
CLEANUP_KEYS = {'schema', 'environment_sha256', 'target_sha256', 'recording_sha256',
                'process_operation', 'clock', 'stage', 'abort', 'cleanup', 'producer_authenticated'}
ABORT_KEYS = {'point', 'source_module', 'source_sha256', 'operation', 'phase',
              'monotonic_ns', 'reason_code', 'decision'}
CLEANUP_EVENT_KEYS = {'path_hmac_sha256', 'action', 'monotonic_ns', 'source_module', 'source_sha256'}
SAMPLE_ORIGINAL_KEYS = {'schema', 'environment_sha256', 'target_sha256', 'recording_sha256',
                        'process_operation', 'clock', 'stage', 'interval', 'samples',
                        'producer_authenticated'}


def _hash(value):
    return (type(value) is str and len(value) == 64
            and all(c in '0123456789abcdef' for c in value))


def _integer(value, minimum=0):
    return type(value) is int and minimum <= value < 2**63


def _clock(value):
    return (type(value) is dict and set(value) == set(CLOCK_KEYS)
            and all(_integer(value[key], 0 if key == 'uid' else 1) for key in
                    ('pid', 'start_ticks', 'uid', 'pid_namespace', 'time_namespace'))
            and _hash(value['boot_sha256']) and _hash(value['time_offsets_sha256']))


def _stage_call(record, operation):
    summary = record['summary']
    for call in summary['calls']:
        if (call.get('operation') == operation and call.get('phase') == 'RETURN'
                and call.get('source_pair_verified') is True
                and _integer(call.get('started_ns'), 1) and _integer(call.get('finished_ns'), 1)
                and call['started_ns'] <= call['finished_ns']):
            return call
    return None


def _boundary_samples(record, call):
    start, end = call['started_ns'], call['finished_ns']
    samples, seen = [], set()
    for item in record['summary']['calls']:
        for phase, stamp in (('host_resources_before', item.get('started_ns')),
                             ('host_resources_after', item.get('finished_ns'))):
            host = item.get(phase)
            rss = host.get('rss_bytes') if type(host) is dict else None
            if (not _integer(stamp) or not _integer(rss, 1) or not start <= stamp <= end
                    or (stamp, rss) in seen):
                continue
            seen.add((stamp, rss))
            samples.append({'monotonic_ns': stamp, 'rss_bytes': rss,
                            'source_module': item.get('source_module'),
                            'source_sha256': record['sha256'],
                            'sample_kind': 'stage_boundary_observation'})
    return sorted(samples, key=lambda row: (row['monotonic_ns'], row['rss_bytes']))


def _sample_original(original, *, environment_sha256, target_sha256, record, call):
    if (type(original) is not dict or set(original) != SAMPLE_ORIGINAL_KEYS
            or original['schema'] != SAMPLE_SCHEMA
            or original['environment_sha256'] != environment_sha256
            or original['target_sha256'] != target_sha256
            or original['recording_sha256'] != record['sha256']
            or original['process_operation'] != call.get('process_operation')
            or original['stage'] != 'load'
            or not _clock(original['clock'])
            or original['clock'] != record['summary']['context']
            or original['producer_authenticated'] is not False
            or type(original['interval']) is not list or len(original['interval']) != 2
            or original['interval'] != [call['started_ns'], call['finished_ns']]
            or type(original['samples']) is not list or not 1 <= len(original['samples']) <= 4096):
        raise ValueError('SGLANG_STAGE_SAMPLE_ORIGINAL_INVALID')
    prior = call['started_ns'] - 1
    samples = []
    for row in original['samples']:
        if (type(row) is not dict or set(row) != SAMPLE_KEYS
                or not _integer(row['monotonic_ns']) or not _integer(row['rss_bytes'], 1)
                or row['monotonic_ns'] < prior or row['monotonic_ns'] < call['started_ns']
                or row['monotonic_ns'] > call['finished_ns']
                or type(row['source_module']) is not str or not 0 < len(row['source_module']) <= 256
                or not _hash(row['source_sha256'])):
            raise ValueError('SGLANG_STAGE_SAMPLE_ORIGINAL_INVALID')
        prior = row['monotonic_ns']
        samples.append({**row, 'sample_kind': 'explicit_interval_original'})
    return samples


def _cleanup_original(original, *, environment_sha256, target_sha256, record, call):
    if (type(original) is not dict or set(original) != CLEANUP_KEYS
            or original['schema'] != CLEANUP_SCHEMA
            or original['environment_sha256'] != environment_sha256
            or original['target_sha256'] != target_sha256
            or original['recording_sha256'] != record['sha256']
            or original['process_operation'] != call.get('process_operation')
            or original['stage'] != 'load'
            or not _clock(original['clock'])
            or original['clock'] != record['summary']['context']
            or original['producer_authenticated'] is not False):
        raise ValueError('SGLANG_STAGE_CLEANUP_ORIGINAL_INVALID')
    abort = original['abort']
    if (type(abort) is not dict or set(abort) != ABORT_KEYS
            or type(abort['point']) is not str or not abort['point']
            or type(abort['source_module']) is not str or not abort['source_module']
            or not _hash(abort['source_sha256']) or not _integer(abort['operation'], 1)
            or abort['phase'] not in ('CALL', 'RETURN', 'RAISE')
            or not _integer(abort['monotonic_ns'])
            or not call['started_ns'] <= abort['monotonic_ns'] <= call['finished_ns']
            or type(abort['reason_code']) is not str or not 0 < len(abort['reason_code']) <= 128
            or abort['decision'] not in ('STOP', 'ABORT', 'REJECT')):
        raise ValueError('SGLANG_STAGE_CLEANUP_ORIGINAL_INVALID')
    events = original['cleanup']
    if type(events) is not list or not 1 <= len(events) <= 256:
        raise ValueError('SGLANG_STAGE_CLEANUP_ORIGINAL_INVALID')
    created, removed, prior = set(), set(), abort['monotonic_ns']
    rows = []
    for event in events:
        if (type(event) is not dict or set(event) != CLEANUP_EVENT_KEYS
                or not _hash(event['path_hmac_sha256'])
                or event['action'] not in ('CREATE', 'UNLINK')
                or not _integer(event['monotonic_ns']) or event['monotonic_ns'] < prior
                or event['monotonic_ns'] > call['finished_ns']
                or type(event['source_module']) is not str or not event['source_module']
                or not _hash(event['source_sha256'])):
            raise ValueError('SGLANG_STAGE_CLEANUP_ORIGINAL_INVALID')
        prior = event['monotonic_ns']
        if event['action'] == 'CREATE':
            created.add(event['path_hmac_sha256'])
        else:
            removed.add(event['path_hmac_sha256'])
        rows.append(deepcopy(event))
    return {'abort': deepcopy(abort), 'cleanup': rows,
            'create_count': len(created), 'unlink_count': len(removed),
            'every_created_path_has_later_unlink': bool(created and created <= removed),
            'abort_before_cleanup': True,
            'producer_authenticated': False,
            'actual_abort_policy_application_verified': False,
            'temporary_cleanup_effect_verified': False}


def _stage_row(cost, record, call, values, *, environment_sha256, target_sha256,
               sample_original=None, cleanup_original=None):
    samples = _boundary_samples(record, call)
    sample_source = 'stage_boundary_observations'
    missing = []
    if sample_original is not None:
        samples = _sample_original(sample_original, environment_sha256=environment_sha256,
                                   target_sha256=target_sha256, record=record, call=call)
        sample_source = 'explicit_interval_original'
    else:
        missing.append('stage_interval_resource_samples_original_missing')
    rss = [row['rss_bytes'] for row in samples]
    budget_ms = values['supply_stage_budget_ms'][cost['stage']]
    budget_bytes = values['supply_stage_budget_bytes'][cost['stage']]
    cleanup = None
    if cleanup_original is not None:
        cleanup = _cleanup_original(cleanup_original, environment_sha256=environment_sha256,
                                    target_sha256=target_sha256, record=record, call=call)
    else:
        missing.extend(('stage_abort_producer_original_missing',
                        'temporary_cleanup_consumer_original_missing'))
    elapsed_ns = cost['elapsed_ns']
    row = {
        'stage': cost['stage'], 'recording_sha256': record['sha256'],
        'process_context': deepcopy(record['summary']['context']),
        'process_operation': call.get('process_operation'), 'operation': call['operation'],
        'tp_rank': cost.get('tp_rank'), 'pp_rank': cost.get('pp_rank'),
        'elapsed_ns': elapsed_ns, 'elapsed_ms': elapsed_ns // 1_000_000,
        'stage_local_samples': samples, 'stage_local_sample_count': len(samples),
        'stage_local_rss_min_bytes': min(rss) if rss else None,
        'stage_local_rss_max_bytes': max(rss) if rss else None,
        'stage_local_rss_delta_bytes': (max(rss) - min(rss)) if rss else None,
        'stage_local_sample_source': sample_source,
        'stage_local_sample_scope': 'observed_boundary_or_declared_interval_samples',
        'stage_local_peak_is_true_peak': False,
        'stage_cpu_delta_ns': cost['host_resources'].get('user_cpu_delta_ns'),
        'declared_stage_budget_ms': budget_ms,
        'declared_stage_budget_bytes': budget_bytes,
        'declared_total_budget_ms': values['supply_total_budget_ms'],
        'observed_time_within_stage_budget': elapsed_ns <= budget_ms * 1_000_000,
        'observed_sampled_rss_within_stage_budget': (
            None if not rss else max(rss) <= budget_bytes),
        'normal_control_completed_load': True,
        'limit_comparison_class': ('candidate_stage_time_limit_exceeded'
                                   if elapsed_ns > budget_ms * 1_000_000
                                   else 'observed_stage_time_within_declared_limit'),
        'confirmed_budget_enforcement_violation': False,
        'actual_budget_application_verified': False,
        'actual_stop_or_abort_verified': False,
        'cleanup_original': cleanup,
        'temporary_cleanup_effect_verified': False,
        'missing': missing,
    }
    return row


def stage_accounting_inputs(capture, values, *, environment_ref, target_sha256,
                            sample_originals=None, cleanup_originals=None):
    """Bind measured stage-boundary resources and declared limits.

    ``sample_originals``/``cleanup_originals`` map a unique load recording SHA
    to an explicit, still-unauthenticated original.  Absence is a named field
    input, never an inferred pass.
    """
    analysis = startup_budget.analyze_startup_capture(capture, environment_ref, target_sha256)
    types = {'supply_stage_budget_ms': 'dict[str,int]',
             'supply_stage_budget_bytes': 'dict[str,int]',
             'supply_total_budget_ms': 'int'}
    if type(values) is not dict or set(values) != set(types):
        raise ValueError('SGLANG_STAGE_ACCOUNTING_POLICY_INVALID')
    for key in types:
        startup_budget.check_policy_value('LIF-01', key, types[key], values[key])
    ms, sizes = values['supply_stage_budget_ms'], values['supply_stage_budget_bytes']
    if ('load' not in ms or ms.keys() != sizes.keys()
            or any(value < 0 for mapping in (ms, sizes) for value in mapping.values())
            or values['supply_total_budget_ms'] < 1):
        raise ValueError('SGLANG_STAGE_ACCOUNTING_POLICY_SCOPE_INVALID')
    if sample_originals is not None and (type(sample_originals) is not dict
                                         or any(not _hash(k) for k in sample_originals)):
        raise ValueError('SGLANG_STAGE_SAMPLE_ORIGINAL_INVALID')
    if cleanup_originals is not None and (type(cleanup_originals) is not dict
                                          or any(not _hash(k) for k in cleanup_originals)):
        raise ValueError('SGLANG_STAGE_CLEANUP_ORIGINAL_INVALID')
    environment_sha256 = sha256_hex(canonical_json(environment_ref))
    rows, missing = [], set(analysis['gaps']) | set(startup_budget.MISSING_SCOPE)
    by_sha = {record['sha256']: record for record in capture['projection']['recordings']}
    for cost in analysis['costs']:
        record = by_sha[cost['recording_sha256']]
        call = _stage_call(record, cost['operation'])
        if call is None:
            missing.add('stage_bound_call_unavailable')
            continue
        row = _stage_row(cost, record, call, values, environment_sha256=environment_sha256,
                         target_sha256=target_sha256,
                         sample_original=(sample_originals or {}).get(record['sha256']),
                         cleanup_original=(cleanup_originals or {}).get(record['sha256']))
        missing.update(row['missing'])
        rows.append(row)
    total_elapsed = sum(row['elapsed_ns'] for row in rows)
    time_exceeded = [row['stage'] for row in rows if not row['observed_time_within_stage_budget']]
    rss_exceeded = [row['stage'] for row in rows
                    if row['observed_sampled_rss_within_stage_budget'] is False]
    missing.update({'actual_stage_and_whole_budget_application',
                    'actual_abort_and_temporary_cleanup_originals_authentication',
                    'normal_and_limit_trial_inputs_from_same_approved_boot'})
    comparison = {
        'normal_completed_load_count': len(rows),
        'limit_declared': {'stage_budget_ms': deepcopy(ms), 'stage_budget_bytes': deepcopy(sizes),
                           'total_budget_ms': values['supply_total_budget_ms']},
        'observed_total_elapsed_ns': total_elapsed,
        'observed_total_within_declared_budget': total_elapsed <= values['supply_total_budget_ms'] * 1_000_000,
        'stage_time_exceeded_candidates': time_exceeded,
        'stage_sampled_rss_exceeded_candidates': rss_exceeded,
        'confirmed_enforcement_violation': False,
        'actual_policy_application_verified': False,
    }
    observed = {
        'supply_boot_sessions': {'value': rows or None, 'collected': bool(rows)},
        'supply_boot_violations': {'value': None, 'collected': False},
        'supply_boot_missing': {'value': sorted(missing), 'collected': True},
        'supply_boot_complete': {'value': False, 'collected': True},
        'supply_boot_normal_verified': {'value': False, 'collected': True},
        'supply_boot_change_applied': {'value': False, 'collected': True},
        'supply_boot_record_authenticated': {'value': False, 'collected': True},
    }
    return {'schema': SCHEMA, 'analysis': analysis, 'stage_accounting': rows,
            'normal_limit_comparison': comparison, 'observations': observed,
            'missing': sorted(missing),
            'actual_budget_application_verified': False,
            'actual_abort_and_cleanup_effect_verified': False,
            'producer_authenticated': False, 'whole_scope_complete': False}


def stage_accounting_evidence_inputs(capture, values, **kwargs):
    return stage_accounting_inputs(capture, values, **kwargs)


__all__ = ['SCHEMA', 'SAMPLE_SCHEMA', 'CLEANUP_SCHEMA', 'FIELD_INPUTS',
           'stage_accounting_inputs', 'stage_accounting_evidence_inputs']
