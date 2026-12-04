"""Project the existing, source-bound startup calls into load-stage facts.

The interval measures a completed Python load call, not GPU synchronization,
peak memory, all preparation stages, or enforcement of the whole budget.
"""
import re

from .sglang_initialization_collection import contract as initialization_contract
from .sglang_initialization_analysis import sglang_reuse_b_stage_inventory, sglang_reuse_b_stage_resources

POINT = 'ModelRunner.load_model'
MODULE = 'sglang.srt.model_executor.model_runner'
SHA = re.compile('[0-9a-f]{64}')


def collection(env, prepared):
    return initialization_contract(env, prepared, 'stages', 'read')


def validate_target(target, env):
    from guard.runtime.engine_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
    from .sglang_serving_sources import source_profile
    source_profile(env.engine.version)
    return KubernetesHTTP(target, env, duration=1, profile=REQUEST_BINDING_PROFILE)


def analyze(capture, environment_ref, target_sha256):
    if (type(capture) is not dict
            or capture.get('schema') != 'guard-bound-candidate-initialization-collection/1'
            or capture.get('environment_ref') != environment_ref
            or capture.get('target_sha256') != target_sha256
            or capture.get('container_identity_stable') is not True):
        raise ValueError('SUPPLY_LOAD_COLLECTION_BINDING_UNVERIFIED')
    projection = capture.get('projection', {})
    if (projection.get('component') != 'stages'
            or projection.get('sealed_observer_files_collected') is not True
            or projection.get('all_current_process_contexts_verified') is not True
            or type(projection.get('recordings')) is not list):
        raise ValueError('SUPPLY_LOAD_PHYSICAL_RECORDING_UNVERIFIED')
    costs, gaps, seen = [], set(), set()
    interval_gaps, coverage_gaps = set(), set()
    process_coverage = []
    for record in projection['recordings']:
        summary = record['summary']
        if summary.get('physical_process_binding_verified') is not True:
            gaps.update(('load_recording_incomplete', 'load_physical_process_unverified'))
            interval_gaps.add('load_physical_process_unverified')
            continue
        # An empty journal is not an exemption or an inferred auxiliary role.
        # Its missing-call expectation stays in scope gaps, while a *different*
        # verified worker's load interval can remain independently collectable.
        empty_only = (summary.get('gaps') == ['initialization_call_pair_unobserved']
            and not summary.get('calls') and summary.get('recording_closed') is True
            and not summary.get('process_contexts')
            and not summary.get('source_modules_rejected')
            and not any(v is False for v in summary.get('observer_installations', {}).values()))
        if summary.get('gaps'):
            gaps.add('load_recording_incomplete')
            gaps.update(summary['gaps'])
            if summary['gaps'] == ['initialization_call_pair_unobserved']:
                if MODULE in summary.get('source_modules_observed', ()):
                    gaps.add('load_source_bound_without_calls')
                else:
                    gaps.add('load_model_runner_source_unobserved')
            if empty_only:
                coverage_gaps.update(('initialization_call_pair_unobserved','load_recording_incomplete'))
                coverage_gaps.add('load_source_bound_without_calls' if MODULE in summary.get('source_modules_observed', ())
                    else 'load_model_runner_source_unobserved')
                process_coverage.append({'context':summary['context'],'recording_sha256':record['sha256'],
                    'coverage_status':'empty_process_load_expectation_unverified',
                    'original_gaps':list(summary['gaps']), 'source_modules_observed':summary.get('source_modules_observed',[]),
                    'may_exclude_from_required_scope':False})
            else:
                interval_gaps.update(summary['gaps'])
            continue
        if (summary.get('recording_closed') is not True or summary.get('source_modules_rejected')
                or any(v is False for v in summary.get('observer_installations', {}).values())):
            interval_gaps.add('load_recording_integrity_unverified')
            gaps.add('load_recording_integrity_unverified')
            continue
        context = summary['context']
        prior_costs = len(costs)
        for call in summary['calls']:
            if call.get('point') != POINT or call.get('source_module') != MODULE:
                continue
            start, end, owner = call.get('started_ns'), call.get('finished_ns'), call.get('owner_hmac_sha256')
            identity = (tuple(sorted(context.items())), call['operation'])
            if (identity in seen or call.get('phase') != 'RETURN'
                    or call.get('source_pair_verified') is not True
                    or type(start) is not int or type(end) is not int or not 0 <= start <= end < 2**63
                    or type(owner) is not str or SHA.fullmatch(owner) is None
                    or call.get('tp_rank') != 0 or call.get('pp_rank') != 0
                    or call.get('process_operation') is None
                    or call.get('state_after', {}).get('startup_weight_load_pending') is not False
                    or call.get('state_after', {}).get('model_present') is not True):
                gaps.add('load_return_or_identity_unverified')
                interval_gaps.add('load_return_or_identity_unverified')
                continue
            seen.add(identity)
            costs.append({'stage': 'load', 'elapsed_ns': end - start,
                'clock_scope': 'same_process_monotonic_call_return_interval',
                'owner_hmac_sha256': owner, 'process_context': context,
                'recording_sha256': record['sha256'], 'operation': call['operation'],
                'tp_rank': 0, 'pp_rank': 0, 'dp_rank': call.get('dp_rank'),
                'model_object_present_after_return': True,
                'host_resources':sglang_reuse_b_stage_resources(call),
                'gpu_completion_verified': False, 'peak_resources_verified': False})
        worker_declared = any(p.get('source_verified') is True and p.get('tp_rank') == p.get('pp_rank') == 0
            for p in summary.get('process_contexts', []))
        if worker_declared and len(costs) == prior_costs:
            interval_gaps.add('model_worker_load_return_unobserved')
            gaps.add('model_worker_load_return_unobserved')
    if not costs:
        gaps.add('completed_model_load_call_unobserved')
        interval_gaps.add('completed_model_load_call_unobserved')
    if len(costs) > 1:
        interval_gaps.add('unique_model_load_interval_unverified')
        gaps.add('unique_model_load_interval_unverified')
    return {'costs': costs, 'gaps': sorted(gaps),
            'load_interval_complete':len(costs)==1 and not interval_gaps,
            'load_interval_gaps':sorted(interval_gaps), 'process_coverage_gaps':sorted(coverage_gaps),
            'unresolved_empty_processes':process_coverage,
            'observed_startup_stages': sglang_reuse_b_stage_inventory(projection['recordings']),
            'whole_scope_complete': False,
            'gpu_completion_verified': False, 'native_producer_registered': False}
