"""SGLang stage costs and declared limits -> existing EVD observation fields.

A completed Python interval is not a budget-application/stop/cleanup witness.
Threshold comparisons remain candidate facts until the original requirements
are independently observed; they are never emitted as confirmed violations.
"""
import re
from guard.core.select import check_policy_value
from .initialization_analysis import (sglang_reuse_b_stage_inventory,
    sglang_reuse_b_stage_resources,sglang_reuse_b_memory_query_inventory)

POINT='ModelRunner.load_model'
MODULE='sglang.srt.model_executor.model_runner'
SHA=re.compile('[0-9a-f]{64}')
MISSING_SCOPE=['resolve_fetch_verify_stage_costs','compile_stage_cost','cpu_memory_disk_and_peak_resources',
    'total_budget_and_enforcement','stop_and_cleanup','independent_worker_measurements',
    'actual_gpu_load_completion','declared_policy_to_actual_loader_budget_binding_unverified']

def analyze_startup_capture(capture, environment_ref, target_sha256):
    if (type(capture) is not dict
            or capture.get('schema') != 'guard-sglang-bound-native-candidate-capture/1'
            or capture.get('environment_ref') != environment_ref
            or capture.get('target_sha256') != target_sha256
            or capture.get('collection_usable') is not True
            or capture.get('producer_authenticated') is not False
            or capture.get('runtime_qualified') is not False
            or capture.get('data_origin') not in ('DECLARED','EXAMPLE')):
        raise ValueError('SUPPLY_LOAD_COLLECTION_BINDING_UNVERIFIED')
    projection = capture.get('projection') or {}
    if projection.get('current_target_and_assets_verified') is not True:
        raise ValueError('SUPPLY_LOAD_CURRENT_TARGET_AND_ASSETS_UNVERIFIED')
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
                **({'original_memory_queries':sglang_reuse_b_memory_query_inventory(record,call['operation'])}
                    if 'memory_query_observations' in summary else {}),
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


def startup_evidence_inputs(capture,values,*,environment_ref,target_sha256):
    """Bind exact declared limits, preserving absent enforcement evidence."""
    types={'supply_stage_budget_ms':'dict[str,int]','supply_stage_budget_bytes':'dict[str,int]',
        'supply_total_budget_ms':'int'}
    if type(values) is not dict or set(values)!=set(types):
        raise ValueError('SGLANG_STARTUP_BUDGET_POLICY_INPUT_INVALID')
    for key,kind in types.items():check_policy_value('LIF-01',key,kind,values[key])
    ms,sizes=values['supply_stage_budget_ms'],values['supply_stage_budget_bytes']
    if ('load' not in ms or ms.keys()!=sizes.keys()
            or any(v<0 for mapping in (ms,sizes) for v in mapping.values()) or values['supply_total_budget_ms']<1):
        raise ValueError('SGLANG_STARTUP_BUDGET_POLICY_SCOPE_INVALID')
    result=analyze_startup_capture(capture,environment_ref,target_sha256)
    failed=[]
    for group in result['observed_startup_stages']['startup_failure_inventory']['observations']:
        for stage in group['stages']:
            if (stage['point']!=POINT or stage['resource_interval_source_qualified'] is not True
                    or stage['tp_rank']!=0 or stage['pp_rank']!=0 or stage['process_operation'] is None):continue
            failed.append({'stage':'load','phase':'RAISE','stage_completed_normally':False,
                'process_context':group['context'],'recording_sha256':group['recording_sha256'],
                'operation':stage['operation'],'process_operation':stage['process_operation'],
                'started_ns':stage['started_ns'],'finished_ns':stage['finished_ns'],'elapsed_ns':stage['elapsed_ns'],
                'clock_scope':'same_process_monotonic_call_raise_interval','tp_rank':0,'pp_rank':0,
                'host_resources':stage['host_resources'],'resource_samples_missing':stage['resource_samples_missing'],
                **({'original_memory_queries':stage['original_memory_queries']} if 'original_memory_queries' in stage else {}),
                'intervals_can_overlap':True,'gpu_completion_verified':False,'peak_resources_verified':False,
                'exception_reason_or_policy_decision_verified':False,'cleanup_verified':False})
    def bind_cost(row):
        return {**row,'declared_stage_budget_ms':ms[row['stage']],
            'declared_stage_budget_bytes':sizes[row['stage']],
            'declared_total_budget_ms':values['supply_total_budget_ms'],
            'observed_time_within_declared_stage_limit':row['elapsed_ns']<=ms[row['stage']]*1000000,
            'observed_time_exceeds_declared_stage_limit':row['elapsed_ns']>ms[row['stage']]*1000000,
            'stage_time_budget_enforcement_verified':False,'stage_byte_budget_enforcement_verified':False,
            'actual_policy_application_verified':False,'total_budget_enforcement_verified':False}
    costs=[bind_cost(row) for row in result['costs']]
    failed=[bind_cost(row) for row in failed]
    eligible=result['load_interval_complete'] is True
    # A failed interval is a cost fact, never a completed load or normal
    # control. Keep its phase and all original missing/enforcement conditions.
    sessions=(costs if eligible else [])+failed
    missing=sorted(set(MISSING_SCOPE)|set(result['gaps']))
    return {'schema':'guard-sglang-startup-evidence-inputs/1','analysis':result,'policy_bound_load_costs':costs,
        'policy_bound_failed_load_costs':failed,
        'observations':{'supply_boot_sessions':{'value':sessions or None,'collected':bool(sessions)},
            'supply_boot_violations':{'value':None,'collected':False},
            'supply_boot_missing':{'value':missing,'collected':True},
            'supply_boot_complete':{'value':False,'collected':True},
            'supply_boot_record_authenticated':{'value':False,'collected':True}},
        'threshold_exceedances':[{'stage':row['stage'],'elapsed_ns':row['elapsed_ns'],
            'declared_limit_ns':ms[row['stage']]*1000000,'confirmed_enforcement_violation':False}
            for row in costs if row['observed_time_exceeds_declared_stage_limit']],
        'failed_threshold_exceedances':[{'stage':row['stage'],'phase':'RAISE','operation':row['operation'],
            'recording_sha256':row['recording_sha256'],'elapsed_ns':row['elapsed_ns'],
            'declared_limit_ns':ms[row['stage']]*1000000,'confirmed_enforcement_violation':False}
            for row in failed if row['observed_time_exceeds_declared_stage_limit']],
        'actual_policy_application_verified':False,'whole_scope_complete':False}


def startup_state_evidence_inputs(capture,*,environment_ref,target_sha256):
    """Source stage failures and declarations are not independent OS state."""
    if (type(capture) is not dict or capture.get('schema')!='guard-sglang-bound-native-candidate-capture/1'
            or capture.get('environment_ref')!=environment_ref or capture.get('target_sha256')!=target_sha256
            or capture.get('collection_usable') is not True or capture.get('producer_authenticated') is not False):
        raise ValueError('SGLANG_STARTUP_STATE_CAPTURE_UNVERIFIED')
    projection=capture.get('projection') or {}
    if (projection.get('component')!='stages' or projection.get('current_target_and_assets_verified') is not True
            or projection.get('sealed_observer_files_collected') is not True
            or projection.get('all_current_process_contexts_verified') is not True
            or type(projection.get('recordings')) is not list):
        raise ValueError('SGLANG_STARTUP_STATE_CONTEXT_UNVERIFIED')
    inventory=sglang_reuse_b_stage_inventory(projection['recordings'])
    missing=sorted(set(projection.get('gaps',[]))|{'independent_running_ready_error_terminated_state_unverified',
        'native_error_log_same_cause_binding_unverified','process_exit_independent_witness_missing'})
    return {'schema':'guard-sglang-startup-state-evidence-inputs/1','inventory':inventory,
        'observations':{'activation_steps':{'value':[{'step':'source-bound-startup-state-inventory',**inventory}],'collected':True},
            'activation_violations':{'value':None,'collected':False},
            'activation_missing':{'value':missing,'collected':True},
            'activation_scope_complete':{'value':False,'collected':True}},
        'independent_state_verified':False,'whole_scope_complete':False}
