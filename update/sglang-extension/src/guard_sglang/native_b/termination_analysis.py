"""Current source-bound termination facts; historical exit is separate."""
from copy import deepcopy
from guard.models import canonical_json,sha256_hex
from . import termination
from .supply_analysis import _bound,_version


def current_termination_evidence_inputs(capture,receipt,*,environment_ref,target_sha256):
    termination.validate_termination_receipt(receipt)
    projection=_bound(capture,'termination',environment_ref,target_sha256)
    if (_version(capture)!=receipt['version'] or projection.get('session')!=receipt['session']
            or capture.get('receipt_sha256')!=sha256_hex(canonical_json(receipt))):
        raise ValueError('SGLANG_TERMINATION_RECEIPT_BINDING_UNVERIFIED')
    facts=[];missing=set(projection.get('gaps',[]))
    for record in projection['recordings']:
        summary=record['summary'];missing.update(summary['gaps'])
        for call in summary['calls']:
            qualified=bool(summary['physical_process_binding_verified'] and summary['recording_closed']
                and summary.get('recording_end_reason')=='SEALED' and call['source_pair_verified'] and call['owner_class_qualified'])
            flag=(call['point']=='Scheduler.handle_shutdown' and call['phase']=='RETURN'
                and call['state_after']['gracefully_exit'] is True and qualified)
            facts.append({'context':deepcopy(summary['context']),'recording_sha256':record['sha256'],**deepcopy(call),
                'eligible_current_source_method_fact':qualified,'literal_graceful_flag_true_at_return':bool(flag),
                'literal_flag_changed_false_to_true':bool(flag and call['state_before']['gracefully_exit'] is False),
                'source_return_is_not_native_shutdown_completion':True})
            if not qualified:missing.add('termination_source_method_fact_not_qualified')
    if not facts:missing.add('termination_source_method_unobserved')
    missing.update({'independent_actual_control_dispatch_to_receiver_binding','actual_OS_or_worker_termination_after_source_return',
        'actual_host_or_device_cleanup_effect_where_required','same_cause_actual_error_log_and_full_OBS02_component_policy',
        'separate_post_exit_historical_collection_for_dead_actors'})
    review={'schema':'guard-sglang-current-termination-source-review/1','version':receipt['version'],
        'environment_ref':deepcopy(environment_ref),'target_sha256':target_sha256,'binding_sha256':capture['binding_sha256'],
        'receipt_sha256':capture['receipt_sha256'],'data_origin':capture['data_origin'],'source_method_facts':facts,'missing':sorted(missing),
        'cross_process_request_link_verified':False,'owner_continuity_verified':False,'process_exit_verified':False,
        'gpu_release_verified':False,'host_release_effect_verified':False,'producer_authenticated':False,'whole_scope_complete':False}
    return {'review':review,'observations':{
        'activation_steps':{'value':[{'component':'current_termination_source_methods','observations':facts}] if facts else None,'collected':bool(facts)},
        'activation_missing':{'value':review['missing'],'collected':True},'activation_violations':{'value':None,'collected':False},
        'activation_scope_complete':{'value':False,'collected':True}},'whole_scope_complete':False}
