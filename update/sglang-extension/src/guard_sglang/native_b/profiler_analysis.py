"""SGLang profiler collection -> existing activation observation fields."""
from .profiler_recording import sglang_reuse_b_profiler_sequences


def profiler_evidence_inputs(capture,*,environment_ref,target_sha256):
    if (type(capture) is not dict or capture.get('schema')!='guard-sglang-bound-native-candidate-capture/1'
            or capture.get('environment_ref')!=environment_ref or capture.get('target_sha256')!=target_sha256
            or capture.get('collection_usable') is not True or capture.get('producer_authenticated') is not False
            or capture.get('runtime_qualified') is not False or capture.get('data_origin') not in ('DECLARED','EXAMPLE')):
        raise ValueError('SGLANG_PROFILER_BOUND_CAPTURE_UNVERIFIED')
    projection=capture.get('projection') or {}
    if (projection.get('component')!='profiler' or projection.get('current_target_and_assets_verified') is not True
            or projection.get('sealed_observer_files_collected') is not True
            or projection.get('all_current_process_contexts_verified') is not True):
        raise ValueError('SGLANG_PROFILER_CAPTURE_CONTEXT_UNVERIFIED')
    recordings=projection['recordings'];sequences=sglang_reuse_b_profiler_sequences(recordings)
    missing=sorted(set(projection.get('gaps',[]))|{'api_to_worker_causality_unverified',
        'actual_backend_collection_end_unverified','actual_trace_finalization_unverified',
        'gpu_resource_release_unverified','approved_profiler_control_and_next_start_effect_unverified'})
    step={'step':'source-bound-backend-observations','session':projection['session'],
        'target_sha256':capture['target_sha256'],'receipt_sha256':capture['receipt_sha256'],
        'binding_sha256':capture['binding_sha256'],
        'recording_calls':[{'recording_sha256':r['sha256'],'context':r['summary']['context'],
            'calls':r['summary']['calls'],'gaps':r['summary']['gaps'],
            'physical_process_binding_verified':r['summary']['physical_process_binding_verified']} for r in recordings],
        'observed_manager_sequences':sequences,'final_transport_and_cleanup_verified':True,
        'api_to_worker_causality_verified':False,'actual_backend_collection_stopped_verified':False,
        'actual_trace_output_completed_verified':False,'gpu_resource_release_verified':False,'whole_scope_complete':False}
    return {'schema':'guard-sglang-profiler-evidence-inputs/1','observations':{
        'activation_steps':{'value':[step],'collected':True},'activation_violations':{'value':None,'collected':False},
        'activation_missing':{'value':missing,'collected':True},'activation_scope_complete':{'value':False,'collected':True}},
        'actual_backend_collection_ended_verified':False,'whole_scope_complete':False}
