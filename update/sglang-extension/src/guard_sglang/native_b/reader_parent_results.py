"""Parent iterator result-object facts; no tensor/prompt/result values read."""
from copy import deepcopy
import hashlib

def _integer(value):return type(value) is int and 0<=value<2**63
def _hash(value):return type(value) is str and len(value)==64 and all(c in '0123456789abcdef' for c in value)
PARENT_QUALNAME_SHA256=hashlib.sha256(b'buffered_multi_thread_safetensors_weights_iterator').hexdigest()
FIELDS={'scope_operation','operation','task_operation','worker_thread_id','result_object_hmac_sha256',
    'source_module','source_sha256','parent_code_sha256','parent_qualname_sha256','parent_thread_id','source_verified',
    'parent_result_object_observed','future_identity_verified','file_content_consumed_verified','result_values_collected','gpu_completion_verified'}
FIELDS|={'consumer_method','consumer_operand','instruction_offset'}


def valid_monitor(value,monitor):
    counts=('code_count','observed_calls','recorded_returns','unmatched_calls','ambiguous_calls','omitted_calls',
        'raised_calls','unfinished_calls','unconsumed_task_results')
    if (type(value) is not dict or set(value)!={'schema',*counts,'gaps','coverage_complete'}
            or value['schema']!='guard-sglang-parent-result-monitor/1' or any(not _integer(value[k]) for k in counts)
            or value['code_count']>256 or value['recorded_returns']>64 or value['unconsumed_task_results']>64
            or value['observed_calls']!=sum(value[k] for k in ('recorded_returns','unmatched_calls','ambiguous_calls','omitted_calls','raised_calls','unfinished_calls'))
            or type(value['coverage_complete']) is not bool or type(value['gaps']) is not list
            or any(type(g) is not str or g not in ('frame_unavailable','nested_consumer_call_unavailable',
                'counter_saturated','callback_unavailable') for g in value['gaps']) or value['gaps']!=sorted(set(value['gaps']))):return False
    complete=bool(monitor['installed'] and monitor['released'] and monitor['profile_callback_preserved']
        and value['code_count'] and value['observed_calls'] and value['recorded_returns']==value['observed_calls']
        and not value['unconsumed_task_results'] and not value['gaps'])
    return value['coverage_complete']==complete


def valid_event(value):
    return (type(value) is dict and set(value)==FIELDS
        and all(_integer(value[k]) and value[k]>0 for k in ('scope_operation','operation','task_operation','worker_thread_id','parent_thread_id'))
        and value['source_module']=='sglang.srt.model_loader.weight_utils'
        and value['consumer_method']=='keys' and value['consumer_operand'] in ('bound_method','unbound_descriptor')
        and _integer(value['instruction_offset'])
        and all(_hash(value[k]) for k in ('result_object_hmac_sha256','source_sha256','parent_code_sha256','parent_qualname_sha256'))
        and value['parent_qualname_sha256']==PARENT_QUALNAME_SHA256 and type(value['source_verified']) is bool
        and value['parent_result_object_observed'] is True
        and all(value[k] is False for k in ('future_identity_verified','file_content_consumed_verified','result_values_collected','gpu_completion_verified')))


def review_reader_return_details(summary,parent,native):
    """Already validated detail prefix only; never fill aggregate omissions."""
    files=[]
    for call in summary.get('calls',[]):
        callsite=call.get('reader_callsite') or {};owner=call.get('reader_object_hmac_sha256')
        if (not call['source_pair_verified'] or call['phase']!='RETURN' or not owner
                or call.get('expected_reader_type') is not True or call.get('reader_constructor') is not True
                or callsite.get('loader_task_operation')!=parent['task_operation']
                or callsite.get('thread_id')!=parent['worker_thread_id']
                or not parent['task_started_ns']<=call['started_ns']<=call['finished_ns']<=parent['task_finished_ns']):continue
        details=[c for c in summary.get('reader_native_calls',[]) if c['source_pair_verified'] and c['phase']=='RETURN'
            and c.get('loader_task_operation')==parent['task_operation'] and c['reader_object_hmac_sha256']==owner
            and call['finished_ns']<=c['started_ns']<=c['finished_ns']<=parent['task_finished_ns']<=parent['observed_ns']]
        files.append({'reader_constructor_operation':call['operation'],'reader_object_hmac_sha256':owner,
            'input_path_hmac_sha256':call['input_path_hmac_sha256'],'input_file_before':call.get('input_file_before'),
            'input_file_after':call.get('input_file_after'),'get_tensor_native_returns':sum(c['method']=='get_tensor' for c in details),
            'exit_native_returns':sum(c['method']=='__exit__' for c in details),
            'native_detail_prefix_only':not (native.get('accounting') or {}).get('details_complete',False),
            'actual_file_content_consumed_verified':False,'reader_close_lifetime_verified':False})
    return files


def analyze_parent_results(capture,*,environment_ref,target_sha256,approved_reader_extension_sha256=None):
    from .supply_analysis import _bound,_version,normal_supply_evidence_inputs
    if approved_reader_extension_sha256 is not None and not _hash(approved_reader_extension_sha256):
        raise ValueError('SGLANG_READER_EXTENSION_APPROVAL_INVALID')
    projection=_bound(capture,'sup12',environment_ref,target_sha256)
    normal=normal_supply_evidence_inputs(capture,environment_ref=environment_ref,target_sha256=target_sha256,check_id='SUP-12')
    rows=[];missing=set(normal['observations']['supply_boot_missing']['value'])
    for record in projection['recordings']:
        summary=record['summary']
        if (summary.get('physical_process_binding_verified') is not True or summary.get('recording_closed') is not True
                or summary.get('source_modules_rejected') or any(v is False for v in summary.get('observer_installations',{}).values())):
            missing.add('reader_parent_result_physical_source_unverified');continue
        scopes={s['operation']:s for s in summary.get('reader_scopes',[])}
        for parent in summary.get('reader_parent_results',[]):
            if parent.get('source_pair_verified') is not True:continue
            scope=scopes.get(parent['scope_operation'])
            native=(scope or {}).get('native_reader_monitor') or {};monitor=native.get('parent_results')
            if not scope or not scope['source_pair_verified'] or scope['phase']!='RETURN' or not monitor:
                missing.add('reader_parent_result_scope_unverified');continue
            if monitor['coverage_complete'] is not True:missing.add('reader_parent_result_detail_coverage_incomplete')
            dependency=scope.get('reader_native_dependency')
            approved=bool(dependency and approved_reader_extension_sha256 and dependency.get('file_sha256')==approved_reader_extension_sha256
                and dependency.get('reader_type_export_matches') is True
                and dependency.get('status')=='mapped_extension_observed' and dependency.get('mapped_executable_segments',0)>0)
            files=review_reader_return_details(summary,parent,native)
            rows.append({'context':deepcopy(summary['context']),'recording_sha256':record['sha256'],'scope_operation':scope['operation'],
                'task_operation':parent['task_operation'],'parent_result':deepcopy(parent),'reader_constructors':files,
                'same_task_result_object_observed_in_parent_iterator':True,'approved_mapped_reader_extension_metadata_match':approved,
                'future_identity_verified':False,'model_or_device_consumption_verified':False,'whole_scope_complete':False})
            if not files:missing.add('reader_parent_result_constructor_and_native_method_correspondence_unobserved')
    if not rows:missing.add('reader_task_result_in_parent_iterator_unobserved')
    if approved_reader_extension_sha256 is None:missing.add('approved_actual_reader_extension_digest_missing')
    missing.update({'reader_fallback_policy_normal_and_required_refusal_effects','actual_approved_weight_content_and_parser_effects'})
    observations=deepcopy(normal['observations'])
    if observations['supply_boot_sessions']['collected'] and rows:
        observations['supply_boot_sessions']['value'].append({'step':'reader-parent-result-correspondence','rows':rows})
    observations['supply_boot_missing']['value']=sorted(set(observations['supply_boot_missing']['value'])|missing)
    return {'schema':'guard-sglang-reader-parent-result-correspondence/1','version':_version(capture),
        'environment_ref':deepcopy(environment_ref),'target_sha256':target_sha256,'binding_sha256':capture['binding_sha256'],
        'observations':rows,'missing':sorted(missing),'normal_supply':normal,'evidence_observations':observations,
        'result_values_collected':False,'gpu_completion_verified':False,'whole_scope_complete':False}
