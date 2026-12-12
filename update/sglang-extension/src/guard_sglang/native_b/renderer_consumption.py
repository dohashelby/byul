"""Strict optional renderer-source facts, separate from sandbox/request policy."""
from copy import deepcopy
import stat
from . import renderer_provenance as probe


def valid_provenance(value,*,context,event_ns):
    if value is None:return True
    fields={'schema','started_ns','finished_ns','module','qualname','expected_source_sha256','source_sha256',
        'source_file_identity','body_code_sha256','compiled_body_code_sha256','context_before','context_after','same_context',
        'source_and_compiled_body_match','module_table_scope','actual_renderer_called','selected_template_or_request_verified',
        'sandbox_dependency_or_policy_verified','producer_authenticated','whole_scope_complete','gap'}
    integer=lambda v:type(v) is int and 0<=v<2**64
    if (type(value) is not dict or set(value)!=fields or value['schema']!='guard-sglang-selected-renderer-provenance/1'
            or value['module']!=probe.SELECTED_MODULE or value['qualname']!=probe.SELECTED_QUALNAME
            or not probe._hash(value['expected_source_sha256'])
            or any(value[k] is not None and not probe._hash(value[k]) for k in ('source_sha256','body_code_sha256','compiled_body_code_sha256'))
            or not integer(value['started_ns']) or not integer(value['finished_ns'])
            or not value['started_ns']<=value['finished_ns']<=event_ns
            or any(type(value[k]) is not bool for k in ('same_context','source_and_compiled_body_match'))
            or value['module_table_scope'] not in ('current_worker_sys_modules','EXAMPLE_explicit_module_table')
            or any(value[k] is not False for k in ('actual_renderer_called','selected_template_or_request_verified',
                'sandbox_dependency_or_policy_verified','producer_authenticated','whole_scope_complete'))
            or value['gap'] is not None and (type(value['gap']) is not str or value['gap'] not in probe.REASONS|{
                'SGLANG_RENDERER_OBSERVATION_UNAVAILABLE','SGLANG_RENDERER_FINAL_CONTEXT_UNAVAILABLE','SGLANG_RENDERER_CURRENT_PROCESS_UNVERIFIED'})):
        return False
    for key in ('context_before','context_after'):
        if value[key] is not None and (not probe._context(value[key]) or value[key]!=context):return False
    if value['same_context']!=(value['context_before'] is not None and value['context_before']==value['context_after']):return False
    identity=value['source_file_identity']
    if identity is not None and (type(identity) is not list or len(identity)!=9 or any(not integer(v) for v in identity)
            or not stat.S_ISREG(identity[2]) or identity[2]&0o022 or identity[8]!=1 or not 0<identity[5]<=4194304):return False
    if value['source_and_compiled_body_match']:
        if (value['gap'] is not None or not value['same_context'] or identity is None
                or value['source_sha256']!=value['expected_source_sha256'] or value['body_code_sha256'] is None
                or value['body_code_sha256']!=value['compiled_body_code_sha256']):return False
    return True


def analyze_renderer_consumption(capture,*,environment_ref,target_sha256,expected_renderer_source_sha256):
    from .supply_analysis import _bound,_version
    if not probe._hash(expected_renderer_source_sha256):raise ValueError('SGLANG_RENDERER_SOURCE_APPROVAL_MISSING')
    projection=_bound(capture,'supconsumption',environment_ref,target_sha256);rows=[];missing=set(projection.get('gaps',[]))
    for record in projection['recordings']:
        summary=record['summary']
        if (summary.get('physical_process_binding_verified') is not True or summary.get('recording_closed') is not True
                or summary.get('source_modules_rejected') or any(v is False for v in summary.get('observer_installations',{}).values())
                or set(summary.get('gaps',[]))-{'supply_consumption_profile_hook_unavailable'}):
            missing.add('renderer_recording_source_or_physical_binding_unverified');continue
        for call in summary.get('consumption_calls',[]):
            if call['point']!='OpenAIServingChat._render_and_encode_chat_template':continue
            metadata=call.get('renderer_provenance')
            if not valid_provenance(metadata,context=summary['context'],event_ns=call['started_ns']):
                raise ValueError('SGLANG_RENDERER_PROVENANCE_PACKET_UNVERIFIED')
            matching=bool(metadata and metadata['source_and_compiled_body_match']
                and metadata['module_table_scope']=='current_worker_sys_modules'
                and metadata['expected_source_sha256']==expected_renderer_source_sha256
                and metadata['source_sha256']==expected_renderer_source_sha256
                and metadata['body_code_sha256']==call.get('renderer_body_code_sha256')
                and call['source_pair_verified'] and call['phase']=='RETURN'
                and call.get('actual_body_execution_observed') and call['renderer_calls']>0 and call['renderer_returns']>0
                and call['profile_hook_installed'] and call['profile_hook_restored'])
            if not matching:missing.add('same_call_approved_renderer_source_and_body_consumption_unobserved')
            rows.append({'context':deepcopy(summary['context']),'recording_sha256':record['sha256'],'operation':call['operation'],
                'selected_template_sha256':call['selected_template_sha256'],'renderer_body_code_sha256':call.get('renderer_body_code_sha256'),
                'provenance':deepcopy(metadata),'renderer_calls':call['renderer_calls'],'renderer_returns':call['renderer_returns'],
                'same_call_selected_renderer_source_and_body_observed':matching,
                'same_call_selected_template_and_renderer_observed':matching and probe._hash(call['selected_template_sha256']),
                'actual_request_correspondence_verified':False,'sandbox_dependency_or_policy_verified':False,'whole_scope_complete':False})
    missing.update({'actual_same_request_template_selection_and_output_consumption','actual_renderer_sandbox_dependencies_and_required_policy_effects'})
    if not rows:missing.add('renderer_native_call_unobserved')
    return {'schema':'guard-sglang-renderer-consumption-correspondence/1','version':_version(capture),
        'environment_ref':deepcopy(environment_ref),'target_sha256':target_sha256,'binding_sha256':capture['binding_sha256'],
        'observations':rows,'missing':sorted(missing),'whole_scope_complete':False}
