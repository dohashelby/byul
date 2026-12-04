"""Owned graph capture collection, separate from boot-log reports."""
import ast
from copy import deepcopy
from functools import partial
from pathlib import Path

from guard.models import sha256_hex
from .candidate_recording_files import parse_files
from .sglang_combined_preparation import validate_session,asset_inventory_profile
from .sglang_graph_capture import verify_launch
from .sglang_graph_preparation import release
from .sglang_graph_recording import parse_recording
from .sglang_profiler_recording import sglang_reuse_b_dispatch_correspondence
from .sglang_serving_sources import assess_inventory
from .sglang_scheduler_flow_sources import source_profile_for_session

SCHEMA='guard-sglang-cuda-graph-recording-capture/1'


def sglang_reuse_b_graph_sequences(recordings):
    """Associate captured and replayed Python objects without inspecting tensors."""
    return sglang_reuse_b_graph_lifecycle(recordings)['sequences']


def sglang_reuse_b_reset_observations(recordings):
    """Original graph receiver dispatch; never request/device completion."""
    rows=[]
    for record in recordings:
        summary=record['summary']
        if summary.get('physical_process_binding_verified') is not True:
            continue
        for call in summary['calls']:
            if call['point']!='FullCudaGraphBackend.cleanup' or not call['source_pair_verified']:
                continue
            dispatch=call.get('native_dispatch')
            ordered=dispatch.get('dispatch_order',[]) if type(dispatch) is dict else []
            owners=sorted({e['owner_hmac_sha256'] for e in ordered
                if e['method']=='reset' and e['owner_hmac_sha256'] is not None})
            for owner in owners:
                rows.append({'context':summary['context'],'recording_sha256':record['sha256'],
                    'cleanup_operation':call['operation'],'cleanup_phase':call['phase'],
                    'backend_owner_hmac_sha256':call['owner_hmac_sha256'],'graph_object_hmac_sha256':owner,
                    'started_ns':call['started_ns'],'finished_ns':call['finished_ns'],
                    'time_scope':'enclosing_cleanup_call_not_device_or_individual_reset',
                    'original_reset_dispatch':sglang_reuse_b_dispatch_correspondence(dispatch,owner,'reset'),
                    'request_identity':None,'attempt_identity':None,'device_identity':None,
                    'gpu_completion_verified':False,'request_resource_return_verified':False,
                    'device_allocator_release_verified':False,'whole_scope_complete':False})
    return rows


def sglang_reuse_b_call_before(first,second):
    if type(first.get('return_seq')) is int and type(second.get('call_seq')) is int:
        return first['return_seq']<second['call_seq']
    return first['finished_ns']<=second['started_ns']


def sglang_reuse_b_cleanup_barriers(summary,capture,replay):
    """A started cleanup invalidates continuity; its effect is not inferred."""
    cleanups=[call for call in [*summary['calls'],*summary.get('unclosed_calls',[])]
        if call['point']=='FullCudaGraphBackend.cleanup'
        and call['owner_hmac_sha256']==replay['owner_hmac_sha256']]
    barriers=[]
    for cleanup in cleanups:
        sequence=all(type(call.get('call_seq')) is int for call in (capture,cleanup)) and type(replay.get('return_seq')) is int
        start=cleanup['call_seq'] if sequence else cleanup['started_ns']
        end=cleanup.get('return_seq') if sequence else cleanup.get('finished_ns')
        window_start=capture['call_seq'] if sequence else capture['started_ns']
        window_end=replay['return_seq'] if sequence else replay['finished_ns']
        if start<=window_end and (end is None or end>=window_start):
            barriers.append({'operation':cleanup['operation'],'phase':cleanup['phase'],
                'started_ns':cleanup['started_ns'],'finished_ns':cleanup.get('finished_ns'),
                'call_seq':cleanup.get('call_seq'),'return_seq':cleanup.get('return_seq'),
                'source_qualified':cleanup.get('source_pair_verified',cleanup.get('source_verified_at_entry',False)),
                'order_basis':'recording_sequence' if sequence else 'monotonic_interval',
                'selected_graph_reset_verified':False,'device_allocator_release_verified':False})
    return barriers


def sglang_reuse_b_graph_lifecycle(recordings):
    sequences,lifecycle_gaps = [],[]
    for record in recordings:
        summary = record['summary']
        if summary.get('physical_process_binding_verified') is not True:
            continue
        calls = [c for c in summary['calls'] if c['source_pair_verified'] and c['phase'] == 'RETURN'
                 and c['shape'] is not None and c['state']['selection_complete']
                 and c['state']['graph_matches'] == c['state']['output_matches'] == 1]
        for replay in (c for c in calls if c['point'] == 'FullCudaGraphBackend.replay'):
            before = replay['state_before']
            if (not replay['returned_native_output_object'] or not before['selection_complete']
                    or before['graph_matches'] != 1 or before['output_matches'] != 1
                    or not before['graph_object_hmac_sha256'] or not before['output_object_hmac_sha256']
                    or replay['state']['graph_object_hmac_sha256'] != before['graph_object_hmac_sha256']
                    or replay['state']['output_object_hmac_sha256'] != before['output_object_hmac_sha256']):
                continue
            captures = [c for c in calls if c['point'] == 'FullCudaGraphBackend.capture_one'
                and c['owner_hmac_sha256'] == replay['owner_hmac_sha256'] and c['shape'] == replay['shape']
                and sglang_reuse_b_call_before(c,replay)
                and c['state']['graph_object_hmac_sha256'] == before['graph_object_hmac_sha256']
                and c['state']['output_object_hmac_sha256'] == before['output_object_hmac_sha256']]
            if 'unclosed_calls' not in summary and 'graph_call_return_unavailable' in summary.get('gaps',[]):
                lifecycle_gaps.append({'context':summary['context'],'recording_sha256':record['sha256'],
                    'owner_hmac_sha256':replay['owner_hmac_sha256'],'replay_operation':replay['operation'],
                    'reason':'graph_cleanup_scope_incomplete','blocked_capture_operations':[c['operation'] for c in captures],
                    'barriers':[],'reparse_original_recording_required':True,'whole_scope_complete':False})
                continue
            surviving=[];blocked=[]
            for capture in captures:
                barriers=sglang_reuse_b_cleanup_barriers(summary,capture,replay)
                if barriers:blocked.append({'capture_operation':capture['operation'],'barriers':barriers})
                else:surviving.append(capture)
            if not surviving and blocked:
                lifecycle_gaps.append({'context':summary['context'],'recording_sha256':record['sha256'],
                    'owner_hmac_sha256':replay['owner_hmac_sha256'],'replay_operation':replay['operation'],
                    'reason':'graph_capture_replay_interrupted_by_cleanup',
                    'blocked_capture_operations':[item['capture_operation'] for item in blocked],
                    'barriers':[barrier for item in blocked for barrier in item['barriers']],
                    'reparse_original_recording_required':False,'whole_scope_complete':False})
            if len(surviving) != 1:
                continue
            captured = surviving[0]
            can_run = [c for c in calls if c['point'] == 'FullCudaGraphBackend.can_run'
                and c['owner_hmac_sha256'] == replay['owner_hmac_sha256'] and c['shape'] == replay['shape']
                and c['returned_bool'] is True and sglang_reuse_b_call_before(captured,c)
                and sglang_reuse_b_call_before(c,replay)
                and c['state']['graph_object_hmac_sha256'] == before['graph_object_hmac_sha256']]
            sequences.append({'context': summary['context'], 'recording_sha256': record['sha256'],
                'owner_hmac_sha256': replay['owner_hmac_sha256'], 'shape': replay['shape'],
                'capture_operation': captured['operation'], 'replay_operation': replay['operation'],
                'can_run_operations': [c['operation'] for c in can_run],
                'capture_replay_cleanup_barrier_checked':True,
                'graph_object_hmac_sha256': before['graph_object_hmac_sha256'],
                'output_object_hmac_sha256': before['output_object_hmac_sha256'],
                'native_python_output_object_returned': True,
                'selected_graph_replay_dispatch':sglang_reuse_b_dispatch_correspondence(
                    replay.get('native_dispatch'),before['graph_object_hmac_sha256'],'replay'),
                'output_buffer_hmac_before': before['output_buffer_hmac_sha256'],
                'output_buffer_hmac_after': replay['state']['output_buffer_hmac_sha256'],
                'actual_gpu_capture_verified': False, 'actual_gpu_replay_verified': False,
                'input_refresh_verified': False, 'buffer_lifetime_verified': False,
                'object_lifetime_verified': False, 'whole_scope_complete': False})
    return {'sequences':sequences,'lifecycle_gaps':lifecycle_gaps}


def parse_packet(packet,prepared,*,action):
    validate_session(prepared)
    selected=prepared['cuda_graph']
    records=parse_files(packet,session=selected['session'],settings_sha256=selected['assets']['graph-settings.json']['sha256'],
        action=action,capture_schema=SCHEMA,recording_parser=partial(parse_recording,prepared=selected))
    capture_observed=any(r['summary']['physical_process_binding_verified'] and any(
        c['source_pair_verified'] and c['phase']=='RETURN' and c['point']=='FullCudaGraphBackend.capture_one'
        for c in r['summary']['calls']) for r in records)
    lifecycle=sglang_reuse_b_graph_lifecycle(records)
    return {'schema':'guard-sglang-cuda-graph-candidate-collection/1','session':selected['session'],'action':action,
        'recordings':records,'sealed_observer_files_collected':True,
        'observed_capture_replay_sequences': lifecycle['sequences'],
        'capture_replay_lifecycle_gaps':lifecycle['lifecycle_gaps'],
        'original_graph_reset_observations':sglang_reuse_b_reset_observations(records),
        'python_object_lifetimes': [{'context':r['summary']['context'],'recording_sha256':r['sha256'],**item}
            for r in records if r['summary']['physical_process_binding_verified']
            for item in r['summary'].get('python_object_lifetimes',[])],
        'all_current_process_contexts_verified':all(r['summary']['physical_process_binding_verified'] for r in records),
        'capture_call_metadata_collected':capture_observed,
        'gaps':sorted({g for r in records for g in r['summary']['gaps']}|{row['reason'] for row in lifecycle['lifecycle_gaps']}|{'native_producer_unregistered',
            'actual_gpu_capture_and_replay_unverified','input_refresh_output_consumption_and_buffer_lifetime_unverified'}),
        'producer_authenticated':False,'runtime_qualified':False,'gpu_execution':False,'whole_scope_complete':False}


def contract(env,prepared,action='read'):
    validate_session(prepared)
    if (env.engine.name!='sglang' or env.engine.version!=prepared['version'] or prepared.get('cuda_graph_integrated') is not True
            or action not in {'read','seal'}):raise ValueError('SGLANG_GRAPH_COLLECTION_SCOPE_INVALID')
    selected=prepared['cuda_graph'];profile=source_profile_for_session(env.engine.version,prepared)
    row=release(env.engine.version)
    if profile['source_commit']!=row['source_commit']:raise ValueError('SGLANG_GRAPH_SOURCE_BASE_CHANGED')
    for path,metadata in row['sources'].items():
        if path in profile['sources'] and profile['sources'][path]!=metadata:raise ValueError('SGLANG_GRAPH_SOURCE_CONFLICT')
        profile['sources'][path]=metadata
    reader=profile['inventory_script']
    node,=[n for n in ast.parse(reader).body if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id=='FILES']
    files=sorted(set(ast.literal_eval(node.value))|{p.removeprefix('sglang/') for p in row['sources']})
    reader=reader.replace(ast.get_source_segment(reader,node),'FILES = '+repr(tuple(files)),1)
    profile['inventory_script'],profile['inventory_script_sha256']=reader,sha256_hex(reader.encode())
    profile['groups']={'cuda_graph_candidate':sorted(row['sources'])}
    asset=asset_inventory_profile(prepared)
    template=(Path(__file__).with_name('assets')/'sglang_profiler_recording_reader_v1.py.txt').read_text(encoding='utf-8')
    source=template.replace('__GUARD_SESSION__',repr(selected['session'])).replace('__GUARD_SETTINGS_SHA256__',repr(selected['assets']['graph-settings.json']['sha256'])).replace(
        '__GUARD_ACTION__',repr(action)).replace('__GUARD_SETTINGS_NAME__',repr('graph-settings.json')).replace('__GUARD_CAPTURE_SCHEMA__',repr(SCHEMA))

    def launch(target,container):
        if container.get('command')!=prepared['launch_command']:raise ValueError('SGLANG_GRAPH_LAUNCH_UNVERIFIED')
        verify_launch(target,container,version=env.engine.version,candidate_command=prepared['launch_command'])

    return {'source_profile':profile,'source_group':'cuda_graph_candidate','assess_sources':assess_inventory,
        'asset_profile':asset['reader'],'assess_assets':asset['assess'],'verify_launch':launch,
        'reader_source':source,'reader_source_sha256':sha256_hex(source.encode()),
        'project':partial(parse_packet,prepared=deepcopy(prepared),action=action)}
