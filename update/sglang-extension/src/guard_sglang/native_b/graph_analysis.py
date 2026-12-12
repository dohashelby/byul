"""SGLang graph Python receiver lineage; never device/buffer proof."""

def graph_evidence_inputs(capture,*,environment_ref,target_sha256):
    if (type(capture) is not dict or capture.get('schema')!='guard-sglang-bound-native-candidate-capture/1'
            or capture.get('environment_ref')!=environment_ref or capture.get('target_sha256')!=target_sha256
            or capture.get('collection_usable') is not True or capture.get('producer_authenticated') is not False
            or capture.get('runtime_qualified') is not False or capture.get('data_origin') not in ('EXAMPLE','DECLARED')):
        raise ValueError('SGLANG_GRAPH_BOUND_CAPTURE_UNVERIFIED')
    projection=capture.get('projection') or {}
    if (projection.get('component')!='graph' or projection.get('current_target_and_assets_verified') is not True
            or projection.get('sealed_observer_files_collected') is not True
            or projection.get('all_current_process_contexts_verified') is not True):
        raise ValueError('SGLANG_GRAPH_CAPTURE_CONTEXT_UNVERIFIED')
    recordings=projection['recordings'];lifecycle=sglang_reuse_b_graph_lifecycle(recordings)
    return {'schema':'guard-sglang-graph-evidence-inputs/1','lifecycle':lifecycle,
        'original_graph_reset_observations':sglang_reuse_b_reset_observations(recordings),
        'python_object_lifetimes':[{'context':r['summary']['context'],'recording_sha256':r['sha256'],**entry}
            for r in recordings if r['summary']['physical_process_binding_verified']
            for entry in r['summary'].get('python_object_lifetimes',[])],
        'missing':sorted(set(projection.get('gaps',[]))|{r['reason'] for r in lifecycle['lifecycle_gaps']}|{
            'actual_device_capture_and_replay_completion','current_input_refresh_and_output_consumption',
            'device_buffer_generation_and_lifetime','independent_replay_functional_control'}),
        'observations':{'engine_sensor_violation':{'value':None,'collected':False},
            'engine_sensor_full_scope':{'value':False,'collected':True}},
        'actual_gpu_replay_verified':False,'device_allocator_release_verified':False,'whole_scope_complete':False}

def sglang_reuse_b_dispatch_correspondence(backend,owner,method):
    """Original receiver dispatch only. Python exit does not imply success."""
    ordered=type(backend) is dict and 'dispatch_order' in backend
    rows=backend['dispatch_order'] if ordered else []
    selected=[r for r in rows if r['owner_hmac_sha256']==owner and owner is not None and r['method']==method]
    completed={r['dispatch_id'] for r in selected if r['event'] in {'python_exit','native_c_return','native_c_error'}}
    return {'owner_hmac_sha256':owner,'method':method,'dispatch_order_available':ordered,
        'events':selected,'dispatch_order_bound_reached':backend['dispatch_order_bound_reached'] if ordered else False,
        'original_python_dispatch_entered':any(r['event']=='python_entry' for r in selected),
        'original_python_dispatch_exited':any(r['event']=='python_exit' for r in selected),
        'original_c_dispatch_returned':any(r['event']=='native_c_return' for r in selected),
        'original_c_dispatch_raised':any(r['event']=='native_c_error' for r in selected),
        'observed_dispatches_without_exit':sum(r['event'].endswith('_entry') and r['dispatch_id'] not in completed for r in selected),
        'thread_hook_scope_complete':bool(ordered and backend['profile_hook_installed'] and backend['profile_hook_restored']
            and not backend['dispatch_order_bound_reached'] and not backend['unfinished_python_entries']
            and not backend['unfinished_native_entries']),
        'dependency_source_verified':False,'gpu_completion_verified':False,'trace_finalization_verified':False}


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

