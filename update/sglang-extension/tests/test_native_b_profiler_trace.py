"""Normal inputs and strict EXAMPLE trace metadata, never device evidence."""
from copy import deepcopy
import gzip
import json
import pytest
from guard_sglang.native_b import profiler,profiler_control as control,profiler_trace as trace,trace_observation as reader
from test_native_b_process import world_process


LIMITS={'compressed_bytes':100000,'json_bytes':1000000,'trace_events':1000,'event_details':2,'fd_entries':100,'threads_per_actor':4}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_normal_control_preparer_and_private_preflight_reuse_exact_receipt(version):
    receipt=profiler.prepare_profiler_session(version)[2];recipe=control.normal_profiler_control_contract(receipt)
    first=recipe['request']('start');next_request=recipe['request']('next-start')
    assert first['path']=='/start_profile' and first['body']['activities']==['GPU']
    assert first['body']['profile_id']!=next_request['body']['profile_id'] and not first['body']['record_shapes']
    packet={'schema':'guard-sglang-profiler-control-preflight/1','session':receipt['session'],
        'settings_sha256':receipt['assets']['profiler-settings.json']['sha256'],'uid':1000,
        'trace_root_identity':[1,2,1000,0o40700],'trace_session_absent':True,'observer_session_unsealed':True,'private_directories_verified':True}
    assert recipe['validate_preflight'](packet)['private_directories_verified']
    packet['observer_session_unsealed']=False
    with pytest.raises(ValueError,match='PREFLIGHT_UNVERIFIED'):recipe['validate_preflight'](packet)
    assert recipe['response']('start',200,b'Start profiling.\n')['normal_control_response_observed']
    assert not recipe['response']('start',401,b'EXAMPLE-secret')['normal_control_response_observed']
    assert 'EXAMPLE-secret' not in repr(recipe['response']('stop',401,b'EXAMPLE-secret'))


def world():
    _,process_envelope,process_config=world_process();snapshot=process_envelope['packet']['observed_identity']
    receipt=profiler.prepare_profiler_session('0.5.23')[2]
    config=trace.prepare_trace_input(receipt,slot='first',actors=[process_config['expected']],limits=LIMITS,
        environment_sha256='a'*64,target_sha256='b'*64,binding_sha256='c'*64,attempt_sha256='d'*64)
    recipe=trace.trace_metadata_contract(config)
    events=[{'cat':'cuda_runtime','ph':'X','name':'cudaGraphLaunch','ts':1,'dur':1,'pid':12,'tid':13,'args':{'correlation':7}},
        {'cat':'kernel','ph':'X','name':'EXAMPLE-private','ts':2,'dur':3,'args':{'correlation':7,'device':0}},
        {'cat':'gpu_memcpy','ph':'X','name':'EXAMPLE-private','ts':3,'dur':1,'args':{'correlation':7,'private':'EXAMPLE-private'}}]
    expanded=json.dumps({'traceEvents':events}).encode();compressed=gzip.compress(expanded)
    metadata={'identity':[1,3,0o100644,1000,1000,len(compressed),1,1,1],
        'compressed_bytes':len(compressed),'compressed_sha256':reader.sha(compressed),'json_bytes':len(expanded),'json_sha256':reader.sha(expanded),
        'file_identity_stable_across_parse':True,'final_file_identity_verified':True,**reader.trace_event_metadata(expanded,LIMITS)}
    packet={k:config[k] for k in ('version','session','slot','environment_sha256','target_sha256','binding_sha256','attempt_sha256')}
    packet.update(schema='guard-sglang-readonly-trace-metadata/1',started_ns=1,finished_ns=100,last_observation_stage='final_trace_identity',
        observer_context=process_envelope['observer_before'],observer_context_after=process_envelope['observer_after'],same_observer_executable_before_after=True,
        trace=metadata,writer_fds={'actor_before':[snapshot],'actor_after':[snapshot],'fd_entries_scanned':4,
            'open_write_descriptor_observations':0,'no_write_fd_in_supplied_current_actor_threads':True,'actor_set_covers_all_possible_writers_verified':False},
        gaps=[],producer_authenticated=False,actual_backend_collection_ended_verified=False,actual_trace_finalization_verified=False,
        gpu_resource_release_verified=False,whole_scope_complete=False)
    envelope={'source_before_sha256':recipe['source_sha256'],'source_after_sha256':recipe['source_sha256'],
        'process_source_before_sha256':reader.PROCESS_SHA256,'process_source_after_sha256':reader.PROCESS_SHA256,
        'stdin_sha256':recipe['stdin_sha256'],'binding_before_sha256':'c'*64,'binding_after_sha256':'c'*64,
        'observer_before':packet['observer_context'],'observer_after':packet['observer_context_after'],'same_observer_executable_before_after':True,
        'packet':packet,'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}
    return recipe,envelope,config


def test_valid_trace_metadata_and_accounting_are_separate_from_gpu_finalization_and_request():
    recipe,envelope,_=world();result=recipe['project'](envelope)
    assert result['collection_usable'] and result['json_trace_and_supplied_actor_write_fd_close_observed']
    metadata=result['packet']['trace'];assert metadata['gpu_or_graph_event_total']==3 and metadata['event_details_omitted']==1
    assert not metadata['details_complete'] and metadata['within_trace_launch_activity_correspondences']
    assert not result['actual_trace_finalization_verified'] and not result['selected_graph_replay_completion_verified']
    assert 'EXAMPLE-private' not in repr(result)


@pytest.mark.parametrize('damage',['binding','observer','cleanup','writer-open','fd-unavailable'])
def test_partial_independent_trace_is_retained_without_final_use_qualification(damage):
    recipe,envelope,_=world();packet=envelope['packet']
    if damage=='binding':envelope['binding_after_sha256']='0'*64
    elif damage=='observer':envelope['observer_after']={}
    elif damage=='cleanup':envelope['transport_report']['cleanup_errors']=['EXAMPLE-cleanup']
    elif damage=='writer-open':packet['writer_fds'].update(open_write_descriptor_observations=1,no_write_fd_in_supplied_current_actor_threads=False)
    else:packet.update(writer_fds=None,gaps=['trace_current_actor_writer_fds_unverified']);packet['trace']['final_file_identity_verified']=False
    result=recipe['project'](envelope)
    assert result['packet']['trace'] and not result['collection_usable']
    assert not result['json_trace_and_supplied_actor_write_fd_close_observed']


@pytest.mark.parametrize('damage',['source','dependency','stdin','event-private','effect','count','actor','scope','packet-shape'])
def test_unverified_source_extra_values_or_effect_claims_cannot_enter_trace_input(damage):
    recipe,envelope,_=world();packet=envelope['packet']
    if damage=='source':envelope['source_after_sha256']='0'*64
    elif damage=='dependency':envelope['process_source_after_sha256']='0'*64
    elif damage=='stdin':envelope['stdin_sha256']='0'*64
    elif damage=='event-private':packet['trace']['event_details'][0]['private']='EXAMPLE-private'
    elif damage=='effect':packet['actual_backend_collection_ended_verified']=True
    elif damage=='count':packet['trace']['event_details_omitted']=0
    elif damage=='actor':packet['writer_fds']['actor_after'][0]['observed_finished_ns']=1000
    elif damage=='scope':packet['writer_fds']['actor_set_covers_all_possible_writers_verified']=True
    else:packet['last_observation_stage']={}
    with pytest.raises(ValueError,match='UNVERIFIED'):recipe['project'](envelope)


@pytest.mark.parametrize('raw',[b'{"traceEvents":[],"traceEvents":[]}',b'{"traceEvents":NaN}',b'{"traceEvents":{}}'])
def test_invalid_trace_json_is_not_a_complete_trace(raw):
    with pytest.raises(ValueError):reader.trace_event_metadata(raw,LIMITS)


def test_nonfinite_or_huge_event_timestamps_are_not_device_activity():
    raw=json.dumps({'traceEvents':[{'cat':'kernel','ph':'X','ts':10**1000,'dur':1}]}).encode()
    result=reader.trace_event_metadata(raw,LIMITS)
    assert result['known_category_counts']['kernel']==1 and result['gpu_or_graph_event_total']==0


@pytest.mark.parametrize('change',[('limits',None),('slot',[]),('actors',[]),('version','other')])
def test_missing_inputs_are_not_replaced_by_scope_or_budget_defaults(change):
    _,_,config=world();config[change[0]]=change[1]
    with pytest.raises(ValueError):trace.trace_metadata_contract(config)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_stop_producer_to_trace_consumer_preserves_distinct_qualifications(tmp_path,monkeypatch,version):
    from test_native_b_profiler import produce,capture,wire
    from test_native_b_live import ENV
    receipt,frames,_=produce(tmp_path,monkeypatch,version)
    native=capture(receipt,wire(frames))
    _,envelope,config=world()
    config.update(version=version,session=receipt['session'])
    recipe=trace.trace_metadata_contract(config)
    packet=envelope['packet'];packet.update(version=version,session=receipt['session'])
    stop=next(p for p in native['projection']['recordings'][0]['summary']['calls'] if p['point'].endswith('._stop_profile'))
    # Observe the same actual source-producer context, strictly after its stop.
    packet.update(started_ns=stop['finished_ns']+1,finished_ns=stop['finished_ns']+100)
    for phase in ('before','after'):
        for actor in packet['writer_fds']['actor_'+phase]:
            actor.update(observed_started_ns=packet['started_ns']+1,observed_finished_ns=packet['started_ns']+2)
    envelope['stdin_sha256']=recipe['stdin_sha256']
    candidate=recipe['project'](envelope)
    result=trace.correlate_profiler_trace(native,candidate,environment_ref=ENV,target_sha256='b'*64)
    assert result['same_worker_source_stop_return_observed'] and result['trace_file_metadata_collected']
    assert not result['source_profile_session_or_export_call_lineage_verified']
    assert not result['actual_trace_finalization_verified'] and not result['actual_backend_collection_ended_verified']
    assert not result['gpu_resource_release_verified'] and not result['whole_scope_complete']
    # A validated but earlier read is not an observation of this stop's aftermath.
    earlier=deepcopy(candidate);earlier['packet']['started_ns']=0
    assert not trace.correlate_profiler_trace(native,earlier,environment_ref=ENV,target_sha256='b'*64)['same_worker_source_stop_return_observed']
    for key in ('session','binding_sha256','version'):
        invalid=deepcopy(candidate);invalid[key]='EXAMPLE-other'
        with pytest.raises(ValueError,match='BINDING_UNVERIFIED'):
            trace.correlate_profiler_trace(native,invalid,environment_ref=ENV,target_sha256='b'*64)
