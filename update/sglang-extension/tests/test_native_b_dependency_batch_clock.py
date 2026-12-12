"""Serial batch callback chronology; own packets never become live proof."""
from copy import deepcopy
import json
import pytest
from guard_sglang.native_b import worker_dependency_batch as host,loaded_dependencies_observation as raw
from test_native_b_worker_dependency_batch import joined_world


def relocate(collection, start):
    packet=collection['envelope']['packet'];delta=start-packet['started_ns']
    for key in ('started_ns','finished_ns','before_finished_ns','after_started_ns'):packet[key]+=delta
    for key in ('started_ns','finished_ns'):packet['artifact_packet'][key]+=delta
    value=json.loads(collection['export_raw']);value['packet']=deepcopy(packet)
    collection['export_raw']=raw.canonical(value)+b'\n';collection['export_sha256']=raw.sha(collection['export_raw'])


def ordered_world(tmp_path,monkeypatch,version):
    configs,collections,kwargs=joined_world(tmp_path,monkeypatch,version)
    primary=collections[0]['envelope']['packet']
    start=primary['finished_ns']+1
    relocate(collections[1],start+1)
    kwargs['status'].update(started_ns=start,finished_ns=collections[1]['envelope']['packet']['finished_ns']+1)
    return configs,collections,kwargs


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_same_source_originals_complete_only_with_serial_callback_clock(version,tmp_path,monkeypatch):
    configs,collections,kwargs=ordered_world(tmp_path,monkeypatch,version)
    original=deepcopy(collections)
    result=host.review_dependency_batch(configs,collections,**kwargs)
    assert result['configured_group_correspondence_complete']
    assert result['serial_group_collection_time_order_verified']
    assert all(row['time_order_verified'] for row in result['group_collection_time_order'])
    assert result['distinct_matched_worker_load_returns']==1 and collections==original
    assert not result['producer_authenticated'] and not result['whole_check_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['primary-after-callback-start','additional-before-callback-start','additional-after-final-status','status-absent','invalid-status-time'])
def test_original_file_and_load_facts_survive_incomplete_batch_chronology(version,damage,tmp_path,monkeypatch):
    configs,collections,kwargs=ordered_world(tmp_path,monkeypatch,version)
    if damage=='primary-after-callback-start':kwargs['status']['started_ns']=collections[0]['envelope']['packet']['finished_ns']-1
    elif damage=='additional-before-callback-start':kwargs['status']['started_ns']=collections[1]['envelope']['packet']['started_ns']+1
    elif damage=='additional-after-final-status':kwargs['status']['finished_ns']=collections[1]['envelope']['packet']['finished_ns']-1
    elif damage=='status-absent':kwargs['status']=None
    else:kwargs['status']['started_ns']=[]
    result=host.review_dependency_batch(configs,collections,**kwargs)
    assert not result['configured_group_correspondence_complete']
    assert not result['serial_group_collection_time_order_verified']
    assert result['missing'] and result['distinct_matched_worker_load_returns']==1
    assert all(row['correspondence']['same_sealed_worker_operation_verified'] for row in result['groups'])
    assert not result['whole_check_verified']


def test_serial_group_order_is_not_replaced_by_same_worker_and_one_load(tmp_path,monkeypatch):
    configs,collections,kwargs=ordered_world(tmp_path,monkeypatch,'0.5.23')
    third=deepcopy(configs[1]);third['module_bindings'][0]['module']='EXAMPLE.third_native';configs.append(third)
    last=deepcopy(collections[1]);last['index']=2;value=json.loads(last['export_raw'])
    value['input_sha256']=raw.sha(raw.canonical(third));value['packet']['input_sha256']=value['input_sha256']
    for phase in ('before','after'):value['packet']['modules'][0][phase]['module']='EXAMPLE.third_native'
    last['export_raw']=raw.canonical(value)+b'\n';last['export_sha256']=raw.sha(last['export_raw'])
    last['envelope']['packet']=deepcopy(value['packet']);last['envelope']['config_sha256']=value['input_sha256'];collections.append(last)
    kwargs['total_file_bytes']+=third['artifact_config']['total_file_bytes']
    prepared=host.prepare_dependency_batch(configs,total_file_bytes=kwargs['total_file_bytes'])
    kwargs['status'].update(config_sha256=prepared['config_sha256'],input_sha256=prepared['input_sha256'],additional_callback_returned=[1,2])
    result=host.review_dependency_batch(configs,collections,**kwargs)
    assert not result['configured_group_correspondence_complete']
    assert not result['serial_group_collection_time_order_verified']
    assert result['group_collection_time_order'][1]['time_order_verified']
    assert not result['group_collection_time_order'][2]['time_order_verified']
    assert result['groups'][2]['correspondence']['same_sealed_worker_operation_verified']


def test_actual_unsupported_producer_packet_keeps_missing_source_and_group_facts(tmp_path,monkeypatch):
    from test_native_b_worker_dependency_batch import world
    from guard_sglang.native_b import worker_dependency_batch_observation as producer
    configs,collections,kwargs=ordered_world(tmp_path,monkeypatch,'0.5.23')
    _,args,_,primary,additional,statuses=world()
    args['total_file_bytes']=kwargs['total_file_bytes']
    sink=producer.create_current_worker_batch_sink(configs,**args)
    # Actual fixed producer, no substituted process/file reader or engine.
    packet=raw.create_current_worker_collector(configs[0],sink)(None)
    assert packet['gaps'] and primary and not additional
    first=deepcopy(collections[0]);first.update(export_raw=primary[0],export_sha256=raw.sha(primary[0]))
    first['envelope']['packet']=packet;kwargs['status']=json.loads(statuses[-1])
    result=host.review_dependency_batch(configs,[first],**kwargs)
    assert not result['configured_group_correspondence_complete']
    assert not result['serial_group_collection_time_order_verified']
    assert result['groups'][0]['correspondence']['export_review']['dependency_review']['collection_gaps']
    assert result['groups'][1]['correspondence'] is None and not result['whole_check_verified']
