"""Actual B116 output -> original diagnostic replay, no native trial substitute."""
import base64,json,os,sys,time
from copy import deepcopy
import pytest
from guard_sglang.native_b import reader_status_originals as subject,reader_worker_status as producer
from guard_sglang.native_b import reader_worker,reader_trials,sensor
from test_native_b_reader_worker import setup,legacy_validator
from test_native_b_reader_worker_originals import prepared
from test_native_b_reader_originals import replace,POL


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_source_checked_actual_status_can_correspond_without_claiming_missing_native_success(version,tmp_path):
    from guard_sglang.native_b import process_observation,reader_worker_collection
    from test_native_b_process import world_process
    from test_native_b_reader_worker import typed_export
    _,base,c,seen,headers,source=setup(tmp_path,version);records=[]
    if sys.platform=='linux':identity=process_observation.inspect_process(os.getpid())
    else:
        identity=deepcopy(world_process()[1]['packet']['observed_identity'])
        identity['context']['pid']=os.getpid();identity['source_process_context']=deepcopy(identity['context']);identity['namespace_pid_chain']=[os.getpid()]
    cfg=reader_worker_collection.prepare_worker_header_file_collection(identity,c,dependency_config_sha256='f'*64)
    cfg['expected_model_source_sha256']='1'*64 # Typed EXAMPLE body source only, not a release source claim.
    fn=producer.create_status_exporting_header_sink(c,worker_module=reader_worker,on_status=records.append,
        dependency_config_sha256='f'*64,expected_model_source_sha256='1'*64,reader_module=reader_trials,
        sensor_module=legacy_validator(tmp_path),context_reader=base._context,read_source=source,code_digest=base.code_digest,
        dependency_sink=seen.append,header_sink=headers.append)
    raw=reader_worker.canonical(typed_export(base))+b'\n';fn(raw);start=time.monotonic_ns()
    if sys.platform=='linux':sample=process_observation.inspect_process(os.getpid())
    else:sample=deepcopy(identity);sample.update(observed_started_ns=start,observed_finished_ns=start)
    # Transport/source inventory envelope is a controller EXAMPLE fixture;
    # context and B116 output above are real platform observations.
    envelope={'schema':'guard-sglang-worker-reader-status-collection/1','source_before_sha256':subject.SOURCE_SHA256,
        'source_after_sha256':subject.SOURCE_SHA256,'binding_before_sha256':c['binding_sha256'],'binding_after_sha256':c['binding_sha256'],
        'actor_before':sample,'actor_after':deepcopy(sample),'started_ns':start,'finished_ns':time.monotonic_ns(),
        'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}
    b=subject.make_status_original_bundle(records,fn.reader_status_export_status,envelope)
    r=subject.review_status_original_bundle(b,file_config=cfg,expected_dependency_export_sha256=producer.sha(raw))
    assert r['diagnostic_correspondence_complete']==(sys.platform=='linux')
    assert not r['native_trial_or_model_consumption_verified'] and not r['producer_authenticated']
    if sys.platform=='linux':assert json.loads(headers[0])['packet']['gap'] and r['records'][0]['record']['header_status']['header_exported']


def bundle(tmp_path,args,mode='normal'):
    root=tmp_path/'status-base';root.mkdir()
    _,base,_,seen,headers,source=setup(root)
    cfg=json.loads(args['worker_file_config_raw']);c=cfg['header_config'];records=[]
    error=ValueError('EXAMPLE-private-callback-error')
    def original(raw):
        seen.append(raw)
        if mode=='error':raise error
    fn=producer.create_status_exporting_header_sink(c,worker_module=reader_worker,on_status=records.append,
        dependency_config_sha256=cfg['dependency_config_sha256'],expected_model_source_sha256=cfg['expected_model_source_sha256'],
        reader_module=reader_trials,sensor_module=legacy_validator(root),context_reader=base._context,read_source=source,
        code_digest=base.code_digest,dependency_sink=original,header_sink=headers.append)
    for _ in range(17 if mode=='saturated' else 0 if mode=='empty' else 1):
        if mode=='error':
            with pytest.raises(ValueError) as caught:fn(args['dependency_export_raw'])
            assert caught.value is error
        else:assert fn(args['dependency_export_raw']) is None
    # This actual output contains source/actor failure for the typed legacy
    # body example, not manufactured successful current body observation.
    assert not headers
    metadata=json.loads(args['worker_file_envelope_raw'])['packet']['actor_before']
    start=1+max((json.loads(r)['finished_ns'] for r in records),default=100)
    metadata.update(observed_started_ns=start+1,observed_finished_ns=start+2)
    envelope={'schema':'guard-sglang-worker-reader-status-collection/1','source_before_sha256':subject.SOURCE_SHA256,
        'source_after_sha256':subject.SOURCE_SHA256,'binding_before_sha256':c['binding_sha256'],
        'binding_after_sha256':c['binding_sha256'],'actor_before':metadata,'actor_after':deepcopy(metadata),
        'started_ns':start,'finished_ns':start+3,'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}
    return subject.make_status_original_bundle(records,deepcopy(fn.reader_status_export_status),envelope)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('mode',['normal','error','empty','saturated'])
def test_real_producer_status_missing_context_empty_and_bound_survive_existing_replay(version,mode,tmp_path,monkeypatch):
    from guard_sglang.native_b.reader_worker_originals import WorkerReaderOriginalExecutor
    env,args,pack=prepared(tmp_path,monkeypatch,version,complete=False);args['status_bundle']=bundle(tmp_path,args,mode)
    executor=WorkerReaderOriginalExecutor(**args);result=executor.prepare(pack.checks['SUP-12'],env,POL)
    r=result['worker_status_originals'];assert r['collection_gaps'] and not r['native_trial_or_model_consumption_verified']
    assert not r['durable_storage_verified'] and not result['whole_check_verified']
    assert set(r['collection_gaps'])<=set(result['observations']['supply_boot_missing']['value'])
    if mode=='empty':assert not r['records'] and 'worker_reader_status_callback_unobserved' in r['collection_gaps']
    if mode=='error':assert r['records'][0]['record']['original_callback_raised']
    if mode=='saturated':assert len(r['records'])==16 and r['final_status']['status_bound_reached']
    public,private=executor._payloads(result);manifest=json.loads(public[executor.artifact_name])
    for n in ('records','final','envelope'):
        assert manifest['originals']['status_'+n+'_raw']['sha256']==args['status_bundle'][n+'_sha256']
    assert b'EXAMPLE-private-callback-error' not in args['status_bundle']['records_raw']


@pytest.mark.parametrize('damage',['extra','sequence-list','source','final-count','partial-bundle'])
def test_extra_fields_broken_counts_and_source_are_not_accepted_as_diagnostics(damage,tmp_path,monkeypatch):
    from guard_sglang.native_b.reader_worker_originals import WorkerReaderOriginalExecutor
    env,args,pack=prepared(tmp_path,monkeypatch,'0.5.23');b=bundle(tmp_path,args);args['status_bundle']=b
    if damage in ('extra','sequence-list'):
        group=json.loads(b['records_raw']);raw=base64.b64decode(group['records_base64'][0]);value=json.loads(raw)
        if damage=='extra':value['unexpected']='EXAMPLE-private'
        else:value['sequence']=[]
        group['records_base64'][0]=base64.b64encode(producer.canonical(value)+b'\n').decode();replace(b,'records',group)
    elif damage=='source':e=json.loads(b['envelope_raw']);e['source_after_sha256']='0'*64;replace(b,'envelope',e)
    elif damage=='final-count':f=json.loads(b['final_raw']);f['callback_returned_records']=17;replace(b,'final',f)
    else:b.pop('final_sha256')
    with pytest.raises(ValueError):WorkerReaderOriginalExecutor(**args).prepare(pack.checks['SUP-12'],env,POL)


@pytest.mark.parametrize('damage',['dependency-hash','binding','cleanup','missing-record'])
def test_partial_originals_preserve_each_record_without_filling_matching_hash_or_missing_detail(damage,tmp_path,monkeypatch):
    from guard_sglang.native_b.reader_worker_originals import WorkerReaderOriginalExecutor
    env,args,pack=prepared(tmp_path,monkeypatch,'0.5.23');b=bundle(tmp_path,args);args['status_bundle']=b
    if damage in ('dependency-hash','missing-record'):
        group=json.loads(b['records_raw'])
        if damage=='missing-record':group['records_base64']=[]
        else:
            v=json.loads(base64.b64decode(group['records_base64'][0]));v['original_dependency_export_sha256']='0'*64
            group['records_base64'][0]=base64.b64encode(producer.canonical(v)+b'\n').decode()
        replace(b,'records',group)
    else:
        e=json.loads(b['envelope_raw'])
        if damage=='binding':e['binding_after_sha256']='0'*64
        else:e['transport_report']['cleanup_errors']=['EXAMPLE-owned-private-cleanup']
        replace(b,'envelope',e)
    result=WorkerReaderOriginalExecutor(**args).prepare(pack.checks['SUP-12'],env,POL);r=result['worker_status_originals']
    expected={'dependency-hash':'worker_reader_status_dependency_original_hash_unmatched',
        'binding':'worker_reader_status_target_binding_unverified','cleanup':'worker_reader_status_transport_or_cleanup_unverified',
        'missing-record':'worker_reader_status_original_detail_missing_or_ambiguous'}[damage]
    assert expected in r['collection_gaps'] and not r['diagnostic_correspondence_complete']
    assert r['records'] or damage=='missing-record'
    assert 'EXAMPLE-owned-private-cleanup' not in repr(r) and not result['whole_check_verified']


def test_independent_error_status_survives_unavailable_dependency_original_without_claiming_correspondence(tmp_path,monkeypatch):
    _,args,_=prepared(tmp_path,monkeypatch,'0.5.23');b=bundle(tmp_path,args,'error')
    r=subject.review_status_original_bundle(b,file_config=json.loads(args['worker_file_config_raw']),
        expected_dependency_export_sha256=None)
    assert r['records'][0]['record']['original_callback_raised']
    assert 'worker_reader_status_original_dependency_unavailable' in r['collection_gaps']
    assert not r['diagnostic_correspondence_complete'] and not r['whole_check_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_status_originals_roundtrip_through_existing_private_factory_Guard_report(version,tmp_path,monkeypatch):
    import test_native_b_reader_worker_originals as old
    original=old.prepared
    def with_status(path,patch,v,*,complete=True):
        env,args,pack=original(path,patch,v,complete=complete);args['status_bundle']=bundle(path,args);return env,args,pack
    monkeypatch.setattr(old,'prepared',with_status)
    old.test_all_originals_factory_and_existing_Guard_path_keep_exact_provenance_and_partial_scope(version,False,tmp_path,monkeypatch)
