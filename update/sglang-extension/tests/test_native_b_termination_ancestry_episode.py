"""Actual OWN bridge bytes + typed kernel/transport fixture -> existing Guard.

Independent kernel, source-install and target statements below are EXAMPLE
fixtures. No installed SGLang, actual stop/resource release or GPU is tested.
"""
import json,time,os,base64
from copy import deepcopy
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import initialization,termination,normal_episode,termination_ancestry as bridge
from guard_sglang.native_b import termination_ancestry_observation as raw
from test_native_b_termination_ancestry import setup as source_world,attach,SOURCE,UTILITY
import test_native_b_normal_episode as normal
import test_native_b_parser_effects as fixture
import test_native_b_startup_exit as startup_fixture

BASE_EXAMPLE=normal.example


def wire(receipt,events,context,*,cause):
    profile=initialization.cause_source_profile(receipt['version']) if cause else termination.release(receipt['version'])
    header={'schema':'guard-sglang-startup-cause-events/1' if cause else 'guard-sglang-native-termination-events/1',
        'profile':receipt['profile'],'commit':profile['source_commit'],'session':receipt['session'],
        'settings_sha256':receipt['assets']['initialization-settings.json' if cause else 'termination-settings.json']['sha256'],
        'sensor_sha256':receipt['assets']['guard_initialization_cause_sensor.py' if cause else 'guard_termination_sensor.py']['sha256'],
        'context':deepcopy(context),'producer_authenticated':False}
    rows=[('START',header,events[0][2]-1),*events,('END',{'reason':'SEALED'},time.monotonic_ns())]
    result=b'';previous='0'*64
    for seq,(event,payload,stamp) in enumerate(rows):
        line=canonical_json({'seq':seq,'event':event,'payload':payload,'monotonic_ns':stamp,'previous_sha256':previous})+b'\n'
        result+=line;previous=sha256_hex(line)
    return result


def example(tmp_path,monkeypatch,version='0.5.23',components=True,partial_export=False):
    cli,kwargs,_,_=BASE_EXAMPLE(tmp_path,monkeypatch,version,components=False)
    folder=tmp_path/'source';folder.mkdir();values=source_world(folder,monkeypatch,version)
    cause,term,cb,tb,co,to,node,te,error,result,assets,tr,se,params=values
    out=[]
    def emit(context,line):
        if partial_export and json.loads(line)['sequence']==1:raise OSError('OWN-export-not-confirmed')
        out.append(line)
    handle=attach(values,emit)
    assert node.run_scheduler_process(None,None,0,0,0,None) is result
    status=handle.close()
    profile=initialization.cause_source_profile(version)
    profile['sources'][raw.SCHEDULER.replace('.','/')+'.py']={'size':len(SOURCE),'sha256':sha256_hex(SOURCE)}
    profile['sources']['sglang/utils.py']={'size':len(UTILITY),'sha256':sha256_hex(UTILITY)}
    monkeypatch.setattr(initialization,'cause_source_profile',lambda v:deepcopy(profile))
    tp=termination.release(version)
    tp['sources'][raw.SCHEDULER.replace('.','/')+'.py']={'size':len(SOURCE),'sha256':sha256_hex(SOURCE)}
    monkeypatch.setattr(termination,'release',lambda v:deepcopy(tp))
    key=canonical_json({'schema':'guard-sglang-startup-cause-key/1','key_hex':params['key'].hex()})
    sr=initialization._cause_receipt(version,co.config['session'],assets,
        {'startup-cause-key.json':{'bytes':len(key),'sha256':sha256_hex(key)}})
    context=params['context_reader']()
    sw=wire(sr,se,context,cause=True);tw=wire(tr,te,context,cause=False)
    monkeypatch.setattr(startup_fixture,'produce',lambda *a,**k:(sr,{},None,sw,[],None,None,[]))
    monkeypatch.setattr(fixture,'termination_produce',lambda *a,**k:(tr,tw,[],[],[],None,None))
    worker=fixture.worker_bundle(tmp_path/'worker',monkeypatch,kwargs['preparation'])
    stopped=fixture.termination_bundle(tmp_path/'term',monkeypatch,kwargs['preparation'])
    # This is an explicit typed same-exit witness, not a kernel measurement.
    final=max(worker['envelope']['packet']['finished_ns'],stopped['envelope']['packet']['finished_ns'])+100
    p=stopped['envelope']['packet'];p['exit_between_monotonic_ns'][1]=final
    p.update(read_started_ns=final+1,read_finished_ns=final+2,finished_ns=final+3)
    recipe=bridge.termination_ancestry_contract(sr,tr,expected_context=context,
        **{k:kwargs['preparation'][k] for k in bridge.SCOPE})
    config=recipe['config'];envelope={'source_before_sha256':recipe['source_sha256'],
        'source_after_sha256':recipe['source_sha256'],'input_sha256':recipe['input_sha256'],
        'binding_before_sha256':config['binding_sha256'],'binding_after_sha256':config['binding_sha256'],
        'records_raw':b''.join(out),'observer_status':status,
        'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]},'data_origin':'EXAMPLE'}
    kwargs.update(worker_bundles=[worker],termination_bundles=[stopped],
        termination_ancestry_bundles=[{'config':config,'envelope':envelope}])
    bundle=normal_episode.normal_startup_evidence_files(cli,**kwargs)
    files={normal_episode.RECEIPT:bundle['receipt_raw'],**bundle['private_files']}
    return cli,kwargs,bundle,files


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_producer_default_supported_or_unsupported_bytes_reach_archive_and_consumer(version,tmp_path,monkeypatch):
    _,kwargs,bundle,files=example(tmp_path,monkeypatch,version)
    replay=normal_episode.replay_normal_startup_files(files,receipt_sha256=sha256_hex(bundle['receipt_raw']))
    assert replay['review']==bundle['review']
    reviews=bundle['review']['facts']['termination_execution_ancestry'];assert len(reviews)==1
    assert len(reviews[0]['records'])==2
    assert all(row['qualified_same_source_invocation_correspondence'] is (os.name=='posix') for row in reviews[0]['records'])
    assert not reviews[0]['actual_error_or_stop_cause_verified'] and not reviews[0]['resource_reclamation_verified']
    assert not bundle['review']['whole_check_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_producer_source_metadata_reaches_unchanged_Guard_evd_res_rpt(version,tmp_path,monkeypatch):
    monkeypatch.setattr(normal,'example',example)
    normal.test_normal_originals_reach_unmodified_guard_EVD_RES_report_as_partial_not_normal_control_success(tmp_path,monkeypatch,version)
    review=json.loads((tmp_path/'draft/normal-episode-review.json').read_bytes())
    assert review['facts']['termination_execution_ancestry'][0]['records']
    assert not review['observations']['activation_scope_complete']['value']


@pytest.mark.parametrize('damage',['source','context','attempt','receipt','duplicate','effect','status','exit-window'])
def test_wrong_binding_or_incomplete_export_never_becomes_same_invocation_or_cleanup(damage,tmp_path,monkeypatch):
    cli,kwargs,bundle,files=example(tmp_path,monkeypatch)
    selected=kwargs['termination_ancestry_bundles'][0]
    if damage=='source':selected['envelope']['source_after_sha256']='0'*64
    elif damage=='context':selected['config']['expected_context']['start_ticks']+=1
    elif damage=='attempt':selected['config']['attempt_sha256']='0'*64
    elif damage=='receipt':selected['config']['startup_receipt_sha256']='0'*64
    elif damage=='duplicate':kwargs['termination_ancestry_bundles'].append(deepcopy(selected))
    elif damage=='effect':
        rows=[json.loads(v) for v in selected['envelope']['records_raw'].splitlines()]
        rows[0]['resource_reclamation_verified']=True
        selected['envelope']['records_raw']=b''.join(raw.canonical(v)+b'\n' for v in rows)
    elif damage=='status':selected['envelope']['observer_status'].update(active=True,owned_instance_callback_present=True)
    else:
        envelope=kwargs['termination_bundles'][0]['envelope'];packet=envelope['packet']
        interval=packet['exit_between_monotonic_ns']
        lower=kwargs['worker_bundles'][0]['envelope']['packet']['watch_packet']['exit_between_monotonic_ns'][1]+10
        interval[0]=lower
        arm=json.loads(envelope['arm_raw']);arm.update(first_check_started_ns=lower,first_check_finished_ns=lower+1,
            expires_ns=lower+80000000)
        envelope['arm_raw']=canonical_json(arm)+b'\n';packet['arm_sha256']=sha256_hex(envelope['arm_raw'])
    if damage in ('status','exit-window'):
        result=normal_episode.normal_startup_evidence_files(cli,**kwargs)['review']
        linked=result['facts']['termination_execution_ancestry'][0]
        assert linked['missing'] and not any(p['qualified_same_source_invocation_correspondence'] for p in linked['records'])
        assert not result['whole_check_verified']
    else:
        with pytest.raises(ValueError):normal_episode.normal_startup_evidence_files(cli,**kwargs)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_sealed_startup_prefix_does_not_require_a_fabricated_future_process_end(version,tmp_path,monkeypatch):
    cli,kwargs,_,_=example(tmp_path,monkeypatch,version)
    packet=kwargs['worker_bundles'][0]['envelope']['packet']
    original=base64.b64decode(packet['recording_base64']);rows=[json.loads(v) for v in original.splitlines()]
    rows=[v for v in rows if v['event'] not in ('SG_INIT_PROCESS_END','END')]
    before='0'*64;content=b''
    for seq,row in enumerate(rows):
        row.update(seq=seq,previous_sha256=before);line=canonical_json(row)+b'\n';content+=line;before=sha256_hex(line)
    packet.update(recording_base64=base64.b64encode(content).decode(),recording_bytes=len(content),recording_sha256=sha256_hex(content))
    packet['file_identity_after'][5]=len(content)
    result=normal_episode.normal_startup_evidence_files(cli,**kwargs)['review']
    review=result['facts']['termination_execution_ancestry'][0]
    assert 'ancestry_source_process_end_unobserved' in review['missing']
    assert all(not r['source_process_end_observed'] for r in review['records'])
    assert all(r['qualified_same_source_invocation_correspondence'] is (os.name=='posix') for r in review['records'])
    assert not result['whole_check_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_missing_sideband_detail_preserves_independently_matched_present_return(version,tmp_path,monkeypatch):
    _,kwargs,bundle,files=example(tmp_path,monkeypatch,version,partial_export=True)
    review=bundle['review']['facts']['termination_execution_ancestry'][0]
    record,=review['records']
    assert record['sequence']==2 and record['termination_phase']=='RETURN'
    assert record['qualified_same_source_invocation_correspondence'] is (os.name=='posix')
    assert 'ancestry_export_sequence_incomplete' in review['missing']
    assert 'ancestry_export_or_finalization_incomplete' in review['missing']
    assert not review['whole_check_verified']
    assert normal_episode.replay_normal_startup_files(files,receipt_sha256=sha256_hex(bundle['receipt_raw']))['review']==bundle['review']
