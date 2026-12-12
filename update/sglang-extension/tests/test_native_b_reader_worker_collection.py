"""Closed EXAMPLE originals and actual own private files, no engine/parser stand-in.

Typed positive source/body/transport examples test correspondence only. Actual
Linux file read uses the existing worker factory with the native package absent;
its EXAMPLE path override remains unusable for field qualification.
"""
from copy import deepcopy
import base64,json,os,stat,sys,tempfile
from pathlib import Path
import pytest
from guard_sglang.native_b import reader_worker_collection as subject,reader_worker_file as raw
from guard_sglang.native_b import reader_trial_wire as wire,reader_trials,reader_trial_analysis,process_observation
from test_native_b_reader_trials import config,packet
from test_native_b_process import world_process
from test_native_b_worker_dependency_join import example
from test_native_b_reader_worker import setup,typed_export


def wrapped(config,value,identity):
    """EXAMPLE current-generation, private-file and transport shape only."""
    source=raw.canonical(value)+b'\n';context=value['source_context'];start=value['finished_ns']+1
    identity=deepcopy(identity);identity.update(observed_started_ns=start+1,observed_finished_ns=start+2)
    directory=[1,2,context['uid'],stat.S_IFDIR|0o700,1,4096,1,1]
    file=[1,3,context['uid'],stat.S_IFREG|0o600,1,len(source),2,2]
    p={'schema':'guard-sglang-worker-reader-export-file/1','input_sha256':raw.sha(raw.canonical(config)),
       'started_ns':start,'finished_ns':start+3,'observer_before':identity,'observer_after':deepcopy(identity),
       'actor_before':deepcopy(identity),'actor_after':deepcopy(identity),
       'worker_source_before_sha256':raw.WORKER_SOURCE,'worker_source_after_sha256':raw.WORKER_SOURCE,
       'directory_before':directory,'directory_after':directory[:],'file_before':file,'file_after':file[:],
       'filename':f"pid-{context['pid']}-{context['start_ticks']}.jsonl",'original_bytes':len(source),
       'original_sha256':raw.sha(source),'original_base64':base64.b64encode(source).decode(),
       'gaps':[],'last_stage':'complete','EXAMPLE_private_path_override':False,
       'writer_authenticated':False,'whole_check_verified':False}
    return {'source_before_sha256':subject.SOURCE_SHA256,'source_after_sha256':subject.SOURCE_SHA256,
       'stdin_sha256':p['input_sha256'],'binding_before_sha256':config['header_config']['binding_sha256'],
       'binding_after_sha256':config['header_config']['binding_sha256'],'packet':p,
       'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}


def original_world(tmp_path,monkeypatch,version='0.5.23'):
    dep,args=example(tmp_path,monkeypatch,version);cfg=config(version);a=args['config']['artifact_config']
    context=deepcopy(a['expected_context']);identity=deepcopy(world_process()[1]['packet']['observed_identity'])
    identity.update(context=context,source_process_context=deepcopy(context),namespace_pid_chain=[context['pid']])
    f=subject.prepare_worker_header_file_collection(identity,cfg,dependency_config_sha256=raw.sha(raw.canonical(args['config'])))
    export=json.loads(dep);start=export['packet']['finished_ns']+1;p=packet(cfg)
    p.update(context_before=deepcopy(context),context_after=deepcopy(context),started_ns=start+1,finished_ns=start+2)
    value={'schema':'guard-sglang-worker-reader-header-export/1','header_config_sha256':raw.sha(raw.canonical(cfg)),
       'dependency_export_sha256':raw.sha(dep),'dependency_config_sha256':raw.sha(raw.canonical(args['config'])),
       'reader_source_sha256':wire.READER_SOURCE,'sensor_source_sha256':wire.SENSOR_SOURCE,
       'context_source_sha256':wire.BASE_SOURCE,'started_ns':start,'finished_ns':start+3,
       'body_trigger':export['trigger'],'source_context':context,'packet':p,
       'same_sealed_worker_operation_verified':False,'producer_authenticated':False,'whole_check_verified':False}
    return f,wrapped(f,value,identity),dep,args


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exact_originals_recompute_existing_source_body_operation_join_without_whole_promotion(version,tmp_path,monkeypatch):
    cfg,env,dep,args=original_world(tmp_path,monkeypatch,version)
    recipe=subject.worker_header_file_recipe(cfg)
    assert raw.sha(recipe['source'])==subject.SOURCE_SHA256 and not recipe['new_engine_or_GPU_calls']
    result=subject.join_worker_header_originals(env,file_config=cfg,dependency_export_raw=dep,dependency_join_inputs=args)
    assert result['same_sealed_worker_operation_and_file_correspondence_verified']
    review=reader_trial_analysis.project_header_trial(result['trial_envelope'],config=cfg['header_config'])
    assert review['native_header_controls_observed'] and review['data_scope']=='EXAMPLE'
    assert not review['actual_model_consumption_verified'] and not result['producer_authenticated']
    assert not result['whole_check_verified'] and not result['dependency_join']['actual_device_completion_verified']
    assert raw.sha(result['file_collection']['original_raw'])==env['packet']['original_sha256']


@pytest.mark.parametrize('damage',['binding','worker-source','generation','sample-order','clock','file','directory','cleanup','override'])
def test_valid_independent_original_is_retained_without_invalid_collection_qualification(damage,tmp_path,monkeypatch):
    cfg,env,dep,args=original_world(tmp_path,monkeypatch);p=env['packet']
    if damage=='binding':env['binding_after_sha256']='0'*64
    elif damage=='worker-source':p['worker_source_after_sha256']='0'*64
    elif damage=='generation':
        p['actor_after']['context']={**p['actor_after']['context'],'start_ticks':2}
        p['actor_after']['source_process_context']=deepcopy(p['actor_after']['context'])
    elif damage=='sample-order':p['actor_after']['observed_finished_ns']=p['finished_ns']+1
    elif damage=='clock':
        p['observer_after']['context']={**p['observer_after']['context'],'time_offsets_sha256':'0'*64}
        p['observer_after']['source_process_context']=deepcopy(p['observer_after']['context'])
    elif damage=='file':p['file_after'][1]+=1
    elif damage=='directory':p['directory_after'][3]=stat.S_IFDIR|0o755
    elif damage=='cleanup':env['transport_report']['cleanup_errors']=['EXAMPLE-owned-cleanup-unconfirmed']
    else:p['EXAMPLE_private_path_override']=True
    result=subject.join_worker_header_originals(env,file_config=cfg,dependency_export_raw=dep,dependency_join_inputs=args)
    assert result['file_collection']['original_raw'] and result['collection_gaps']
    assert not result['same_sealed_worker_operation_and_file_correspondence_verified']
    assert not reader_trial_analysis.project_header_trial(result['trial_envelope'],config=cfg['header_config'])['collection_usable']


@pytest.mark.parametrize('damage',['physical','pair','END','install','operation'])
def test_private_body_metadata_never_replaces_full_original_source_and_seal_join(damage,tmp_path,monkeypatch):
    cfg,env,dep,args=original_world(tmp_path,monkeypatch);s=args['capture']['projection']['recordings'][0]['summary']
    if damage=='physical':s['physical_process_binding_verified']=False
    elif damage=='pair':s['worker_config_references'][0]['source_pair_verified']=False
    elif damage=='END':s['recording_closed']=False
    elif damage=='install':s['observer_installations']['sglang.srt.model_executor.model_runner']=False
    else:s['worker_config_references'][0]['operation']+=1
    result=subject.join_worker_header_originals(env,file_config=cfg,dependency_export_raw=dep,dependency_join_inputs=args)
    assert result['file_collection']['collection_usable'] and result['file_collection']['worker_export']
    assert not result['same_sealed_worker_operation_and_file_correspondence_verified'] and result['collection_gaps']


@pytest.mark.parametrize('damage',['stage-list','stage-dict','source','extra','raw-hash','filename','scope','config-shape','join-shape'])
def test_bad_wire_and_wrong_scope_are_clean_rejections(damage,tmp_path,monkeypatch):
    cfg,env,dep,args=original_world(tmp_path,monkeypatch)
    if damage=='stage-list':env['packet']['last_stage']=[]
    elif damage=='stage-dict':env['packet']['last_stage']={}
    elif damage=='source':env['source_after_sha256']='0'*64
    elif damage=='extra':env['packet']['unexpected']='EXAMPLE-private'
    elif damage=='raw-hash':env['packet']['original_sha256']='0'*64
    elif damage=='filename':env['packet']['filename']='another.jsonl'
    elif damage=='scope':args['target_sha256']='0'*64
    elif damage=='config-shape':cfg['watch']=[]
    else:args['supplied_review']={}
    with pytest.raises(ValueError):
        subject.join_worker_header_originals(env,file_config=cfg,dependency_export_raw=dep,dependency_join_inputs=args)


def test_bad_compressed_helper_is_a_clean_rejection_not_unpinned_execution():
    identity=world_process()[1]['packet']['observed_identity']
    cfg=subject.prepare_worker_header_file_collection(identity,config(),dependency_config_sha256='f'*64)
    cfg['sources']['wire']=base64.b64encode(b'EXAMPLE-not-a-compressed-source').decode()
    with pytest.raises(ValueError,match='SOURCE_UNVERIFIED'):subject.worker_header_file_recipe(cfg)


def test_unrecognized_original_field_is_not_read_back_as_public_metadata(tmp_path,monkeypatch):
    cfg,env,_,_=original_world(tmp_path,monkeypatch)
    record=json.loads(base64.b64decode(env['packet']['original_base64']))
    record['unexpected']='EXAMPLE-private-not-for-export';source=raw.canonical(record)+b'\n'
    env['packet'].update(original_base64=base64.b64encode(source).decode(),original_bytes=len(source),original_sha256=raw.sha(source))
    with pytest.raises(ValueError,match='EXPORT_UNVERIFIED'):subject.project_worker_header_file(env,config=cfg)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_optional_worker_missing_package_export_reads_only_own_private_file_and_stays_unqualified(version):
    # Native private mode checks cannot be calibrated on Windows DrvFS.
    # Only this owned fixture lives in the platform temporary directory.
    with tempfile.TemporaryDirectory(prefix='byul-b114-owned-') as directory:
        actual_output(version,Path(directory))


def actual_output(version,tmp_path):
    fn,base,header,_,outputs,_=setup(tmp_path,version)
    trigger=typed_export(base);source='1'*64
    fn(raw.canonical(trigger)+b'\n')
    if sys.platform=='linux':
        assert outputs and fn.reader_trial_status['header_exported']
        identity=process_observation.inspect_process(os.getpid())
    else:identity=deepcopy(world_process()[1]['packet']['observed_identity'])
    # Exact fixture source declaration is for this optional boundary example,
    # never a real SGLang model source/approval claim.
    cfg=subject.prepare_worker_header_file_collection(identity,header,dependency_config_sha256='f'*64)
    cfg['expected_model_source_sha256']=source
    asset=tmp_path/'worker.py';asset.write_bytes(Path(subject.__file__).with_name('reader_worker.py').read_bytes())
    if sys.platform=='linux':asset.chmod(0o644)
    if sys.platform=='linux':
        root=tmp_path/'exports';root.mkdir(mode=0o700);directory=root/header['session'];directory.mkdir(mode=0o700)
        context=identity['source_process_context'];path=directory/f"pid-{context['pid']}-{context['start_ticks']}.jsonl"
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'wb') as f:f.write(outputs[0])
        p=raw.collect_worker_header_file(cfg,root=str(root),worker_asset=str(asset))
        assert p['last_stage']=='complete' and not p['gaps'] and p['original_sha256']==raw.sha(outputs[0])
        original=json.loads(base64.b64decode(p['original_base64']))
        assert original['packet']['cases']==[] and original['packet']['gap']
        assert original['packet']['normal_header_processed'] is False
    else:
        p=raw.collect_worker_header_file(cfg)
        assert p['gaps']==['linux_private_reader_support_unavailable'] and p['original_base64'] is None
    env={'source_before_sha256':subject.SOURCE_SHA256,'source_after_sha256':subject.SOURCE_SHA256,
         'stdin_sha256':raw.sha(raw.canonical(cfg)),'binding_before_sha256':header['binding_sha256'],
         'binding_after_sha256':header['binding_sha256'],'packet':p,
         'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}
    view=subject.project_worker_header_file(env,config=cfg)
    assert not view['collection_usable'] and not view['whole_check_verified'] and view['collection_gaps']
