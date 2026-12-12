"""Real stdlib logger + own sideband FS on POSIX, never a SGLang run."""
from copy import deepcopy
import base64,json,os,tempfile,types
from pathlib import Path
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import worker_log_session as host,worker_log_session_observation as raw
from guard_sglang.native_b import worker_error_log_observation as observer,startup_exit_observation as file_helper,process_observation as process
from test_native_b_worker_error_log import example


def world(tmp_path,monkeypatch,version='0.5.23',scope=None):
    native,old,config,_,sink,args=example(tmp_path,monkeypatch,version,scope=scope);old.close()
    if os.name=='posix':config['expected_context']=process.inspect_process(os.getpid())['context']
    template={k:v for k,v in config.items() if k not in ('expected_context','logging_source_bytes','logging_source_sha256')}
    template['schema']='guard-sglang-worker-error-log-template/1'
    params={'observer_module':observer,'observer_source':Path(observer.__file__).read_bytes(),
        'files_module':file_helper,'files_source':Path(file_helper.__file__).read_bytes(),
        'code_digest':args['code_digest'],'context_reader':args['context_reader']}
    return native,config,sink,args,template,params


def collect(config,directory,params):
    packet=raw.collect_worker_log_store(config,directory=directory,**params)
    template={k:v for k,v in config.items() if k not in ('expected_context','logging_source_bytes','logging_source_sha256')}
    template['schema']='guard-sglang-worker-error-log-template/1'
    recipe=host.worker_log_session_contract(template,directory=directory)
    envelope={'source_before_sha256':recipe['asset_sha256'],'source_after_sha256':recipe['asset_sha256'],
        'input_sha256':sha256_hex(canonical_json(config)),'binding_before_sha256':config['binding_sha256'],
        'binding_after_sha256':config['binding_sha256'],'packet':packet,
        'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]},'data_origin':'EXAMPLE'}
    return packet,envelope,host.project_worker_log_session(envelope,config=config,directory=directory)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('normal_return',[False,True])
def test_installer_writes_only_hash_metadata_preserves_native_return_raise_and_existing_sink(version,normal_return,tmp_path,monkeypatch):
    native,config,sink,args,template,params=world(tmp_path,monkeypatch,version)
    with tempfile.TemporaryDirectory(prefix='owned-b66-private-') as directory:
        if os.name!='posix':
            with pytest.raises(ValueError,match='CURRENT_ACTOR_UNVERIFIED'):raw.open_worker_log_store(config,directory=directory,**params)
            assert not list(Path(directory).iterdir());return
        handlers=list(native.logger.handlers);args.pop('on_record')
        resolved,session=raw.install_current_worker_session(template,native,directory=directory,
            **params,key=args['key'],read_file=args['read_file'])
        assert resolved==config
        if normal_return:assert native.run_scheduler_process() is native.sentinel
        else:
            failure=RuntimeError('OWN-native-exception-not-stored');native.raise_native=True;native.sentinel=failure
            with pytest.raises(RuntimeError) as caught:native.run_scheduler_process()
            assert caught.value is failure
        final=session.close();assert not final['gaps'] and final['store_status']['manifest_published']
        assert native.logger.handlers==handlers and not native.logger.filters and len(sink.records)==1
        packet,envelope,result=collect(config,directory,params)
        assert not packet['gaps'] and not result['private_collection_missing'] and len(result['log_review']['records'])==1
        assert result['log_review']['records'][0]['eligible_source_logrecord_filter_fact']
        assert not result['actual_primary_log_sink_write_verified'] and not result['writer_current_generation_verified']
        assert not result['whole_check_verified']
        all_bytes=b''.join(path.read_bytes() for path in Path(directory).iterdir())
        assert b'EXAMPLE-owned-error' not in all_bytes and b'OWN-native-exception' not in all_bytes
        assert args['key'].hex().encode() not in all_bytes
        assert len(list(Path(directory).iterdir()))==2
        assert all(path.stat().st_mode&0o777==0o600 and path.stat().st_nlink==1 for path in Path(directory).iterdir())


@pytest.mark.parametrize('damage',['observer-source','files-source','foreign-helper'])
def test_unverified_module_or_callback_does_not_create_any_output(damage,tmp_path,monkeypatch):
    _,config,_,_,_,params=world(tmp_path,monkeypatch)
    if damage=='observer-source':params['observer_source']+=b'\n'
    if damage=='files-source':params['files_source']+=b'\n'
    if damage=='foreign-helper':
        def foreign(path):raise AssertionError('unknown callback must not be called')
        monkeypatch.setattr(file_helper,'_directory',foreign)
    with tempfile.TemporaryDirectory(prefix='owned-b66-gate-') as directory:
        with pytest.raises(ValueError,match='UNVERIFIED'):raw.open_worker_log_store(config,directory=directory,**params)
        assert not list(Path(directory).iterdir())


@pytest.mark.parametrize('damage',['unknown-raw-field','wrong-object-context','invented-primary-effect','duplicate-sequence'])
def test_invalid_input_or_duplicate_never_overwrites_an_original(damage,tmp_path,monkeypatch):
    native,config,_,args,_,params=world(tmp_path,monkeypatch);packets=[]
    monitor=observer.install(config,native,**{**args,'on_record':packets.append});native.run_scheduler_process();monitor.close()
    with tempfile.TemporaryDirectory(prefix='owned-b66-record-') as directory:
        if os.name!='posix':
            with pytest.raises(ValueError):raw.open_worker_log_store(config,directory=directory,**params)
            return
        store=raw.open_worker_log_store(config,directory=directory,**params);row=deepcopy(packets[0])
        if damage=='unknown-raw-field':row['raw_message']='OWN-must-not-write'
        if damage=='wrong-object-context':row['context']['start_ticks']+=1
        if damage=='invented-primary-effect':row['original_primary_log_sink_write_verified']=True
        if damage=='duplicate-sequence':store.write(row)
        before={p.name:p.read_bytes() for p in Path(directory).iterdir()}
        with pytest.raises(ValueError):store.write(row)
        assert {p.name:p.read_bytes() for p in Path(directory).iterdir()}==before
        store.close(monitor.status())
        packet,_,result=collect(config,directory,params)
        assert packet['gaps'] and result['private_collection_missing'] and not result['whole_check_verified']


def test_missing_manifest_keeps_existing_packet_bytes_without_fake_final_status(tmp_path,monkeypatch):
    native,config,_,args,_,params=world(tmp_path,monkeypatch)
    with tempfile.TemporaryDirectory(prefix='owned-b66-no-manifest-') as directory:
        if os.name!='posix':
            with pytest.raises(ValueError):raw.open_worker_log_store(config,directory=directory,**params)
            return
        store=raw.open_worker_log_store(config,directory=directory,**params)
        monitor=observer.install(config,native,**{**args,'on_record':store.write});native.run_scheduler_process();monitor.close()
        packet,_,result=collect(config,directory,params)
        assert len(result['log_review']['records'])==1 and result['legacy_log_bundle']['envelope']['observer_status'] is None
        assert 'private_store_final_manifest_unavailable' in result['private_collection_missing']
        assert 'worker_error_log_final_status_unavailable' in result['log_review']['missing']
        store.close(monitor.status())


def test_nonempty_directory_refuses_reuse_without_reading_or_modifying_existing_file(tmp_path,monkeypatch):
    _,config,_,_,_,params=world(tmp_path,monkeypatch)
    with tempfile.TemporaryDirectory(prefix='owned-b66-nonempty-') as directory:
        existing=Path(directory)/'preserved.bin';existing.write_bytes(b'OWN-original')
        with pytest.raises(ValueError):raw.open_worker_log_store(config,directory=directory,**params)
        assert existing.read_bytes()==b'OWN-original' and list(Path(directory).iterdir())==[existing]


def test_actual_unsupported_collection_output_is_consumed_as_gap_not_a_success(tmp_path,monkeypatch):
    _,config,_,_,_,params=world(tmp_path,monkeypatch)
    # Explicit platform IO calibration, no fake packet in place of producer.
    real=raw.os;monkeypatch.setattr(raw,'os',types.SimpleNamespace(name='unsupported'))
    packet,envelope,result=collect(config,'/OWN/unsupported',params)
    assert packet['gaps'] and not result['log_review']['records'] and result['private_collection_missing']
    assert not result['whole_check_verified']


def test_late_foreign_file_callback_is_not_called_and_native_behavior_survives(tmp_path,monkeypatch):
    native,config,sink,args,_,params=world(tmp_path,monkeypatch)
    with tempfile.TemporaryDirectory(prefix='owned-b66-late-helper-') as directory:
        if os.name!='posix':
            with pytest.raises(ValueError):raw.open_worker_log_store(config,directory=directory,**params)
            return
        store=raw.open_worker_log_store(config,directory=directory,**params)
        monitor=observer.install(config,native,**{**args,'on_record':store.write});calls=[]
        def foreign(path):calls.append(True);raise AssertionError('foreign callback must stay untouched')
        monkeypatch.setattr(file_helper,'_directory',foreign)
        assert native.run_scheduler_process() is native.sentinel and len(sink.records)==1
        assert not calls and not list(Path(directory).iterdir())
        assert monitor.status()['last_gap']=='observation_or_export_unavailable'
        monitor.close()
        with pytest.raises(ValueError):store.close(monitor.status())
        assert file_helper._directory is foreign and not calls


@pytest.mark.parametrize('damage',['source','file-mode','sequence','invented-current-writer','extra-wire'])
def test_changed_source_file_identity_or_invented_actor_is_not_promoted(damage,tmp_path,monkeypatch):
    native,config,_,args,template,params=world(tmp_path,monkeypatch)
    with tempfile.TemporaryDirectory(prefix='owned-b66-wire-') as directory:
        if os.name!='posix':
            with pytest.raises(ValueError):raw.open_worker_log_store(config,directory=directory,**params)
            return
        config,session=raw.install_current_worker_session(template,native,directory=directory,
            **params,key=args['key'],read_file=args['read_file'])
        native.run_scheduler_process();session.close();_,envelope,_=collect(config,directory,params)
        if damage=='source':envelope['source_after_sha256']['worker_error_log_observation.py']='0'*64
        if damage=='file-mode':envelope['packet']['records'][0]['identity'][3]=0o100644
        if damage=='sequence':
            row=envelope['packet']['records'][0];row['sequence']=2;row['name']=row['name'].removesuffix('1.jsonl')+'2.jsonl'
        if damage=='invented-current-writer':envelope['packet']['writer_current_generation_verified']=True
        if damage=='extra-wire':envelope['packet']['raw_payload']='OWN-never-accepted'
        with pytest.raises(ValueError):host.project_worker_log_session(envelope,config=config,directory=directory)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_private_store_originals_reach_existing_normal_EVD_RES_RPT_without_format_change(version,tmp_path,monkeypatch):
    from guard.models import Evidence,ExecStatus
    from guard.executors.base import DraftArtifact
    from guard.core.select import select
    from guard.core.run import _normalize
    from guard.core.judge import judge_plan
    from guard.core.report import build_report
    from guard.store import Store
    from tests.builders import T0
    from test_native_b_normal_episode import setup,VALUES
    from guard_sglang.native_b import normal_episode
    from guard_sglang.native_b.normal_episode_executor import NormalStartupEpisodeExecutor
    selected=tmp_path/'selection';selected.mkdir()
    pack,check,env,policy,previous,files=setup(selected,monkeypatch,version)
    preparation=json.loads(files['normal-episode-input.json'])['preparation']
    cli=json.loads(files['normal-cli-envelope.json']);cli['records_raw']=files['normal-cli-original.jsonl']
    native,config,_,args,template,params=world(tmp_path/'logger',monkeypatch,version,scope=preparation)
    with tempfile.TemporaryDirectory(prefix='owned-b66-report-') as directory:
        if os.name!='posix':
            with pytest.raises(ValueError):raw.open_worker_log_store(config,directory=directory,**params)
            return
        config,session=raw.install_current_worker_session(template,native,directory=directory,
            **params,key=args['key'],read_file=args['read_file'])
        assert native.run_scheduler_process() is native.sentinel;session.close()
        packet,envelope,result=collect(config,directory,params)
        bundle=result['legacy_log_bundle']
        archive=normal_episode.normal_startup_evidence_files(cli,preparation=preparation,worker_error_log_bundles=[bundle])
        payloads={normal_episode.RECEIPT:archive['receipt_raw'],**archive['private_files']}
        runtime=NormalStartupEpisodeExecutor(payloads,receipt_sha256=sha256_hex(archive['receipt_raw']),
            expected_scope=previous.expected_scope,policy_values_sha256=previous.policy_values_sha256)
        def own_io(workdir):
            Path(workdir).mkdir(parents=True,exist_ok=True);saved=[]
            for name,data in payloads.items():
                p=Path(workdir)/name;p.write_bytes(data);saved.append(DraftArtifact(name=name,path=p,collector='OWN-B66-original-IO-double'))
            return saved
        monkeypatch.setattr(runtime,'_persist',own_io)
        draft=runtime.run(check,env,VALUES,None,tmp_path/'draft');assert draft.status==ExecStatus.ABORTED
        store=Store(tmp_path/'store');store.put(env);store.put(policy);plan=select(pack,[env],policy);store.put(plan);artifacts=[]
        for item in draft.artifacts:
            saved=store.put_artifact(item.path.read_bytes());artifacts.append({'name':item.name,'path':saved.path,'sha256':saved.sha256,
                'bytes':saved.bytes,'collector':item.collector,'collected_at':T0})
        evidence=Evidence(id='EVD-B66-'+version.replace('.',''),created_at=T0,data_origin=draft.data_origin,plan=plan.ref(),check_id=check.id,
            side='single',environment=env.ref(),execution={'status':draft.status,'abort_reason':draft.abort_reason},artifacts=artifacts,**_normalize(check,draft)).seal()
        store.put(evidence);results=judge_plan(store,pack,plan,T0,evidence=[evidence])
        report=build_report(store,pack,plan,T0,evidence=[evidence],judged=results)
        assert evidence.hash_ok() and report.hash_ok() and results[0].verdicts.security.value!='PASS'
        assert 'CONFIRMED_VIOLATION' not in results[0].security_failure_tags
        step=next(s for s in evidence.observations['activation_steps'].value if s['component']=='source_worker_hash_only_error_log_records')
        assert len(step['observations'][0]['log']['records'])==1
        assert not step['observations'][0]['original_primary_log_sink_write_verified']
        assert 'worker_error_log_matching_source_worker_original_unobserved' in evidence.observations['activation_missing'].value
