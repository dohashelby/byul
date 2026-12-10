"""Owned parser/pipe fixtures -> installed archive/executor/Guard; no engine."""
import base64,json
from copy import deepcopy
from pathlib import Path
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import normal_episode,parser_evidence,parser_effects,stderr_pipe,process_observation,process_analysis
from test_native_b_stderr_pipe import frame
from test_native_b_normal_episode import example as normal_example


def selected(tmp_path,monkeypatch,version,case):
    reject=tmp_path/'reject';reject.mkdir()
    prep,cli,cfg,env,exit_bundle=frame(reject,monkeypatch,version)
    if case=='normal_start':
        normal=tmp_path/'normal';normal.mkdir();cli,kwargs,_,_=normal_example(normal,monkeypatch,version,components=False);prep=kwargs['preparation']
        rows=[json.loads(row) for row in cli['records_raw'].splitlines()];first,last=rows[0]['monotonic_ns'],rows[-1]['monotonic_ns']
        actor=deepcopy(cli['actor_before']);context=rows[0]['payload']['context']
        cfg=stderr_pipe.prepare_stderr_pipe(prep,case=case,context=context,pipe_identity=cfg['pipe_identity'],timeout_ms=100)
        watch=process_observation.prepare_watch_input(actor,version=version,**{k:prep[k] for k in ('environment_sha256','target_sha256','binding_sha256','attempt_sha256')},timeout_ms=100)
        recipe=process_analysis.process_watch_contract(watch);ex=exit_bundle['envelope'];exit_bundle['config']=watch
        ex.update(source_before_sha256=recipe['source_sha256'],source_after_sha256=recipe['source_sha256'],stdin_sha256=recipe['stdin_sha256'],binding_before_sha256=prep['binding_sha256'],binding_after_sha256=prep['binding_sha256'])
        observer={**context,'pid':context['pid']+1};ex.update(observer_before=observer,observer_after=deepcopy(observer))
        ex['packet'].update(**{k:watch[k] for k in ('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256')},observed_identity=actor,observer_context=observer,watch_started_ns=first-30,watch_finished_ns=last+5,exit_between_monotonic_ns=[last+2,last+3])
        packet=env['packet'];packet.update(input_sha256=sha256_hex(canonical_json(cfg)),started_ns=first-5,finished_ns=last+10,total_bytes=0,retained_bytes=0,omitted_bytes=0,raw_base64='',retained_sha256=sha256_hex(b''),complete_stream_sha256=sha256_hex(b''))
        before=deepcopy(actor);before.update(context=observer,source_process_context=observer,namespace_pid_chain=[observer['pid']],observed_started_ns=first-20,observed_finished_ns=first-10)
        after=deepcopy(before);after.update(observed_started_ns=last+11,observed_finished_ns=last+12)
        env.update(stdin_sha256=packet['input_sha256'],binding_before_sha256=prep['binding_sha256'],binding_after_sha256=prep['binding_sha256'],reader_before=before,reader_after=after)
    return cli,{'preparation':prep,'exit_bundle':exit_bundle,'stderr_pipe_bundle':{'config':cfg,'envelope':env}}


def pack(case,cli,kwargs):
    if case=='normal_start':
        result=normal_episode.normal_startup_evidence_files(cli,**kwargs)
        files={normal_episode.RECEIPT:result['receipt_raw'],**result['private_files']}
        replay=normal_episode.replay_normal_startup_files(files,receipt_sha256=sha256_hex(result['receipt_raw']))
    else:
        result=parser_evidence.configuration_episode_evidence_files(cli,**kwargs)
        files={'episode-receipt.json':result['receipt_raw'],**result['private_files']}
        replay=parser_evidence.replay_configuration_episode_files(files,receipt_sha256=sha256_hex(result['receipt_raw']))
    return result,files,replay


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('case',['normal_start','configuration_parse_rejection'])
def test_full_pipe_original_and_independent_exit_survive_episode_not_just_derived_error(version,case,tmp_path,monkeypatch):
    cli,kwargs=selected(tmp_path,monkeypatch,version,case);original=deepcopy(kwargs['stderr_pipe_bundle'])
    result,files,replay=pack(case,cli,kwargs)
    assert json.loads(files['selected-stderr-pipe-original.json'])==original
    assert replay['review']==result['review'];fact=replay['review']['facts']['independent_selected_cli_stderr']
    assert fact['collection_usable'] and fact['details_complete']
    assert fact['original_bundle_sha256']==sha256_hex(canonical_json(original))
    assert 'error_original' not in fact and not fact['writer_and_selected_child_routing_authenticated']
    assert not fact['resource_cleanup_verified'] and not replay['whole_check_verified']
    if case=='normal_start':
        assert result['receipt']['schema']==normal_episode.PIPE_SCHEMA and not result['receipt']['structured_originals_only']
        assert fact['total_bytes']==0 and replay['review']['facts']['error_correspondence'] is None
    else:assert replay['review']['facts']['error_correspondence']['same_actor_attempt_fixed_diagnostic_correspondence']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['origin','arguments','actor','missing-exit','foreign-executable','extra','different-error'])
def test_incompatible_origin_actor_or_error_is_rejected_without_synthetic_replacement(version,damage,tmp_path,monkeypatch):
    cli,kwargs=selected(tmp_path,monkeypatch,version,'configuration_parse_rejection');bundle=kwargs['stderr_pipe_bundle']
    if damage=='origin':bundle['envelope']['data_origin']='FIELD_CANDIDATE'
    elif damage=='arguments':bundle['config']['arguments_sha256']='0'*64
    elif damage=='actor':bundle['config']['context']['start_ticks']+=1
    elif damage=='missing-exit':kwargs['exit_bundle']=None
    elif damage=='foreign-executable':
        kwargs['exit_bundle']['config']['expected']['executable_inode']+=1
        kwargs['exit_bundle']['envelope']['packet']['observed_identity']['executable_inode']+=1
    elif damage=='extra':bundle['review']={'whole_check_verified':True}
    else:
        provided=stderr_pipe.project_stderr_pipe(bundle['envelope'],config=bundle['config'],preparation=kwargs['preparation'],case='configuration_parse_rejection',exit_bundle=kwargs['exit_bundle'])['error_original']
        provided['capture_complete']=False;kwargs['error_original']=provided
    with pytest.raises(ValueError):pack('configuration_parse_rejection',cli,kwargs)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['EOF','cleanup','target'])
def test_incomplete_collection_preserves_entire_private_original_and_missing_qualification(version,damage,tmp_path,monkeypatch):
    cli,kwargs=selected(tmp_path,monkeypatch,version,'configuration_parse_rejection');env=kwargs['stderr_pipe_bundle']['envelope']
    if damage=='EOF':env['packet'].update(EOF_observed=False,complete_stream_sha256=None)
    elif damage=='cleanup':env['transport_report']['cleanup_errors']=['OWNED_DESCRIPTOR_CLOSE_UNCONFIRMED']
    else:env['binding_after_sha256']='0'*64
    result,files,replay=pack('configuration_parse_rejection',cli,kwargs)
    fact=replay['review']['facts']['independent_selected_cli_stderr']
    assert fact['missing'] and not fact['collection_usable'] and not fact['details_complete']
    assert json.loads(files['selected-stderr-pipe-original.json'])==kwargs['stderr_pipe_bundle']
    assert not replay['review']['facts']['error_correspondence']['same_actor_attempt_fixed_diagnostic_correspondence']
    assert not replay['whole_check_verified']


@pytest.mark.parametrize('case',['normal_start','configuration_parse_rejection'])
@pytest.mark.parametrize('damage',['missing','changed','schema'])
def test_replay_rejects_missing_changed_or_misclassified_private_original(case,damage,tmp_path,monkeypatch):
    cli,kwargs=selected(tmp_path,monkeypatch,'0.5.23',case);result,files,_=pack(case,cli,kwargs)
    name='selected-stderr-pipe-original.json'
    if damage=='missing':files.pop(name)
    elif damage=='changed':files[name]+=b' '
    else:
        receipt_name=normal_episode.RECEIPT if case=='normal_start' else 'episode-receipt.json'
        receipt=json.loads(files[receipt_name]);receipt['schema']='unrecognized';files[receipt_name]=canonical_json(receipt)
    fn=normal_episode.replay_normal_startup_files if case=='normal_start' else parser_evidence.replay_configuration_episode_files
    with pytest.raises(ValueError,match='ARCHIVE_UNVERIFIED'):fn(files,receipt_sha256=sha256_hex(result['receipt_raw']))


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_v2_explicit_pipe_uses_existing_private_reader_modes_and_v1_default_stays_structured(version,tmp_path,monkeypatch):
    from guard_sglang.native_b import episode_files
    from test_native_b_episode_executor import posix_double
    cli,kwargs=selected(tmp_path,monkeypatch,version,'normal_start');result,files,_=pack('normal_start',cli,kwargs)
    fake,fds,closed=posix_double(files);monkeypatch.setattr(episode_files,'os',fake)
    read=episode_files.read_normal_startup_directory(tmp_path/'private',receipt_sha256=sha256_hex(result['receipt_raw']))
    assert read['private_file_boundary_verified'] and set(fds)==set(closed)
    kwargs.pop('stderr_pipe_bundle');default=normal_episode.normal_startup_evidence_files(cli,**kwargs)
    assert default['receipt']['schema']==normal_episode.SCHEMA and default['receipt']['structured_originals_only']
    assert 'selected-stderr-pipe-original.json' not in default['private_files']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('case',['normal_start','configuration_parse_rejection'])
def test_selected_private_pipe_reaches_existing_Guard_EVD_RES_RPT_as_partial(version,case,tmp_path,monkeypatch):
    from guard.models import Evidence,ExecStatus
    from guard.executors.base import DraftArtifact
    from guard.core.select import select
    from guard.core.run import _normalize
    from guard.core.judge import judge_plan
    from guard.core.report import build_report
    from guard.store import Store
    from tests.builders import T0
    from guard_sglang.native_b.episode_executor import ConfigurationEpisodeExecutor
    from guard_sglang.native_b.normal_episode_executor import NormalStartupEpisodeExecutor
    from test_native_b_normal_episode import setup as normal_setup
    from test_native_b_episode_executor import setup as rejection_setup,VALUES
    directory=tmp_path/'policy';directory.mkdir()
    helper=normal_setup if case=='normal_start' else rejection_setup
    pack_def,check,env,policy,previous,_=helper(directory,monkeypatch,version)
    capture=tmp_path/'capture';capture.mkdir();cli,kwargs=selected(capture,monkeypatch,version,case)
    result,files,_=pack(case,cli,kwargs)
    factory=NormalStartupEpisodeExecutor if case=='normal_start' else ConfigurationEpisodeExecutor
    runtime=factory(files,receipt_sha256=sha256_hex(result['receipt_raw']),expected_scope=previous.expected_scope,policy_values_sha256=previous.policy_values_sha256)
    def own_io(workdir):
        Path(workdir).mkdir(parents=True,exist_ok=True);items=[]
        for name,data in files.items():
            p=Path(workdir)/name;p.write_bytes(data);items.append(DraftArtifact(name=name,path=p,collector='OWN-B81-private-IO-calibration'))
        return items
    monkeypatch.setattr(runtime,'_persist',own_io)
    draft=runtime.run(check,env,VALUES,None,tmp_path/'draft');assert draft.status==ExecStatus.ABORTED
    db=Store(tmp_path/'store');db.put(env);db.put(policy);plan=select(pack_def,[env],policy);db.put(plan);artifacts=[]
    for item in draft.artifacts:
        saved=db.put_artifact(item.path.read_bytes());artifacts.append({'name':item.name,'path':saved.path,'sha256':saved.sha256,'bytes':saved.bytes,'collector':item.collector,'collected_at':T0})
    evidence=Evidence(id='EVD-B81-'+version.replace('.','')+case[0],created_at=T0,data_origin=draft.data_origin,plan=plan.ref(),check_id=check.id,side='single',environment=env.ref(),execution={'status':draft.status,'abort_reason':draft.abort_reason},artifacts=artifacts,**_normalize(check,draft)).seal()
    db.put(evidence);judged=judge_plan(db,pack_def,plan,T0,evidence=[evidence]);report=build_report(db,pack_def,plan,T0,evidence=[evidence],judged=judged)
    assert evidence.hash_ok() and report.hash_ok() and judged[0].verdicts.security.value!='PASS'
    assert 'CONFIRMED_VIOLATION' not in judged[0].security_failure_tags
    step=next(s for s in evidence.observations['activation_steps'].value if s['component']=='independent_selected_cli_stderr_collection')
    fact=step['observations'];assert fact['original_bundle_sha256'] and fact['details_complete']
    assert not fact['writer_and_selected_child_routing_authenticated'] and not fact['resource_cleanup_verified']
    assert 'error_original' not in fact and 'raw_base64' not in canonical_json(evidence.model_dump(mode='json')['observations']).decode()


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_fixed_unsupported_reader_output_survives_archive_without_an_error_or_ready_fallback(version,tmp_path,monkeypatch):
    import types
    from guard_sglang.native_b import stderr_pipe_observation as raw
    cli,kwargs=selected(tmp_path,monkeypatch,version,'configuration_parse_rejection');bundle=kwargs['stderr_pipe_bundle']
    # Direct calibration of the real unsupported branch; no borrowed live FD
    # and no invented successful EOF/exit/source record replace its packet.
    monkeypatch.setattr(raw,'sys',types.SimpleNamespace(platform='unsupported'))
    bundle['envelope']['packet']=raw.observe(bundle['config'],3)
    result,files,replay=pack('configuration_parse_rejection',cli,kwargs)
    fact=replay['review']['facts']['independent_selected_cli_stderr']
    assert 'linux_pipe_poll_unavailable' in fact['missing'] and not fact['collection_usable']
    assert fact['total_bytes']==0 and not fact['details_complete']
    assert replay['review']['facts']['error_correspondence'] is None
    assert json.loads(files['selected-stderr-pipe-original.json'])==bundle and not replay['whole_check_verified']
