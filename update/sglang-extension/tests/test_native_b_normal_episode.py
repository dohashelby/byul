"""Own structured source observers -> normal archive -> original Guard, EXAMPLE."""
from copy import deepcopy
from pathlib import Path
import json
import pytest
from guard.models import canonical_json,sha256_hex,load_pack,DataOrigin,Evidence,ExecStatus
from guard.executors.base import DraftArtifact
from guard.core.select import select
from guard.core.run import _normalize
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from tests.builders import environment,policy,T0
from guard_sglang.native_b import normal_episode as archive,normal_episode_executor as runtime
from guard_sglang.native_b import parser_effects,parser_evidence,startup_inputs,episode_files
from guard_sglang.native_b.episode_executor import SCOPE_KEYS
from test_native_b_parser_support import world,envelope,ARGS
from test_native_b_parser_effects import worker_bundle,termination_bundle
from test_native_b_episode_executor import VALUES,posix_double

ROOT=Path(__file__).resolve().parents[2]


def example(tmp_path,monkeypatch,version='0.5.23',components=True):
    prep,recipe,probe,server,plugin,actor,_,sentinel,_,_=world(tmp_path,monkeypatch,version,case='normal_start')
    assert server.prepare_server_args(ARGS) is sentinel
    cli=envelope(recipe,probe,actor,prep)
    kwargs={'preparation':prep}
    if components:
        worker=worker_bundle(tmp_path/'worker',monkeypatch,prep)
        # These are explicit synthetic kernel-watch times, not engine/OS
        # observations. Place the exit window after the actual own journal's
        # last event, with deterministic margins (not wall-clock scheduling).
        packet=worker['envelope']['packet'];watch=packet['watch_packet']
        exit_lower=max(watch['watch_started_ns']+1,packet['read_started_ns']-3)
        exit_upper=max(exit_lower+1,packet['read_started_ns']-2)
        watch.update(exit_between_monotonic_ns=[exit_lower,exit_upper],watch_finished_ns=exit_upper+1)
        packet.update(read_started_ns=exit_upper+2,read_finished_ns=exit_upper+4,finished_ns=exit_upper+5)
        kwargs.update(worker_bundles=[worker],
            termination_bundles=[termination_bundle(tmp_path/'term',monkeypatch,prep)])
    result=archive.normal_startup_evidence_files(cli,**kwargs)
    files={archive.RECEIPT:result['receipt_raw'],**result['private_files']}
    return cli,kwargs,result,files


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('components',[True,False])
def test_normal_actual_parser_worker_and_termination_originals_replay_without_rejection_or_cleanup_promotion(tmp_path,monkeypatch,version,components):
    cli,kwargs,bundle,files=example(tmp_path,monkeypatch,version,components)
    replay=archive.replay_normal_startup_files(files,receipt_sha256=sha256_hex(bundle['receipt_raw']))
    review=replay['review'];assert review==bundle['review']
    assert review['facts']['cli']['case']=='normal_start'
    assert 'independent_protected_same_cause_error_original' not in review['missing']
    assert 'actual_normal_component_ready_state_and_log_correspondence' in review['missing']
    assert not review['facts']['normal_inference_control_verified'] and review['facts']['normal_parser_return_is_not_worker_ready']
    assert not review['whole_check_verified'] and not review['observations']['activation_scope_complete']['value']
    assert not any('stderr' in name for name in files)
    if components:
        assert review['facts']['worker_states'][0]['source_stage_raises']
        assert 'same_attempt_worker_failure_log_and_actual_cause_correspondence' in review['missing']
        assert review['facts']['termination_states'][0]['same_worker_source_release_and_kernel_exit_observed']
        assert not review['facts']['termination_states'][0]['resource_reclamation_verified']


@pytest.mark.parametrize('damage',['receipt','raw','review','extra','origin','case','worker-attempt'])
def test_changed_raw_scope_or_cross_case_input_rejects_without_repair(tmp_path,monkeypatch,damage):
    cli,kwargs,bundle,files=example(tmp_path,monkeypatch)
    if damage=='worker-attempt':
        kwargs['worker_bundles'][0]['config']['watch']['attempt_sha256']='0'*64
        with pytest.raises(ValueError):archive.normal_startup_evidence_files(cli,**kwargs)
        return
    if damage=='case':
        with pytest.raises(ValueError):parser_effects.review_configuration_episode(cli,**kwargs)
        return
    changed=dict(files)
    if damage=='receipt':changed[archive.RECEIPT]+=b' '
    if damage=='raw':changed['normal-cli-original.jsonl']+=b'EXAMPLE'
    if damage=='review':changed['normal-episode-review.json']=b'{}'
    if damage=='extra':changed['unexpected.bin']=b'EXAMPLE'
    if damage=='origin':
        value=json.loads(changed['normal-cli-envelope.json']);value['data_origin']='FIELD_CANDIDATE'
        changed['normal-cli-envelope.json']=canonical_json(value)
    with pytest.raises(ValueError,match='ARCHIVE_UNVERIFIED'):
        archive.replay_normal_startup_files(changed,receipt_sha256=sha256_hex(bundle['receipt_raw']))


def setup(tmp_path,monkeypatch,version):
    pack=load_pack(ROOT/'packs/PACK-BASELINE');check=pack.checks['OBS-02']
    env=environment(engine={'name':'sglang','version':version},model={'id':startup_inputs.MODEL,
        'revision':startup_inputs.REVISION,'inventory_sha256':'a'*64})
    pol=policy(pack.ref(),scope={'include':['OBS-02'],'exclude':[]},values={'OBS-02':VALUES})
    original=startup_inputs.prepare_startup_trial_inputs
    def selected(version,args,**bindings):
        bindings.update(environment_sha256=env.ref().sha256,policy_sha256=pol.ref().sha256)
        return original(version,args,**bindings)
    monkeypatch.setattr(startup_inputs,'prepare_startup_trial_inputs',selected)
    cli,kwargs,bundle,files=example(tmp_path,monkeypatch,version)
    scope={'version':version,**{key:kwargs['preparation'][key] for key in SCOPE_KEYS if key!='version'}}
    executor=runtime.NormalStartupEpisodeExecutor(files,receipt_sha256=sha256_hex(bundle['receipt_raw']),
        expected_scope=scope,policy_values_sha256=sha256_hex(canonical_json(VALUES)))
    return pack,check,env,pol,executor,files


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_normal_factory_reuses_original_private_reader_and_component_policy(tmp_path,monkeypatch,version):
    _,check,env,_,executor,files=setup(tmp_path,monkeypatch,version)
    fake,fds,closed=posix_double(files);monkeypatch.setattr(episode_files,'os',fake)
    loaded=runtime.normal_startup_episode_factory({'observation_state':{'normal_startup_episode':{
        'directory':str(tmp_path/'private'),'receipt_sha256':executor.receipt_sha256,
        'expected_scope':executor.expected_scope,'policy_values_sha256':executor.policy_values_sha256}}})
    assert loaded.prepare(check,env,VALUES)['review']['schema']=='guard-sglang-normal-startup-episode-review/1'
    assert set(fds)==set(closed)
    original_open=fake.open
    def open_existing(name,flags,dir_fd=None):
        if name=='episode-receipt.json':raise FileNotFoundError
        return original_open(name,flags,dir_fd=dir_fd)
    fake.open=open_existing
    with pytest.raises(ValueError):episode_files.read_configuration_episode_directory(tmp_path/'private',receipt_sha256=executor.receipt_sha256)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_normal_originals_reach_unmodified_guard_EVD_RES_report_as_partial_not_normal_control_success(tmp_path,monkeypatch,version):
    pack,check,env,pol,executor,files=setup(tmp_path,monkeypatch,version)
    def calibration(workdir):
        Path(workdir).mkdir(parents=True,exist_ok=True);result=[]
        for name,content in files.items():
            p=Path(workdir)/name;p.write_bytes(content);result.append(DraftArtifact(name=name,path=p,collector='EXAMPLE-normal-private-IO-double'))
        return result
    monkeypatch.setattr(executor,'_persist',calibration)
    draft=executor.run(check,env,VALUES,None,tmp_path/'draft')
    assert draft.config['implementation']==runtime.IMPLEMENTATION and draft.status==ExecStatus.ABORTED
    assert draft.normal_control.attempted is False and draft.normal_control.succeeded is None
    store=Store(tmp_path/'store');store.put(env);store.put(pol);plan=select(pack,[env],pol);store.put(plan)
    artifacts=[]
    for item in draft.artifacts:
        saved=store.put_artifact(item.path.read_bytes());artifacts.append({'name':item.name,'path':saved.path,'sha256':saved.sha256,
            'bytes':saved.bytes,'collector':item.collector,'collected_at':T0})
    ev=Evidence(id='EVD-B58-'+version.replace('.',''),created_at=T0,data_origin=draft.data_origin,plan=plan.ref(),
        check_id=check.id,side='single',environment=env.ref(),execution={'status':draft.status,'abort_reason':draft.abort_reason},
        artifacts=artifacts,**_normalize(check,draft)).seal();store.put(ev)
    results=judge_plan(store,pack,plan,T0,evidence=[ev]);report=build_report(store,pack,plan,T0,evidence=[ev],judged=results);store.put(report)
    assert report.hash_ok() and ev.data_origin==DataOrigin.EXAMPLE and results[0].verdicts.security.value!='PASS'
    assert 'CONFIRMED_VIOLATION' not in results[0].security_failure_tags
    assert ev.observations['activation_scope_complete'].value is False


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_private_writer_support_is_reported_without_normal_success(tmp_path,monkeypatch,version):
    import os
    _,check,env,_,executor,_=setup(tmp_path,monkeypatch,version)
    draft=executor.run(check,env,VALUES,None,tmp_path/'actual-archive')
    assert draft.status==ExecStatus.ABORTED and draft.normal_control.attempted is False
    if os.name=='posix':assert draft.artifacts and draft.config['originals_persisted']
    else:
        assert not draft.artifacts and draft.abort_reason==executor.private_output_reason
        assert 'protected_episode_originals_not_persisted' in draft.observations['activation_missing'].value
