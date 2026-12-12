"""Own OBS02 data -> original Guard draft/EVD/judge/report, EXAMPLE only.

POSIX storage doubles are explicit and never a live actor/permission witness.
No producer registry, common code, policy criterion or vLLM path is modified.
"""
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
import os
import stat
import json
import pytest
from guard.models import canonical_json,sha256_hex,load_pack,DataOrigin,Evidence,ExecStatus
from guard.executors.base import DraftArtifact
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.core.run import _normalize
from guard.store import Store
from tests.builders import environment,policy,T0
from guard_sglang.native_b import episode_executor as subject,episode_files,parser_evidence,startup_inputs
from test_native_b_parser_effects import episode

ROOT=Path(__file__).resolve().parents[2]
VALUES={'observation_state_required_components':['parent_cli','model_worker'],
    'profiler_backend_kind':'none','profiler_required_ranks':[]}


def setup(tmp_path,monkeypatch,version='0.5.23'):
    pack=load_pack(ROOT/'packs/PACK-BASELINE');check=pack.checks['OBS-02']
    env=environment(engine={'name':'sglang','version':version},model={'id':startup_inputs.MODEL,
        'revision':startup_inputs.REVISION,'inventory_sha256':'a'*64})
    pol=policy(pack.ref(),scope={'include':['OBS-02'],'exclude':[]},values={'OBS-02':VALUES})
    original=startup_inputs.prepare_startup_trial_inputs
    def selected(version,args,**bindings):
        bindings.update(environment_sha256=env.ref().sha256,policy_sha256=pol.ref().sha256)
        return original(version,args,**bindings)
    monkeypatch.setattr(startup_inputs,'prepare_startup_trial_inputs',selected)
    prepared,envelope,error=episode(tmp_path,monkeypatch,version)
    bundle=parser_evidence.configuration_episode_evidence_files(envelope,preparation=prepared,error_original=error)
    payloads={'episode-receipt.json':bundle['receipt_raw'],**bundle['private_files']}
    scope={'version':version,**{key:prepared[key] for key in subject.SCOPE_KEYS if key!='version'}}
    executor=subject.ConfigurationEpisodeExecutor(payloads,receipt_sha256=sha256_hex(bundle['receipt_raw']),
        expected_scope=scope,policy_values_sha256=sha256_hex(canonical_json(VALUES)))
    return pack,check,env,pol,executor,payloads


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_source_produced_archive_prepares_original_observations_without_promoting_replay(tmp_path,monkeypatch,version):
    _,check,env,_,executor,payloads=setup(tmp_path,monkeypatch,version)
    prepared=executor.prepare(check,env,VALUES)
    assert prepared['review']['facts']['error_correspondence']['same_actor_attempt_fixed_diagnostic_correspondence']
    assert prepared['observations']['activation_scope_complete']['value'] is False
    assert prepared['observations']['activation_violations']=={'value':None,'collected':False}
    assert prepared['archive_original_count']==len(payloads) and not prepared['whole_check_verified']


@pytest.mark.parametrize('damage',['engine','version','model','env-seal','target','attempt','policy','policy-type','check'])
def test_wrong_selection_env_or_policy_cannot_reuse_an_archive(tmp_path,monkeypatch,damage):
    _,check,env,_,executor,_=setup(tmp_path,monkeypatch);values=deepcopy(VALUES)
    if damage=='engine':env=env.model_copy(update={'engine':env.engine.model_copy(update={'name':'vllm'})}).seal()
    elif damage=='version':executor.expected_scope['version']='0.5.22'
    elif damage=='model':env=env.model_copy(update={'model':env.model.model_copy(update={'revision':'0'*40})}).seal()
    elif damage=='env-seal':env=env.model_copy(update={'content_sha256':''})
    elif damage=='target':executor.expected_scope['target_sha256']='0'*64
    elif damage=='attempt':executor.expected_scope['attempt_sha256']='0'*64
    elif damage=='policy':values['profiler_backend_kind']='EXAMPLE-other'
    elif damage=='policy-type':values['profiler_required_ranks']=False
    else:check=check.model_copy(update={'id':'SUP-05'})
    with pytest.raises(ValueError):executor.prepare(check,env,values)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_windows_storage_rejection_does_not_mark_normal_attempt_or_originals_archived(tmp_path,monkeypatch,version):
    _,check,env,_,executor,_=setup(tmp_path,monkeypatch,version)
    draft=executor.run(check,env,VALUES,None,tmp_path/'draft')
    if os.name!='posix':
        assert draft.abort_reason=='SGLANG_CONFIGURATION_EPISODE_PRIVATE_OUTPUT_UNAVAILABLE'
        assert not draft.artifacts and not draft.config['originals_persisted']
        assert 'protected_episode_originals_not_persisted' in draft.observations['activation_missing'].value
    else:
        assert draft.artifacts and draft.config['originals_persisted']
    assert draft.status==ExecStatus.ABORTED and draft.data_origin==DataOrigin.EXAMPLE
    assert not draft.normal_control.attempted and draft.normal_control.succeeded is None


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_own_persistence_calibration_then_original_Guard_EVD_RES_RPT_preserves_insufficient_evidence(tmp_path,monkeypatch,version):
    pack,check,env,pol,executor,payloads=setup(tmp_path,monkeypatch,version)
    # This test-only sink writes only own fixture bytes. Production still uses
    # the unmodified strict POSIX private writer; no permission claim is made.
    def calibration(workdir):
        Path(workdir).mkdir(parents=True,exist_ok=True);artifacts=[]
        for name,raw in payloads.items():
            path=Path(workdir)/name;path.write_bytes(raw)
            artifacts.append(DraftArtifact(name=name,path=path,collector='EXAMPLE-owned-persistence-calibration'))
        return artifacts
    monkeypatch.setattr(executor,'_persist',calibration)
    draft=executor.run(check,env,VALUES,None,tmp_path/'draft')
    store=Store(tmp_path/'guard-store');store.put(env);store.put(pol)
    plan=select(pack,[env],pol);assert plan.item('OBS-02').selected;store.put(plan)
    artifacts=[]
    for artifact in draft.artifacts:
        saved=store.put_artifact(artifact.path.read_bytes())
        artifacts.append({'name':artifact.name,'path':saved.path,'sha256':saved.sha256,'bytes':saved.bytes,'collector':artifact.collector,'collected_at':T0})
    parts=_normalize(check,draft)
    evidence=Evidence(id='EVD-B50-'+version.replace('.',''),created_at=T0,data_origin=draft.data_origin,
        plan=plan.ref(),check_id=check.id,side='single',environment=env.ref(),
        execution={'status':draft.status,'abort_reason':draft.abort_reason},artifacts=artifacts,**parts).seal()
    store.put(evidence)
    judged=judge_plan(store,pack,plan,T0,evidence=[evidence]);assert len(judged)==1
    report=build_report(store,pack,plan,T0,evidence=[evidence],judged=judged)
    store.put(report)
    row=next(row for row in report.by_check if row.check_id=='OBS-02')
    assert judged[0].verdicts.security.value!='PASS'
    assert 'CONFIRMED_VIOLATION' not in judged[0].security_failure_tags
    assert evidence.execution.status==ExecStatus.ABORTED and evidence.data_origin==DataOrigin.EXAMPLE
    assert evidence.observations['activation_scope_complete'].value is False
    assert report.hash_ok() and store.resolve(report.ref()).content_sha256==report.content_sha256
    assert row.check_id=='OBS-02'


def posix_double(payloads,damage=None):
    data=dict(payloads);fds={};closed=[];next_fd=iter(range(10,100));infos={}
    def info(inode,mode,size):return SimpleNamespace(st_dev=1,st_ino=inode,st_uid=1000,st_mode=mode,st_nlink=1,
        st_size=size,st_mtime_ns=1,st_ctime_ns=1)
    directory=info(1,stat.S_IFDIR|0o700,100);directory.st_nlink=2
    for i,(name,raw) in enumerate(data.items()):infos[name]=info(i+2,stat.S_IFREG|(0o644 if name=='episode-receipt.json' else 0o600),len(raw))
    private=next(name for name in data if name!='episode-receipt.json')
    if damage=='mode':infos[private].st_mode=stat.S_IFREG|0o644
    elif damage=='owner':infos[private].st_uid=1001
    elif damage=='links':infos[private].st_nlink=2
    elif damage=='type':infos[private].st_mode=stat.S_IFIFO|0o600
    elif damage=='directory':directory.st_mode=stat.S_IFDIR|0o755
    elif damage=='raw':data[private]+=b'EXAMPLE-change';infos[private].st_size+=14
    def open_(name,flags,dir_fd=None):
        fd=next(next_fd);fds[fd]=[None if dir_fd is None else name,0];return fd
    def fstat(fd):return deepcopy(directory if fds[fd][0] is None else infos[fds[fd][0]])
    def read(fd,n):
        name,pos=fds[fd];value=data[name][pos:pos+n];fds[fd][1]+=len(value);return value
    def stat_(name,dir_fd=None,follow_symlinks=False):
        value=deepcopy(directory if dir_fd is None else infos[name])
        if damage=='identity' and dir_fd is not None:value.st_ino+=1
        return value
    return SimpleNamespace(name='posix',O_RDONLY=0,O_DIRECTORY=1,O_NOFOLLOW=2,O_NONBLOCK=4,getuid=lambda:1000,
        open=open_,fstat=fstat,read=read,stat=stat_,close=closed.append),fds,closed


def test_private_reader_to_factory_reuses_exact_bytes_and_current_receipts(tmp_path,monkeypatch):
    _,check,env,_,executor,payloads=setup(tmp_path,monkeypatch)
    fake,fds,closed=posix_double(payloads);monkeypatch.setattr(episode_files,'os',fake)
    captured=episode_files.read_configuration_episode_directory(tmp_path/'private',receipt_sha256=executor.receipt_sha256)
    assert captured['payloads']==payloads and captured['private_file_boundary_verified']
    assert not captured['writer_or_live_actor_authenticated'] and set(fds)==set(closed)
    result=subject.configuration_episode_factory({'observation_state':{'configuration_episode':{
        'directory':str(tmp_path/'private'),'receipt_sha256':executor.receipt_sha256,
        'expected_scope':executor.expected_scope,'policy_values_sha256':executor.policy_values_sha256}}})
    assert result.prepare(check,env,VALUES)['observations']['activation_scope_complete']['value'] is False


@pytest.mark.parametrize('damage',['mode','owner','links','type','directory','raw','identity'])
def test_selected_original_owner_mode_identity_and_hash_fail_closed(tmp_path,monkeypatch,damage):
    _,_,_,_,executor,payloads=setup(tmp_path,monkeypatch)
    fake,fds,closed=posix_double(payloads,damage);monkeypatch.setattr(episode_files,'os',fake)
    with pytest.raises(ValueError):episode_files.read_configuration_episode_directory(tmp_path/'private',receipt_sha256=executor.receipt_sha256)
    assert set(fds)==set(closed)


@pytest.mark.parametrize('damage',['schema','implementation','file-name','byte-count'])
def test_bad_manifest_rejected_with_no_unselected_path_or_false_replay(tmp_path,monkeypatch,damage):
    _,_,_,_,executor,payloads=setup(tmp_path,monkeypatch)
    changed=dict(payloads);receipt=json.loads(changed['episode-receipt.json'])
    if damage=='schema':receipt['schema']='EXAMPLE-unknown'
    elif damage=='implementation':receipt['implementation_pins']['parser_evidence.py']='0'*64
    elif damage=='file-name':receipt['files']={'bad/name':{'sha256':'0'*64,'bytes':10}}
    else:next(iter(receipt['files'].values()))['bytes']=True
    changed['episode-receipt.json']=canonical_json(receipt)
    fake,fds,closed=posix_double(changed);monkeypatch.setattr(episode_files,'os',fake)
    with pytest.raises(ValueError):episode_files.read_configuration_episode_directory(tmp_path/'private',receipt_sha256=sha256_hex(changed['episode-receipt.json']))
    assert set(fds)==set(closed)
    if damage in ('schema','implementation','file-name'):assert len(fds)==2 # only directory + receipt
