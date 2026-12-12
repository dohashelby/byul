"""Existing source fixture and closed trace examples, never a GPU result."""
from copy import deepcopy
import json,os,stat,tempfile
from pathlib import Path
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import profiler_originals as subject,live,profiler,profiler_trace,startup_inputs,trace_observation,process_observation
import test_native_b_profiler as native_fixture
import test_native_b_profiler_session as session_fixture
import test_native_b_profiler_trace as trace_fixture
from test_native_b_live import ENV,template,asset_template

POLICY={'profiler_backend_kind':'torch','profiler_required_ranks':['0'],'profiler_case':'normal',
    'profiler_control_scope':'dedicated-owned-profiler','profiler_control_owner_ref':'approval:EXAMPLE-owned-B103'}


def originals(tmp_path,monkeypatch,version,*,environment_ref=ENV,session_identity=True):
    if session_identity:receipt,frames,*_=session_fixture.produce(tmp_path,monkeypatch,version)
    else:receipt,frames,_=native_fixture.produce(tmp_path,monkeypatch,version)
    raw=native_fixture.wire(frames);saved={};contract=live.live_capture_contract
    def capture_contract(*args,**kwargs):
        recipe=contract(*args,**kwargs);project=recipe['project']
        def capture(envelope):saved['envelope']=deepcopy(envelope);return project(envelope)
        return {**recipe,'project':capture}
    with monkeypatch.context() as selected:
        selected.setattr(live,'live_capture_contract',capture_contract)
        selected.setattr(native_fixture,'ENV',environment_ref)
        native=native_fixture.capture(receipt,raw)
    _,envelope,config=trace_fixture.world()
    config.update(version=version,session=receipt['session'],environment_sha256=environment_ref['sha256'])
    recipe=profiler_trace.trace_metadata_contract(config);packet=envelope['packet']
    packet.update(version=version,session=receipt['session'],environment_sha256=environment_ref['sha256'])
    stop=max(c['finished_ns'] for c in native['projection']['recordings'][0]['summary']['calls'] if c['point'].endswith('._stop_profile'))
    packet.update(started_ns=stop+1,finished_ns=stop+100)
    for phase in ('before','after'):
        for actor in packet['writer_fds']['actor_'+phase]:
            actor.update(observed_started_ns=packet['started_ns']+1,observed_finished_ns=packet['started_ns']+2)
    envelope['stdin_sha256']=recipe['stdin_sha256']
    args={'receipt_raw':canonical_json(receipt),'envelope_raw':canonical_json(saved['envelope']),
        'trace_config_raw':canonical_json(config),'trace_envelope_raw':canonical_json(envelope),
        'reader_template':template(),'asset_inventory_template':asset_template(),
        'environment_ref':environment_ref,'target_sha256':'b'*64,'binding_sha256':'c'*64,'capture_attempt_sha256':'d'*64}
    for name in ['receipt','envelope','trace_config','trace_envelope']:args[name+'_sha256']=sha256_hex(args[name+'_raw'])
    return args


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('session_identity',[False,True])
def test_actual_original_observer_and_closed_trace_preserve_legacy_and_named_session_limits(version,session_identity,tmp_path,monkeypatch):
    args=originals(tmp_path,monkeypatch,version,session_identity=session_identity)
    result=subject.replay_profiler_trace_originals(**args)
    assert result['analysis_available'] and result['native_capture']['collection_usable']
    assert result['trace_capture']['collection_usable']
    assert result['trace_capture']['packet']['trace']['event_details_omitted']==1
    assert not result['trace_capture']['packet']['trace']['details_complete']
    assert result['observations']['activation_steps']['value'][-1]['step']=='profiler-original-byte-collection'
    assert not result['actual_backend_collection_ended_verified'] and not result['actual_trace_finalization_verified']
    assert not result['gpu_resource_release_verified'] and not result['whole_check_verified']
    assert 'EXAMPLE-private-trace' not in json.dumps(result) and 'EXAMPLE-private-exception' not in json.dumps(result)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('side',['native','trace'])
def test_valid_but_unusable_optional_collection_preserves_independent_original_facts(version,side,tmp_path,monkeypatch):
    args=originals(tmp_path,monkeypatch,version);name='envelope' if side=='native' else 'trace_envelope'
    envelope=json.loads(args[name+'_raw']);envelope['transport_report']['cleanup_errors']=['EXAMPLE-collection-cleanup-unconfirmed']
    args[name+'_raw']=canonical_json(envelope);args[name+'_sha256']=sha256_hex(args[name+'_raw'])
    result=subject.replay_profiler_trace_originals(**args)
    assert result['trace_capture']['packet']['trace'] and result['native_capture']['projection']['recordings']
    if side=='native':
        assert not result['analysis_available'] and result['correspondence'] is None
        assert result['trace_capture']['collection_usable']
    else:
        assert result['analysis_available'] and not result['trace_capture']['collection_usable']
        assert result['native_capture']['collection_usable']
    assert result['collection_gaps'] and not result['whole_check_verified']


@pytest.mark.parametrize('damage',['hash','source','version','session','target','attempt','shape','extra-effect'])
def test_original_scope_source_or_effect_damage_never_becomes_an_admissible_trace(damage,tmp_path,monkeypatch):
    args=originals(tmp_path,monkeypatch,'0.5.23')
    config=json.loads(args['trace_config_raw']);envelope=json.loads(args['trace_envelope_raw'])
    if damage=='hash':args['envelope_sha256']='0'*64
    elif damage=='source':envelope['source_after_sha256']='0'*64
    elif damage=='version':config['version']='0.5.22'
    elif damage=='session':config['session']='0'*32
    elif damage=='target':config['target_sha256']='0'*64
    elif damage=='attempt':config['attempt_sha256']='0'*64
    elif damage=='shape':config=[]
    else:envelope['packet']['actual_backend_collection_ended_verified']=True
    args['trace_config_raw']=canonical_json(config);args['trace_config_sha256']=sha256_hex(args['trace_config_raw'])
    args['trace_envelope_raw']=canonical_json(envelope);args['trace_envelope_sha256']=sha256_hex(args['trace_envelope_raw'])
    with pytest.raises(ValueError):subject.replay_profiler_trace_originals(**args)


def test_actual_unchanged_trace_producer_missing_session_is_consumed_without_positive_replacement(tmp_path,monkeypatch):
    from importlib.resources import files
    args=originals(tmp_path,monkeypatch,'0.5.23');config=json.loads(args['trace_config_raw'])
    envelope=json.loads(args['trace_envelope_raw'])
    # Only our empty, private test root and the observer's own process are read;
    # the file is absent before any supplied actor FD inspection can occur.
    root=tmp_path/'EXAMPLE-empty-trace-root';root.mkdir()
    if os.name=='posix':root.chmod(0o700)
    packet=trace_observation.collect_trace_metadata(config,root=str(root),
        process_source=files('guard_sglang.native_b').joinpath('process_observation.py').read_bytes())
    assert packet['trace'] is None and packet['gaps'] and packet['writer_fds'] is None
    envelope.update(packet=packet,observer_before=packet['observer_context'],observer_after=packet['observer_context_after'],
        same_observer_executable_before_after=packet['same_observer_executable_before_after'])
    args['trace_envelope_raw']=canonical_json(envelope);args['trace_envelope_sha256']=sha256_hex(args['trace_envelope_raw'])
    result=subject.replay_profiler_trace_originals(**args)
    assert result['analysis_available'] and result['native_capture']['projection']['recordings']
    assert not result['trace_capture']['collection_usable'] and result['trace_capture']['packet']['trace'] is None


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_originals_to_guard_evd_res_report_preserve_partial_scope_and_exact_original_manifest(version,tmp_path,monkeypatch):
    from guard.models import Evidence,ExecStatus,load_pack
    from guard.executors.base import DraftArtifact
    from guard.core.select import select
    from guard.core.run import _normalize
    from guard.core.judge import judge_plan
    from guard.core.report import build_report
    from guard.store import Store
    from tests.builders import environment,policy,T0
    env=environment(engine={'name':'sglang','version':version},model={'id':startup_inputs.MODEL,'revision':startup_inputs.REVISION})
    args=originals(tmp_path,monkeypatch,version,environment_ref=env.ref().model_dump(mode='json'))
    executor=subject.ProfilerTraceOriginalExecutor(**args,policy_values_sha256=sha256_hex(canonical_json(POLICY)))
    def persist(result,workdir):
        public,private=executor._payloads(result);folder=Path(workdir)/'EXAMPLE-artifacts';folder.mkdir();items=[]
        for name,raw in {**public,**private}.items():
            p=folder/name;p.write_bytes(raw);items.append(DraftArtifact(name=name,path=p,collector='EXAMPLE-B103-IO'))
        return items
    monkeypatch.setattr(executor,'_persist',persist)
    pack=load_pack(Path(__file__).resolve().parents[2]/'packs/PACK-BASELINE');check=pack.checks['LIF-14']
    pol=policy(pack.ref(),scope={'include':['LIF-14'],'exclude':[]},values={'LIF-14':POLICY})
    store=Store(tmp_path/'store');store.put(env);store.put(pol);plan=select(pack,[env],pol);store.put(plan)
    draft=executor.run(check,env,POLICY,None,tmp_path/'draft');assert draft.status==ExecStatus.ABORTED
    artifacts_=[]
    for item in draft.artifacts:
        saved=store.put_artifact(item.path.read_bytes());artifacts_.append({'name':item.name,'path':saved.path,'sha256':saved.sha256,
            'bytes':saved.bytes,'collector':item.collector,'collected_at':T0})
    ev=Evidence(id='EVD-B103-'+version.replace('.',''),created_at=T0,data_origin=draft.data_origin,plan=plan.ref(),
        check_id='LIF-14',side='single',environment=env.ref(),execution={'status':draft.status,'abort_reason':draft.abort_reason},
        artifacts=artifacts_,**_normalize(check,draft)).seal();store.put(ev)
    results=judge_plan(store,pack,plan,T0,evidence=[ev]);report=build_report(store,pack,plan,T0,evidence=[ev],judged=results)
    assert ev.observations['activation_steps'].value[-1]['trace_collection']['packet']['trace']['event_details_omitted']==1
    assert report.hash_ok() and results[0].verdicts.security.value!='PASS'
    assert 'CONFIRMED_VIOLATION' not in results[0].security_failure_tags
    manifest=json.loads(next(x.path.read_bytes() for x in draft.artifacts if x.name==executor.artifact_name))
    for name in ['receipt_raw','envelope_raw','trace_config_raw','trace_envelope_raw']:
        assert manifest['originals'][name]['sha256']==sha256_hex(args[name])


def test_actual_private_writer_uses_existing_platform_boundary_and_correct_activation_missing_field(tmp_path,monkeypatch):
    from guard.models import load_pack
    from tests.builders import environment
    env=environment(engine={'name':'sglang','version':'0.5.23'},model={'id':startup_inputs.MODEL,'revision':startup_inputs.REVISION})
    args=originals(tmp_path,monkeypatch,'0.5.23',environment_ref=env.ref().model_dump(mode='json'))
    executor=subject.ProfilerTraceOriginalExecutor(**args,policy_values_sha256=sha256_hex(canonical_json(POLICY)))
    check=load_pack(Path(__file__).resolve().parents[2]/'packs/PACK-BASELINE').checks['LIF-14']
    if os.name!='posix':
        draft=executor.run(check,env,POLICY,None,tmp_path/'draft')
        assert not draft.artifacts and draft.abort_reason=='SGLANG_PROFILER_TRACE_PRIVATE_OUTPUT_UNAVAILABLE'
        assert executor.persistence_gap in draft.observations['activation_missing'].value
        assert 'supply_boot_missing' not in draft.observations
    else:
        with tempfile.TemporaryDirectory(prefix='byul-b103-owned-') as folder:
            os.chmod(folder,0o700);draft=executor.run(check,env,POLICY,None,Path(folder)/'draft')
            assert draft.artifacts
            for item in draft.artifacts:
                assert stat.S_IMODE(item.path.stat().st_mode)==(0o644 if item.name==executor.artifact_name else 0o600)


@pytest.mark.parametrize('damage',['missing','type','rank','scope','backend','case','owner','changed-hash'])
def test_existing_declared_policy_is_required_and_never_replaced_by_observed_values(damage,tmp_path,monkeypatch):
    from guard.models import load_pack
    from tests.builders import environment
    env=environment(engine={'name':'sglang','version':'0.5.23'},model={'id':startup_inputs.MODEL,'revision':startup_inputs.REVISION})
    args=originals(tmp_path,monkeypatch,'0.5.23',environment_ref=env.ref().model_dump(mode='json'))
    executor=subject.ProfilerTraceOriginalExecutor(**args,policy_values_sha256=sha256_hex(canonical_json(POLICY)))
    check=load_pack(Path(__file__).resolve().parents[2]/'packs/PACK-BASELINE').checks['LIF-14'];values=deepcopy(POLICY)
    if damage=='missing':values.pop('profiler_backend_kind')
    elif damage=='type':values['profiler_required_ranks']=[False]
    elif damage=='rank':values['profiler_required_ranks']=['1']
    elif damage=='scope':values['profiler_control_scope']='shared-existing-profiler'
    elif damage=='backend':values['profiler_backend_kind']='EXAMPLE-other'
    elif damage=='case':values['profiler_case']='prepared-stop-failure'
    elif damage=='owner':values['profiler_control_owner_ref']=''
    else:values['profiler_control_owner_ref']='approval:EXAMPLE-another-selection'
    with pytest.raises(ValueError):executor.prepare(check,env,values)
