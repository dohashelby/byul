"""Actual own observer raw -> fixed live parser -> SUP05 Guard draft, not GPU."""
import base64
from copy import deepcopy
from pathlib import Path
import json
import pytest
from guard.models import canonical_json,sha256_hex,load_pack,DataOrigin,ExecStatus
from guard_sglang.native_b import config_replay,config_executor,live,supply,recording,parser_evidence
from test_native_b_config_use import fixture
from test_native_b_collection import packet,template
from test_native_b_live import ENV,asset_template


def originals(tmp_path,monkeypatch,version='0.5.23',environment_ref=None):
    captured=[];original=recording.parse_recording
    def observe(raw,receipt):
        result=original(raw,receipt);captured.append((raw,deepcopy(receipt)));return result
    monkeypatch.setattr(recording,'parse_recording',observe)
    _,selection=fixture(tmp_path,monkeypatch,version)
    raw,receipt=captured[0];profile=recording.release(version)
    for name,entry in profile['sources'].items():
        source=tmp_path/(name.removesuffix('.py').rsplit('/',1)[-1]+'.py')
        if source.exists():entry['size']=len(source.read_bytes())
    # The original producer already uses these owned fixture source hashes.
    # No tag/live source or actual registry is qualified by this calibration.
    monkeypatch.setattr(supply,'release',lambda version:deepcopy(profile))
    monkeypatch.setattr(recording,'release',lambda version:deepcopy(profile))
    env=ENV if environment_ref is None else environment_ref
    selection['environment_sha256']=env['sha256']
    recipe=live.live_capture_contract(receipt,reader_template=template(),asset_inventory_template=asset_template(),
        environment_ref=env,target_sha256='b'*64,binding_sha256='c'*64,data_origin='EXAMPLE')
    source={'schema':'guard-sglang-installed-image-inventory/1','packages':{'sglang':[version]},
        'sources':[{'path':path,'size':meta['size'],'sha256':meta['sha256'],'status':'READ'}
            for path,meta in recipe['source_inventory']['source_profile']['sources'].items()],
        'runtime_qualified':False,'engine_started':False,'gpu_execution':False,'diagnostics':[]}
    assets={'schema':live.ASSET_SCHEMA,'assets':{name:{**meta,'mount_readonly':True}
        for name,meta in recipe['expected']['expected_assets'].items()},'mountinfo_sha256':'e'*64,'producer_authenticated':False}
    envelope={'schema':'guard-sglang-live-native-envelope/1','environment_ref':env,'target_sha256':'b'*64,
        'receipt_sha256':recipe['expected']['receipt_sha256'],'binding_before_sha256':'c'*64,'binding_after_sha256':'c'*64,
        'reader_source_sha256':recipe['frame']['reader_source_sha256'],
        'source_inventory_reader_sha256':recipe['source_inventory']['reader_source_sha256'],
        'asset_inventory_reader_sha256':recipe['asset_inventory']['reader_source_sha256'],
        'source_before':source,'source_after':deepcopy(source),'assets_before':assets,'assets_after':deepcopy(assets),
        'packet':packet(receipt,raw,component='supconsumption'),
        'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}
    args={'receipt_raw':canonical_json(receipt),'envelope_raw':canonical_json(envelope),'approved_raw':canonical_json(selection),
        'reader_template':template(),'asset_inventory_template':asset_template(),'environment_ref':env,
        'target_sha256':'b'*64,'binding_sha256':'c'*64,'capture_attempt_sha256':'d'*64}
    for name in ('receipt','envelope'):args[name+'_sha256']=sha256_hex(args[name+'_raw'])
    args['approved_sha256']=sha256_hex(args['approved_raw'])
    return args,envelope,raw


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_wire_is_reparsed_and_required_native_consumption_reaches_Guard_field(tmp_path,monkeypatch,version):
    args,envelope,raw=originals(tmp_path,monkeypatch,version)
    result=config_replay.replay_config_use_evidence(**args)
    assert result['analysis_available'] and result['analysis']['worker_uses']
    assert result['native_capture']['projection']['recordings'][0]['sha256']==sha256_hex(raw)
    assert result['observations']['supply_boot_native_consumption']['value']==result['analysis']['worker_uses']
    assert result['observations']['supply_boot_native_consumption']['collected']
    assert not result['observations']['supply_boot_normal_verified']['collected']
    assert not result['observations']['supply_boot_change_applied']['collected']
    assert not result['observations']['supply_boot_violations']['collected'] and not result['whole_check_verified']
    assert not result['capture_attempt_association_authenticated'] and not result['approval_origin_authenticated']


@pytest.mark.parametrize('damage',['receipt','envelope','selection','template','attempt','extra-summary'])
def test_original_receipt_wire_hash_and_producer_are_not_replaced_by_summary_flags(tmp_path,monkeypatch,damage):
    args,envelope,_=originals(tmp_path,monkeypatch)
    if damage=='receipt':args['receipt_sha256']='0'*64
    elif damage=='envelope':args['envelope_sha256']='0'*64
    elif damage=='selection':args['approved_sha256']='0'*64
    elif damage=='template':args['reader_template']+=b'\n'
    elif damage=='attempt':args['capture_attempt_sha256']=False
    else:
        envelope['projection']={'all_current_process_contexts_verified':True,'recordings':[]}
        args['envelope_raw']=canonical_json(envelope);args['envelope_sha256']=sha256_hex(args['envelope_raw'])
    with pytest.raises(ValueError):config_replay.replay_config_use_evidence(**args)


@pytest.mark.parametrize('damage',['seal','source','asset','binding','transport','cleanup','physical'])
def test_collection_failure_retains_original_hashes_but_no_eligible_consumption(tmp_path,monkeypatch,damage):
    args,envelope,_=originals(tmp_path,monkeypatch)
    if damage=='seal':envelope['packet']['sealed_marker_verified']=False
    elif damage=='source':envelope['source_after']['sources'][0]['sha256']='0'*64
    elif damage=='asset':next(iter(envelope['assets_after']['assets'].values()))['sha256']='0'*64
    elif damage=='binding':envelope['binding_after_sha256']='0'*64
    elif damage=='transport':envelope['transport_report']['capture_complete']=False
    elif damage=='cleanup':envelope['transport_report']['cleanup_errors']=['EXAMPLE-owned-transport-unconfirmed']
    else:envelope['packet']['files'][0]['context_after']['start_ticks']+=1
    args['envelope_raw']=canonical_json(envelope);args['envelope_sha256']=sha256_hex(args['envelope_raw'])
    result=config_replay.replay_config_use_evidence(**args)
    assert not result['analysis_available'] and result['collection_gaps']
    assert not result['observations']['supply_boot_native_consumption']['collected']
    assert result['original_sha256']['selection']==args['approved_sha256']
    assert result['approval_original_bytes_received_and_hash_matched'] and not result['approval_scope_usable']


def test_only_selected_config_bytes_deviation_is_reported_not_a_fabricated_policy_violation(tmp_path,monkeypatch):
    args,_,_=originals(tmp_path,monkeypatch)
    selected=json.loads(args['approved_raw']);selected['approved_files'][0]['sha256']='0'*64
    args['approved_raw']=canonical_json(selected);args['approved_sha256']=sha256_hex(args['approved_raw'])
    result=config_replay.replay_config_use_evidence(**args)
    assert result['analysis_available'] and result['analysis']['worker_use_byte_deviations']
    assert not result['analysis']['actual_policy_violation_verified']
    assert not result['observations']['supply_boot_violations']['collected']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_replay_executor_uses_current_env_and_preserves_original_chunk_hashes(tmp_path,monkeypatch,version):
    from tests.builders import environment
    from guard_sglang.native_b.startup_inputs import MODEL,REVISION
    env=environment(engine={'name':'sglang','version':version},model={'id':MODEL,'revision':REVISION})
    args,_,_=originals(tmp_path,monkeypatch,version,env.ref().model_dump(mode='json'))
    executor=config_executor.ConfigUseReplayExecutor(**args)
    pack=load_pack(Path(__file__).resolve().parents[2]/'packs/PACK-BASELINE');check=pack.checks['SUP-05']
    result=executor.prepare(check,env,{})
    public,private=executor._payloads(result);manifest=json.loads(public['config-use-originals.json'])
    for name,expected in manifest['originals'].items():
        joined=b''.join(private[part['name']] for part in expected['ordered_parts'])
        assert len(joined)==expected['bytes'] and sha256_hex(joined)==expected['sha256']
        if name in args:assert joined==args[name]
    draft=executor.run(check,env,{},None,tmp_path/'draft')
    assert draft.status==ExecStatus.ABORTED and draft.data_origin==DataOrigin.EXAMPLE
    assert not draft.normal_control.attempted and draft.observations['supply_boot_native_consumption'].collected
    if __import__('os').name!='posix':assert draft.abort_reason=='SGLANG_CONFIG_USE_PRIVATE_OUTPUT_UNAVAILABLE' and not draft.artifacts


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_raw_replay_executor_to_original_Guard_EVD_RES_RPT_keeps_consumption_and_missing_distinct(tmp_path,monkeypatch,version):
    from tests.builders import environment,policy,T0
    from guard_sglang.native_b.startup_inputs import MODEL,REVISION
    from guard.models import Evidence
    from guard.executors.base import DraftArtifact
    from guard.store import Store
    from guard.core.select import select
    from guard.core.run import _normalize
    from guard.core.judge import judge_plan
    from guard.core.report import build_report
    env=environment(engine={'name':'sglang','version':version},model={'id':MODEL,'revision':REVISION})
    args,_,_=originals(tmp_path,monkeypatch,version,env.ref().model_dump(mode='json'))
    executor=config_executor.ConfigUseReplayExecutor(**args)
    def own_sink(result,workdir):
        public,private=executor._payloads(result);folder=Path(workdir)/'EXAMPLE-persistence-calibration';folder.mkdir()
        result=[]
        for name,raw in {**public,**private}.items():
            path=folder/name;path.write_bytes(raw);result.append(DraftArtifact(name=name,path=path,collector='EXAMPLE-owned-chunk-sink'))
        return result
    monkeypatch.setattr(executor,'_persist',own_sink)
    pack=load_pack(Path(__file__).resolve().parents[2]/'packs/PACK-BASELINE');check=pack.checks['SUP-05']
    pol=policy(pack.ref(),scope={'include':['SUP-05'],'exclude':[]},values={'SUP-05':{}})
    store=Store(tmp_path/'guard-store');store.put(env);store.put(pol);plan=select(pack,[env],pol);store.put(plan)
    assert plan.item('SUP-05').selected
    draft=executor.run(check,env,{},None,tmp_path/'draft');artifacts=[]
    for artifact in draft.artifacts:
        saved=store.put_artifact(artifact.path.read_bytes())
        artifacts.append({'name':artifact.name,'path':saved.path,'sha256':saved.sha256,'bytes':saved.bytes,'collector':artifact.collector,'collected_at':T0})
    evidence=Evidence(id='EVD-B51-'+version.replace('.',''),created_at=T0,data_origin=draft.data_origin,
        plan=plan.ref(),check_id=check.id,side='single',environment=env.ref(),execution={'status':draft.status,'abort_reason':draft.abort_reason},
        artifacts=artifacts,**_normalize(check,draft)).seal();store.put(evidence)
    assert evidence.observations['supply_boot_native_consumption'].collected
    assert evidence.observations['supply_boot_native_consumption'].value
    assert not evidence.observations['supply_boot_normal_verified'].collected
    assert not evidence.observations['supply_boot_change_applied'].collected
    assert not evidence.observations['supply_boot_violations'].collected
    judged=judge_plan(store,pack,plan,T0,evidence=[evidence]);assert len(judged)==1
    report=build_report(store,pack,plan,T0,evidence=[evidence],judged=judged);store.put(report)
    assert judged[0].verdicts.security.value!='PASS' and 'CONFIRMED_VIOLATION' not in judged[0].security_failure_tags
    assert report.hash_ok() and store.resolve(report.ref()).content_sha256==report.content_sha256


@pytest.mark.parametrize('failure',[PermissionError('EXAMPLE-private-error-not-logged'),ValueError('SGLANG_CLI_EPISODE_ARCHIVE_BOUND')])
def test_known_persistence_failure_preserves_verified_analysis_with_explicit_missing(tmp_path,monkeypatch,failure):
    from tests.builders import environment
    from guard_sglang.native_b.startup_inputs import MODEL,REVISION
    env=environment(engine={'name':'sglang','version':'0.5.23'},model={'id':MODEL,'revision':REVISION})
    args,_,_=originals(tmp_path,monkeypatch,environment_ref=env.ref().model_dump(mode='json'))
    executor=config_executor.ConfigUseReplayExecutor(**args)
    def failed(*a):raise failure
    monkeypatch.setattr(executor,'_persist',failed)
    check=load_pack(Path(__file__).resolve().parents[2]/'packs/PACK-BASELINE').checks['SUP-05']
    draft=executor.run(check,env,{},None,tmp_path/'draft')
    assert draft.abort_reason=='SGLANG_CONFIG_USE_PERSISTENCE_UNVERIFIED' and not draft.artifacts
    assert draft.observations['supply_boot_native_consumption'].collected
    assert not draft.config['originals_persisted'] and draft.cleanup_errors==['private_artifact_persistence_not_confirmed']
    assert 'protected_config_use_originals_not_persisted' in draft.observations['supply_boot_missing'].value
    assert 'EXAMPLE-private-error-not-logged' not in repr(draft)


def test_large_original_chunking_does_not_raise_file_limit_or_drop_original_bytes(tmp_path,monkeypatch):
    args,_,_=originals(tmp_path,monkeypatch);executor=config_executor.ConfigUseReplayExecutor(**args)
    result=config_replay.replay_config_use_evidence(**args)
    large=b'X'*(parser_evidence.MAX_FILE_BYTES+7)
    executor.inputs['envelope_raw']=large # storage-only owned calibration; never used as a valid replay
    public,private=executor._payloads(result);meta=json.loads(public['config-use-originals.json'])['originals']['envelope_raw']
    assert len(meta['ordered_parts'])==2
    assert all(part['bytes']<=parser_evidence.MAX_FILE_BYTES for part in meta['ordered_parts'])
    assert b''.join(private[part['name']] for part in meta['ordered_parts'])==large


def stage_originals(tmp_path,monkeypatch,version='0.5.23'):
    from guard_sglang.native_b import initialization
    from test_native_b_live import world
    captures=[];original=initialization.prepare_initialization_session
    def selected(*args,**kwargs):
        result=original(*args,**kwargs);captures.append(deepcopy(result[2]));return result
    monkeypatch.setattr(initialization,'prepare_initialization_session',selected)
    tmp_path.mkdir();_,envelope=world(tmp_path,monkeypatch,version)
    receipt=captures[0];raw=canonical_json(receipt);wire=canonical_json(envelope)
    return {'receipt_raw':raw,'receipt_sha256':sha256_hex(raw),'envelope_raw':wire,'envelope_sha256':sha256_hex(wire)}


@pytest.mark.parametrize('kind',['valid','unusable','wrong-slot','wrong-shape'])
def test_startup_originals_are_separate_and_failed_startup_collection_does_not_erase_config(tmp_path,monkeypatch,kind):
    args,_,_=originals(tmp_path,monkeypatch)
    if kind=='wrong-shape':stage={'summary':{'physical_process_binding_verified':True}}
    elif kind=='wrong-slot':stage={key:args[key] for key in ('receipt_raw','receipt_sha256','envelope_raw','envelope_sha256')}
    else:
        stage=stage_originals(tmp_path/'stage',monkeypatch)
        if kind=='unusable':
            wire=json.loads(stage['envelope_raw']);wire['transport_report']['capture_complete']=False
            stage['envelope_raw']=canonical_json(wire);stage['envelope_sha256']=sha256_hex(stage['envelope_raw'])
    args['stage_bundle']=stage
    if kind in ('wrong-slot','wrong-shape'):
        with pytest.raises(ValueError):config_replay.replay_config_use_evidence(**args)
    else:
        result=config_replay.replay_config_use_evidence(**args)
        assert result['analysis_available'] and result['analysis']['worker_uses']
        assert result['startup_capture']['collection_usable']==(kind=='valid')
        if kind=='unusable':assert any(item.startswith('startup_') for item in result['collection_gaps'])
        assert not result['whole_check_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_collector_retained_raw_replays_into_config_use_without_trusting_candidate(tmp_path,monkeypatch,version):
    from guard_sglang.native_b import collector
    from test_native_b_collector import native_transport,LIMITS
    args,envelope,_=originals(tmp_path,monkeypatch,version)
    recipe=live.live_capture_contract(json.loads(args['receipt_raw']),reader_template=args['reader_template'],
        asset_inventory_template=args['asset_inventory_template'],environment_ref=args['environment_ref'],
        target_sha256=args['target_sha256'],binding_sha256=args['binding_sha256'],data_origin='EXAMPLE')
    transport=native_transport(envelope)
    result=collector.collect_native_session(recipe,inspect_binding=transport.inspect,execute_readonly=transport.execute,
        finish=transport.finish,limits=LIMITS,retain_originals=True)
    assert result['candidate']['collection_usable'] and transport.finished==1
    originals_=result['private_originals'];assert originals_['requires_private_storage']
    args['envelope_raw']=originals_['envelope_raw'];args['envelope_sha256']=originals_['envelope_sha256']
    # Discard/tamper only the derived candidate. The bridge reads original raw.
    result['candidate']['projection']['recordings']=[]
    replay=config_replay.replay_config_use_evidence(**args)
    assert replay['analysis_available'] and replay['observations']['supply_boot_native_consumption']['collected']
    assert not replay['whole_check_verified'] and not replay['approval_origin_authenticated']


@pytest.mark.parametrize('flag',[None,[],{},1,'true'])
def test_original_retention_requires_explicit_bool_before_any_callback(flag):
    from guard_sglang.native_b import collector
    def forbidden(*a,**k):raise AssertionError('must not execute callback')
    with pytest.raises(ValueError,match='RETENTION_SELECTION_INVALID'):
        collector.collect_native_session({},inspect_binding=forbidden,execute_readonly=forbidden,
            finish=forbidden,limits={},retain_originals=flag)


@pytest.mark.parametrize('retain',[False,True])
def test_default_serializable_result_and_explicit_private_retention_have_same_read_order(tmp_path,monkeypatch,retain):
    from guard_sglang.native_b import collector
    from test_native_b_collector import native_transport,LIMITS
    args,envelope,_=originals(tmp_path,monkeypatch)
    recipe=live.live_capture_contract(json.loads(args['receipt_raw']),reader_template=args['reader_template'],
        asset_inventory_template=args['asset_inventory_template'],environment_ref=args['environment_ref'],
        target_sha256=args['target_sha256'],binding_sha256=args['binding_sha256'],data_origin='EXAMPLE')
    transport=native_transport(envelope)
    result=collector.collect_native_session(recipe,inspect_binding=transport.inspect,execute_readonly=transport.execute,
        finish=transport.finish,limits=LIMITS,retain_originals=retain)
    assert transport.finished==1 and result['audit']['reader_invocations']==5
    if retain:
        private=result.pop('private_originals');assert private['requires_private_storage']
        assert sha256_hex(private['envelope_raw'])==private['envelope_sha256']
    assert set(result)=={'schema','candidate','preflight','audit','whole_scope_complete'}
    json.dumps(result) # default result remains JSON compatible


def test_unfinished_final_transport_is_retained_without_becoming_eligible(tmp_path,monkeypatch):
    from guard_sglang.native_b import collector
    from test_native_b_collector import native_transport,LIMITS
    args,envelope,_=originals(tmp_path,monkeypatch)
    recipe=live.live_capture_contract(json.loads(args['receipt_raw']),reader_template=args['reader_template'],
        asset_inventory_template=args['asset_inventory_template'],environment_ref=args['environment_ref'],
        target_sha256=args['target_sha256'],binding_sha256=args['binding_sha256'],data_origin='EXAMPLE')
    transport=native_transport(envelope,'finish-cleanup')
    result=collector.collect_native_session(recipe,inspect_binding=transport.inspect,execute_readonly=transport.execute,
        finish=transport.finish,limits=LIMITS,retain_originals=True)
    assert not result['candidate']['collection_usable'] and transport.finished==1
    args.update(envelope_raw=result['private_originals']['envelope_raw'],envelope_sha256=result['private_originals']['envelope_sha256'])
    replay=config_replay.replay_config_use_evidence(**args)
    assert not replay['analysis_available'] and replay['collection_gaps']
    assert not replay['observations']['supply_boot_native_consumption']['collected']
