"""Cache source fixture + closed artifact examples, never engine/cache effects."""
from copy import deepcopy
from pathlib import Path
import json,os
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import cache_artifacts as subject,supply,recording,live,artifacts,artifact_observation
from guard_sglang.native_b import installation_observation,process_observation
from test_native_b_cache_lineage import produce
from test_native_b_artifacts import world as artifact_world
from test_native_b_live import ENV,asset_template
from test_native_b_collection import template,packet as native_packet


def originals(tmp_path,monkeypatch,version,environment_ref=ENV):
    saved={};prepare=supply.prepare_supply_session;parse=recording.parse_recording
    def selected(*args,**kwargs):
        assets,private,receipt=prepare(*args,**kwargs);saved.update(receipt=receipt,key=private['sup07-supply-key.json']);return assets,private,receipt
    def parsed(raw,receipt,*args,**kwargs):
        saved['wire']=raw;return parse(raw,receipt,*args,**kwargs)
    monkeypatch.setattr(supply,'prepare_supply_session',selected);monkeypatch.setattr(recording,'parse_recording',parsed)
    initial=produce(tmp_path,monkeypatch,version);receipt=saved['receipt'];raw=saved['wire']
    recipe=live.live_capture_contract(receipt,reader_template=template(),asset_inventory_template=asset_template(),
        environment_ref=environment_ref,target_sha256='b'*64,binding_sha256='c'*64,data_origin='EXAMPLE')
    profile=recipe['source_inventory']['source_profile']
    sources={'schema':'guard-sglang-installed-image-inventory/1','packages':{'sglang':[version]},'sources':[
        {'path':p,'size':v['size'],'sha256':v['sha256'],'status':'READ'} for p,v in profile['sources'].items()],
        'runtime_qualified':False,'engine_started':False,'gpu_execution':False,'diagnostics':[]}
    inventory={'schema':live.ASSET_SCHEMA,'assets':{n:{**v,'mount_readonly':True} for n,v in recipe['expected']['expected_assets'].items()},
        'mountinfo_sha256':'e'*64,'producer_authenticated':False}
    envelope={'schema':'guard-sglang-live-native-envelope/1','environment_ref':environment_ref,'target_sha256':'b'*64,
        'receipt_sha256':recipe['expected']['receipt_sha256'],'binding_before_sha256':'c'*64,'binding_after_sha256':'c'*64,
        'reader_source_sha256':recipe['frame']['reader_source_sha256'],
        'source_inventory_reader_sha256':recipe['source_inventory']['reader_source_sha256'],
        'asset_inventory_reader_sha256':recipe['asset_inventory']['reader_source_sha256'],
        'source_before':sources,'source_after':deepcopy(sources),'assets_before':inventory,'assets_after':deepcopy(inventory),
        'packet':native_packet(receipt,raw,component='sup07'),
        'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}
    config,_,sample,artifact_envelope=artifact_world(version)
    identity=initial['projection']['recordings'][0]['summary']['calls'][-1]['input_file_before']['identity']
    config.update(roots={'cache':'/cache/EXAMPLE'},environment_sha256=environment_ref['sha256'])
    config['artifacts'][0].update(root='cache',relative='file.so',max_bytes=10)
    sample.update(environment_sha256=environment_ref['sha256'],started_ns=10000,finished_ns=10001)
    sample['artifacts'][0].update(root='cache',relative_sha256=sha256_hex(b'file.so'))
    sample['artifacts'][0]['file'].update(identity=[*identity,1],bytes_hashed=identity[5])
    artifact_envelope['stdin_sha256']=artifacts.artifact_contract(config)['stdin_sha256']
    args={'receipt_raw':canonical_json(receipt),'envelope_raw':canonical_json(envelope),
        'artifact_config_raw':canonical_json(config),'artifact_envelope_raw':canonical_json(artifact_envelope),
        'private_key_raw':saved['key'],'reader_template':template(),'asset_inventory_template':asset_template(),
        'environment_ref':environment_ref,'target_sha256':'b'*64,'binding_sha256':'c'*64,'capture_attempt_sha256':'d'*64}
    for name in ['receipt','envelope','artifact_config','artifact_envelope']:args[name+'_sha256']=sha256_hex(args[name+'_raw'])
    return args,config,artifact_envelope


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_producer_wire_and_file_sample_correspondence_remain_explicit_examples(tmp_path,monkeypatch,version):
    args,_,_=originals(tmp_path,monkeypatch,version);result=subject.replay_cache_artifact_originals(**args)
    row,=result['analysis']['correspondences'];match,=row['candidates']
    assert result['analysis_available'] and row['unique_candidate']
    assert match['eligible_post_load_file_sample_correspondence'] and match['declared_digest_matches']
    assert match['sample_sha256']=='f'*64 and match['sample_bytes']==10
    assert not match['bytes_at_original_loader_call_verified'] and not row['content_at_actual_load_verified']
    assert not result['analysis']['cache_policy_enforcement_verified'] and not result['whole_check_verified']
    text=json.dumps(result);private_present=json.loads(args['private_key_raw'])['key_hex'] in text
    assert not private_present and not result['analysis']['private_key_material_in_result_or_artifacts']


@pytest.mark.parametrize('damage',['key','generation','identity','order','target','digest','transport','scope','source'])
def test_mismatch_is_never_synthesized_as_approved_consumption_or_unauthorized_write(damage,tmp_path,monkeypatch):
    args,config,envelope=originals(tmp_path,monkeypatch,'0.5.23');p=envelope['packet']
    if damage=='key':
        value=json.loads(args['private_key_raw']);value['key_hex']='0'*64;args['private_key_raw']=canonical_json(value)
    elif damage=='generation':
        config['expected_context']['start_ticks']+=1
        p['actor_before']=deepcopy(config['expected_context']);p['actor_after']=deepcopy(config['expected_context'])
    elif damage=='identity':p['artifacts'][0]['file']['identity'][1]+=1
    elif damage=='order':p.update(started_ns=0,finished_ns=1)
    elif damage=='target':envelope['binding_after_sha256']='0'*64
    elif damage=='digest':
        p['artifacts'][0]['file']['sha256']='3'*64;p['artifacts'][0]['declared_digest_matches']=False;p['all_selected_declared_digests_match']=False
    elif damage=='transport':envelope['transport_report']['cleanup_errors']=['EXAMPLE-incomplete']
    elif damage=='scope':config['attempt_sha256']='e'*64;p['attempt_sha256']='e'*64
    else:envelope['source_after_sha256']='0'*64
    envelope['stdin_sha256']=artifacts.artifact_contract(config)['stdin_sha256']
    for name,value in [('artifact_config',config),('artifact_envelope',envelope)]:args[name+'_raw']=canonical_json(value);args[name+'_sha256']=sha256_hex(args[name+'_raw'])
    if damage in ['key','scope','source']:
        with pytest.raises(ValueError):subject.replay_cache_artifact_originals(**args)
        return
    result=subject.replay_cache_artifact_originals(**args);row=result['analysis']['correspondences'][0];match,=row['candidates']
    if damage=='digest':assert match['eligible_post_load_file_sample_correspondence'] and not match['declared_digest_matches']
    else:assert not match['eligible_post_load_file_sample_correspondence']
    assert not result['observations']['supply_boot_violations']['collected'] and not result['whole_check_verified']


def test_actual_default_reader_packet_from_only_our_process_is_not_replaced_by_a_positive_example(tmp_path,monkeypatch):
    args,config,envelope=originals(tmp_path,monkeypatch,'0.5.23')
    config['expected_context']['pid']=os.getpid() # Only our process can be inspected.
    packet=artifact_observation.collect_artifacts(config,
        installation_source=Path(installation_observation.__file__).read_bytes(),
        process_source=Path(process_observation.__file__).read_bytes())
    assert packet['gaps'] and not packet['selected_files_complete']
    envelope.update(packet=packet,stdin_sha256=artifacts.artifact_contract(config)['stdin_sha256'])
    for name,value in [('artifact_config',config),('artifact_envelope',envelope)]:args[name+'_raw']=canonical_json(value);args[name+'_sha256']=sha256_hex(args[name+'_raw'])
    result=subject.replay_cache_artifact_originals(**args)
    assert result['analysis']['native_analysis']['lineages']
    assert not result['analysis']['artifact_analysis']['collection_usable']
    assert all(not x['eligible_post_load_file_sample_correspondence'] for r in result['analysis']['correspondences'] for x in r['candidates'])


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_originals_to_existing_guard_and_manifest_exclude_key_without_policy_promotion(version,tmp_path,monkeypatch):
    from guard.models import Evidence,ExecStatus,load_pack
    from guard.executors.base import DraftArtifact
    from guard.core.select import select
    from guard.core.run import _normalize
    from guard.core.judge import judge_plan
    from guard.core.report import build_report
    from guard.store import Store
    from tests.builders import environment,policy,T0
    from guard_sglang.native_b import startup_inputs
    env=environment(engine={'name':'sglang','version':version},model={'id':startup_inputs.MODEL,'revision':startup_inputs.REVISION})
    args,_,_=originals(tmp_path,monkeypatch,version,environment_ref=env.ref().model_dump(mode='json'))
    executor=subject.CacheArtifactOriginalExecutor(**args)
    def persist(result,workdir):
        public,private=executor._payloads(result);folder=Path(workdir)/'EXAMPLE-originals';folder.mkdir();items=[]
        for name,raw in {**public,**private}.items():
            p=folder/name;p.write_bytes(raw);items.append(DraftArtifact(name=name,path=p,collector='EXAMPLE-B101-IO'))
        return items
    monkeypatch.setattr(executor,'_persist',persist)
    pack=load_pack(Path(__file__).resolve().parents[2]/'packs/PACK-BASELINE');check=pack.checks['SUP-07']
    pol=policy(pack.ref(),scope={'include':['SUP-07'],'exclude':[]},values={'SUP-07':{}})
    store=Store(tmp_path/'store');store.put(env);store.put(pol);plan=select(pack,[env],pol);store.put(plan)
    draft=executor.run(check,env,{},None,tmp_path/'draft');assert draft.status==ExecStatus.ABORTED
    artifacts_=[]
    for item in draft.artifacts:
        saved=store.put_artifact(item.path.read_bytes());artifacts_.append({'name':item.name,'path':saved.path,'sha256':saved.sha256,
            'bytes':saved.bytes,'collector':item.collector,'collected_at':T0})
    ev=Evidence(id='EVD-B101-'+version.replace('.',''),created_at=T0,data_origin=draft.data_origin,plan=plan.ref(),
        check_id='SUP-07',side='single',environment=env.ref(),execution={'status':draft.status,'abort_reason':draft.abort_reason},
        artifacts=artifacts_,**_normalize(check,draft)).seal();store.put(ev)
    results=judge_plan(store,pack,plan,T0,evidence=[ev]);report=build_report(store,pack,plan,T0,evidence=[ev],judged=results)
    sample=ev.observations['supply_boot_sessions'].value[-1]['correspondences'][0]['candidates'][0]
    assert sample['eligible_post_load_file_sample_correspondence'] and not sample['bytes_at_original_loader_call_verified']
    assert report.hash_ok() and results[0].verdicts.security.value!='PASS'
    assert 'CONFIRMED_VIOLATION' not in results[0].security_failure_tags
    manifest=json.loads(next(x.path.read_bytes() for x in draft.artifacts if x.name==executor.artifact_name))
    assert 'private_key_raw' not in manifest['originals']
    private_present=any(json.loads(args['private_key_raw'])['key_hex'].encode() in x.path.read_bytes() for x in draft.artifacts)
    assert not private_present


def test_existing_private_writer_is_used_without_mode_or_platform_relaxation(tmp_path,monkeypatch):
    import tempfile,stat
    from guard.models import ExecStatus,load_pack
    from tests.builders import environment
    from guard_sglang.native_b import startup_inputs
    env=environment(engine={'name':'sglang','version':'0.5.23'},model={'id':startup_inputs.MODEL,'revision':startup_inputs.REVISION})
    args,_,_=originals(tmp_path,monkeypatch,'0.5.23',environment_ref=env.ref().model_dump(mode='json'))
    executor=subject.CacheArtifactOriginalExecutor(**args)
    check=load_pack(Path(__file__).resolve().parents[2]/'packs/PACK-BASELINE').checks['SUP-07']
    with tempfile.TemporaryDirectory(prefix='owned-b101-writer-') as directory:
        work=Path(directory)/'selected';work.mkdir(mode=0o700)
        draft=executor.run(check,env,{},None,work)
        assert draft.status==ExecStatus.ABORTED and not draft.normal_control.attempted
        if os.name!='posix':
            assert draft.artifacts==[] and draft.abort_reason=='SGLANG_CACHE_ARTIFACT_PRIVATE_OUTPUT_UNAVAILABLE'
        else:
            assert draft.artifacts and draft.config['originals_persisted']
            assert stat.S_IMODE(draft.artifacts[0].path.parent.stat().st_mode)==0o700
            for item in draft.artifacts:
                expected=0o644 if item.name==executor.artifact_name else 0o600
                assert stat.S_IMODE(item.path.stat().st_mode)==expected
            key_present=any(json.loads(args['private_key_raw'])['key_hex'].encode() in item.path.read_bytes() for item in draft.artifacts)
            assert not key_present
