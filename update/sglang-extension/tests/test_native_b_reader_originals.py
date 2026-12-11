"""Exact retained local wire and original header fixture -> Guard, no engine.

Native module absent/preflight output is actual producer output. Complete
header packet, source inventory and physical transport are EXAMPLE fixtures.
No native parser, native dependency substitute or model run is performed.
"""
from copy import deepcopy
from pathlib import Path
import json,os,tempfile
import pytest
from guard.models import canonical_json,sha256_hex,load_pack,ExecStatus
from guard_sglang.native_b import reader_originals as subject,reader_trials,live,supply,original_inputs
from test_native_b_parent_results import world
from test_native_b_collection import packet as model_packet,template
from test_native_b_live import ENV,asset_template
from test_native_b_reader_trials import config,packet as trial_packet,envelope as trial_envelope

POL={'supply_allowed_readers':[reader_trials.READER]}


def originals(monkeypatch,version,envref=ENV,complete=False):
    fixture,_,raw=world(monkeypatch,version);receipt=fixture['receipt']
    monkeypatch.setattr(supply,'release',lambda v:deepcopy(fixture['fixture_profile']))
    recipe=live.live_capture_contract(receipt,reader_template=template(),asset_inventory_template=asset_template(),
        environment_ref=envref,target_sha256='b'*64,binding_sha256='c'*64,data_origin='EXAMPLE')
    source={'schema':'guard-sglang-installed-image-inventory/1','packages':{'sglang':[version]},
        'sources':[{'path':p,'size':m['size'],'sha256':m['sha256'],'status':'READ'}
            for p,m in recipe['source_inventory']['source_profile']['sources'].items()],
        'runtime_qualified':False,'engine_started':False,'gpu_execution':False,'diagnostics':[]}
    assets={'schema':live.ASSET_SCHEMA,'assets':{n:{**m,'mount_readonly':True}
        for n,m in recipe['expected']['expected_assets'].items()},'mountinfo_sha256':'e'*64,'producer_authenticated':False}
    p=model_packet(receipt,raw,'sup12');end=max(json.loads(x)['monotonic_ns'] for x in raw.splitlines())
    context=json.loads(raw.splitlines()[0])['payload']['context']
    p['reader_context']={**context,'pid':context['pid']+1,'start_ticks':context['start_ticks']+1}
    p['directory_identity'][2]=context['uid']
    p['files'][0].update(name=f"pid-{context['pid']}-{context['start_ticks']}.jsonl",
        context_before=deepcopy(context),context_after=deepcopy(context))
    p['files'][0]['identity'][2]=context['uid']
    p.update(started_ns=end+1,finished_ns=end+100)
    e={'schema':'guard-sglang-live-native-envelope/1','environment_ref':envref,'target_sha256':'b'*64,
        'receipt_sha256':recipe['expected']['receipt_sha256'],'binding_before_sha256':'c'*64,'binding_after_sha256':'c'*64,
        'reader_source_sha256':recipe['frame']['reader_source_sha256'],
        'source_inventory_reader_sha256':recipe['source_inventory']['reader_source_sha256'],
        'asset_inventory_reader_sha256':recipe['asset_inventory']['reader_source_sha256'],
        'source_before':source,'source_after':deepcopy(source),'assets_before':assets,'assets_after':deepcopy(assets),
        'packet':p,'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}
    c=config(version);c.update(session=receipt['session'],environment_ref=envref)
    p=trial_packet(c) if complete else reader_trials.run_header_trials(c,None,
        actual_package_version=c['package_version'],context_reader=lambda:None)
    te=trial_envelope(c,p)
    args={'receipt_raw':canonical_json(receipt),'envelope_raw':canonical_json(e),'trial_config_raw':canonical_json(c),
        'trial_envelope_raw':canonical_json(te),'reader_template':template(),'asset_inventory_template':asset_template(),
        'environment_ref':envref,'target_sha256':'b'*64,'binding_sha256':'c'*64,'capture_attempt_sha256':'d'*64}
    for n in ['receipt','envelope','trial_config','trial_envelope']:args[n+'_sha256']=sha256_hex(args[n+'_raw'])
    return args,e,c,te


def replace(args,name,value):
    args[name+'_raw']=canonical_json(value);args[name+'_sha256']=sha256_hex(args[name+'_raw'])


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('complete',[False,True])
def test_exact_original_native_and_header_producers_remain_distinct_and_partial(version,complete,monkeypatch):
    args,_,_,_=originals(monkeypatch,version,complete=complete)
    r=subject.replay_reader_trial_originals(**args)
    assert r['analysis_available'] and r['native_capture']['collection_usable']
    assert r['header_capture']['native_header_controls_observed']==complete
    assert r['observations']['supply_boot_sessions']['value'][-1]['trial_record_is_not_normal_model_session']
    assert not r['observations']['supply_boot_normal_verified']['collected']
    assert not r['observations']['supply_boot_violations']['collected']
    assert not r['observations']['supply_boot_complete']['value']
    assert not r['whole_check_verified'] and not r['capture_attempt_association_authenticated']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['source','physical','cleanup'])
def test_separate_unusable_model_original_does_not_discard_independent_header_or_qualify_model(version,damage,monkeypatch):
    args,e,_,_=originals(monkeypatch,version,complete=True)
    if damage=='source':e['source_after']['sources'][0]['sha256']='0'*64
    elif damage=='physical':e['packet']['files'][0]['context_after']['start_ticks']+=1
    else:e['transport_report']['cleanup_errors']=['EXAMPLE-native-transport-unconfirmed']
    replace(args,'envelope',e);r=subject.replay_reader_trial_originals(**args)
    assert not r['analysis_available'] and not r['native_capture']['collection_usable']
    assert r['header_capture']['native_header_controls_observed']
    row,=r['observations']['supply_boot_sessions']['value']
    assert not row['normal_reader_implementation_correspondences']
    assert not row['normal_model_loader_consumption_verified'] and not r['whole_check_verified']
    assert r['original_sha256']['envelope']==args['envelope_sha256']


@pytest.mark.parametrize('damage',['model-hash','header-hash','session','target','attempt','header-source','extra-effect','stage-slot'])
def test_original_source_scope_hash_and_no_effect_boundaries_reject(damage,monkeypatch):
    args,_,c,te=originals(monkeypatch,'0.5.23',complete=True)
    if damage=='model-hash':args['envelope_sha256']='0'*64
    elif damage=='header-hash':args['trial_config_sha256']='0'*64
    elif damage=='session':c['session']='0'*32
    elif damage=='target':c['target_sha256']='0'*64
    elif damage=='attempt':args['capture_attempt_sha256']=[]
    elif damage=='header-source':te['source_before_sha256']='0'*64
    elif damage=='extra-effect':te['packet']['actual_model_consumption_verified']=True
    else:args['stage_bundle']={k:args[k] for k in ['receipt_raw','receipt_sha256','envelope_raw','envelope_sha256']}
    replace(args,'trial_config',c);replace(args,'trial_envelope',te)
    if damage=='header-hash':args['trial_config_sha256']='0'*64
    with pytest.raises(ValueError):subject.replay_reader_trial_originals(**args)


def setup_executor(monkeypatch,version):
    from tests.builders import environment
    from guard_sglang.native_b.startup_inputs import MODEL,REVISION
    env=environment(engine={'name':'sglang','version':version},model={'id':MODEL,'revision':REVISION})
    args,_,c,_=originals(monkeypatch,version,env.ref().model_dump(mode='json'))
    args.update(policy_values_sha256=sha256_hex(canonical_json(POL)),expected_extension_sha256=c['extension_sha256'],
        expected_package_version=c['package_version'])
    pack=load_pack(Path(__file__).resolve().parents[2]/'packs/PACK-BASELINE')
    return env,subject.ReaderTrialOriginalExecutor(**args),pack


@pytest.mark.parametrize('damage',['missing','type','pin','native-sha','native-version','check'])
def test_current_POL_and_native_selection_are_independent_of_saved_trial_declaration(damage,monkeypatch):
    env,executor,pack=setup_executor(monkeypatch,'0.5.23');values=deepcopy(POL);check=pack.checks['SUP-12']
    if damage=='missing':values={}
    elif damage=='type':values['supply_allowed_readers']=reader_trials.READER
    elif damage=='pin':values['supply_allowed_readers']=[]
    elif damage=='native-sha':executor.inputs['expected_extension_sha256']='0'*64
    elif damage=='native-version':executor.inputs['expected_package_version']='EXAMPLE-other'
    else:check=pack.checks['SUP-05']
    with pytest.raises(ValueError):executor.prepare(check,env,values)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('usable',[False,True])
def test_optional_startup_originals_keep_their_own_collection_status_and_exact_factory_bytes(version,usable,tmp_path,monkeypatch):
    from test_native_b_config_replay import stage_originals
    args,_,c,_=originals(monkeypatch,version)
    stage=stage_originals(tmp_path/'stage',monkeypatch,version)
    if not usable:
        e=json.loads(stage['envelope_raw']);e['transport_report']['capture_complete']=False
        replace(stage,'envelope',e)
    args['stage_bundle']=stage
    result=subject.replay_reader_trial_originals(**args)
    assert result['analysis_available'] and result['stage_capture']['collection_usable']==usable
    assert result['observations']['supply_boot_sessions']['value'][-1]['trial_record_is_not_normal_model_session']
    if not usable:assert any(g.startswith('stages:') for g in result['collection_gaps'])
    inputs={**args,'policy_values_sha256':sha256_hex(canonical_json(POL)),
        'expected_extension_sha256':c['extension_sha256'],'expected_package_version':c['package_version']}
    executor=subject.ReaderTrialOriginalExecutor(**inputs);public,private=executor._payloads(result)
    restored=original_inputs.make_original_executor(kind='reader_trial',manifest_sha256=sha256_hex(public[executor.artifact_name]),
        payloads={**public,**private},environment_ref=ENV,target_sha256='b'*64,binding_sha256='c'*64,
        capture_attempt_sha256='d'*64,policy_values_sha256=inputs['policy_values_sha256'],
        expected_extension_sha256=c['extension_sha256'],expected_package_version=c['package_version'])
    assert restored.inputs==inputs and restored.inputs['stage_bundle']==stage


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_fixed_private_bundle_factory_and_existing_Guard_EVD_RES_RPT_preserve_actual_missing_module(version,tmp_path,monkeypatch):
    from tests.builders import policy,T0
    from guard.models import Evidence
    from guard.executors.base import DraftArtifact
    from guard.store import Store
    from guard.core.select import select
    from guard.core.run import _normalize
    from guard.core.judge import judge_plan
    from guard.core.report import build_report
    env,executor,pack=setup_executor(monkeypatch,version);check=pack.checks['SUP-12']
    result=executor.prepare(check,env,POL);public,private=executor._payloads(result)
    source={'kind':'reader_trial','manifest_sha256':sha256_hex(public[executor.artifact_name]),'payloads':{**public,**private},
        'environment_ref':env.ref().model_dump(mode='json'),'target_sha256':'b'*64,'binding_sha256':'c'*64,
        'capture_attempt_sha256':'d'*64,'policy_values_sha256':sha256_hex(canonical_json(POL)),
        'expected_extension_sha256':executor.inputs['expected_extension_sha256'],
        'expected_package_version':executor.inputs['expected_package_version']}
    restored=original_inputs.make_original_executor(**source)
    assert type(restored) is subject.ReaderTrialOriginalExecutor and restored.inputs==executor.inputs
    assert restored.prepare(check,env,POL)==result
    with tempfile.TemporaryDirectory(prefix='owned-b112-') as directory:
        draft=restored.run(check,env,POL,None,Path(directory)/'draft')
        if os.name=='posix':assert draft.artifacts and draft.config['originals_persisted']
        else:assert not draft.artifacts and draft.abort_reason=='SGLANG_READER_TRIAL_PRIVATE_OUTPUT_UNAVAILABLE'
    def sink(result,workdir):
        public,private=restored._payloads(result);Path(workdir).mkdir(exist_ok=True);items=[]
        for n,raw in {**public,**private}.items():
            p=Path(workdir)/n;p.write_bytes(raw);items.append(DraftArtifact(name=n,path=p,collector='EXAMPLE-B112-IO-calibration'))
        return items
    monkeypatch.setattr(restored,'_persist',sink)
    pol=policy(pack.ref(),scope={'include':['SUP-12'],'exclude':[]},values={'SUP-12':POL})
    store=Store(tmp_path/'store');store.put(env);store.put(pol);plan=select(pack,[env],pol);store.put(plan)
    draft=restored.run(check,env,POL,None,tmp_path/'draft');assert draft.status==ExecStatus.ABORTED
    assert draft.config['original_sha256']['selected_extension_sha256']==source['expected_extension_sha256']
    artifacts=[]
    for item in draft.artifacts:
        saved=store.put_artifact(item.path.read_bytes());artifacts.append({'name':item.name,'path':saved.path,'sha256':saved.sha256,'bytes':saved.bytes,'collector':item.collector,'collected_at':T0})
    ev=Evidence(id='EVD-B112-'+version.replace('.',''),created_at=T0,data_origin=draft.data_origin,plan=plan.ref(),
        check_id=check.id,side='single',environment=env.ref(),execution={'status':draft.status,'abort_reason':draft.abort_reason},
        artifacts=artifacts,**_normalize(check,draft)).seal();store.put(ev)
    row=ev.observations['supply_boot_sessions'].value[-1]
    assert row['candidate']['packet']['gap'] in ('NATIVE_MODULE_UNAVAILABLE','POSIX_PRIVATE_TRIAL_REQUIRED')
    assert not ev.observations['supply_boot_normal_verified'].collected
    judged=judge_plan(store,pack,plan,T0,evidence=[ev]);report=build_report(store,pack,plan,T0,evidence=[ev],judged=judged)
    assert report.hash_ok() and ev.hash_ok() and judged[0].verdicts.security.value!='PASS'
    assert 'CONFIRMED_VIOLATION' not in judged[0].security_failure_tags and ev.ref() in report.inputs_manifest
    for key in ['expected_extension_sha256','expected_package_version','policy_values_sha256']:
        missing=deepcopy(source);missing.pop(key)
        with pytest.raises(ValueError):original_inputs.make_original_executor(**missing)
