"""OWN constructor actually raises; never a real engine/policy denial."""
from copy import deepcopy
from pathlib import Path
import importlib.machinery,sys,types
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import supply,sensor,recording,config_use,config_replay,live
from test_native_b_initialization import CONTEXT
from test_native_b_collection import packet,template
from test_native_b_live import asset_template,ENV


def originals(tmp_path,monkeypatch,version,foreign=False,environment_ref=None):
    assets,private,receipt=supply.prepare_supply_session(version,'supconsumption')
    helper_path=Path(__import__('guard.adapters',fromlist=['__file__']).__file__).parent/'vllm_lifecycle_sensor.py'
    base=types.ModuleType('_EXAMPLE_config_exception');base.__file__=str(helper_path)
    exec(compile(assets['guard_lifecycle_base.py'],str(helper_path),'exec',dont_inherit=True,optimize=0),vars(base))
    helper=types.ModuleType('_EXAMPLE_config_exception_fields');helper.__file__='EXAMPLE-helper.py'
    exec(compile(assets['guard_request_identity_sensor.py'],helper.__file__,'exec',dont_inherit=True,optimize=0),vars(helper))
    def checked(path,digest):
        data=Path(path).read_bytes();assert sha256_hex(data)==digest;return data
    helper._dependency=checked
    profile=deepcopy(supply.release(version));sensor.configure(base,profile,private['supconsumption-supply-key.json'],helper,'supconsumption')
    monkeypatch.setattr(sensor,'sglang_reuse_b_config_file',lambda:None) # No shared model file opened.
    observer=base.Observer({'session':receipt['session']},'b'*64);events=[];observer.emit=lambda e,p:events.append((e,p))
    name='sglang.srt.configs.model_config';source=b'class ModelConfig:\n    def __init__(self,model_path):\n        raise failure\n'
    path=tmp_path/'EXAMPLE-model-config.py';path.write_bytes(source);base.SOURCE_SHA[name]=sha256_hex(source)
    profile['sources'][name.replace('.','/')+'.py']={'sha256':sha256_hex(source),'size':len(source)}
    module=types.ModuleType(name);failure=ValueError('EXAMPLE-private-owned-configuration');module.failure=failure
    base.CheckedLoader(name,importlib.machinery.SourceFileLoader(name,str(path)),observer).exec_module(module)
    previous=sys.getprofile();callback=lambda *args:None
    try:
        if foreign:sys.setprofile(callback)
        with pytest.raises(ValueError) as caught:module.ModelConfig('/models')
        assert caught.value is failure
        if foreign:assert sys.getprofile() is callback
    finally:sys.setprofile(previous)
    monkeypatch.setattr(supply,'release',lambda version:deepcopy(profile));monkeypatch.setattr(recording,'release',lambda version:deepcopy(profile))
    header={'schema':sensor.SCHEMA,'profile':sensor.PROFILE,'commit':profile['source_commit'],'session':receipt['session'],
        'settings_sha256':receipt['assets']['supconsumption-supply-settings.json']['sha256'],
        'sensor_sha256':receipt['assets']['guard_supply_sensor.py']['sha256'],'context':CONTEXT,'producer_authenticated':False,
        'supply_slot':'supconsumption','key_sha256':receipt['private_files']['supconsumption-supply-key.json']['sha256'],'catalog_sha256':sensor.CATALOG_SHA256}
    frames=[('START',header),*events,('END',{'reason':'SEALED'})];raw=b'';previous='0'*64
    for seq,(event,payload) in enumerate(frames):
        line=canonical_json({'seq':seq,'event':event,'monotonic_ns':seq+1,'previous_sha256':previous,'payload':payload})+b'\n'
        raw+=line;previous=sha256_hex(line)
    env=ENV if environment_ref is None else environment_ref
    recipe=live.live_capture_contract(receipt,reader_template=template(),asset_inventory_template=asset_template(),environment_ref=env,
        target_sha256='b'*64,binding_sha256='c'*64,data_origin='EXAMPLE')
    sources={'schema':'guard-sglang-installed-image-inventory/1','packages':{'sglang':[version]},
        'sources':[{'path':p,'size':v['size'],'sha256':v['sha256'],'status':'READ'} for p,v in profile['sources'].items()],
        'runtime_qualified':False,'engine_started':False,'gpu_execution':False,'diagnostics':[]}
    inventory={'schema':live.ASSET_SCHEMA,'assets':{n:{**v,'mount_readonly':True} for n,v in recipe['expected']['expected_assets'].items()},
        'mountinfo_sha256':'e'*64,'producer_authenticated':False}
    envelope={'schema':'guard-sglang-live-native-envelope/1','environment_ref':env,'target_sha256':'b'*64,
        'receipt_sha256':recipe['expected']['receipt_sha256'],'binding_before_sha256':'c'*64,'binding_after_sha256':'c'*64,
        'reader_source_sha256':recipe['frame']['reader_source_sha256'],'source_inventory_reader_sha256':recipe['source_inventory']['reader_source_sha256'],
        'asset_inventory_reader_sha256':recipe['asset_inventory']['reader_source_sha256'],'source_before':sources,'source_after':deepcopy(sources),
        'assets_before':inventory,'assets_after':deepcopy(inventory),'packet':packet(receipt,raw,component='supconsumption'),
        'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}
    selection={'schema':'guard-sglang-config-byte-selection/1','version':version,'environment_sha256':env['sha256'],
        'target_sha256':'b'*64,'binding_sha256':'c'*64,'attempt_sha256':'d'*64,'input_kind':'EXAMPLE','approved_files':[]}
    args={'receipt_raw':canonical_json(receipt),'envelope_raw':canonical_json(envelope),'approved_raw':canonical_json(selection),
        'reader_template':template(),'asset_inventory_template':asset_template(),'environment_ref':env,'target_sha256':'b'*64,
        'binding_sha256':'c'*64,'capture_attempt_sha256':'d'*64}
    for key in ('receipt','envelope','approved'):args[key+'_sha256']=sha256_hex(args[key+'_raw'])
    return args


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('case',['normal','foreign','physical','body-exit','open-recording'])
def test_actual_owned_raised_constructor_survives_replay_without_becoming_consumption_or_denial(version,case,tmp_path,monkeypatch):
    args=originals(tmp_path,monkeypatch,version,foreign=case=='foreign')
    result=config_replay.replay_config_use_evidence(**args);capture=result['native_capture']
    if case in ('physical','body-exit','open-recording'):
        capture=deepcopy(capture);summary=capture['projection']['recordings'][0]['summary']
        if case=='physical':summary['physical_process_binding_verified']=False
        elif case=='open-recording':summary['recording_closed']=False
        else:summary['consumption_calls'][0]['body_exits']=0
        result=config_use.config_use_evidence_inputs(capture,environment_ref=args['environment_ref'],target_sha256=args['target_sha256'],
            capture_attempt_sha256=args['capture_attempt_sha256'],approved_raw=args['approved_raw'],approved_sha256=args['approved_sha256'])
        review=result['review']
    else:review=result['analysis']
    assert review is not None
    assert len(review['constructor_exception_exits'])==(1 if case=='normal' else 0)
    observations=result['observations']
    assert observations['supply_boot_sessions']['collected'] is (case=='normal')
    assert observations['supply_boot_native_consumption']=={'value':None,'collected':False}
    assert not observations['supply_boot_change_applied']['collected'] and not observations['supply_boot_violations']['collected']
    assert not review['policy_enforcement_verified'] and not review['actual_policy_violation_verified']
    if case=='normal':
        row,=review['constructor_exception_exits'];assert row['original_constructor_exception_propagation_observed']
        assert not row['actual_config_file_parse_verified'] and not row['after_change_refusal_verified']
        assert 'configuration_constructor_raised_without_verified_policy_decision' in observations['supply_boot_missing']['value']
    assert 'EXAMPLE-private-owned-configuration' not in repr(review)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exception_original_reaches_existing_guard_as_exception_not_policy_denial(version,tmp_path,monkeypatch):
    from guard.models import Evidence,ExecStatus,load_pack
    from guard.executors.base import DraftArtifact
    from guard.core.select import select
    from guard.core.run import _normalize
    from guard.core.judge import judge_plan
    from guard.core.report import build_report
    from guard.store import Store
    from tests.builders import environment,policy,T0
    from guard_sglang.native_b import config_executor,startup_inputs
    env=environment(engine={'name':'sglang','version':version},model={'id':startup_inputs.MODEL,'revision':startup_inputs.REVISION})
    args=originals(tmp_path,monkeypatch,version,environment_ref=env.ref().model_dump(mode='json'))
    runtime=config_executor.ConfigUseReplayExecutor(**args)
    def sink(result,workdir):
        public,private=runtime._payloads(result);folder=Path(workdir)/'EXAMPLE-originals';folder.mkdir();items=[]
        for name,raw in {**public,**private}.items():
            p=folder/name;p.write_bytes(raw);items.append(DraftArtifact(name=name,path=p,collector='EXAMPLE-B92-original-sink'))
        return items
    monkeypatch.setattr(runtime,'_persist',sink)
    pack=load_pack(Path(__file__).resolve().parents[2]/'packs/PACK-BASELINE');check=pack.checks['SUP-05']
    pol=policy(pack.ref(),scope={'include':['SUP-05'],'exclude':[]},values={'SUP-05':{}})
    db=Store(tmp_path/'store');db.put(env);db.put(pol);plan=select(pack,[env],pol);db.put(plan)
    draft=runtime.run(check,env,{},None,tmp_path/'draft');assert draft.status==ExecStatus.ABORTED
    artifacts=[]
    for item in draft.artifacts:
        saved=db.put_artifact(item.path.read_bytes());artifacts.append({'name':item.name,'path':saved.path,'sha256':saved.sha256,
            'bytes':saved.bytes,'collector':item.collector,'collected_at':T0})
    ev=Evidence(id='EVD-B92-'+version.replace('.',''),created_at=T0,data_origin=draft.data_origin,plan=plan.ref(),check_id=check.id,
        side='single',environment=env.ref(),execution={'status':draft.status,'abort_reason':draft.abort_reason},artifacts=artifacts,**_normalize(check,draft)).seal()
    db.put(ev);res=judge_plan(db,pack,plan,T0,evidence=[ev]);rpt=build_report(db,pack,plan,T0,evidence=[ev],judged=res)
    assert ev.hash_ok() and rpt.hash_ok() and res[0].verdicts.security.value!='PASS'
    assert 'CONFIRMED_VIOLATION' not in res[0].security_failure_tags
    assert ev.observations['supply_boot_sessions'].collected
    row,=ev.observations['supply_boot_sessions'].value[0]['constructor_exception_exits']
    assert row['original_constructor_exception_propagation_observed'] and not row['after_change_refusal_verified']
    assert not ev.observations['supply_boot_native_consumption'].collected
    assert not ev.observations['supply_boot_change_applied'].collected and not ev.observations['supply_boot_violations'].collected
