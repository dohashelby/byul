"""Real EXAMPLE source observer/derivation and actual archived bounded input."""
from copy import deepcopy
import importlib.machinery
import json
import os
from pathlib import Path
import types

import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import supply,sensor,recording,supply_analysis as analysis
from test_native_b_initialization import CONTEXT
from test_native_b_live import template,asset_template,ENV
from test_native_b_supply_fixture import GETTER,MODEL_SOURCE,WORKER

MODEL='sglang.srt.configs.model_config'


def produce(tmp_path,monkeypatch,version,constructors=2):
    assets,private,receipt=supply.prepare_supply_session(version,'supconsumption')
    base=types.ModuleType('_EXAMPLE_config_base')
    original=Path(__import__('guard.adapters',fromlist=['__file__']).__file__).parent/'vllm_lifecycle_sensor.py';base.__file__=str(original)
    exec(compile(assets['guard_lifecycle_base.py'],str(original),'exec',dont_inherit=True,optimize=0),vars(base))
    helper=types.ModuleType('_EXAMPLE_config_helper')
    exec(compile(assets['guard_request_identity_sensor.py'],'guard_request_identity_sensor.py','exec',dont_inherit=True,optimize=0),vars(helper))
    def checked(path,expected):
        raw=Path(path).read_bytes();assert sha256_hex(raw)==expected;return raw
    helper._dependency=checked
    profile=deepcopy(supply.release(version))
    sensor.configure(base,profile,private['supconsumption-supply-key.json'],helper,'supconsumption')
    observer=base.Observer({'session':receipt['session']},'b'*64);events=[];observer.emit=lambda e,p:events.append((e,p))
    cfg=tmp_path/'EXAMPLE-config.json';cfg.write_bytes(canonical_json({'hidden_size':16,'max_position_embeddings':128,'vocab_size':256,'private':'EXAMPLE-not-retained'}))
    # Match the opened-file producer's descriptor identity. Windows path-stat
    # ctime differs from fstat; do not weaken the production equality gate.
    with cfg.open('rb') as stream:info=os.fstat(stream.fileno())
    snapshot={'identity':[info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_size,info.st_mtime_ns,info.st_ctime_ns],'sha256':sha256_hex(cfg.read_bytes())}
    monkeypatch.setattr(sensor,'sglang_reuse_b_config_file',lambda:deepcopy(snapshot))
    monkeypatch.setattr(analysis,'CONFIG',{'sha256':snapshot['sha256'],'bytes':info.st_size})
    def load(name,raw,**scope):
        path=tmp_path/(name.rsplit('.',1)[-1]+'.py');path.write_bytes(raw)
        base.SOURCE_SHA[name]=sha256_hex(raw);profile['sources'][name.replace('.','/')+'.py']['sha256']=sha256_hex(raw)
        module=types.ModuleType(name);vars(module).update(scope)
        base.CheckedLoader(name,importlib.machinery.SourceFileLoader(name,str(path)),observer).exec_module(module)
        return module
    getter=load(sensor.HF_CONFIG,GETTER,CONFIG=str(cfg))
    config=load(MODEL,MODEL_SOURCE,get_config=getter.get_config)
    returned=object();worker=load(sensor.MODEL_RUNNER,WORKER,RESULT=returned)
    first=config.ModelConfig('/models');selected=config.ModelConfig('/models') if constructors==2 else first
    runner=worker.ModelRunner();runner.model_config=selected;assert runner.load_model() is returned
    monkeypatch.setattr(recording,'release',lambda version:deepcopy(profile))
    start={'schema':sensor.SCHEMA,'profile':sensor.PROFILE,'commit':profile['source_commit'],
        'session':receipt['session'],'settings_sha256':receipt['assets']['supconsumption-supply-settings.json']['sha256'],
        'sensor_sha256':receipt['assets']['guard_supply_sensor.py']['sha256'],
        'context':CONTEXT,'producer_authenticated':False,'supply_slot':'supconsumption',
        'key_sha256':receipt['private_files']['supconsumption-supply-key.json']['sha256'],'catalog_sha256':sensor.CATALOG_SHA256}
    frames=[('START',start),*events,('END',{'reason':'SEALED'})]
    raw=b'';previous='0'*64
    for seq,(event,payload) in enumerate(frames):
        line=canonical_json({'seq':seq,'event':event,'monotonic_ns':seq+1,'previous_sha256':previous,'payload':payload})+b'\n'
        raw+=line;previous=sha256_hex(line)
    _,summary=recording.parse_recording(raw,receipt);summary['physical_process_binding_verified']=True
    # Own CPU collector boundary; metadata is EXAMPLE, not an engine observation.
    capture={'schema':'guard-sglang-bound-native-candidate-capture/1','environment_ref':ENV,'target_sha256':'b'*64,
        'binding_sha256':'c'*64,'packet_sha256':sha256_hex(raw),'reader_source_sha256':'e'*64,'receipt_sha256':'f'*64,
        'collection_usable':True,'producer_authenticated':False,'runtime_qualified':False,'data_origin':'EXAMPLE',
        'source_assessments':[{'engine_version':version} for _ in range(2)],
        'projection':{'component':'supconsumption','session':receipt['session'],'action':'read',
            'current_target_and_assets_verified':True,'sealed_observer_files_collected':True,'all_current_process_contexts_verified':True,
            'recordings':[{'sha256':sha256_hex(raw),'summary':summary}],'gaps':summary['gaps']}}
    return capture


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('constructors',[1,2])
def test_original_file_getter_copy_and_same_worker_identity_are_joined(tmp_path,monkeypatch,version,constructors):
    capture=produce(tmp_path,monkeypatch,version,constructors)
    result=analysis.analyze_supply_inputs(capture,environment_ref=ENV,target_sha256='b'*64,check_id='SUP-05')
    rows=[r for r in result['observations'] if r['approved_config_derived_worker_reference_observed']]
    assert len(rows)==1;lineage,=rows[0]['derived_worker_lineage']
    assert lineage['worker_config_fields_after']['hidden_size']==16
    assert (lineage['origin_operation']!=lineage['destination_operation'])==(constructors==2)
    assert not lineage['field_enforcement_verified'] and not result['whole_scope_complete']
    assert 'EXAMPLE-not-retained' not in repr(result)


@pytest.mark.parametrize('damage',['worker-reference','copy-input','approved-file','body-missing'])
def test_equal_process_or_values_do_not_substitute_for_the_actual_reference_chain(tmp_path,monkeypatch,damage):
    capture=produce(tmp_path,monkeypatch,'0.5.23');summary=capture['projection']['recordings'][0]['summary']
    if damage=='worker-reference':
        for row in summary['worker_config_references']:row['hf_config_reference_after']='a'*64
    elif damage=='copy-input':
        for row in summary['consumption_calls']:
            if row.get('config_derivation'):row['config_derivation']['deepcopy_input_reference']='a'*64
    elif damage=='approved-file':monkeypatch.setattr(analysis,'CONFIG',{'sha256':'a'*64,'bytes':1})
    else:
        for row in summary['consumption_calls']:row['actual_body_execution_observed']=False
    result=analysis.analyze_supply_inputs(capture,environment_ref=ENV,target_sha256='b'*64,check_id='SUP-05')
    assert not result.get('normal_correspondence',{}).get('derived_worker_reference_observed')
    assert not result['whole_scope_complete']


@pytest.mark.parametrize('damage',['collection','context','target','reader-origin','stage-binding','stage-version'])
def test_cross_capture_scope_and_physical_boundaries_remain_required(tmp_path,monkeypatch,damage):
    capture=produce(tmp_path,monkeypatch,'0.5.22');kwargs={}
    if damage=='collection':capture['collection_usable']=False
    elif damage=='context':capture['projection']['all_current_process_contexts_verified']=False
    elif damage=='target':capture['target_sha256']='0'*64
    else:
        other=deepcopy(capture);other['projection']['component']='sup12' if damage=='reader-origin' else 'stages'
        if damage=='reader-origin':other['data_origin']='DECLARED';kwargs['reader_capture']=other
        elif damage=='stage-binding':other['binding_sha256']='0'*64;kwargs['stages_capture']=other
        else:other['source_assessments']=[{'engine_version':'0.5.23'}]*2;kwargs['stages_capture']=other
    with pytest.raises(ValueError,match='UNVERIFIED'):
        analysis.analyze_supply_inputs(capture,environment_ref=ENV,target_sha256='b'*64,check_id='SUP-05',**kwargs)


@pytest.mark.parametrize('label,expected',[('candidate','f8aeb9a52dd8504864ee7afff2100b27f94c590eced3d723e8e87a5727d5f8be'),
    ('baseline','3f64c74418d59031a680acf88a4b2140b6ffa1ccbc60726ccc0800956f214962')])
def test_archived_r48_legacy_bound_is_not_reinterpreted_as_complete_counts(label,expected):
    path=Path(__file__).resolve().parents[4]/'output/sglang-88-r13-dev-20261203/aws-r48-scope'/label/'restored-evidence/SUP-12/candidate_supply_metadata.json'
    raw=path.read_bytes();assert sha256_hex(raw)==expected
    document=json.loads(raw);projection=document['capture']['projection'];records=projection['recordings']
    normal=analysis.sglang_reuse_b_normal_call_inventory(records,projection.get('startup_role_context_recordings',[]),'sup12')
    assert not normal['normal_call_collection_complete'] and 'supply_reader_native_monitor_bound_reached' in normal['integrity_gaps']
    assert analysis.sglang_reuse_b_native_accounting(records)==[]
    # Old metadata is not accepted as a freshly bound native capture/receipt.
    with pytest.raises(ValueError,match='BOUND_CAPTURE_UNVERIFIED'):
        analysis.normal_supply_evidence_inputs(document['capture'],environment_ref=document['environment_ref'],target_sha256=document['target_sha256'],check_id='SUP-12')


@pytest.mark.parametrize('label,expected',[('candidate','49132014c39ede11246bf0dc70e65ba65effb5dbb3d0af5f27ae2c06f36cc9d2'),
    ('baseline','ea7c4491adc831f0124fd41a13c3f0b41035585fd9d00d8952757ff5993344b6')])
def test_actual_archived_constructor_field_and_class_facts_reuse_exact_helpers(label,expected):
    path=Path(__file__).resolve().parents[4]/'output/sglang-88-r13-dev-20261203/aws-r48-scope'/label/'restored-evidence/SUP-05/supply_input_snapshot.json'
    raw=path.read_bytes();assert sha256_hex(raw)==expected
    records=json.loads(raw)['observation']['source_consumption_capture']['projection']['recordings']
    fields=[];classes=[]
    for record in records:
        summary=record['summary']
        if not summary.get('physical_process_binding_verified'):continue
        for worker in summary.get('worker_config_references',[]):
            reference=worker.get('hf_config_reference_after')
            fields+=analysis.sglang_reuse_b_model_field_correspondence(summary,worker,reference)
            classes+=analysis.sglang_reuse_b_class_selection_correspondence(summary,worker,reference)
    assert len(fields)==len(classes)==1
    assert set(fields[0]['observed_applied_fields'])=={'hidden_size','vocab_size'}
    assert fields[0]['device_allocation_verified'] is fields[0]['field_enforcement_verified'] is False
    assert classes[0]['class_selection_policy_enforcement_verified'] is False


@pytest.mark.parametrize('check',['SUP-09','SUP-11','SUP-13'])
def test_missing_selected_body_does_not_create_model_import_or_renderer_effect(tmp_path,monkeypatch,check):
    capture=produce(tmp_path,monkeypatch,'0.5.23');summary=capture['projection']['recordings'][0]['summary']
    if check=='SUP-11':
        for row in summary['consumption_calls']:row['actual_body_execution_observed']=False
    result=analysis.analyze_supply_inputs(capture,environment_ref=ENV,target_sha256='b'*64,check_id=check)
    assert not result['source_body_observed'] and 'source_bound_consumer_body_unobserved' in result['gaps']
    assert not result['whole_scope_complete']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_real_normal_cache_callback_and_unchanged_missing_file_policy_reach_evd(tmp_path,monkeypatch,version):
    assets,private,receipt=supply.prepare_supply_session(version,'sup07')
    base=types.ModuleType('_EXAMPLE_cache_base')
    source=Path(__import__('guard.adapters',fromlist=['__file__']).__file__).parent/'vllm_lifecycle_sensor.py';base.__file__=str(source)
    exec(compile(assets['guard_lifecycle_base.py'],str(source),'exec',dont_inherit=True,optimize=0),vars(base))
    helper=types.ModuleType('_EXAMPLE_cache_helper')
    exec(compile(assets['guard_request_identity_sensor.py'],'guard_request_identity_sensor.py','exec'),vars(helper))
    profile=deepcopy(supply.release(version));sensor.configure(base,profile,private['sup07-supply-key.json'],helper,'sup07')
    observer=base.Observer({'session':receipt['session']},'b'*64);events=[];observer.emit=lambda e,p:events.append((e,p))
    raw=b'def find_prebuilt(*,scope,module_name):return RESULT\ndef commit_build(**kwargs):return RESULT\n'
    path=tmp_path/'EXAMPLE-cache.py';path.write_bytes(raw);base.SOURCE_SHA[sensor.CACHE]=sha256_hex(raw)
    profile['sources'][sensor.CACHE.replace('.','/')+'.py']['sha256']=sha256_hex(raw)
    module=types.ModuleType(sensor.CACHE);returned=object();module.RESULT=returned
    base.CheckedLoader(sensor.CACHE,importlib.machinery.SourceFileLoader(sensor.CACHE,str(path)),observer).exec_module(module)
    assert module.find_prebuilt(scope=object(),module_name='EXAMPLE') is returned
    assert module.find_prebuilt(scope=object(),module_name='EXAMPLE') is returned
    monkeypatch.setattr(recording,'release',lambda version:deepcopy(profile))
    header={'schema':sensor.SCHEMA,'profile':sensor.PROFILE,'commit':profile['source_commit'],'session':receipt['session'],
        'settings_sha256':receipt['assets']['sup07-supply-settings.json']['sha256'],
        'sensor_sha256':receipt['assets']['guard_supply_sensor.py']['sha256'],'context':CONTEXT,'producer_authenticated':False,
        'supply_slot':'sup07','key_sha256':receipt['private_files']['sup07-supply-key.json']['sha256'],'catalog_sha256':sensor.CATALOG_SHA256}
    wire=b'';prior='0'*64
    for i,(e,p) in enumerate([('START',header),*events,('END',{'reason':'SEALED'})]):
        line=canonical_json({'seq':i,'event':e,'monotonic_ns':i+1,'previous_sha256':prior,'payload':p})+b'\n'
        wire+=line;prior=sha256_hex(line)
    _,summary=recording.parse_recording(wire,receipt);summary['physical_process_binding_verified']=True
    captured={'schema':'guard-sglang-bound-native-candidate-capture/1','environment_ref':ENV,'target_sha256':'b'*64,
        'binding_sha256':'c'*64,'collection_usable':True,'producer_authenticated':False,'runtime_qualified':False,'data_origin':'EXAMPLE',
        'source_assessments':[{'engine_version':version}]*2,
        'projection':{'component':'sup07','current_target_and_assets_verified':True,'sealed_observer_files_collected':True,
            'all_current_process_contexts_verified':True,'recordings':[{'summary':summary,'sha256':sha256_hex(wire)}],'gaps':summary['gaps']}}
    result=analysis.normal_supply_evidence_inputs(captured,environment_ref=ENV,target_sha256='b'*64,check_id='SUP-07')
    assert result['normal_call_inventory']['normal_call_count']==2
    assert result['observations']['supply_boot_sessions']['collected']
    assert 'cache_writer_publication_and_integrity_policy' in result['observations']['supply_boot_missing']['value']
    assert result['observations']['supply_boot_record_authenticated']['value'] is False
    assert not result['whole_scope_complete'] and not result['gpu_completion_verified']


@pytest.mark.parametrize('sources',[None,[{}],[{'engine_version':[]}]*2])
def test_unverified_source_version_metadata_is_cleanly_rejected(tmp_path,monkeypatch,sources):
    captured=produce(tmp_path,monkeypatch,'0.5.23');captured['source_assessments']=sources
    with pytest.raises(ValueError,match='SOURCE_VERSION_UNVERIFIED'):
        analysis.analyze_supply_inputs(captured,environment_ref=ENV,target_sha256='b'*64,check_id='SUP-05')
