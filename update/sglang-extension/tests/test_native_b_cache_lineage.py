"""EXAMPLE callback/file metadata lineage, no cache library load or writes."""
from copy import deepcopy
import importlib.machinery
from pathlib import Path
import types
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import supply,sensor,recording,cache_lineage
from test_native_b_initialization import CONTEXT
from test_native_b_live import ENV


def produce(tmp_path,monkeypatch,version,*,hits=1,publications=1,hit_none=False,publication_none=False):
    assets,private,receipt=supply.prepare_supply_session(version,'sup07')
    base=types.ModuleType('_EXAMPLE_cache_lineage_base')
    source=Path(__import__('guard.adapters',fromlist=['__file__']).__file__).parent/'vllm_lifecycle_sensor.py'
    base.__file__=str(source);exec(compile(assets['guard_lifecycle_base.py'],str(source),'exec'),vars(base))
    helper=types.ModuleType('_EXAMPLE_cache_lineage_helper')
    exec(compile(assets['guard_request_identity_sensor.py'],'guard_request_identity_sensor.py','exec'),vars(helper))
    profile=deepcopy(supply.release(version));sensor.configure(base,profile,private['sup07-supply-key.json'],helper,'sup07')
    observer=base.Observer({'session':receipt['session']},'b'*64);events=[];observer.emit=lambda e,p:events.append((e,p))
    metadata={'root':'cache','kind':'file','identity':[1,2,0o100600,1000,1000,10,100,100]}
    monkeypatch.setattr(sensor,'sglang_reuse_b_path_metadata',lambda value:deepcopy(metadata) if value=='/cache/EXAMPLE/file.so' else None)
    def load(name,raw,**namespace):
        path=tmp_path/(name.rsplit('.',1)[-1]+'.py');path.write_bytes(raw)
        base.SOURCE_SHA[name]=sha256_hex(raw);profile['sources'][name.replace('.','/')+'.py']['sha256']=sha256_hex(raw)
        module=types.ModuleType(name);vars(module).update(namespace)
        base.CheckedLoader(name,importlib.machinery.SourceFileLoader(name,str(path)),observer).exec_module(module)
        return module
    cache_source=("def commit_build(*,scope):return "+('None' if publication_none else "'/cache/EXAMPLE/file.so'")+
        "\ndef find_prebuilt(*,scope):return "+('None' if hit_none else "'/cache/EXAMPLE/file.so'")+"\n").encode()
    cache=load(sensor.CACHE,cache_source)
    loader=load(sensor.LOADER,b'def _load(library):return RESULT\n',RESULT=object())
    for _ in range(publications):cache.commit_build(scope='/cache/EXAMPLE')
    for _ in range(hits):cache.find_prebuilt(scope='/cache/EXAMPLE')
    assert loader._load('/cache/EXAMPLE/file.so') is loader.RESULT
    monkeypatch.setattr(recording,'release',lambda version:deepcopy(profile))
    header={'schema':sensor.SCHEMA,'profile':sensor.PROFILE,'commit':profile['source_commit'],'session':receipt['session'],
        'settings_sha256':receipt['assets']['sup07-supply-settings.json']['sha256'],'sensor_sha256':receipt['assets']['guard_supply_sensor.py']['sha256'],
        'context':CONTEXT,'producer_authenticated':False,'supply_slot':'sup07',
        'key_sha256':receipt['private_files']['sup07-supply-key.json']['sha256'],'catalog_sha256':sensor.CATALOG_SHA256}
    raw=b'';previous='0'*64
    for seq,(event,payload) in enumerate([('START',header),*events,('END',{'reason':'SEALED'})]):
        line=canonical_json({'seq':seq,'event':event,'monotonic_ns':seq+1,'previous_sha256':previous,'payload':payload})+b'\n'
        raw+=line;previous=sha256_hex(line)
    _,summary=recording.parse_recording(raw,receipt);summary['physical_process_binding_verified']=True
    return {'schema':'guard-sglang-bound-native-candidate-capture/1','environment_ref':ENV,'target_sha256':'b'*64,'binding_sha256':'c'*64,
        'collection_usable':True,'producer_authenticated':False,'runtime_qualified':False,'data_origin':'EXAMPLE',
        'source_assessments':[{'engine_version':version} for _ in range(2)],'projection':{'component':'sup07','current_target_and_assets_verified':True,
            'sealed_observer_files_collected':True,'all_current_process_contexts_verified':True,
            'recordings':[{'summary':summary,'sha256':sha256_hex(raw)}],'gaps':summary['gaps']}}


def review(capture):return cache_lineage.analyze_cache_publication(capture,environment_ref=ENV,target_sha256='b'*64)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_observer_to_strict_parser_to_same_file_cache_correspondence(tmp_path,monkeypatch,version):
    result=review(produce(tmp_path,monkeypatch,version));row,=result['lineages']
    assert result['cache_file_lineage_observed'] and row['unique_publication_api_before_hit_operation']
    assert row['source_bound_loader_return_with_stable_selected_file_observed']
    assert not row['actual_atomic_writer_verified'] and not row['cache_key_and_file_content_integrity_verified']
    assert not row['native_module_consumption_verified'] and not row['cache_policy_enforcement_verified']
    assert not result['whole_scope_complete'] and not result['gpu_completion_verified']
    assert result['observations']['supply_boot_sessions']['collected']


@pytest.mark.parametrize('damage',['file-changed','path','source','physical','recording-gap','source-rejected','install-failed','raised'])
def test_actual_identity_source_and_recording_failures_are_never_a_cache_hit(tmp_path,monkeypatch,damage):
    capture=produce(tmp_path,monkeypatch,'0.5.23');summary=capture['projection']['recordings'][0]['summary'];load=summary['calls'][-1]
    if damage=='file-changed':load['input_file_after']['identity'][1]+=1
    elif damage=='path':load['input_path_hmac_sha256']='0'*64
    elif damage=='source':load['source_pair_verified']=False
    elif damage=='physical':summary['physical_process_binding_verified']=False
    elif damage=='recording-gap':summary['gaps'].append('supply_call_end_unobserved')
    elif damage=='source-rejected':summary['source_modules_rejected']=['EXAMPLE-module']
    elif damage=='install-failed':summary['observer_installations']={'EXAMPLE-module':False}
    else:load['phase']='RAISE'
    result=review(capture)
    assert not result['cache_file_lineage_observed'] and not result['whole_scope_complete']


@pytest.mark.parametrize('hits,publications,gap',[(2,1,'cache_same_file_hit_before_loader_ambiguous'),
    (1,2,'cache_publication_api_before_hit_ambiguous'),(1,0,'cache_publication_api_before_hit_unobserved'),
    (0,1,'cache_same_file_hit_before_loader_unobserved')])
def test_multiple_or_missing_candidates_preserve_originals_without_a_nearest_time_join(tmp_path,monkeypatch,hits,publications,gap):
    result=review(produce(tmp_path,monkeypatch,'0.5.23',hits=hits,publications=publications))
    assert not result['cache_file_lineage_observed'] and gap in result['correspondence_gaps']
    assert result['lineages'][0]['source_bound_loader_return_with_stable_selected_file_observed']


def test_other_target_version_or_binding_is_not_an_archived_cache_correspondence(tmp_path,monkeypatch):
    capture=produce(tmp_path,monkeypatch,'0.5.23');capture['target_sha256']='0'*64
    with pytest.raises(ValueError,match='BOUND_CAPTURE_UNVERIFIED'):review(capture)
    capture['target_sha256']='b'*64;capture['source_assessments'][1]['engine_version']='0.5.22'
    with pytest.raises(ValueError,match='SOURCE_VERSION_UNVERIFIED'):review(capture)
