"""SGLang private archive ABI and packet contracts, no engine or network."""
import base64
from copy import deepcopy
from pathlib import Path
import os
import sys
import pytest
from guard.models import sha256_hex
from guard_sglang import native_c
from guard_sglang.native_c import sglang_combined_preparation as combined
from guard_sglang.native_c import sglang_response_collection as collection
from guard_sglang.native_c import sglang_response_recording as recording
from guard_sglang.native_c import sglang_response_preparation as preparation
from guard_sglang.native_c import sglang_response_sensor as sensor
from guard_sglang.native_c.sglang_audit_auth_saved_store_executor import retain_originals

CONTEXT={'pid':1234,'start_ticks':11,'uid':1000,'pid_namespace':22,'time_namespace':33,
    'boot_sha256':'b'*64,'time_offsets_sha256':'c'*64}


def packet(version):
    _,_,prepared=combined.candidate_session(version,include_stored_responses=True)
    r=prepared['stored_responses']
    head={'schema':sensor.SCHEMA,'profile':sensor.PROFILE,'commit':r['source_commit_claim'],
        'session':r['session'],'settings_sha256':r['assets']['responses-settings.json']['sha256'],
        'sensor_sha256':r['assets']['guard_stored_response_sensor.py']['sha256'],
        'response_key_sha256':r['private_files'][sensor.KEY_FILE]['sha256'],
        'context':CONTEXT,'producer_authenticated':False}
    events=[('START',head),*[("MODULE",{'module':p.removesuffix('.py').replace('/','.'),
        'verified':True,'source_sha256':m['sha256'],'code_sha256':'d'*64})
        for p,m in preparation.release(version)['sources'].items()],('END',{'reason':'SEALED'})]
    previous='0'*64;lines=[]
    for n,(event,payload) in enumerate(events):
        raw=recording.canonical({'seq':n,'event':event,'payload':payload,'monotonic_ns':n+1,
            'previous_sha256':previous});lines.append(raw);previous=sha256_hex(raw)
    raw=b''.join(lines)
    return prepared,{'schema':collection.SCHEMA,'session':r['session'],
        'settings_sha256':r['assets']['responses-settings.json']['sha256'],'action':'seal',
        'sealed_marker_verified':True,'directory_identity':[1,2,1000,0o40700,4096,1,1],
        'reader_context':{**CONTEXT,'pid':9999,'start_ticks':100},'started_ns':0,'finished_ns':20000,
        'files':[{'name':'pid-1234-11.jsonl','sha256':sha256_hex(raw),'bytes':len(raw),
            'identity':[1,3,1000,0o100600,len(raw),2,2],'wire_b64':base64.b64encode(raw).decode(),
            'context_before':deepcopy(CONTEXT),'context_after':deepcopy(CONTEXT),
            'same_executable_before':True,'same_executable_after':True}],'producer_authenticated':False}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_private_source_and_real_parser_never_promote_empty_calls(version):
    prepared,value=packet(version)
    result=collection.parse_packet(value,prepared,action='seal')
    assert result['sealed_observer_files_collected']
    assert not result['create_call_metadata_collected']
    assert not result['producer_authenticated'] and not result['whole_scope_complete']
    assert result['recordings'][0]['summary']['physical_process_binding_verified']
    assert result['recordings'][0]['summary']['calls']==[]
    assert 'actual_principal_object_owner_unverified' in result['gaps']
    changed=deepcopy(prepared)
    changed['stored_responses']['assets']['guard_stored_response_sensor.py']['sha256']='0'*64
    with pytest.raises(ValueError):combined.validate_session(changed)


@pytest.mark.parametrize('change',['pin','unsealed','extra-field','wrong-generation'])
def test_private_parser_keeps_packet_and_context_boundaries(change):
    prepared,value=packet('0.5.23')
    if change=='pin':value['files'][0]['sha256']='0'*64
    elif change=='unsealed':value['sealed_marker_verified']=False
    elif change=='extra-field':value['unexpected']=True
    else:value['files'][0]['context_after']['start_ticks']+=1
    if change=='wrong-generation':
        result=collection.parse_packet(value,prepared,action='seal')
        assert not result['all_current_process_contexts_verified']
        assert 'current_process_context_unverified' in result['gaps']
    else:
        with pytest.raises(ValueError):collection.parse_packet(value,prepared,action='seal')


def test_factory_lazy_selection_and_explicit_recipe_closure():
    before={n for n in sys.modules if n in {'sglang','vllm','torch'} or n.startswith(('sglang.','vllm.','torch.'))}
    with pytest.raises(ValueError):native_c.stored_factory({'lab_activation':True})
    native_c.stored_factory({'stored_responses':{}})
    after={n for n in sys.modules if n in {'sglang','vllm','torch'} or n.startswith(('sglang.','vllm.','torch.'))}
    assert before==after
    files=native_c.recipe_files(native_c.stored_factory)
    assert Path(native_c.__file__) in files
    assert any(p.name=='sglang_audit_auth_stored_native.py' for p in files)
    assert any(p.name=='sglang_combined_bootstrap_v1.py.txt' for p in files)
    common=[p for p in files if 'native_c' not in p.parts]
    assert len(common)==1 and common[0].name=='vllm_lifecycle_sensor.py'
    assert not (Path(native_c.__file__).parent/'vllm_lifecycle_sensor.py').exists()


@pytest.mark.parametrize('change',['exact','changed-pin','duplicate-name'])
def test_private_retention_uses_original_bytes_and_private_modes(tmp_path,change):
    source=tmp_path/'source';raw=b'{"EXAMPLE":"metadata-only"}';source.write_bytes(raw)
    refs=[{'name':'original.json','path':str(source),'sha256':sha256_hex(raw),'bytes':len(raw)}]
    if change=='changed-pin':refs[0]['sha256']='0'*64
    elif change=='duplicate-name':refs*=2
    out=tmp_path/'attempt'
    if change!='exact':
        with pytest.raises(ValueError):retain_originals(refs,out)
        assert not out.exists()
    else:
        artifacts=retain_originals(refs,out)
        assert artifacts[0].path.read_bytes()==raw and source.read_bytes()==raw
        if os.name=='posix':assert artifacts[0].path.stat().st_mode&0o777==0o600
        with pytest.raises(FileExistsError):retain_originals(refs,out)
