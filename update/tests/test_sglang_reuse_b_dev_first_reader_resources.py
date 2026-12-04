"""Real local dispatch/producer-to-parser regressions; all data is EXAMPLE."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
import types

import pytest

from guard.adapters import sglang_initialization_recording as init_parser
from guard.adapters import sglang_initialization_sensor as init_sensor
from guard.adapters.sglang_initialization_analysis import sglang_reuse_b_stage_inventory
from guard.adapters.sglang_initialization_preparation import candidate_session as init_session
from guard.adapters import sglang_supply_sensor as sensor, sglang_supply_recording as parser
from guard.adapters import sglang_profiler_sensor as dispatch
from guard.adapters import sglang_request_identity_sensor as helper
from guard.adapters.sglang_supply_preparation import candidate_session,release
from guard.adapters.sglang_supply_collection import sglang_reuse_b_supply_file_correspondence
from tests.test_sglang_initialization_sensor import base,load,MODEL,MODEL_MODULE
from tests.test_sglang_initialization_recording import packets,wire
from tests.test_sglang_supply_metadata import recording
from tests.test_sglang_reuse_b_dev_first_consumption import CONTEXT


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_startup_host_counters_roundtrip_as_process_lifetime_not_stage_or_gpu_peak(tmp_path,monkeypatch,version):
    candidate,obs,events=base(version)
    snapshots=iter([{'rss_bytes':1024,'process_peak_rss_bytes':4096,
        'process_user_cpu_ns':100,'process_system_cpu_ns':30,'peak_scope':'process_lifetime',
        'gpu_memory_verified':False,'cleanup_verified':False},
        {'rss_bytes':2048,'process_peak_rss_bytes':4096,
        'process_user_cpu_ns':120,'process_system_cpu_ns':35,'peak_scope':'process_lifetime',
        'gpu_memory_verified':False,'cleanup_verified':False}])
    monkeypatch.setattr(init_sensor,'sglang_reuse_b_host_resources',lambda:next(snapshots))
    module=load(candidate,obs,tmp_path/'EXAMPLE-model.py',MODEL_MODULE,MODEL)
    assert module.ModelRunner().model is not None
    selected=init_session(version)[2]
    profile=deepcopy(init_parser.source_profile(version))
    profile['sources'][MODEL_MODULE.replace('.','/')+'.py']['sha256']=candidate.SOURCE_SHA[MODEL_MODULE]
    monkeypatch.setattr(init_parser,'source_profile',lambda version:profile)
    _,summary=init_parser.parse_recording(wire([packets(selected)[0],*events,('END',{'reason':'SEALED'})]),selected)
    summary['physical_process_binding_verified']=True
    interval,=sglang_reuse_b_stage_inventory([{'summary':summary,'sha256':'a'*64}])['source_bound_stage_intervals']
    host=interval['host_resources']
    assert host['user_cpu_delta_ns']==20 and host['system_cpu_delta_ns']==5
    assert host['after']['process_peak_rss_bytes']==4096 and host['peak_scope']=='process_lifetime'
    assert host['stage_peak_resources_verified'] is host['gpu_memory_verified'] is host['cleanup_verified'] is False


def test_absent_host_sample_is_not_zero_cost():
    sample=init_sensor.sglang_reuse_b_host_resources()
    assert init_parser.sglang_reuse_b_resources(sample)
    assert sample['gpu_memory_verified'] is False
    assert init_parser.sglang_reuse_b_resources(None)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_same_process_reader_constructor_and_native_keys_keep_unobserved_tensor_and_close_gaps(tmp_path,monkeypatch,version):
    selected_assets,private,selected=candidate_session(version,'sup12')
    p=Path(__file__).resolve().parents[1]/'src/guard/adapters/vllm_lifecycle_sensor.py'
    candidate=types.ModuleType('_EXAMPLE_reader');candidate.__file__=str(p)
    exec(compile(p.read_bytes(),str(p),'exec',dont_inherit=True,optimize=0),vars(candidate))
    row=deepcopy(release(version))
    weights=b'from safetensors import safe_open\ndef read(path):\n    reader=safe_open(path)\n    reader.keys()\n    return reader\n'
    runner=b'class ModelRunner:\n    def load_model(self): return read("/models/EXAMPLE-private.safetensors")\n'
    for name,raw in ((sensor.WEIGHTS,weights),(sensor.MODEL_RUNNER,runner)):
        row['sources'][name.replace('.','/')+'.py']['sha256']=hashlib.sha256(raw).hexdigest()
    sensor.configure(candidate,row,private['sup12-supply-key.json'],helper,'sup12',
        dispatch_probe=dispatch.sglang_reuse_b_dispatch_probe)
    obs=candidate.Observer({'session':selected['session']},'b'*64)
    events=[];obs.emit=lambda e,p:events.append((e,p))
    class NativeReader(dict):
        def __init__(self,path): pass
    dependency=types.ModuleType('safetensors');dependency.safe_open=NativeReader
    monkeypatch.setitem(sys.modules,'safetensors',dependency)
    identity={'root':'models','kind':'file','identity':[1,2,0o100444,1000,1000,128,3,4]}
    monkeypatch.setattr(sensor,'sglang_reuse_b_path_metadata',lambda value:deepcopy(identity) if type(value) is str else None)
    w=load(candidate,obs,tmp_path/'EXAMPLE-weights.py',sensor.WEIGHTS,weights)
    r=load(candidate,obs,tmp_path/'EXAMPLE-runner.py',sensor.MODEL_RUNNER,runner,read=w.read)
    result=r.ModelRunner().load_model()
    assert type(result) is NativeReader and dependency.safe_open is NativeReader
    monkeypatch.setattr(parser,'release',lambda version:row)
    header=json.loads(recording({'version':version,'supply':{'sup12':selected}},'sup12',CONTEXT,
        calls_observed=False,module_observed=False).splitlines()[0])['payload']
    _,summary=parser.parse_recording(wire([('START',header),*events,('END',{'reason':'SEALED'})]),selected)
    scope,=summary['reader_scopes'];call,=summary['calls']
    assert call['parent_operation']==scope['operation'] and scope['source_pair_verified']
    counters=scope['dispatch']['per_owner_dispatches'][call['reader_object_hmac_sha256']]
    assert counters['keys']['native_c_returns']==1 and counters['get_tensor']['native_c_returns']==0
    summary['physical_process_binding_verified']=True
    correspondence,=sglang_reuse_b_supply_file_correspondence([{'summary':summary,'sha256':'c'*64}],'sup12')
    assert correspondence['input_file_identity_stable_across_call']
    assert correspondence['native_reader_get_tensor_return_observed'] is correspondence['reader_closed_verified'] is False
    assert 'EXAMPLE-private' not in repr(events)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_normal_cache_return_and_load_require_exact_same_process_path_and_file_identity(tmp_path,monkeypatch,version):
    from tests.test_sglang_supply_metadata import observer
    candidate,obs,events=observer(version,'sup07')
    path='/cache/EXAMPLE-artifact.so'
    file={'root':'cache','kind':'file','identity':[1,2,0o100444,1000,1000,128,3,4]}
    directory={'root':'cache','kind':'directory','identity':[1,3,0o40755,1000,1000,1,3,4]}
    monkeypatch.setattr(sensor,'sglang_reuse_b_path_metadata',lambda value:deepcopy(file if value==path else directory))
    cache=load(candidate,obs,tmp_path/'EXAMPLE-cache.py',sensor.CACHE,
        b'def find_prebuilt(*,scope,module_name): return RESULT\ndef commit_build(*,scope): return RESULT\n',RESULT=path)
    loader=load(candidate,obs,tmp_path/'EXAMPLE-loader.py',sensor.LOADER,b'def _load(library): return RESULT\n',RESULT=object())
    assert cache.find_prebuilt(scope='/cache',module_name='EXAMPLE')==path
    assert loader._load(path) is loader.RESULT
    selected=candidate_session(version,'sup07')[2]
    # The observer factory uses this explicit EXAMPLE session/key.
    from guard.models import canonical_json
    assets=__import__('guard.adapters.sglang_supply_preparation',fromlist=['_assets'])._assets(version,'a'*32,'sup07')
    private=canonical_json({'schema':'guard-lifecycle-request-key/1','session':'a'*32,'key_hex':'b'*64})
    from guard.adapters.sglang_supply_preparation import _receipt
    selected=_receipt(version,'a'*32,'sup07',assets,{'sup07-supply-key.json':{'bytes':len(private),'sha256':hashlib.sha256(private).hexdigest()}})
    row=deepcopy(release(version))
    for name in (sensor.CACHE,sensor.LOADER):row['sources'][name.replace('.','/')+'.py']['sha256']=candidate.SOURCE_SHA[name]
    monkeypatch.setattr(parser,'release',lambda version:row)
    header=json.loads(recording({'version':version,'supply':{'sup07':selected}},'sup07',CONTEXT,
        calls_observed=False,module_observed=False).splitlines()[0])['payload']
    # recording() uses the regular factory release; only source MODULE hashes
    # are the EXAMPLE installed-source contract above.
    _,summary=parser.parse_recording(wire([('START',header),*events,('END',{'reason':'SEALED'})]),selected)
    summary['physical_process_binding_verified']=True
    rows=sglang_reuse_b_supply_file_correspondence([{'summary':summary,'sha256':'c'*64}],'sup07')
    producer=next(row for row in rows if row['point']=='cache.find_prebuilt')
    assert producer['normal_cache_file_load_correspondence_observed']
    assert producer['cache_return_to_normal_load_operations']==[2]
    assert producer['file_content_integrity_verified'] is False
    summary['physical_process_binding_verified']=False
    assert not sglang_reuse_b_supply_file_correspondence([{'summary':summary,'sha256':'c'*64}],'sup07')
