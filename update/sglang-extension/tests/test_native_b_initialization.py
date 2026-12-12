"""Owned EXAMPLE startup sessions; no engine import or device call."""
from copy import deepcopy
import hashlib
import importlib.machinery
import json
import os
from pathlib import Path
import types

import pytest

from guard_sglang.native_b import initialization as prep
from guard_sglang.native_b import initialization_sensor as sensor
from guard_sglang.native_b import initialization_recording as parser
from guard_sglang.native_b import initialization_analysis as analysis
from guard_sglang.native_b import supply
from guard_sglang.native_b import review
from guard.models import canonical_json


CONTEXT={'pid':12,'start_ticks':1,'uid':1000,'boot_sha256':'a'*64,
    'pid_namespace':10,'time_namespace':11,'time_offsets_sha256':'b'*64}


def wire(receipt,events):
    start={'schema':sensor.SCHEMA,'profile':sensor.PROFILE,'commit':prep.source_profile(receipt['version'])['source_commit'],
        'session':receipt['session'],'settings_sha256':receipt['assets']['initialization-settings.json']['sha256'],
        'sensor_sha256':receipt['assets']['guard_initialization_sensor.py']['sha256'],
        'context':CONTEXT,'producer_authenticated':False}
    raw=b'';previous='0'*64
    for seq,(event,payload) in enumerate([('START',start),*events,('END',{'reason':'SEALED'})]):
        line=canonical_json({'seq':seq,'event':event,'monotonic_ns':1000+seq,'previous_sha256':previous,'payload':payload})+b'\n'
        raw+=line;previous=hashlib.sha256(line).hexdigest()
    return raw


def produce(tmp_path,monkeypatch,version,fail=False):
    assets,private,receipt=prep.prepare_initialization_session(version);assert private=={}
    original_base=Path(__import__('guard.adapters',fromlist=['__file__']).__file__).parent/'vllm_lifecycle_sensor.py'
    base=types.ModuleType('_EXAMPLE_private_base');base.__file__=str(original_base)
    exec(compile(assets['guard_lifecycle_base.py'],str(original_base),'exec',dont_inherit=True,optimize=0),vars(base))
    helper=types.ModuleType('_EXAMPLE_private_helper');helper.__file__=str(tmp_path/'guard_request_identity_sensor.py')
    exec(compile(assets['guard_request_identity_sensor.py'],helper.__file__,'exec',dont_inherit=True,optimize=0),vars(helper))
    def dependency(path,expected):
        raw=Path(path).read_bytes()
        if hashlib.sha256(raw).hexdigest()!=expected:raise ValueError('EXAMPLE_source_mismatch')
        return raw
    helper._dependency=dependency
    profile=prep.source_profile(version)
    sensor.configure(base,profile,helper)
    observer=base.Observer({'session':receipt['session']},'b'*64);events=[]
    observer.emit=lambda e,p:events.append((e,p))
    common=b'def get_available_gpu_memory(device,gpu_id,distributed=False,empty_cache=True,cpu_group=None):\n    CALLS.append((device,gpu_id))\n    if FAIL:raise ERROR\n    return next(VALUES)\n'
    cp=tmp_path/'EXAMPLE-common.py';cp.write_bytes(common)
    dependency_module=types.ModuleType(sensor.MEMORY_MODULE);dependency_module.__file__=str(cp)
    calls=[];error=ValueError('EXAMPLE-private-not-recorded')
    vars(dependency_module).update(CALLS=calls,FAIL=fail,ERROR=error,VALUES=iter([12.0,11.5,11.0]))
    exec(compile(common,str(cp),'exec',dont_inherit=True,optimize=0),vars(dependency_module))
    monkeypatch.setitem(sensor._MEMORY_SOURCE_SHA256,profile['source_commit'],hashlib.sha256(common).hexdigest())
    def load(name,raw,**kwargs):
        p=tmp_path/(name.rsplit('.',1)[-1]+'.py');p.write_bytes(raw)
        base.SOURCE_SHA[name]=hashlib.sha256(raw).hexdigest()
        profile['sources'][name.replace('.','/')+'.py']['sha256']=base.SOURCE_SHA[name]
        module=types.ModuleType(name);vars(module).update(kwargs)
        base.CheckedLoader(name,importlib.machinery.SourceFileLoader(name,str(p)),observer).exec_module(module)
        return module
    model=load('sglang.srt.model_executor.model_runner',b'''class ModelRunner:
    def __init__(self):
        self.startup_weight_load=None
        self.load_model()
    def load_model(self):
        for _ in range(3):get_available_gpu_memory('cuda',0)
        self.model=object()
        return self.model
''',get_available_gpu_memory=dependency_module.get_available_gpu_memory)
    scheduler=load(sensor.SCHEDULER,b'''class Scheduler:
    def init_tp_model_worker(self):pass
    def init_model_worker(self):pass
    def init_all_attention_backends(self):pass
    def init_all_cuda_graphs(self):pass
    def get_init_info(self):return {'status':'ready'}
def run_scheduler_process(server_args,port_args,gpu_id,tp_rank,pp_rank,dp_rank):return ModelRunner()
''',ModelRunner=model.ModelRunner)
    if fail:
        with pytest.raises(ValueError) as caught:scheduler.run_scheduler_process(None,None,0,0,0,None)
        assert caught.value is error
    else:assert scheduler.run_scheduler_process(None,None,0,0,0,None).model is not None
    monkeypatch.setattr(parser,'source_profile',lambda version:profile)
    return receipt,events,calls


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_passive_session_and_original_memory_queries_reach_native_parser(tmp_path,monkeypatch,version):
    receipt,events,calls=produce(tmp_path,monkeypatch,version)
    rows,summary=parser.parse_recording(wire(receipt,events),receipt)
    assert calls==[('cuda',0)]*3 and not summary['gaps']
    assert summary['physical_process_binding_verified'] is False
    summary['physical_process_binding_verified']=True # Owned EXAMPLE collector boundary only.
    load,=summary['calls']
    fact=analysis.sglang_reuse_b_memory_query_inventory({'summary':summary,'sha256':'c'*64},load['operation'])
    assert fact['source_bound_helper_returns']==3 and fact['available_memory_sample_delta_gib']==1.0
    assert fact['gpu_completion_verified'] is fact['delta_is_owned_allocation'] is False
    assert receipt['admission_observer_included'] is receipt['delay_actuator_included'] is False


def test_native_exception_metadata_retains_the_original_exception_without_text(tmp_path,monkeypatch):
    receipt,events,calls=produce(tmp_path,monkeypatch,'0.5.23',fail=True)
    _,summary=parser.parse_recording(wire(receipt,events),receipt)
    assert len(calls)==1 and summary['calls'][0]['exception_object_hmac_sha256']
    summary['physical_process_binding_verified']=True
    fact,=analysis.sglang_reuse_b_startup_failure_inventory([{'summary':summary,'sha256':'a'*64}])['observations']
    assert fact['source_bound_stage_raise_observed']
    assert fact['process_termination_verified'] is fact['engine_log_same_cause_verified'] is False
    assert 'EXAMPLE-private-not-recorded' not in repr(fact)


@pytest.mark.parametrize('damage',['sensor','old_combined','new_gpu_claim','admission_claim'])
def test_receipt_never_substitutes_current_assets_for_old_or_unproved_scope(damage):
    assets,_,receipt=prep.prepare_initialization_session('0.5.22')
    assert prep.validate_initialization_receipt(receipt)==assets
    receipt=deepcopy(receipt)
    if damage=='sensor':receipt['assets']['guard_initialization_sensor.py']['sha256']='0'*64
    elif damage=='old_combined':receipt['schema']='guard-sglang-initialization-candidate-session/1'
    elif damage=='new_gpu_claim':receipt['gpu_execution']=True
    else:receipt['admission_observer_included']=True
    with pytest.raises(ValueError,match='SGLANG_INITIALIZATION_SESSION_UNVERIFIED'):
        prep.validate_initialization_receipt(receipt)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('slot',['sup07','sup12','supconsumption'])
def test_existing_native_supply_assets_and_receipt_still_validate(version,slot):
    assets,private,receipt=supply.prepare_supply_session(version,slot)
    assert supply.validate_supply_receipt(receipt)==assets
    assert supply.lifecycle_base()==assets['guard_lifecycle_base.py']
    assert set(private)=={slot+'-supply-key.json'}
    assert receipt['whole_check_complete'] is receipt['runtime_qualified'] is False


def test_bundle_writer_rejects_non_leaf_or_non_bytes_inputs_before_writing(tmp_path):
    if os.name!='posix':
        with pytest.raises(ValueError,match='REQUIRES_POSIX'):
            supply.write_assets_bundle({'../EXAMPLE':b'bytes'},{},tmp_path/'not-created')
    else:
        with pytest.raises(ValueError,match='ASSETS_INVALID'):
            supply.write_assets_bundle({'../EXAMPLE':b'bytes'},{},tmp_path/'not-created')
    assert not (tmp_path/'not-created').exists()


def test_saved_startup_review_keeps_physical_binding_and_scope_unqualified(tmp_path,monkeypatch):
    receipt,events,_=produce(tmp_path,monkeypatch,'0.5.22')
    raw=wire(receipt,events)
    monkeypatch.setattr(review,'read_pinned_recording',lambda path,digest:raw)
    result=review.review_initialization_recording(receipt,'EXAMPLE-owned.jsonl',hashlib.sha256(raw).hexdigest())
    assert result['summary']['physical_process_binding_verified'] is result['physical_binding_reauthenticated'] is False
    assert result['saved_originals'] and not result['new_live_execution']
    assert result['stage_inventory']['source_bound_stage_intervals']==[]


@pytest.mark.parametrize('damage',[None,'sensor','helper','loaded_engine'])
@pytest.mark.skipif(os.name!='posix',reason='Actual POSIX file identity required; separate stdlib Linux direct check covers this path')
def test_bootstrap_checks_source_and_early_install_without_importing_an_engine(tmp_path,damage):
    asset=prep.prepare_initialization_session('0.5.23')[0]['guard_startup_bootstrap.py']
    scope={'__name__':'_EXAMPLE_startup_bootstrap'}
    exec(compile(asset,'EXAMPLE-bootstrap','exec',dont_inherit=True,optimize=0),scope)
    helper=b'EXAMPLE_HELPER=True\n'
    sensor_source=b'def install(*,helper,allow_sealed):\n    return helper.EXAMPLE_HELPER is True and allow_sealed is True\n'
    (tmp_path/'guard_request_identity_sensor.py').write_bytes(helper)
    (tmp_path/'guard_initialization_sensor.py').write_bytes(sensor_source)
    scope.update(ROOT=tmp_path,HELPER_SHA256=hashlib.sha256(helper).hexdigest(),SENSOR_SHA256=hashlib.sha256(sensor_source).hexdigest())
    if damage in ('sensor','helper'):
        filename='guard_initialization_sensor.py' if damage=='sensor' else 'guard_request_identity_sensor.py'
        (tmp_path/filename).write_bytes(b'EXAMPLE_CHANGED=True\n')
    if damage=='loaded_engine':
        # A nominated EXAMPLE module-name inventory; sys.modules is untouched.
        scope['sys']=types.SimpleNamespace(modules={'sglang.srt.EXAMPLE':object()})
    if damage is None:
        assert scope['_read_pinned']('guard_request_identity_sensor.py',scope['HELPER_SHA256'])==helper
        assert scope['_read_pinned']('guard_initialization_sensor.py',scope['SENSOR_SHA256'])==sensor_source
    first=scope['install']()
    assert first['installed'] is (damage is None),first
    assert first['producer_authenticated'] is first['engine_started'] is first['gpu_execution'] is False
    if damage is None:
        sensor_module=scope['_SENSOR'];assert type(sensor_module) is types.ModuleType
        assert scope['install']()['reason']=='already_installed_this_process'
        assert scope['_SENSOR'] is sensor_module


@pytest.mark.skipif(os.name=='posix',reason='Non-POSIX unsupported branch only')
def test_non_posix_bootstrap_is_explicitly_unsupported():
    asset=prep.prepare_initialization_session('0.5.23')[0]['guard_startup_bootstrap.py']
    scope={'__name__':'_EXAMPLE_bootstrap_unsupported'}
    exec(compile(asset,'EXAMPLE-bootstrap','exec'),scope)
    result=scope['install']()
    assert result['reason']=='posix_runtime_required' and not result['installed']
    assert scope['_SENSOR'] is None


def test_private_startup_configuration_preserves_the_imported_upstream_module(tmp_path,monkeypatch):
    from guard.adapters import vllm_lifecycle_sensor as upstream
    identities={name:getattr(upstream,name) for name in ('PROFILE','SCHEMA','Observer','POINTS','SOURCE_SHA')}
    mappings=deepcopy({name:identities[name] for name in ('POINTS','SOURCE_SHA')})
    produce(tmp_path,monkeypatch,'0.5.23')
    assert all(getattr(upstream,name) is value for name,value in identities.items())
    assert {name:getattr(upstream,name) for name in mappings}==mappings
