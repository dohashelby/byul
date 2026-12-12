"""Exact new source capability and optional own wrapper; no engine execution."""
from copy import deepcopy
import json
import os
from pathlib import Path
import sys
import types
import pytest
from guard.models import sha256_hex
from guard_sglang.native_b import sensor,supply,loaded_dependencies as host,loaded_dependencies_observation as raw
from test_native_b_loaded_dependencies import frame
from test_native_b_source_files import helper_world,context


def capability():
    base,_,_=helper_world()
    def dependency(path,pin):
        body=Path(path).read_bytes();assert sha256_hex(body)==pin;return body
    return base,types.SimpleNamespace(_dependency=dependency)


def test_exact_capability_consumes_once_and_does_not_invoke_later_foreign_callback(monkeypatch):
    cfg,_=frame();base,helper=capability();exports=[]
    fn=sensor.sglang_reuse_b_worker_dependency_probe(raw,host.SOURCE_SHA256,cfg,exports.append,helper,base)
    # Actual current platform observer produces a typed unsupported/current-
    # worker mismatch packet for the EXAMPLE PID; never fake a positive read.
    assert fn(None) is not None and len(exports)==1
    assert fn(None) is None and len(exports)==1
    record=json.loads(exports[0]);assert record['packet']['gaps']
    assert not record['packet']['whole_scope_complete']
    called=[]
    def foreign(*args,**kwargs):called.append(True);raise AssertionError
    fn2=sensor.sglang_reuse_b_worker_dependency_probe(raw,host.SOURCE_SHA256,cfg,exports.append,helper,base)
    monkeypatch.setattr(raw,'observe',foreign)
    assert fn2(None) is None and not called and len(exports)==1


def test_unknown_or_foreign_source_capability_is_rejected_before_callback_invocation(monkeypatch):
    cfg,_=frame();base,helper=capability();called=[]
    def foreign(*args,**kwargs):called.append(True)
    monkeypatch.setattr(raw,'create_current_worker_collector',foreign)
    with pytest.raises(ValueError,match='UNVERIFIED'):
        sensor.sglang_reuse_b_worker_dependency_probe(raw,host.SOURCE_SHA256,cfg,called.append,helper,base)
    assert not called


def test_failure_consumes_callback_without_retry_and_fork_instance_is_inactive(monkeypatch):
    cfg,_=frame();calls=[];sentinel=RuntimeError('EXAMPLE-private-sink-cancel')
    def sink(data):calls.append(data);raise sentinel
    callback=raw.create_current_worker_collector(cfg,sink)
    with pytest.raises(RuntimeError) as caught:callback()
    assert caught.value is sentinel and len(calls)==1 and callback() is None
    other=raw.create_current_worker_collector(cfg,calls.append)
    monkeypatch.setattr(raw.os,'getpid',lambda:9999999)
    assert other() is None and not other.status['attempted']
    assert other.status['gap']=='inherited_dependency_collector_inactive'


@pytest.mark.parametrize('case',['return','raise','unsupported-body','sink-fails'])
def test_actual_owned_wrapper_triggers_only_positive_body_return_preserving_result_exception_and_profile(tmp_path,monkeypatch,case):
    literal=b'class ModelRunner:\n    def load_model(self):\n        '+(b'raise ERROR\n' if case=='raise' else b'return RESULT\n')
    filename=str(tmp_path/'runner.py');Path(filename).write_bytes(literal)
    assets,private,receipt=supply.prepare_supply_session('0.5.23','supconsumption')
    release=deepcopy(supply.release('0.5.23'));release['sources'][sensor.MODEL_RUNNER.replace('.','/')+'.py']['sha256']=sha256_hex(literal)
    base,_,_=helper_world();base._context=context
    helper=types.ModuleType('_EXAMPLE_callback_helper');exec(compile(assets['guard_request_identity_sensor.py'],'owned-helper','exec'),vars(helper))
    sidecar=[];cancel=RuntimeError('EXAMPLE-private-export-failed')
    def export(trigger):
        sidecar.append(trigger)
        if case=='sink-fails':raise cancel
    monkeypatch.setattr(sensor,'sglang_reuse_b_worker_dependency_probe',lambda *args:export)
    monkeypatch.setattr(sensor,'sglang_reuse_b_load_probe',lambda *args:{'runtime_support':lambda:{},'probe':lambda *args,**kwargs:(None,lambda:{})})
    monkeypatch.setattr(sensor,'sglang_reuse_b_load_runtime_support',lambda *args,**kwargs:{'supported_at_observation':case!='unsupported-body'})
    monkeypatch.setattr(sensor,'sglang_reuse_b_load_body_receipt',lambda *args,**kwargs:{'python_body_return_observed':True})
    sensor.configure(base,release,private['supconsumption-supply-key.json'],helper,'supconsumption',
        model_load_probe_module=types.ModuleType('_EXAMPLE_body_probe'),worker_dependency_module=raw,
        expected_worker_dependency_sha256=host.SOURCE_SHA256,worker_dependency_config={'artifact_config':{'version':'0.5.23'}},worker_dependency_sink=lambda data:None)
    observer=base.Observer({'session':receipt['session']},'b'*64);events=[];observer.emit=lambda e,p:events.append((e,p))
    module=types.ModuleType(sensor.MODEL_RUNNER);module.__file__=filename;sentinel=object();error=RuntimeError('EXAMPLE-native-error')
    vars(module).update(RESULT=sentinel,ERROR=error)
    class Loader:
        def get_filename(self,name):return filename
        def get_data(self,name):return literal
        def get_code(self,name):return compile(literal,filename,'exec',dont_inherit=True,optimize=sys.flags.optimize)
    base.CheckedLoader(sensor.MODEL_RUNNER,Loader(),observer).exec_module(module)
    profile=sys.getprofile()
    if case=='raise':
        with pytest.raises(RuntimeError) as caught:module.ModelRunner().load_model()
        assert caught.value is error
    else:assert module.ModelRunner().load_model() is sentinel
    assert sys.getprofile() is profile
    assert len(sidecar)==(case in ('return','sink-fails'))
    if sidecar:
        assert sidecar[0]['point']=='ModelRunner.load_model' and sidecar[0]['operation']>0
        assert sidecar[0]['source_context']==context() and sidecar[0]['python_load_body_boundary']['python_body_return_observed']
    assert [p['phase'] for e,p in events if e=='SG_SUPPLY_WORKER_CONFIG']==['CALL','RAISE' if case=='raise' else 'RETURN']


def test_previous_source_bytes_are_preserved_and_source_gate_is_not_disabled():
    expected='40da92270c24914b547fb2eda1134d36724eeb90ed39f0bf54749bb8e2d3e219'
    assert sha256_hex(supply._sensor_resource(expected))==expected
    assert sha256_hex(supply._sensor_resource())==supply.PINS['sglang_supply_sensor.py.txt']!=expected
    assets,private,receipt=supply.prepare_supply_session('0.5.23','supconsumption')
    old=supply._sensor_resource(expected);receipt['assets']['guard_supply_sensor.py']={'sha256':expected,'bytes':len(old)}
    verified=supply.validate_supply_receipt(receipt)
    assert verified['guard_supply_sensor.py']==old
    assert verified['guard_source_provenance.py']==assets['guard_source_provenance.py']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_export_retains_well_formed_python_trigger_but_requires_independent_sealed_operation_join(version):
    cfg,env=frame(version);c=cfg['artifact_config'];source=supply.release(version)['sources'][sensor.MODEL_RUNNER.replace('.','/')+'.py']['sha256']
    body={'schema':'guard-sglang-model-load-body-boundary/1','status':'python_body_return_observed',
        'source_sha256':source,'body_code_sha256':'9'*64,'source_code_match':True,'runtime':'cpython-3.12.14',
        'pid':c['expected_context']['pid'],'thread_id':1,'entered_ns':1,'returned_ns':2,'entry_count':1,'return_count':1,
        'monitor_installed':True,'monitor_released':True,'existing_profile_preserved':True,'python_body_return_observed':True,
        'actual_weight_bytes_consumed_verified':False,'approved_revision_verified':False,'device_execution_verified':False,'whole_check_complete':False}
    trigger={'point':'ModelRunner.load_model','source_module':sensor.MODEL_RUNNER,'operation':1,'source_sha256':source,
        'body_code_sha256':'9'*64,'source_context':deepcopy(c['expected_context']),'python_load_body_boundary':body}
    export={'schema':'guard-sglang-worker-dependency-export/1','input_sha256':raw.sha(raw.canonical(cfg)),
        'collector_thread_id':1,'trigger':trigger,'packet':env['packet']}
    encoded=raw.canonical(export)+b'\n'
    result=host.project_worker_dependency_export(encoded,export_sha256=raw.sha(encoded),envelope=env,config=cfg)
    assert result['selected_python_body_return_trigger_well_formed']
    assert result['dependency_review']['all_selected_modules_correspond']
    assert not result['same_sealed_worker_operation_verified'] and not result['whole_check_verified']
    # A CPython/source/time receipt is still not an authenticated load CALL pair.
    for damage in ('source','thread','context','clock','promote-device','payload-list'):
        changed=deepcopy(export)
        if damage=='source':changed['trigger']['source_sha256']='0'*64
        if damage=='thread':changed['collector_thread_id']=2
        if damage=='context':changed['trigger']['source_context']['start_ticks']+=1
        if damage=='clock':changed['trigger']['python_load_body_boundary']['returned_ns']=999
        if damage=='promote-device':changed['trigger']['python_load_body_boundary']['device_execution_verified']=True
        if damage=='payload-list':changed['trigger']=[]
        original=raw.canonical(changed)+b'\n'
        with pytest.raises(ValueError,match='UNVERIFIED'):
            host.project_worker_dependency_export(original,export_sha256=raw.sha(original),envelope=env,config=cfg)


@pytest.mark.parametrize('slot',['sup07','sup12'])
def test_non_consumption_slots_cannot_enable_optional_callback(slot):
    with pytest.raises(ValueError,match='SLOT_OR_BODY_PROBE_INVALID'):
        sensor.configure(None,{'version':'0.5.23'},b'',None,slot,worker_dependency_module=raw)


def test_concurrent_load_notifications_can_export_only_once():
    from concurrent.futures import ThreadPoolExecutor
    cfg,_=frame();exports=[];collect=raw.create_current_worker_collector(cfg,exports.append)
    with ThreadPoolExecutor(max_workers=4) as pool:results=list(pool.map(lambda _:collect(None),range(8)))
    assert len(exports)==1 and sum(result is not None for result in results)==1
