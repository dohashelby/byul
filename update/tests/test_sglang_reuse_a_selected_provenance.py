"""Local selected Python code/input joins do not approve a model revision."""
from copy import deepcopy
import sys
import time
import types

import pytest

from guard.adapters.sglang_input_field_control import _selected_python_forward_bindings
from guard.adapters import sglang_input_path_sensor as sensor
from tests.test_sglang_input_path import fixture


def sample():
    arguments=dict(input_object_hmac_sha256='a'*64,forward_batch_hmac_sha256='b'*64)
    code=dict(status='python_forward_observed',loaded_source_code_match=True,
        profile_hook_added=True,profile_hook_restored=True,captured_calls_truncated=False,
        module='sglang.srt.models.example',class_name='Model',source_sha256='c'*64,
        source_bytes=100,code_sha256='d'*64,
        python_calls=[dict(entered_ns=20,return_event_ns=30,**arguments)])
    return dict(operation=4,phase='RETURN',source_pair_verified=True,started_ns=10,finished_ns=40,
        state_before=dict(final_model_input=arguments),
        state=dict(final_model_input=deepcopy(arguments),selected_model_code=code))


@pytest.mark.parametrize('fault',[None,'different-input','different-batch','missing-input','changed-runner-input'])
def test_code_call_argument_identity_is_explicit_without_token_or_revision_claim(fault):
    row=sample();call=row['state']['selected_model_code']['python_calls'][0]
    if fault=='different-input':call['input_object_hmac_sha256']='e'*64
    if fault=='different-batch':call['forward_batch_hmac_sha256']='e'*64
    if fault=='missing-input':call['input_object_hmac_sha256']=None
    if fault=='changed-runner-input':row['state']['final_model_input']['input_object_hmac_sha256']='e'*64
    result=_selected_python_forward_bindings(row);entry,=result['candidates']
    assert entry['same_input_object_at_runner_boundaries'] is (None if fault=='missing-input'
        else fault not in {'different-input','changed-runner-input'})
    assert entry['same_forward_batch_at_runner_boundaries'] is (fault!='different-batch')
    assert entry['source_sha256']=='c'*64
    assert entry['approved_revision_binding_verified'] is entry['device_execution_verified'] is False
    assert result['token_values_equal_verified'] is False


@pytest.mark.parametrize('fault',['source','mismatch','hook','truncated','changed-hook','no-return','clock','no-entry'])
def test_incomplete_code_capture_does_not_create_qualified_call(fault):
    row=sample();code=row['state']['selected_model_code']
    if fault=='source':row['source_pair_verified']=False
    if fault=='mismatch':code['loaded_source_code_match']=False
    if fault=='hook':code['profile_hook_restored']=False
    if fault=='truncated':code['captured_calls_truncated']=True
    if fault=='changed-hook':code['status']='profile_hook_changed'
    if fault=='no-return':code['python_calls'][0]['return_event_ns']=None
    if fault=='clock':code['python_calls'][0]['entered_ns']=9
    if fault=='no-entry':code['python_calls']=[]
    result=_selected_python_forward_bindings(row)
    assert not result['candidates'] and result['gaps']


@pytest.mark.skipif(not hasattr(sensor.os,'O_NOFOLLOW'),reason='exact source probe requires O_NOFOLLOW')
@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_normal_source_probe_joins_actual_profiled_argument_objects(tmp_path,monkeypatch,version):
    _,_,_,_,_,observer,_,_=fixture(tmp_path,monkeypatch,version,'sup08')
    runner_module=types.ModuleType(sensor.MODEL_RUNNER)
    runner_module.__file__=str(tmp_path/'sglang/srt/model_executor/model_runner.py')
    monkeypatch.setitem(sys.modules,sensor.MODEL_RUNNER,runner_module)
    name='sglang.srt.models.example_model'
    path=tmp_path/'sglang/srt/models/example_model.py';path.parent.mkdir(parents=True)
    raw=b'class Model:\n    def forward(self,input_ids,forward_batch=None): return input_ids\n'
    path.write_bytes(raw);module=types.ModuleType(name);module.__file__=str(path)
    exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=0),vars(module))
    monkeypatch.setitem(sys.modules,name,module)
    model=module.Model();arguments=object();batch=object();start=time.monotonic_ns()
    old=sys.getprofile();info,finish=observer.model_code_probe(types.SimpleNamespace(model=model))
    try:assert model.forward(arguments,batch) is arguments
    finally:info=finish()
    assert sys.getprofile() is old
    state=dict(input_object_hmac_sha256=observer.object_id(arguments),forward_batch_hmac_sha256=observer.object_id(batch))
    row=dict(operation=4,phase='RETURN',source_pair_verified=True,started_ns=start,finished_ns=time.monotonic_ns(),
        state_before=dict(final_model_input=state),state=dict(final_model_input=state,selected_model_code=info))
    result=_selected_python_forward_bindings(row);candidate,=result['candidates']
    assert candidate['same_input_object_at_runner_boundaries'] is True
    assert candidate['same_forward_batch_at_runner_boundaries'] is True
    assert candidate['approved_revision_binding_verified'] is candidate['device_execution_verified'] is False
