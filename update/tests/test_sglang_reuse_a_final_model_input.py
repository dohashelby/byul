"""Worker -> logical ForwardBatch -> runner and selected Python code boundaries."""
import hashlib
from copy import deepcopy
import importlib.machinery
import sys
import types

import pytest

from guard.adapters import sglang_input_path_sensor as sensor
from guard.adapters.sglang_input_path_recording import parse_recording
from guard.adapters.sglang_input_field_control import _worker_request_path
from tests.test_sglang_input_path import fixture, recording


def load(tmp_path, monkeypatch, base, observer, name, raw):
    path = tmp_path.joinpath(*name.split('.')).with_suffix('.py')
    path.parent.mkdir(parents=True,exist_ok=True); path.write_bytes(raw)
    base.SOURCE_SHA[name] = hashlib.sha256(raw).hexdigest()
    module = types.ModuleType(name)
    monkeypatch.setitem(sys.modules,name,module)
    base.CheckedLoader(name,importlib.machinery.SourceFileLoader(name,str(path)),observer).exec_module(module)
    return module


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('slot',['req08','sup08'])
def test_model_runner_input_is_the_worker_created_object_without_token_reads(tmp_path,monkeypatch,version,slot):
    _,_,prepared,base,_,observer,writer,modules=fixture(tmp_path,monkeypatch,version,slot)
    fb=load(tmp_path,monkeypatch,base,observer,sensor.FORWARD_BATCH,b'class ForwardBatch: pass\n')
    runner=load(tmp_path,monkeypatch,base,observer,sensor.MODEL_RUNNER,
        b'class ModelRunner:\n    def forward(self,forward_batch): return forward_batch\n')
    source=b'''from sglang.srt.model_executor.forward_batch_info import ForwardBatch
class TpModelWorker:
    def forward_batch_generation(self,batch):
        value=ForwardBatch();value.input_ids=self.tensor;value.positions=self.tensor
        return self.runner.forward(value)
'''
    worker=load(tmp_path,monkeypatch,base,observer,sensor.TP_WORKER,source).TpModelWorker()
    class Secret:
        def __iter__(self): pytest.fail('token contents iterated')
        def __len__(self): pytest.fail('tensor values/shape queried')
        def __str__(self): pytest.fail('token contents converted')
    worker.tensor=Secret();worker.runner=runner.ModelRunner()
    rid='byul-'+slot+'-'+'a'*32+'-0-before'
    req=modules[sensor.SCHEDULE_BATCH].Req(rid,None,[Secret()])
    result=worker.forward_batch_generation(modules[sensor.SCHEDULE_BATCH].ScheduleBatch([req]))
    assert type(result) is fb.ForwardBatch and result.input_ids is worker.tensor
    _,summary=parse_recording(recording(prepared,writer.events,writer.context),prepared)
    forward,= [c for c in summary['calls'] if c['point']==sensor.MODEL_FORWARD]
    outer,= [c for c in summary['calls'] if c['point']==sensor.WORKER_FORWARD]
    assert forward['parent_operation']==outer['operation'] and forward['parent_encloses_call']
    before,after=forward['state_before']['final_model_input'],forward['state']['final_model_input']
    assert before==after and before['input_object_hmac_sha256']
    assert before['worker_request_object_hmac_sha256']==outer['state']['object_hmac_sha256']
    assert before['cuda_graph_physical_input_verified'] is before['device_execution_verified'] is False
    calls=[{**c,'candidate_process_context':summary['context']} for c in summary['calls']]
    build=deepcopy(next(c for c in calls if c['point']==sensor.WORKER_FORWARD))
    build.update(point=sensor.BUILD_REQ,operation=900,parent_operation=899,parent_encloses_call=True,
        started_ns=0,finished_ns=outer['started_ns']-1)
    receiver={'operation':899,'candidate_process_context':summary['context'],
        'state_before':{'input':{'object_hmac_sha256':build['state_before']['input']['object_hmac_sha256']}}}
    path=_worker_request_path(outer['state']['native_request_hmac_sha256'][0],receiver,[build,*calls])
    candidate,=path['model_runner_input_candidates']
    assert candidate['worker_operation']==outer['operation'] and candidate['same_forward_batch_object']


@pytest.mark.parametrize('execute',[True,False])
def test_exact_loaded_source_code_and_python_entry_are_distinct(tmp_path,monkeypatch,execute):
    _,_,_,base,_,observer,_,_=fixture(tmp_path,monkeypatch,'0.5.23','sup08')
    runner_module=types.ModuleType(sensor.MODEL_RUNNER)
    runner_module.__file__=str(tmp_path/'sglang/srt/model_executor/model_runner.py')
    monkeypatch.setitem(sys.modules,sensor.MODEL_RUNNER,runner_module)
    name='sglang.srt.models.example_model'
    path=tmp_path/'sglang/srt/models/example_model.py';path.parent.mkdir(parents=True)
    raw=b'class Model:\n    def forward(self,input_ids,forward_batch=None): return input_ids\n';path.write_bytes(raw)
    module=types.ModuleType(name);module.__file__=str(path)
    exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=0),vars(module))
    monkeypatch.setitem(sys.modules,name,module)
    model=module.Model();owner=types.SimpleNamespace(model=model)
    old=sys.getprofile();info,finish=observer.model_code_probe(owner)
    try:
        if execute: assert model.forward(11) == 11
    finally: info=finish()
    assert sys.getprofile() is old
    if not hasattr(sensor.os,'O_NOFOLLOW'):
        assert info['status']=='selected_code_unavailable';return
    assert info['loaded_source_code_match']
    assert bool(info['python_calls']) is execute
    assert info['status']==('python_forward_observed' if execute else 'python_forward_unobserved')
    assert info['actual_gpu_execution_verified'] is info['approved_revision_binding_verified'] is False
