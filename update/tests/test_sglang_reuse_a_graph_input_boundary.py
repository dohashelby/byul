"""Existing graph API metadata with opaque inputs; no GPU or engine execution."""
import pytest

from guard.adapters import sglang_input_path_sensor as sensor
from guard.adapters.sglang_input_path_recording import parse_recording
from guard.adapters.sglang_input_field_control import _graph_launch_candidates
from guard.adapters.sglang_scheduler_flow_analysis import _source_reference
from guard.models import sha256_hex
from tests.test_sglang_input_path import fixture, recording
from tests.test_sglang_reuse_a_final_model_input import load

BACKEND = b'''class FullCudaGraphBackend:
 def replay(self,shape_key,static_forward_batch,**kwargs):return static_forward_batch
'''
RUNNER = b'''class ModelRunner:
 def __init__(self,graph):self.graph=graph
 def forward(self,forward_batch):return self.graph.execute(forward_batch)
'''
WORKER = b'''from sglang.srt.model_executor.forward_batch_info import ForwardBatch
class TpModelWorker:
 def __init__(self,runner,tensor):self.model_runner=runner;self.tensor=tensor
 def forward_batch_generation(self,batch):
  fb=ForwardBatch();fb.input_ids=self.tensor;fb.positions=self.tensor
  return self.model_runner.forward(fb)
'''


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('slot',['req08','sup08'])
@pytest.mark.parametrize('mode',['decode','prefill'])
def test_same_normal_request_reaches_static_graph_api_without_reading_inputs(tmp_path,monkeypatch,version,slot,mode):
    _,_,prepared,base,_,observer,writer,modules=fixture(tmp_path,monkeypatch,version,slot)
    fb=load(tmp_path,monkeypatch,base,observer,sensor.FORWARD_BATCH,b'class ForwardBatch:pass\n')
    backend=load(tmp_path,monkeypatch,base,observer,sensor.FULL_GRAPH,BACKEND)
    name,point=(sensor.DECODE_GRAPH,'DecodeCudaGraphRunner') if mode=='decode' else (sensor.PREFILL_GRAPH,'PrefillCudaGraphRunner')
    raw=('class '+point+':\n def __init__(self,backend,static):self.backend=backend;self.static=static\n'
         ' def execute(self,forward_batch):return self.backend.replay("EXAMPLE-owned-shape",self.static)\n').encode()
    graph=load(tmp_path,monkeypatch,base,observer,name,raw)
    runner=load(tmp_path,monkeypatch,base,observer,sensor.MODEL_RUNNER,RUNNER)
    worker=load(tmp_path,monkeypatch,base,observer,sensor.TP_WORKER,WORKER)

    class Opaque:
        def __iter__(self):pytest.fail('observer read token elements')
        def __len__(self):pytest.fail('observer read tensor shape')
        def __str__(self):pytest.fail('observer converted tensor contents')

    static=fb.ForwardBatch();static.input_ids=Opaque();static.positions=Opaque()
    instance=worker.TpModelWorker(runner.ModelRunner(getattr(graph,point)(backend.FullCudaGraphBackend(),static)),Opaque())
    rid='byul-'+slot+'-'+'a'*32+'-0-before'
    req=modules[sensor.SCHEDULE_BATCH].Req(rid,None,[Opaque()])
    assert instance.forward_batch_generation(modules[sensor.SCHEDULE_BATCH].ScheduleBatch([req])) is static
    raw=recording(prepared,writer.events,writer.context);_,summary=parse_recording(raw,prepared)
    record={'name':f"pid-{writer.context['pid']}-{writer.context['start_ticks']}.jsonl",
        'bytes':len(raw),'sha256':sha256_hex(raw),'summary':summary}
    calls=[{**c,'candidate_process_context':summary['context'],
        'source_reference':_source_reference(record,call_seq=c['call_seq'],return_seq=c['return_seq'])}
        for c in summary['calls'] if c['phase']=='RETURN']
    model,=[r for r in calls if r['point']==sensor.MODEL_FORWARD]
    candidates=_graph_launch_candidates(model,calls)
    assert {c['point'] for c in candidates}=={point+'.execute','FullCudaGraphBackend.replay'}
    actual,=[c for c in candidates if c['graph_backend_call_return_observed']]
    assert actual['input_after']['boundary']=='graph_backend_argument'
    assert actual['input_after']['input_object_hmac_sha256']!=model['state']['final_model_input']['input_object_hmac_sha256']
    assert actual['token_values_equal_verified'] is actual['graph_buffer_contents_verified'] is actual['device_execution_verified'] is False
    assert summary['actual_worker_consumption_verified'] is summary['gpu_execution'] is False
    assert all(c['source_reference'] is not None for c in candidates)
