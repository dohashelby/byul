"""Owned normal metadata only: configured worker boundary is not loaded revision."""
import asyncio
from copy import deepcopy
import types

import pytest

from guard_sglang.native_a import sglang_reuse_a_model_selection_sensor as sensor
from guard_sglang.native_a.sglang_reuse_a_model_recording import parse_recording
from guard_sglang.native_a.sglang_reuse_a_model_consumer import analyze
from guard.models import sha256_hex
from test_native_a_model_selection import fixture, recording
from test_native_a_input_eager import load

BATCH_SOURCE = b'''class Req:
 def __init__(self,rid): self.rid=rid
class ScheduleBatch:
 def __init__(self,reqs): self.reqs=reqs
'''
WORKER_SOURCE = b'''class TpModelWorker:
 def __init__(self,runner): self.model_runner=runner
 def forward_batch_generation(self,batch,forward_batch=None):
  return self.model_runner.forward(forward_batch)
'''


def normal(tmp_path,monkeypatch,version):
    _,_,prepared,base,helper,observer,writer,modules = fixture(tmp_path,monkeypatch,version)
    batch = load(tmp_path,monkeypatch,base,observer,sensor.BATCH,BATCH_SOURCE)
    worker = load(tmp_path,monkeypatch,base,observer,sensor.WORKER,WORKER_SOURCE)
    native_id = 'EXAMPLE-normal-native-request'
    async def app(scope,receive,send):
        obj = modules[sensor.IO].GenerateReqInput();obj.rid=native_id;obj.is_single=True
        modules[sensor.TOKENIZER].TokenizerManager()._init_req_state(obj,types.SimpleNamespace(scope=scope))
        await send({'type':'http.response.body','body':b'opaque','more_body':False})
    async def receive():return {'type':'http.request','body':b'opaque'}
    async def send(message):pass
    asyncio.run(helper.Middleware(app)({'type':'http','method':'POST','path':'/v1/completions',
        'headers':[(b'x-request-id',b'byul-req05-normal-owned')]},receive,send))
    runner=modules[sensor.RUNNER].ModelRunner();runner.model_config=types.SimpleNamespace(model_path='/models/EXAMPLE-owned')
    value=object();assert worker.TpModelWorker(runner).forward_batch_generation(batch.ScheduleBatch([batch.Req(native_id)]),value) is value
    raw=recording(prepared,writer.events,writer.context);_,summary=parse_recording(raw,prepared)
    summary['physical_process_binding_verified']=True  # EXAMPLE parser fixture; never an admission.
    record={'name':f"pid-{writer.context['pid']}-{writer.context['start_ticks']}.jsonl",
        'sha256':sha256_hex(raw),'bytes':len(raw),'summary':summary}
    assignment=next(c for c in summary['calls'] if c['source_module']==sensor.TOKENIZER and c['phase']=='RETURN')
    trial={'phase':'before','rid_hmac_sha256':assignment['asgi_request_hmac_sha256'],'attempted':True}
    return record,trial,runner,writer


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_normal_worker_parent_and_configured_model_join_preserves_revision_and_subject_gaps(tmp_path,monkeypatch,version):
    record,trial,runner,writer=normal(tmp_path,monkeypatch,version)
    result=analyze({'projection':{'recordings':[record]}},[trial])
    row,=result['trials'];candidate,=row['request_bound_configured_worker_candidates']
    assert candidate['request_to_configured_worker_observed'] is True
    assert candidate['worker_operation'] != candidate['runner_operation']
    assert candidate['worker_source_reference']['recording_sha256']==record['sha256']
    assert candidate['runner_source_reference']['call_seq'] < candidate['runner_source_reference']['return_seq']
    assert candidate['gateway_subject_policy_binding_verified'] is candidate['loaded_model_revision_verified'] is False
    assert candidate['device_execution_verified'] is result['whole_check_complete'] is False
    assert result['observations']['final_model_identity_verified']=={'value':False,'collected':True}
    # A later unparented call cannot inherit the completed worker's request.
    value=object();assert runner.forward(value) is value
    after=[p for event,p in writer.events if event=='SG_MODEL_CALL'
        and p['source_module']==sensor.RUNNER and p['phase']=='RETURN'][-1]
    assert 'worker_request_binding' not in after


def test_reused_native_assignment_metadata_is_not_joined_to_one_selected_request(tmp_path,monkeypatch):
    record,trial,_,_=normal(tmp_path,monkeypatch,'0.5.23')
    assignment=next(c for c in record['summary']['calls'] if c['source_module']==sensor.TOKENIZER and c['phase']=='RETURN')
    record['summary']['calls'].append(deepcopy(assignment))
    result=analyze({'projection':{'recordings':[record]}},[trial])
    assert result['trials'][0]['request_bound_configured_worker_candidates']==[]
    assert result['worker_request_lineage_verified'] is False
