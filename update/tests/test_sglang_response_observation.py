"""EXAMPLE native wrapper/async task contracts; no engine or GPU execution."""
import ast
import asyncio
from copy import deepcopy
import hashlib
import importlib.machinery
from pathlib import Path
import sys
import types

import pytest

from guard.adapters import sglang_response_sensor as sensor
from guard.adapters.sglang_response_preparation import candidate_session,release
from guard.adapters.sglang_response_recording import parse_recording,canonical
from guard.models import canonical_json
from tests.builders import ROOT
from tests.test_sglang_graph_observation import CONTEXT,wire

PRIVATE='EXAMPLE-output-or-credential-do-not-read'
PROTOCOL_SOURCE=b'''class ResponsesRequest:
    def __init__(self,rid,previous=None):
        self.request_id=rid;self.previous_response_id=previous;self.store=True;self.background=True
class ResponsesResponse:
    def __init__(self,rid):self.id=rid;self.status='queued';self.output='EXAMPLE-output-or-credential-do-not-read'
'''
TOKENIZER_SOURCE=b'''class ReqState:
    def __init__(self):self.abort_sent=False
class TokenizerManager:
    def __init__(self):self.rid_to_state={}
    def abort_request(self,rid='',abort_all=False):
        state=self.rid_to_state.get(rid)
        if state is not None:state.abort_sent=True
'''
SERVING_SOURCE=b'''import asyncio
from sglang.srt.entrypoints.openai.protocol import ResponsesResponse
from sglang.srt.managers.tokenizer_manager import TokenizerManager,ReqState
class OpenAIServingResponses:
    def __init__(self):
        self.enable_response_store=True;self.response_store={};self.msg_store={};self.background_tasks={}
        self.tokenizer_manager=TokenizerManager();self.gate=asyncio.Event()
    async def create_responses(self,request,raw_request=None):
        response=ResponsesResponse(request.request_id);self.response_store[response.id]=response
        self.msg_store[response.id]=[object()];self.tokenizer_manager.rid_to_state[response.id]=ReqState()
        task=asyncio.create_task(self._run_background_request(request))
        self.background_tasks[response.id]=task
        await asyncio.sleep(0)
        return response
    async def responses_full_generator(self,request):
        await self.gate.wait()
        response=self.response_store[request.request_id];response.status='completed';return response
    async def _run_background_request(self,request):
        self.response_store[request.request_id].status='in_progress'
        return await self.responses_full_generator(request)
    async def retrieve_responses(self,response_id):return self.response_store[response_id]
    async def cancel_responses(self,response_id):
        response=self.response_store[response_id];response.status='cancelled'
        self.tokenizer_manager.abort_request(rid=response_id)
        task=self.background_tasks[response_id];task.cancel()
        try:await task
        except asyncio.CancelledError:pass
        return response
'''


def native(tmp_path,monkeypatch,version,selected=None):
    base=types.ModuleType('_EXAMPLE_response_base');p=ROOT/'src/guard/adapters/vllm_lifecycle_sensor.py';base.__file__=str(p)
    exec(compile(p.read_bytes(),str(p),'exec',dont_inherit=True,optimize=0),vars(base))
    assets,private,prepared=selected if selected is not None else candidate_session(version)
    def artifact(path,expected,**kwargs):
        raw=Path(path).read_bytes();assert hashlib.sha256(raw).hexdigest()==expected;return raw
    monkeypatch.setattr(sensor,'_artifact',artifact)
    sensor.configure(base,release(version),private[sensor.KEY_FILE])
    events=[];observer=base.Observer({'session':prepared['session']},'b'*64);observer.emit=lambda e,p:events.append((e,p))
    modules={}
    for name,raw in ((sensor.PROTOCOL,PROTOCOL_SOURCE),(sensor.IO,b'class GenerateReqInput:pass\n'),
            (sensor.TOKENIZER,TOKENIZER_SOURCE),(sensor.SERVING,SERVING_SOURCE)):
        path=tmp_path/(name.rsplit('.',1)[-1]+'.py');path.write_bytes(raw)
        base.SOURCE_SHA[name]=hashlib.sha256(raw).hexdigest()
        module=types.ModuleType(name);monkeypatch.setitem(sys.modules,name,module)
        base.CheckedLoader(name,importlib.machinery.SourceFileLoader(name,str(path)),observer).exec_module(module)
        modules[name]=module
    return base,modules,events,private,prepared


def framed(prepared,events):
    header={'schema':sensor.SCHEMA,'profile':sensor.PROFILE,'commit':prepared['source_commit_claim'],
        'session':prepared['session'],'settings_sha256':prepared['assets']['responses-settings.json']['sha256'],
        'sensor_sha256':prepared['assets']['guard_stored_response_sensor.py']['sha256'],
        'response_key_sha256':prepared['private_files'][sensor.KEY_FILE]['sha256'],'context':CONTEXT,'producer_authenticated':False}
    modules=[('MODULE',{'module':p.removesuffix('.py').replace('/','.'),'verified':True,
        'source_sha256':m['sha256'],'code_sha256':'d'*64}) for p,m in release(prepared['version'])['sources'].items()]
    return [('START',header),*modules,*[(e,p) for e,p in events if e=='SG_RESPONSE'],('END',{'reason':'SEALED'})]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exact_official_bytes_and_async_method_ast(version):
    row=release(version);found=set()
    for path,metadata in row['sources'].items():
        raw=(ROOT/'tests/fixtures'/('sglang-'+version)/Path(path).name).read_bytes()
        assert len(raw)==metadata['size'] and hashlib.sha256(raw).hexdigest()==metadata['sha256']
        for cls in ast.parse(raw).body:
            if not isinstance(cls,ast.ClassDef):continue
            for method in cls.body:
                if not isinstance(method,(ast.FunctionDef,ast.AsyncFunctionDef)):continue
                name=cls.name+'.'+method.name
                if name not in row['points']:continue
                found.add(name);assert not method.decorator_list
                assert hashlib.sha256(ast.dump(method,include_attributes=False).encode()).hexdigest()==row['points'][name]['ast_sha256']
    assert len(found)==6


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_real_async_task_cancel_and_store_pointer_without_content_or_authority(tmp_path,monkeypatch,version):
    base,m,events,private,prepared=native(tmp_path,monkeypatch,version)
    async def scenario():
        owner=m[sensor.SERVING].OpenAIServingResponses()
        rid=sensor.PREFIX+'owned_A_cancel-normal';request=m[sensor.PROTOCOL].ResponsesRequest(rid)
        response=await owner.create_responses(request)
        assert await owner.retrieve_responses(rid) is response
        assert await owner.cancel_responses(response_id=rid) is response
        assert owner.background_tasks[rid].cancelled() and owner.tokenizer_manager.rid_to_state[rid].abort_sent
        assert response.status=='cancelled'
        return rid
    rid=asyncio.run(scenario());raw=wire(framed(prepared,events));rows,summary=parse_recording(raw,prepared)
    calls=summary['calls'];by={p['point'].rsplit('.',1)[-1]:p for p in calls}
    assert set(by)=={'create_responses','retrieve_responses','cancel_responses','abort_request','responses_full_generator','_run_background_request'}
    assert by['create_responses']['store_state']['task_state_literal']=='PENDING'
    assert by['cancel_responses']['store_state']['task_state_literal']=='CANCELLED'
    assert by['abort_request']['tokenizer_state_before']['abort_sent'] is False
    assert by['abort_request']['tokenizer_state']['abort_sent'] is True
    assert by['abort_request']['parent_encloses_call']
    assert by['responses_full_generator']['phase']=='RAISE' and by['responses_full_generator']['cancelled_error_observed']
    assert by['retrieve_responses']['returned_stored_object']
    assert all(p['source_pair_verified'] for p in calls)
    assert not summary['physical_process_binding_verified']
    assert all(p[k] is False for p in calls for k in ('producer_authenticated','object_owner_verified','worker_effect_verified','whole_scope_complete'))
    assert all(v.encode() not in raw for v in (PRIVATE,rid,private[sensor.KEY_FILE].decode()))


def test_shadowed_properties_and_foreign_ids_are_not_read(tmp_path,monkeypatch):
    base,m,events,private,prepared=native(tmp_path,monkeypatch,'0.5.23')
    class Trap:
        @property
        def __dict__(self):raise AssertionError(PRIVATE)
    assert sensor.fields(Trap())=={}
    async def scenario():
        owner=m[sensor.SERVING].OpenAIServingResponses()
        response=m[sensor.PROTOCOL].ResponsesResponse('resp_foreign');owner.response_store['resp_foreign']=response
        assert await owner.retrieve_responses('resp_foreign') is response
        with pytest.raises(KeyError):await owner.retrieve_responses(sensor.PREFIX+'missing')
    asyncio.run(scenario())
    samples=[p for e,p in events if e=='SG_RESPONSE']
    assert len(samples)==2 and samples[-1]['phase']=='RAISE'


@pytest.mark.parametrize('kind',['authority','key','source','chain'])
def test_wire_rejects_forgery_and_retains_source_gaps(tmp_path,monkeypatch,kind):
    base,m,events,private,prepared=native(tmp_path,monkeypatch,'0.5.23')
    async def scenario():
        owner=m[sensor.SERVING].OpenAIServingResponses()
        rid=sensor.PREFIX+'missing'
        with pytest.raises(KeyError):await owner.retrieve_responses(rid)
    asyncio.run(scenario());framing=framed(prepared,events)
    if kind=='authority':next(p for e,p in framing if e=='SG_RESPONSE')['worker_effect_verified']=True
    elif kind=='key':framing[0][1]['response_key_sha256']='0'*64
    elif kind=='source':framing=[(e,{'module':p['module'],'verified':False}) if e=='MODULE' else (e,p) for e,p in framing]
    raw=wire(framing)
    if kind=='chain':raw=raw.replace(b'"seq":1',b'"seq":9',1)
    if kind=='source':
        _,summary=parse_recording(raw,prepared)
        assert all(not p['source_pair_verified'] for p in summary['calls'])
        assert 'response_call_source_unverified' in summary['gaps']
    else:
        with pytest.raises(ValueError):parse_recording(raw,prepared)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_combined_response_opt_in_has_independent_key_and_rejects_mutation(version):
    from guard.adapters.sglang_combined_preparation import candidate_session as combined,validate_session
    assets,private,receipt=combined(version,include_cuda_graph=True,include_stored_responses=True)
    assert receipt['schema'].endswith('/11') and receipt['stored_responses_integrated']
    assert sensor.KEY_FILE in private and validate_session(receipt)==assets
    assert receipt['stored_responses']['private_files'][sensor.KEY_FILE]['sha256']==hashlib.sha256(private[sensor.KEY_FILE]).hexdigest()
    assert len({r['sha256'] for r in receipt['private_files'].values()})==len(private)
    changed=deepcopy(receipt);changed['stored_responses']['runtime_qualified']=True
    with pytest.raises(ValueError):validate_session(changed)


@pytest.mark.parametrize('closed',[False,True])
def test_response_observer_joins_shared_bootstrap_with_independent_seal(monkeypatch,tmp_path,closed):
    from tests.test_sglang_combined_bootstrap import fixture,loaded
    module,assets,private,receipt,bases,writers,core=fixture(monkeypatch,'0.5.23',
        include_stored_responses=True,include_cuda_graph=True,closed=('responses',) if closed else ())
    module.install()
    assert len(bases)==6 and len(private)==4
    assert module._RESPONSE_SENSOR._BASE in module._FINDER.bases
    loaded(monkeypatch,module,tmp_path,sensor.PROTOCOL,PROTOCOL_SOURCE,bases)
    loaded(monkeypatch,module,tmp_path,sensor.IO,b'class GenerateReqInput:pass\n',bases)
    loaded(monkeypatch,module,tmp_path,sensor.TOKENIZER,TOKENIZER_SOURCE,bases)
    serving=loaded(monkeypatch,module,tmp_path,sensor.SERVING,SERVING_SOURCE,bases)
    async def scenario():
        owner=serving.OpenAIServingResponses()
        with pytest.raises(KeyError):await owner.retrieve_responses(sensor.PREFIX+'missing')
    asyncio.run(scenario())
    if closed:assert 'responses' not in writers
    else:assert len([p for e,p in writers['responses'].events if e=='SG_RESPONSE'])==2


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_all_optional_sessions_keep_existing_consumers_source_bound(version):
    from guard.adapters.engine_provider import get_provider
    from guard.adapters.sglang_combined_preparation import candidate_session as combined,validate_session
    from tests.builders import environment
    assets,private,receipt=combined(version,include_log_integrity=True,include_initialization=True,
        include_usage_network=True,include_model_selection=True,include_input_path=True,
        include_request_flow=True,include_scheduler_flow=True,include_cuda_graph=True,include_stored_responses=True)
    env=environment(engine={'name':'sglang','version':version})
    assert len(private)==14 and validate_session(receipt)==assets
    provider=get_provider('sglang')
    for name in ('profiler_candidate_collection','log_integrity_candidate_collection'):
        strategy=provider.evidence_contract(name,env,receipt,'seal')
        compile(strategy['reader_source'],'EXAMPLE-reader.py','exec')
        assert strategy['project'] is not None
