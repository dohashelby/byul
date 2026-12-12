"""Owned normal metadata and unread-body fixtures, never engine/GPU results."""
from copy import deepcopy
from pathlib import Path
import json
import os
import time
import types
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a import sglang_reuse_a_request_options_sensor as sensor
from guard_sglang.native_a.sglang_reuse_a_request_options_recording import RequestOptionsParser
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import fingerprint as actual_fingerprint
from test_native_a_exact_asgi import context

KEY=b'\x12'*32


def fields(value):
    # Exact dictionary descriptor only; no user property or __getattribute__.
    try:return object.__getattribute__(value,'__dict__')
    except (AttributeError,TypeError):return {}


def world(version,point,owner,original,*,selected=True):
    events=[];binding=sensor.SglangReuseAOptionsBinding('a'*64,'b'*64,'c'*64,None,
        sha256_hex(canonical_json(context())),'d'*64)
    module=sensor.CHAT if point.startswith('OpenAI') else sensor.PARAMS
    wrapped=sensor.wrap_options_call(original,module=module,point=point,version=version,
        binding_provider=lambda point,obj:binding if selected else None,context_provider=context,
        fingerprint=lambda domain,raw:actual_fingerprint(KEY,domain,raw),
        emit=lambda event,payload:events.append((event,payload,time.monotonic_ns())),fields=fields,
        exported=lambda module,name:type(owner))
    def parse():
        parser=RequestOptionsParser(version=version,scope_sha256='a'*64,context=context())
        for seq,(event,payload,stamp) in enumerate(events):parser.consume(event,payload,stamp,seq)
        return parser.finish()
    return wrapped,events,parse


class SamplingParams:
    __slots__=('temperature','top_p','top_k','is_normalized','stop_token_ids','stop_strs','calls')
    def __init__(self):
        self.temperature=1.;self.top_p=1.;self.top_k=1;self.is_normalized=False
        self.stop_token_ids=[Opaque(),Opaque()];self.stop_strs=[];self.calls=0
    def normalize(self,tokenizer):self.calls+=1;self.is_normalized=True;return tokenizer
    def verify(self,vocab_size):self.calls+=1;return vocab_size


class Opaque:
    def __iter__(self):raise AssertionError('token/body iteration')
    def __len__(self):raise AssertionError('token/body length')
    def __str__(self):raise AssertionError('token/body string')
    def __repr__(self):raise AssertionError('token/body repr')


class OpenAIServingChat:
    def __init__(self):
        self._prompt_text_round_trip_is_lossy=False
        self.template_manager=types.SimpleNamespace(python_chat_template=None)
        self.tokenizer_manager=types.SimpleNamespace(tokenizer=types.SimpleNamespace(chat_template='OWNED EXAMPLE JINJA'))
        self.result=([Opaque(),Opaque(),Opaque()],Opaque());self.calls=0
    def _render_and_encode_chat_template(self,messages,*,template_kwargs,**kwargs):
        self.calls+=1;return self.result


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('point',['SamplingParams.normalize','SamplingParams.verify'])
def test_actual_identity_callback_reads_literal_sampling_slots_and_counts_only(version,point):
    owner=SamplingParams();original=getattr(SamplingParams,point.split('.')[1]);wrapped,events,parse=world(version,point,owner,original)
    marker=Opaque();assert wrapped(owner,marker) is marker and owner.calls==1
    result=parse();pair,=result['pairs']
    assert pair['state']['scalars']['temperature']['value']==1.
    assert pair['state']['container_counts']['stop_token_ids']['count']==2
    assert pair['state']['scalars']['is_normalized']['value']==(point.endswith('normalize'))
    assert pair['native_call_wall_ns']>=0 and pair['source_metadata_before_call_ns']>=0
    assert pair['cpu_cost_ns'] is pair['gpu_cost_ns'] is None
    assert result['token_values_observed'] is result['runner_consumption_verified'] is result['whole_scope_complete'] is False
    assert 'stop_token_ids' in json.dumps(events)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_renderer_public_template_digest_and_output_length_without_message_or_token_reads(version):
    owner=OpenAIServingChat();wrapped,events,parse=world(version,'OpenAIServingChat._render_and_encode_chat_template',owner,
        OpenAIServingChat._render_and_encode_chat_template)
    assert wrapped(owner,Opaque(),template_kwargs={}) is owner.result and owner.calls==1
    pair,=parse()['pairs']
    assert pair['state']['template_candidate']['sha256']==sha256_hex(b'OWNED EXAMPLE JINJA')
    assert pair['render_result']['token_count']==3 and pair['render_result']['token_values_equal_verified'] is False
    assert 'OWNED EXAMPLE JINJA' not in json.dumps(events)
    assert pair['approved_template_verified'] is pair['runner_consumption_verified'] is False


@pytest.mark.parametrize('kind',['override','python','unknown_branch'])
def test_different_or_unobserved_renderer_is_not_filled_with_default_jinja(kind):
    owner=OpenAIServingChat();kwargs={}
    if kind=='override':kwargs={'chat_template':Opaque()}
    elif kind=='python':owner.template_manager.python_chat_template=Opaque()
    else:owner._prompt_text_round_trip_is_lossy=None
    wrapped,_,parse=world('0.5.23','OpenAIServingChat._render_and_encode_chat_template',owner,
        OpenAIServingChat._render_and_encode_chat_template)
    assert wrapped(owner,Opaque(),template_kwargs=kwargs) is owner.result
    pair,=parse()['pairs'];template=pair['state']['template_candidate']
    assert template['sha256'] is template['bytes'] is None
    assert template['kind'] in {'override_candidate_unverified','python_renderer_candidate_unverified','render_branch_unobserved'}


def test_unselected_call_has_same_native_result_and_zero_source_events():
    owner=SamplingParams();wrapped,events,_=world('0.5.23','SamplingParams.normalize',owner,SamplingParams.normalize,selected=False)
    marker=Opaque();assert wrapped(owner,marker) is marker and owner.calls==1 and events==[]


def test_native_exception_is_preserved_and_reported_without_exception_text():
    owner=SamplingParams()
    class NativeStop(BaseException):pass
    error=NativeStop('OWNED PRIVATE NATIVE DETAIL')
    def original(self,tokenizer):self.calls+=1;raise error
    wrapped,events,parse=world('0.5.22','SamplingParams.normalize',owner,original)
    with pytest.raises(NativeStop) as caught:wrapped(owner,Opaque())
    assert caught.value is error and owner.calls==1
    assert parse()['pairs'][0]['phase']=='RAISE'
    assert 'OWNED PRIVATE NATIVE DETAIL' not in json.dumps(events)


def test_observation_bound_does_not_suppress_native_work_or_hide_bound_gap():
    owner=SamplingParams();wrapped,events,parse=world('0.5.23','SamplingParams.normalize',owner,SamplingParams.normalize)
    for _ in range(65):wrapped(owner,None)
    result=parse();assert owner.calls==65 and len(result['pairs'])==64
    assert 'OPTIONS_OBSERVATION_BOUND' in result['gaps']


@pytest.mark.parametrize('mutation',['unknown_content','context','source','qualification'])
def test_owned_malformed_option_rows_are_rejected(mutation):
    owner=SamplingParams();wrapped,events,_=world('0.5.23','SamplingParams.normalize',owner,SamplingParams.normalize)
    wrapped(owner,None);event,row,stamp=deepcopy(events[0])
    if mutation=='unknown_content':row['unrelated_body']='OWNED EXAMPLE NEVER EXPORT'
    elif mutation=='context':row['context']['pid']+=1
    elif mutation=='source':row['source_sha256']='0'*64
    else:row['runner_consumption_verified']=True
    parser=RequestOptionsParser(version='0.5.23',scope_sha256='a'*64,context=context())
    with pytest.raises(ValueError):parser.consume(event,row,stamp,0)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_explicit_private_sglang_bootstrap_binds_actual_context_and_source_points(monkeypatch,version):
    import contextvars,sys
    request=contextvars.ContextVar('OWNED_OPTIONS_EXAMPLE',default=None);events=[]
    class Parent:
        def wrap(self,*args):raise AssertionError('unexpected parent option wrapper')
        def emit(self,event,payload):events.append((event,payload,time.monotonic_ns()))
    release=sensor.source_release(version)
    base=types.SimpleNamespace(PROFILE='sglang-native-request-identity/1',SCHEMA='guard-sglang-request-identity-events/1',
        COMMIT=release['source_commit'],SOURCE_SHA={},POINTS={},Observer=Parent)
    module=types.ModuleType(sensor.PARAMS);module.SamplingParams=SamplingParams
    monkeypatch.setitem(sys.modules,sensor.PARAMS,module)
    sensor.configure(base,version=version,scope_sha256='a'*64,bootstrap_receipt_sha256='d'*64,
        request_context=request,context_provider=context,fields=fields,
        fingerprint=lambda domain,raw:actual_fingerprint(KEY,domain,raw))
    assert set(base.POINTS[sensor.PARAMS]['SamplingParams'])=={'__post_init__','normalize','verify'}
    assert base.SOURCE_SHA[sensor.PARAMS]==release['sources'][sensor.PARAMS.replace('.','/')+'.py']['sha256']
    observer=base.Observer();wrapped=observer.wrap(sensor.PARAMS,'SamplingParams.normalize',SamplingParams.normalize)
    token=request.set({'pid':os.getpid(),'closed':False,'request':'b'*64,'invocation':'c'*64})
    try:
        owner=SamplingParams();marker=Opaque();assert wrapped(owner,marker) is marker
    finally:request.reset(token)
    assert [p['phase'] for e,p,t in events]==['CALL','RETURN']
    assert all(p['asgi_invocation_hmac_sha256']=='c'*64 for e,p,t in events)
    assert base.PROFILE=='sglang-native-request-identity/1'


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_option_source_survives_current_sealed_private_wire_with_source_and_invocation_binding(version):
    from guard_sglang.native_a.sglang_reuse_a_identity_preparation import bind_request_options
    from guard_sglang.native_a.sglang_reuse_a_identity_recording import canonical,parse_recording
    from test_native_a_identity_recording import wire
    raw,prepared,_,_=wire(version);prepared=bind_request_options(prepared)
    selection=prepared['exact_selection_scope'];scope_sha=sha256_hex(canonical_json(selection));events=[]
    binding=sensor.SglangReuseAOptionsBinding(scope_sha,'a'*64,'b'*64,None,
        sha256_hex(canonical_json(context())),'d'*64)
    owner=SamplingParams()
    wrapped=sensor.wrap_options_call(SamplingParams.normalize,module=sensor.PARAMS,point='SamplingParams.normalize',
        version=version,binding_provider=lambda *args:binding,context_provider=context,
        fingerprint=lambda domain,raw:actual_fingerprint(KEY,domain,raw),
        emit=lambda e,p:events.append((e,p,time.monotonic_ns())),fields=fields,exported=lambda *args:SamplingParams)
    wrapped(owner,None)
    old=[json.loads(line) for line in raw.splitlines()];entries=[]
    for row in old[:-2]:
        entries.append((row['event'],row['payload'],row['monotonic_ns']))
        if row['event']=='START':
            release=sensor.source_release(version)
            for module in (sensor.PARAMS,sensor.CHAT):
                entries.append(('MODULE',{'module':module,'verified':True,
                    'source_sha256':release['sources'][module.replace('.','/')+'.py']['sha256'],
                    'code_sha256':'e'*64},row['monotonic_ns']))
    entries+=events
    entries+=[('SG_IDENTITY_ASGI',old[-2]['payload'],events[-1][2]+1),('END',old[-1]['payload'],events[-1][2]+2)]
    encoded=[];previous='0'*64
    for seq,(event,payload,stamp) in enumerate(entries):
        line=canonical(dict(seq=seq,event=event,payload=payload,monotonic_ns=stamp,previous_sha256=previous))
        encoded.append(line);previous=sha256_hex(line)
    rows,summary=parse_recording(b''.join(encoded),prepared)
    pair,=summary['request_options']['pairs']
    assert pair['source_pair_verified'] is True  # Source/wire fixture only, not live authentication.
    assert pair['state']['scalars']['is_normalized']['value'] is True
    assert len(summary['request_options_events'])==2
    assert summary['producer_authenticated'] is summary['whole_check_complete'] is False
    assert summary['request_options']['runner_consumption_verified'] is False
    assert 'options_actual_runner_consumption_unverified' in summary['gaps']


def test_option_producer_source_imports_without_guard_or_engine_dependency():
    import subprocess,sys
    root=Path(sensor.__file__).parents[2]
    code="import sys,json;sys.path.insert(0,sys.argv[1]);from guard_sglang.native_a import sglang_reuse_a_request_options_sensor;print(json.dumps([n for n in sys.modules if n=='guard' or n.startswith('guard.') or n in {'sglang','vllm','torch'}]))"
    result=subprocess.run([sys.executable,'-S','-c',code,str(root)],check=True,capture_output=True,text=True)
    assert json.loads(result.stdout)==[]


def test_unselected_option_source_is_rejected_by_current_private_session_parser():
    from guard_sglang.native_a.sglang_reuse_a_identity_preparation import candidate_session,bind_request_options
    assets,private,prepared=candidate_session('0.5.23',slot='lif10',include_flow=False,include_scheduler=False)
    assert prepared['request_options_enabled'] is False
    with pytest.raises(ValueError,match='SGLANG_A_OPTIONS_SELECTION_UNPROVIDED'):
        bind_request_options(prepared)
