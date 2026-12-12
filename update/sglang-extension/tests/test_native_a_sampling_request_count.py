"""Actual producer/closed count metadata on own inert objects; EXAMPLE only."""
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
import ast,json,os,types
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_sampling_auxiliary import request_count_snapshot,valid_request_count
from guard_sglang.native_a.sglang_reuse_a_sampling_normalized import review_sampling_frontend
from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import IO,TOKENIZER
from guard_sglang.native_a.sglang_reuse_a_input_sources import release
from test_native_a_sampling_normalized import fixture


def count_fixture(tmp_path,version):
    tmp_path.mkdir(parents=True,exist_ok=True)
    frontend,events,Params,DTO,scopes,context,member,request=fixture(tmp_path,version)
    class Generate:
        __slots__=('parallel_sample_num','is_single','batch_size')
        @property
        def input_ids(self):pytest.fail('read token contents')
    previous=frontend.exported
    frontend.exported=lambda module,name:Generate if (module,name)==(IO,'GenerateReqInput') else previous(module,name)
    frontend.modules[IO]=dict(source_sha256=release(version)['sources'][IO.replace('.','/')+'.py']['sha256'],code_sha256='b'*64)
    obj=Generate();obj.parallel_sample_num=1;obj.is_single=True;obj.batch_size=1
    params=Params();frontend.wrap_params('SamplingParams.normalize',Params.normalize)(params)
    frontend.wrap_params('SamplingParams.verify',Params.verify)(params)
    dto=DTO();dto.rid='own-count-native';dto.sampling_params=params;dto.input_ids=[]
    return frontend,events,obj,dto,scopes,request


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_count_at_actual_input_argument_is_retained_before_original_mutation_and_dto_join(version,tmp_path):
    frontend,events,obj,dto,scopes,request=count_fixture(tmp_path,version)
    count=frontend.request_count_call(obj);obj.parallel_sample_num=2
    def original(self,obj):return dto
    frontend.dto_return(dto,original,request_count=count)
    review=review_sampling_frontend([p for e,p in events if e in {'PARAMS','DTO'}],version=version,scopes=scopes)
    candidate=review['native_dto_candidates'][0]
    assert candidate['normalized_object_to_native_dto']
    observed=candidate['dto']['request_count'];assert observed['snapshot']['fields']['parallel_sample_num']['value']==1
    assert observed['request_object_hmac_sha256']==frontend.object_id(obj)
    assert not observed['snapshot']['actual_fanout_verified'] and b'own-count-native' not in canonical_json(review)
    request.set(None);assert frontend.request_count_call(obj) is None


@pytest.mark.parametrize('damage',['source','unknown-class','module-missing'])
def test_unqualified_input_type_or_source_cannot_emit_count_metadata(damage,tmp_path):
    frontend,events,obj,dto,scopes,request=count_fixture(tmp_path,'0.5.23')
    if damage=='source':frontend.modules[IO]['source_sha256']='0'*64
    elif damage=='unknown-class':obj=types.SimpleNamespace(parallel_sample_num=1,is_single=True,batch_size=1)
    else:frontend.modules.pop(IO)
    assert frontend.request_count_call(obj) is None


@pytest.mark.parametrize('damage',['extra','authority','source','scope','invocation','time-future','time-before-window','bool-count','raw'])
def test_closed_count_reference_retains_source_scope_clock_and_primitive_types(damage,tmp_path):
    frontend,events,obj,dto,scopes,request=count_fixture(tmp_path,'0.5.23')
    count=frontend.request_count_call(obj)
    def original(self,obj):return dto
    frontend.dto_return(dto,original,request_count=count)
    data=deepcopy([p for e,p in events if e in {'PARAMS','DTO'}]);count=data[-1]['request_count']
    if damage=='extra':count['unreviewed']=True
    elif damage=='authority':count['snapshot']['actual_fanout_verified']=True
    elif damage=='source':count['source_sha256']='0'*64
    elif damage=='scope':count['scope_sha256']='0'*64
    elif damage=='invocation':count['asgi_invocation_hmac_sha256']='0'*64
    elif damage=='time-future':count['observed_monotonic_ns']=data[-1]['monotonic_ns']+1
    elif damage=='time-before-window':count['observed_monotonic_ns']=1
    elif damage=='bool-count':count['snapshot']['fields']['parallel_sample_num']['value']=True
    else:count['snapshot']['prompt']='PRIVATE-NEVER-ACCEPT'
    with pytest.raises(ValueError):review_sampling_frontend(data,version='0.5.23',scopes=scopes)


def test_count_does_not_fill_missing_or_read_properties_collections_or_opaque_values():
    class Opaque:
        def __repr__(self):pytest.fail('rendered private object')
        def __int__(self):pytest.fail('coerced private object')
    class Input:
        @property
        def parallel_sample_num(self):pytest.fail('evaluated property')
    obj=Input();obj.batch_size=Opaque();obj.is_single=None
    result=request_count_snapshot(obj,vars);assert valid_request_count(result)
    assert result['fields']['parallel_sample_num']==dict(present=False,kind='absent',value=None)
    assert result['fields']['batch_size']==dict(present=True,kind='unsupported',value=None)
    assert result['fields']['is_single']==dict(present=True,kind='none',value=None)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_loader_wrapper_captures_argument_before_original_preserves_return_and_exception(version,tmp_path):
    from guard_sglang.native_a.sglang_reuse_a_sampling_loader import configure_sampling_loader
    from guard_sglang.native_a.sglang_reuse_a_sampling_binding import binding_source_release
    frontend,events,obj,dto,scopes,request=count_fixture(tmp_path,version)
    # Own test Parent only, never a substitute engine/current source receipt.
    class Parent:
        def wrap(self,module,point,original):return original
    base=types.ModuleType('owned_count_loader');base.Observer=Parent;base.Writer=type('Writer',(),{})
    base.PROFILE='sglang-native-input-path-candidate/1';base.COMMIT=binding_source_release(version)['source_commit']
    base.SOURCE_SHA={};base.POINTS={}
    spec=dict(session='a'*32,input_session='b'*32,cohort_sha256='c'*64,tool_id=3,
        config={},config_sha256='d'*64,source_receipt_sha256='e'*64,asset_metadata={})
    configured=configure_sampling_loader(base,version=version,spec=spec,input_session='b'*32,
        membership=frontend.member,fields=frontend.fields,request_context=frontend.request_context)
    observer=object.__new__(configured.Observer);observer.sampling_frontend=frontend;observer._sampling=lambda:None
    failure=ValueError('PRIVATE-OWN-EXCEPTION')
    def original(self,obj):obj.parallel_sample_num=2;return dto
    wrapped=observer.wrap(TOKENIZER,'TokenizerManager._create_tokenized_object',original)
    assert wrapped(object(),obj) is dto
    assert [p for e,p in events if e=='DTO'][-1]['request_count']['snapshot']['fields']['parallel_sample_num']['value']==1
    def raises(self,obj):raise failure
    before=len([e for e,p in events if e=='DTO'])
    with pytest.raises(ValueError) as caught:observer.wrap(TOKENIZER,'TokenizerManager._create_tokenized_object',raises)(object(),obj)
    assert caught.value is failure and len([e for e,p in events if e=='DTO'])==before
    frontend.emit=lambda *a:(_ for _ in ()).throw(RuntimeError('PRIVATE-SINK'))
    assert wrapped(object(),obj) is dto


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('count',[1,2])
def test_protected_normal_consumer_retains_observed_native_count_without_filling_unsubmitted_n(version,count,tmp_path):
    from test_native_a_sampling_consumption import specimen
    from guard_sglang.native_a.sglang_reuse_a_sampling_consumption import review_sampling_normal_consumption
    frontend,events,obj,dto,scopes,request=count_fixture(tmp_path/'count',version)
    obj.parallel_sample_num=count;metadata=frontend.request_count_call(obj)
    (tmp_path/'original').mkdir()
    plan,name,original,expected,review,capture=specimen(tmp_path/'original',version)
    case=review['cases'][name];native=case['frontend_normalized_dto_candidates'][0]['dto']
    metadata.update(scope_sha256=native['scope_sha256'])
    native.update(asgi_request_hmac_sha256=metadata['asgi_request_hmac_sha256'],
        asgi_invocation_hmac_sha256=metadata['asgi_invocation_hmac_sha256'],
        monotonic_ns=metadata['observed_monotonic_ns']+1,request_count=metadata)
    capture=replace(capture,native_case_sha256=sha256_hex(canonical_json(case)))
    result=review_sampling_normal_consumption(plan,name,original,expected=expected,native_review=review,capture=capture)
    assert result['native_request_count']['observed'] and result['native_request_count']['normalized_count']==count
    assert result['native_request_count']['explicit_submitted_count_corresponds'] is None
    assert not result['native_request_count']['actual_fanout_verified'] and not result['whole_scope_complete']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_fixed_source_normalizes_count_and_passes_same_request_to_tokenized_object_creation(version):
    root=Path(os.environ['BYUL_A_COUNT_SOURCE_ROOT'])/version
    io=(root/'python/sglang/srt/managers/io_struct.py').read_bytes()
    manager=(root/'python/sglang/srt/managers/tokenizer_manager.py').read_bytes()
    for path,raw in [('sglang/srt/managers/io_struct.py',io),('sglang/srt/managers/tokenizer_manager.py',manager)]:
        assert sha256_hex(raw)==release(version)['sources'][path]['sha256']
    tree=ast.parse(io);cls=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='GenerateReqInput')
    method=next(n for n in cls.body if isinstance(n,ast.FunctionDef) and n.name=='_handle_parallel_sampling')
    assert any(isinstance(n,ast.Assign) and any(isinstance(t,ast.Attribute) and t.attr=='parallel_sample_num' for t in n.targets) for n in ast.walk(method))
    tree=ast.parse(manager);cls=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='TokenizerManager')
    method=next(n for n in cls.body if isinstance(n,ast.FunctionDef) and n.name=='_create_tokenized_object')
    assert [a.arg for a in method.args.args][:2]==['self','obj']
    tokenized=next(n for n in cls.body if isinstance(n,ast.AsyncFunctionDef) and n.name=='_tokenize_one_request')
    calls=[n for n in ast.walk(tokenized) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr=='_create_tokenized_object']
    assert len(calls)==1 and isinstance(calls[0].args[0],ast.Name) and calls[0].args[0].id=='obj'
    generate=next(n for n in cls.body if isinstance(n,ast.AsyncFunctionDef) and n.name=='generate_request')
    normalizes=[n.lineno for n in ast.walk(generate) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr=='normalize_batch_and_arguments']
    consumes=[n.lineno for n in ast.walk(generate) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr=='_tokenize_one_request']
    assert len(normalizes)==len(consumes)==1 and normalizes[0]<consumes[0]
    # AST inspection only; no fixed engine code/class/module is imported/run.


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('count',[1,2])
def test_explicit_n_one_matches_only_observed_one_and_known_native_count_violation_is_retained(version,count,tmp_path):
    from test_native_a_sampling_consumption import specimen as scalar_specimen
    from test_native_a_sampling_count_profile import specimen as count_specimen,original as count_original
    from guard_sglang.native_a.sglang_reuse_a_sampling_consumption import (
        SglangReuseASamplingConsumptionCapture,review_sampling_normal_consumption)
    (tmp_path/'scalars').mkdir();(tmp_path/'request').mkdir()
    _,old_name,_,_,native,_=scalar_specimen(tmp_path/'scalars',version)
    _,plan,_,state,_,expected,target=count_specimen(tmp_path/'request',version)
    name='normal-count-boundary';original=count_original(tmp_path/'request',plan,state,expected,target,name)
    case=native['cases'].pop(old_name);native['cases'][name]=case
    frontend,events,obj,dto,scopes,request=count_fixture(tmp_path/'count',version)
    obj.parallel_sample_num=count;metadata=frontend.request_count_call(obj)
    dto=case['frontend_normalized_dto_candidates'][0]['dto'];metadata['scope_sha256']=dto['scope_sha256']
    dto.update(asgi_request_hmac_sha256=metadata['asgi_request_hmac_sha256'],
        asgi_invocation_hmac_sha256=metadata['asgi_invocation_hmac_sha256'],
        monotonic_ns=metadata['observed_monotonic_ns']+1,request_count=metadata)
    cap=original.capture
    capture=SglangReuseASamplingConsumptionCapture(cap.case_binding_sha256,cap.case_attempt_sha256,
        cap.journal_sha256,cap.request_id_sha256,cap.response_receipt_sha256,
        sha256_hex(canonical_json(native['original_pair'])),sha256_hex(canonical_json(case)),'a'*64,'b'*64,'c'*64,
        sha256_hex(canonical_json(case['sampling_info_to_processor_candidates'][0]['context'])))
    result=review_sampling_normal_consumption(plan,name,original,expected=expected,native_review=native,capture=capture)
    assert result['native_request_count']['explicit_submitted_count_corresponds']==(count==1)
    violations=result['verified_boundary_violation_candidates']
    assert bool(violations)==(count==2)
    if violations:
        assert violations[0]['reason']=='actual_native_request_count_exceeds_selected_policy'
        assert not violations[0]['device_impact_verified']
    assert not result['whole_scope_complete'] and not result['device_completion_verified']
