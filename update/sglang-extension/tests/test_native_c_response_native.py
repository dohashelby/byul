"""Actual local CPython code events on fixed public function bodies.

No engine/module import or HTTP service. Explicit EXAMPLE globals implement
only inert owned dependencies; events are not an installed engine/GPU claim.
"""
import ast,asyncio,json,os,sys,time,types
from abc import ABC
import subprocess
from copy import deepcopy
from pathlib import Path
import pytest
from guard.models import canonical_json,sha256_hex
from guard.adapters import vllm_lifecycle_sensor as base
from guard_sglang.native_c.candidate_recording_files import _context
from guard_sglang.native_c.response_native import (ResponseNativeMonitor,ResponseNativeMiddleware,
    response_native_preparation,_points,ARTIFACT)
from guard_sglang.native_c.response_native_review import review_native_response_recording,review_native_response_report,attach_native_response_original
from guard_sglang.native_c.response_wire import ObservedResponseContentExecutor,SOURCE_SHA256
from guard_sglang.native_c.response_native_execution import NativeResponseContentExecutor
from test_native_c_response_execution import example,produce


def fixture(tmp_path,version,prepared,*,real_reader=False,full_chat=False,executor_thread=False,copy_thread_scope=False):
    context=base._context() if real_reader else {'pid':os.getpid(),'uid':os.geteuid() if os.name=='posix' else 0,
        'start_ticks':1,'boot_sha256':'a'*64,'pid_namespace':1,'time_namespace':1,'time_offsets_sha256':'b'*64}
    table={};paths={};roots={}
    for module,qualname,pin in _points(version,prepared['endpoint']).values():
        if module in table:continue
        name=module.rsplit('.',1)[1]+'.py';raw=(Path(__file__).parent/'fixtures/native_c_response'/version/(name+'.txt')).read_bytes()
        assert sha256_hex(raw)==pin['sha256'] and len(raw)==pin['size']
        path=tmp_path/name;path.write_bytes(raw)
        if os.name=='posix':path.chmod(0o600)
        m=types.ModuleType(module);m.__file__=str(path);table[module]=m;paths[module]=path
        roots[module]=compile(raw,str(path),'exec',dont_inherit=True,optimize=sys.flags.optimize)
    def code(module,qualname):
        stack=[roots[module]];found=[]
        while stack:
            c=stack.pop()
            if c.co_qualname==qualname:found.append(c)
            stack.extend(v for v in c.co_consts if type(v) is types.CodeType)
        assert len(found)==1
        return found[0]
    for module,qualname,_ in _points(version,prepared['endpoint']).values():
        fn=types.FunctionType(code(module,qualname),vars(table[module]))
        parts=qualname.split('.')
        if len(parts)==1:setattr(table[module],parts[0],fn)
        else:
            klass=vars(table[module]).get(parts[0])
            if klass is None:klass=type(parts[0],(ABC,),{});setattr(table[module],parts[0],klass)
            setattr(klass,parts[1],fn)
    def read(path,expected):
        raw=Path(path).read_bytes()
        if sha256_hex(raw)!=expected:raise ValueError('EXAMPLE-file-changed')
        return raw,[1,2,0o100600,context['uid'],0,len(raw),7,8,1]
    if real_reader:
        from guard_sglang.native_b import renderer_provenance
        reader=renderer_provenance
    else:reader=types.SimpleNamespace(_context=_context,_read_source=read)
    p=response_native_preparation(prepared,context=context,start_ns=time.monotonic_ns(),end_ns=time.monotonic_ns()+120*10**9)
    monitor=ResponseNativeMonitor(p,module_table=table,context_reader=lambda:context,file_reader=reader)
    http=table[_points(version,prepared['endpoint'])['http'][0]];http.model_json_response=lambda value:value
    chat=prepared['endpoint']=='/v1/chat/completions';serving=table[_points(version,prepared['endpoint'])['convert'][0]]
    klass=vars(serving)['OpenAIServingChat' if chat else 'OpenAIServingCompletion'];instance=klass()
    for name in ('process_routed_experts_from_ret','process_cached_tokens_details_from_ret','process_spec_tokens_details_from_ret',
            'process_hidden_states_from_ret','build_endpoint_weight_version_metadata'):
        setattr(serving,name,lambda *args:None)
    serving.GenerateReqInput=types.SimpleNamespace;serving.CompletionResponse=types.SimpleNamespace;serving.CompletionResponseChoice=types.SimpleNamespace
    serving.get_serving=lambda:types.SimpleNamespace(enable_cache_report=False)
    serving.UsageProcessor=types.SimpleNamespace(calculate_response_usage=lambda *args,**kwargs:{'prompt_tokens':1,'completion_tokens':1,'total_tokens':2})
    serving.to_openai_style_logprobs=lambda **kwargs:{'tokens':[]};serving.logger=types.SimpleNamespace(warning=lambda *args:None)
    instance.template_manager=types.SimpleNamespace(completion_template_name=None)
    instance.tokenizer_manager=types.SimpleNamespace(tokenizer=None);instance._build_sampling_params=lambda request:{}
    instance.extract_custom_labels=lambda request:None;instance.extract_routed_dp_rank_from_header=lambda request,rank:rank
    instance._resolve_lora_path=lambda *args:None;instance.extract_routing_key=lambda request:None
    instance._prepare_echo_prompts=lambda request:[request.prompt]
    if chat:
        serving.ChatCompletionResponse=types.SimpleNamespace;serving.ChatCompletionResponseChoice=types.SimpleNamespace
        serving.ChatMessage=types.SimpleNamespace;serving.ErrorResponse=type('EXAMPLEErrorResponse',(),{})
        serving.uses_hunyuan_reasoning_effort=lambda *args:False
        serving.set_request_reasoning_end_token_ids=lambda *args:None
        serving._extract_max_dynamic_patch=lambda request:(None,None);serving._build_video_config=lambda request:None
        serving.envs=types.SimpleNamespace(SGLANG_ENABLE_REQUEST_HEADER_OVERRIDES=types.SimpleNamespace(get=lambda:False))
        instance.reasoning_parser=None;instance.is_gpt_oss=False;instance.chat_encoding_spec='EXAMPLE-basic'
        instance.template_manager.reasoning_config=None;instance.default_sampling_params={}
        instance.tokenizer_manager.model_config=types.SimpleNamespace(is_multimodal=False)
        processed=types.SimpleNamespace(stop=None,tool_call_constraint=None,reasoning_end_token_ids=None,prompt_ids=[0],
            image_data=None,video_data=None,audio_data=None,modalities=None,require_reasoning=False,uses_response_template=False)
        instance._process_messages=lambda *args:processed;instance._can_reuse_text_only_prompt_ids=lambda *args:True
        instance._should_return_input_ids=lambda request:False;instance._should_return_output_ids=lambda request:False
        instance._encoding_output=lambda:None;instance._decode_response=lambda item:item['text']
        instance._settle_response_template_stop=lambda text,*args:text;instance._effective_tools=lambda request:[]
        instance._tool_call_parsing_active=lambda request:False
        instance._get_parsed_response_fields=lambda reasoning,tools:(reasoning,tools)
    count=[0]
    async def handle(request,raw_request):
        if chat and not full_chat:
            # Actual fixed HTTP body only; missing converter/builder is a gap.
            return types.SimpleNamespace(id='EXAMPLE-chat',model=request.model,choices=[{'text':'ok','finish_reason':'length'}])
        if executor_thread:
            thread_request=types.SimpleNamespace(**vars(raw_request)) if copy_thread_scope else raw_request
            if copy_thread_scope:thread_request.scope=dict(raw_request.scope)
            converted,same=await asyncio.get_running_loop().run_in_executor(
                None,instance._convert_to_internal_request,request,thread_request)
        else:
            converted,same=instance._convert_to_internal_request(request,raw_request)
        assert same is request;count[0]+=1
        build=instance._build_chat_response if chat else instance._build_completion_response
        return build(request,[{'text':'EXAMPLE-owned-output','output_ids':[0],
            'prompt_token_ids':[0],'meta_info':{'id':'EXAMPLE-'+str(count[0]),'finish_reason':{'type':'length'},
            'input_token_logprobs':[]}}],1)
    instance.handle_request=handle
    names={n.attr for root in roots.values() for n in ast.walk(ast.parse(Path(root.co_filename).read_bytes()))
        if isinstance(n,ast.Attribute) and isinstance(n.value,ast.Name) and n.value.id=='request'}
    async def app(scope,receive,send):
        msg=await receive();payload=json.loads(msg['body'])
        if type(payload.get('max_tokens')) is not int:status=400;result={'error':{'message':'EXAMPLE validation'}}
        else:
            data={k:None for k in names};data.update(model=payload['model'],prompt=payload.get('prompt'),stream=False,
                n=1,echo=False,return_token_ids=False,logprobs=None)
            # The real protocol ignores absent fields; unknown options aren't
            # invented on this explicit EXAMPLE parsed object.
            for key in ('echo','return_token_ids','logprobs'):
                if key in payload:data[key]=payload[key]
            request=types.SimpleNamespace(**data);raw_request=types.SimpleNamespace(scope=scope,
                headers={},
                app=types.SimpleNamespace(state=types.SimpleNamespace(openai_serving_completion=instance,openai_serving_chat=instance)))
            if chat:request.to_sampling_params=lambda **kwargs:{}
            fn=vars(http)[_points(version,prepared['endpoint'])['http'][1]]
            result=await fn(request,raw_request);status=200
        body=json.dumps(result,default=vars).encode()
        await send({'type':'http.response.start','status':status,'headers':[]})
        await send({'type':'http.response.body','body':body,'more_body':False})
        return 'EXAMPLE-original-return'
    return monitor,ResponseNativeMiddleware(app,monitor=monitor),table


def dispatch(app,endpoint,body):
    scope={'type':'http','method':'POST','path':endpoint,'headers':[(b'authorization',b'EXAMPLE-secret-not-persisted')]}
    msg={'type':'http.request','body':json.dumps(body).encode(),'more_body':False};sent=[]
    async def receive():return msg
    async def send(message):sent.append(message);return None
    result=asyncio.run(app(scope,receive,send));return result,sent


def prepared(tmp_path,version,endpoint='/v1/completions',extra_forbidden=()):
    env,pol,plan,pack,world,cfg=example(tmp_path,version,endpoint=endpoint)
    if extra_forbidden:
        # Stronger EXAMPLE-only forbidden-option fixture, no allowed fields
        # or actual policy changed and no operational request is sent.
        from guard.core.select import select
        from guard_sglang.native_c.response_preparation import response_case_inputs
        values=deepcopy(pol.values);values['REQ-13']['forbidden_return_options']=sorted(set(values['REQ-13']['forbidden_return_options'])|set(extra_forbidden))
        pol=pol.model_copy(deep=True,update={'values':values}).seal();plan=select(pack,[env],pol)
        return response_case_inputs(env=env,policy=pol,plan=plan,check=pack.checks['REQ-13'],
            target=json.loads(Path(cfg['upstream']['target']).read_bytes()),attempt_id=cfg['attempt_id'],endpoint=endpoint,
            protocol_raw=Path(cfg['protocol_source']).read_bytes())
    return ObservedResponseContentExecutor(cfg,runner=world.runner,environ={}).prepare(pack.checks['REQ-13'],env,pol.values['REQ-13'])[3]


def wire(preparation,packet,*,case='option:return_token_ids'):
    row=packet['rows'][0]
    return {'schema':'guard-sglang-response-wire-receipts/1','preparation_sha256':sha256_hex(canonical_json(preparation)),
        'attempt_id':preparation['attempt_id'],'source_sha256':SOURCE_SHA256,'rows':[{'target':'engine','case':case,
        'request_fixture_sha256':row['request_fixture_sha256'],'probe_body_utf8_sha256':row['probe_body_utf8_sha256'],
        'outcome':row['status'],'probe_body_utf8_bytes':row['response_bytes'],'option_field_effect_observed':True}]}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_fixed_handler_conversion_and_builder_events_match_same_request_and_output_without_secret_values(tmp_path,version):
    p=prepared(tmp_path,version);m,app,table=fixture(tmp_path,version,p);before=set(sys.modules);m.start()
    try:
        result,sent=dispatch(app,p['endpoint'],{'model':'EXAMPLE-owned','prompt':'EXAMPLE-private-prompt','max_tokens':1,'return_token_ids':True})
        raw=m.seal()
    finally:m.abort()
    packet=json.loads(raw);review=review_native_response_recording(raw,prepared=p,wire_packet=wire(p,packet))
    assert result=='EXAMPLE-original-return' and len(sent)==2
    case,=review['cases'];assert case['native_handler_conversion_builder_complete'] and case['scoped_internal_option_application_observed']
    assert case['native_option_output_field_observed'] and review['input_kind']=='EXAMPLE'
    assert not review['whole_check_verified'] and not review['actual_actor_authority_verified'] and not review['native_worker_effect_verified']
    assert b'EXAMPLE-private-prompt' not in raw and b'EXAMPLE-secret-not-persisted' not in raw and b'EXAMPLE-owned-output' not in raw
    assert all(k not in sys.modules for k in table) and set(sys.modules)>=before
    assert sys.monitoring.get_tool(5) is None


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_same_fixed_http_body_without_native_conversion_is_a_gap(tmp_path,version):
    p=prepared(tmp_path,version,'/v1/chat/completions');m,app,_=fixture(tmp_path,version,p);m.start()
    try:
        dispatch(app,p['endpoint'],{'model':'EXAMPLE','messages':[{'role':'user','content':'EXAMPLE-private'}],'max_tokens':1,'return_token_ids':True})
        raw=m.seal()
    finally:m.abort()
    packet=json.loads(raw);review=review_native_response_recording(raw,prepared=p,wire_packet=wire(p,packet))
    assert not review['cases'][0]['native_handler_conversion_builder_complete']
    assert not review['cases'][0]['scoped_internal_option_application_observed']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_fixed_chat_conversion_and_response_token_ids_have_real_local_call_return_events(tmp_path,version):
    p=prepared(tmp_path,version,'/v1/chat/completions')
    m,app,_=fixture(tmp_path,version,p,full_chat=True,executor_thread=True);m.start()
    try:
        dispatch(app,p['endpoint'],{'model':'EXAMPLE','messages':[{'role':'user','content':'EXAMPLE-private'}],'max_tokens':1,'return_token_ids':True})
        raw=m.seal()
    finally:m.abort()
    packet=json.loads(raw);review=review_native_response_recording(raw,prepared=p,wire_packet=wire(p,packet))
    case,=review['cases'];assert case['native_handler_conversion_builder_complete'] and case['scoped_internal_option_application_observed']
    assert case['native_option_output_field_observed']
    builder=next(e for e in packet['rows'][0]['events'] if e['point']=='builder' and e['phase']=='RETURN')
    assert 'response_token_ids' in builder['option_output_fields_present']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_executor_thread_does_not_join_an_equal_but_distinct_scope(tmp_path,version):
    p=prepared(tmp_path,version,'/v1/chat/completions')
    m,app,_=fixture(tmp_path,version,p,full_chat=True,executor_thread=True,copy_thread_scope=True)
    m.start()
    try:
        dispatch(app,p['endpoint'],{'model':'EXAMPLE','messages':[{'role':'user','content':'EXAMPLE'}],'max_tokens':1})
        packet=json.loads(m.seal())
    finally:
        m.abort()
    assert {event['point'] for event in packet['rows'][0]['events']} == {'http','builder'}
    assert not m.active_scopes


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_installed_native_original_goes_through_C225_original_EVD_RES_RPT_with_original_verdicts_kept(tmp_path,version):
    class Executor(NativeResponseContentExecutor):
        def __init__(self,config,**kwargs):super().__init__(config,collect_native=lambda p:self.monitor.seal(),**kwargs)
        def run(self,check,env,values,adapter,workdir):
            p=self.prepare(check,env,values)[3];m,app,_=fixture(tmp_path,version,p);m.start();world=self.runner.__self__;old=world.backend
            self.monitor=m
            class Backend:
                def handle(self,origin,request):
                    _,messages=dispatch(app,p['endpoint'],request['body']);status=messages[0]['status'];body=messages[1]['body'].decode()
                    return {'id':request['id'],'outcome':status,'body':body,'body_bytes':len(body.encode())}
            world.backend=Backend()
            try:draft=super().run(check,env,values,adapter,workdir)
            except BaseException:m.abort();raise
            finally:world.backend=old
            return draft
    store,evd,result,report,_,p=produce(tmp_path,version,endpoint='/v1/completions',executor_class=Executor)
    review=review_native_response_report(store,report.ref(),evd.ref());case=next(x for x in review['native_review']['cases'] if x['case']=='option:return_token_ids')
    assert case['native_handler_conversion_builder_complete'] and case['scoped_internal_option_application_observed']
    assert review['original_security_verdict']==result.verdicts.security.value
    assert not review['actual_native_consumption_qualified'] and not review['whole_check_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_explicit_native_required_executor_preserves_original_facts_but_cannot_pass_when_original_is_missing(tmp_path,version):
    def missing(prepared):raise FileNotFoundError('EXAMPLE-private-reader-diagnostic')
    def factory(config,**kwargs):return NativeResponseContentExecutor(config,collect_native=missing,**kwargs)
    store,evd,result,report,world,p=produce(tmp_path,version,executor_class=factory)
    assert evd.execution.status.value=='ABORTED' and result.verdicts.security.value!='PASS'
    assert evd.normal_control.succeeded and world.packets
    status=next(a for a in evd.artifacts if a.name=='sglang-response-native-collection-status.json')
    raw=(store.root/status.path).read_bytes();assert b'EXAMPLE-private-reader-diagnostic' not in raw
    assert json.loads(raw)['state']=='NATIVE_ORIGINAL_UNAVAILABLE_OR_INVALID'
    with pytest.raises(ValueError,match='ORIGINAL_NOT_UNIQUE'):review_native_response_report(store,report.ref(),evd.ref())


def test_other_monitor_owner_is_preserved_and_original_ASGI_exception_is_unchanged(tmp_path):
    p=prepared(tmp_path,'0.5.23');m,app,_=fixture(tmp_path,'0.5.23',p)
    sys.monitoring.use_tool_id(5,'EXAMPLE-other-tool')
    try:
        with pytest.raises(ValueError,match='TOOL_BUSY'):m.start()
        m.abort();assert sys.monitoring.get_tool(5)=='EXAMPLE-other-tool'
    finally:sys.monitoring.free_tool_id(5)
    m,_,_=fixture(tmp_path,'0.5.23',p);m.start();error=RuntimeError('EXAMPLE-private-exception')
    async def failed(scope,receive,send):raise error
    app=ResponseNativeMiddleware(failed,monitor=m)
    with pytest.raises(RuntimeError) as caught:dispatch(app,p['endpoint'],{'model':'EXAMPLE','max_tokens':1})
    assert caught.value is error
    raw=m.seal();assert b'EXAMPLE-private-exception' not in raw


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('option',['echo','logprobs'])
def test_exact_native_option_path_is_observed_without_recording_text_or_logprob_values(tmp_path,version,option):
    p=prepared(tmp_path,version,extra_forbidden=(option,));m,app,_=fixture(tmp_path,version,p);m.start()
    try:
        dispatch(app,p['endpoint'],{'model':'EXAMPLE','prompt':'EXAMPLE-private-echo','max_tokens':1,option:True if option=='echo' else 1})
        raw=m.seal()
    finally:m.abort()
    packet=json.loads(raw);review=review_native_response_recording(raw,prepared=p,wire_packet=wire(p,packet,case='option:'+option))
    case,=review['cases'];assert case['native_handler_conversion_builder_complete'] and case['option_present_in_parsed_request']
    assert case['scoped_internal_option_application_observed'] and case['native_option_output_field_observed']
    assert b'EXAMPLE-private-echo' not in raw


def test_swapped_or_ambiguous_hashes_source_clock_and_added_metadata_cannot_verify_a_native_option(tmp_path):
    p=prepared(tmp_path,'0.5.23');m,app,_=fixture(tmp_path,'0.5.23',p);m.start()
    try:
        dispatch(app,p['endpoint'],{'model':'EXAMPLE','prompt':'EXAMPLE-owned','max_tokens':1,'return_token_ids':True})
        raw=m.seal()
    finally:m.abort()
    packet=json.loads(raw);w=wire(p,packet)
    altered=deepcopy(packet);altered['rows'][0]['probe_body_utf8_sha256']='0'*64
    review=review_native_response_recording(canonical_json(altered),prepared=p,wire_packet=w)
    assert review['cases'][0]['pair_state']=='ORIGINAL_PAIR_MISSING' and not review['cases'][0]['native_handler_conversion_builder_complete']
    altered=deepcopy(packet);altered['rows'].append(deepcopy(altered['rows'][0]))
    review=review_native_response_recording(canonical_json(altered),prepared=p,wire_packet=w)
    assert review['cases'][0]['pair_state']=='ORIGINAL_PAIR_AMBIGUOUS' and not review['cases'][0]['scoped_internal_option_application_observed']
    for mutate in (lambda a:a['sources_after']['convert']['context_after'].__setitem__('time_offsets_sha256','0'*64),
        lambda a:a['preparation'].__setitem__('attempt_id','EXAMPLE-other-attempt'),
        lambda a:a['rows'][0]['events'][0]['parsed_options'].__setitem__('prompt','EXAMPLE-private')):
        altered=deepcopy(packet);mutate(altered)
        with pytest.raises(ValueError):review_native_response_recording(canonical_json(altered),prepared=p,wire_packet=w)


def test_bootstrap_assets_are_closed_stdlib_only_under_isolated_python_and_no_actual_app_is_invented(tmp_path):
    from guard_sglang.native_c.response_native import prepare_native_response_launch
    from guard_sglang.native_c import response_native_agent,native_role_launch_agent
    p=prepared(tmp_path,'0.5.23');assets,request=prepare_native_response_launch(p,output_directory='/guard-lifecycle/data/'+'a'*32)
    assert not request['issues_credentials'] and not request['dispatch_performed'] and 'context' not in request
    root=tmp_path/'stdlib';root.mkdir()
    for name,raw in assets.items():
        (root/name).write_bytes(raw)
        assert request['assets'][name]=={'sha256':sha256_hex(raw),'bytes':len(raw)}
        if name.endswith('.py'):
            for node in ast.walk(ast.parse(raw)):
                if isinstance(node,ast.Import):assert all(a.name.split('.')[0] in sys.stdlib_module_names for a in node.names)
                if isinstance(node,ast.ImportFrom):assert node.level==0 and node.module.split('.')[0] in sys.stdlib_module_names
    script=root/'bootstrap-test.py'
    script.write_text("""from pathlib import Path
import sys,json,types
r=Path(__file__).parent
def load(name):
 m=types.ModuleType('_C_EXAMPLE_private_'+name.replace('.','_'));m.__file__=str(r/name)
 exec(compile((r/name).read_bytes(),m.__file__,'exec'),vars(m));return m
sensor=load('response-native-sensor.py')
api=sensor.build(base=load('response-native-base.py'),bounded=load('response-native-bounded.py'),
 provenance=load('response-native-provenance.py'),renderer=load('response-native-reader.py'),field_helper=load('response-native-fields.py'),
 http_catalog_raw=(r/'response-native-http-sources.json').read_bytes(),input_catalog_raw=(r/'response-native-input-sources.json').read_bytes())
assert not any(k.split('.')[0] in {'guard','guard_sglang','sglang','torch','pydantic'} for k in sys.modules)
assert set(api['points']('0.5.23','/v1/chat/completions'))=={'http','convert','builder'}
print(json.dumps({'stdlib_only':True,'engine_imported':False}))
""",encoding='utf-8')
    result=subprocess.run([sys.executable,'-I','-S',str(script)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
    assert result.returncode==0,result.stderr.decode(errors='replace')
    assert json.loads(result.stdout)=={'stdlib_only':True,'engine_imported':False}
    with pytest.raises(ValueError,match='ACTUAL_APP_REQUIRED'):
        response_native_agent.install(object(),request,request_sha256=sha256_hex(canonical_json(request)),load_asset=native_role_launch_agent.load)
    with pytest.raises(ValueError,match='APPROVED_PRIVATE_OUTPUT_REQUIRED'):
        prepare_native_response_launch(p,output_directory='/unapproved',window_seconds=120)
