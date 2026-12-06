"""Selected real local monitoring on OWN examples; fixed engine source uncalled."""
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
import dis,os,sys,types
import pytest
from guard.adapters.vllm_lifecycle_sensor import code_digest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_code_feature import (
    feature_source_release,prepare_code_feature_site,feature_site_descriptor,
    SglangReuseACodeFeatureSite,SglangReuseACodeFeatureMonitor,
    snapshot_effective_code_feature,review_code_feature_events,RUNTIME,CALLER,POINT,FEATURE)
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import _dependency
from test_native_a_exact_asgi import fixture,context


def unit(tmp_path,version='0.5.23',*,enabled=False):
    raw=b'''class Bag:
 def __getattr__(self,name):raise AssertionError("property fallback must not run")
def get_exec():
 if ERROR is not None:raise ERROR
 return ROOT
class TokenizerManager:
 def _validate_one_request(self):
  selected=get_exec()
  return selected
'''
    ns={'ERROR':None};exec(compile(raw,str(tmp_path/'own-feature.py'),'exec',dont_inherit=True,optimize=0),ns)
    bag=ns['Bag'];root=bag();child=bag()
    object.__getattribute__(root,'__dict__').update(_path='exec',_subs={'features':child},features=child)
    object.__getattribute__(child,'__dict__').update(_path='exec.features',_fields={FEATURE:enabled},**{FEATURE:enabled})
    ns['ROOT']=root;getter=ns['get_exec'];caller=ns['TokenizerManager']._validate_one_request
    ins=list(dis.get_instructions(caller));calls=tuple((i.offset,ins[n+1].offset) for n,i in enumerate(ins[:-1]) if i.opname=='CALL')
    returns=tuple(i.offset for i in dis.get_instructions(getter) if i.opname in {'RETURN_VALUE','RETURN_CONST'})
    release=feature_source_release(version)
    site=SglangReuseACodeFeatureSite(version,release['sources'][RUNTIME.replace('.','/')+'.py']['sha256'],
        release['sources'][CALLER.replace('.','/')+'.py']['sha256'],code_digest(getter.__code__),
        code_digest(caller.__code__),calls,returns,getter.__code__,caller.__code__,bag)
    scope=deepcopy(fixture(version)[0].scope);ctx=context();ctx['pid']=os.getpid()
    bind=dict(scope_sha256=sha256_hex(canonical_json(scope)),operation=1,
        asgi_request_hmac_sha256='1'*64,asgi_invocation_hmac_sha256='2'*64,context=ctx)
    return site,scope,bind,root,child,ns,ns['TokenizerManager']()


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('enabled',[False,True])
def test_original_getter_return_is_observed_only_in_selected_parent_without_calling_or_changing_it(version,enabled,tmp_path):
    site,scope,bind,root,child,ns,owner=unit(tmp_path,version,enabled=enabled);events=[]
    monitor=SglangReuseACodeFeatureMonitor(site,tool_id=3,binding_provider=lambda *a:deepcopy(bind),emit=lambda e,p:events.append((e,p)))
    try:
        assert events==[]  # installation did not call the getter/engine
        assert ns['get_exec']() is root and events==[]  # unselected caller
        assert owner._validate_one_request() is root
        assert len(events)==1 and events[0][0]=='CODE_FEATURE_SNAPSHOT' and events[0][1]['value'] is enabled
        assert sys.monitoring.get_events(3)==0
        assert sys.monitoring.get_local_events(3,site.code)==sys.monitoring.events.PY_RETURN
        result=review_code_feature_events([events[0][1]],site,scopes={'owned':scope})
        assert result['effective_configuration_observed'] and not result['feature_enforcement_verified']
        assert not result['request_code_consumption_verified'] and not result['whole_scope_complete']
    finally:monitor.close()
    assert sys.monitoring.get_tool(3) is None and sys.monitoring.get_local_events(3,site.code)==0


@pytest.mark.parametrize('damage',['unknown-bind','different-scope','wrong-pid','bool-operation','callback-error','unknown-return'])
def test_missing_private_binding_or_unreadable_return_never_changes_original_result(damage,tmp_path):
    site,scope,bind,root,child,ns,owner=unit(tmp_path);events=[]
    def binding(*a):
        if damage=='unknown-bind':return None
        if damage=='callback-error':raise RuntimeError('OWNED observer callback error')
        result=deepcopy(bind)
        if damage=='different-scope':result['scope_sha256']=None
        if damage=='wrong-pid':result['context']['pid']+=1
        if damage=='bool-operation':result['operation']=False
        return result
    if damage=='unknown-return':ns['ROOT']=object()
    monitor=SglangReuseACodeFeatureMonitor(site,tool_id=3,binding_provider=binding,emit=lambda *a:events.append(a))
    try:assert owner._validate_one_request() is ns['ROOT'] and events==[]
    finally:monitor.close()


def test_original_exception_identity_and_other_tools_are_preserved(tmp_path):
    site,scope,bind,root,child,ns,owner=unit(tmp_path);events=[]
    monitor=SglangReuseACodeFeatureMonitor(site,tool_id=3,binding_provider=lambda *a:bind,emit=lambda *a:events.append(a))
    marker=RuntimeError('OWNED ordinary exception');ns['ERROR']=marker
    try:
        with pytest.raises(RuntimeError) as caught:owner._validate_one_request()
        assert caught.value is marker and events==[]
        with pytest.raises(ValueError,match='TOOL_OCCUPIED'):
            SglangReuseACodeFeatureMonitor(site,tool_id=3,binding_provider=lambda *a:bind,emit=lambda *a:None)
    finally:monitor.close()


@pytest.mark.parametrize('damage',['field-map','sub-map','not-bool','path-type','wrong-class','property-dict'])
def test_only_exact_original_bag_builtin_dictionaries_and_consistent_boolean_are_read(damage,tmp_path):
    site,scope,bind,root,child,ns,owner=unit(tmp_path)
    class Trap:
        def __eq__(self,other):pytest.fail('private comparison evaluated')
        def __bool__(self):pytest.fail('private bool evaluated')
    rd=object.__getattribute__(root,'__dict__');cd=object.__getattribute__(child,'__dict__')
    if damage=='field-map':cd['_fields'][FEATURE]=True
    elif damage=='sub-map':rd['_subs']['features']=object()
    elif damage=='not-bool':cd[FEATURE]=cd['_fields'][FEATURE]=Trap()
    elif damage=='path-type':rd['_path']=Trap()
    elif damage=='wrong-class':root=object()
    else:
        class Other:
            @property
            def __dict__(self):pytest.fail('property evaluated')
        assert snapshot_effective_code_feature(Other(),Other) is None;return
    assert snapshot_effective_code_feature(root,site.bag_class) is None


@pytest.mark.parametrize('damage',['site','scope','value','claim','offset','return','sequence','raw','clock'])
def test_closed_parser_cannot_promote_configuration_to_consumption_or_accept_foreign_source(damage,tmp_path):
    site,scope,bind,root,child,ns,owner=unit(tmp_path);events=[]
    monitor=SglangReuseACodeFeatureMonitor(site,tool_id=3,binding_provider=lambda *a:bind,emit=lambda e,p:events.append(p))
    try:owner._validate_one_request()
    finally:monitor.close()
    if damage=='site':events[0]['site_sha256']='0'*64
    elif damage=='scope':events[0]['scope_sha256']='0'*64
    elif damage=='value':events[0]['value']=0
    elif damage=='claim':events[0]['request_code_consumption_verified']=True
    elif damage=='offset':events[0]['parent_call_offset']+=1
    elif damage=='return':events[0]['return_offset']+=1
    elif damage=='sequence':events+=deepcopy(events)
    elif damage=='raw':events[0]['configuration']={'unselected':'OWNED'}
    else:events[0]['monotonic_ns']=scope['window_ns']['end_ns']+1
    with pytest.raises(ValueError):review_code_feature_events(events,site,scopes={'owned':scope})


def fixed_functions(tmp_path,version):
    source=Path(__file__).resolve().parents[4]/'output/sglang-session-workorders-20261204/A/native-a-81/fixed-source-fixture'/version
    modules={};codes={}
    for name in (RUNTIME,CALLER):
        raw=(source/(name.replace('.','/')+'.py')).read_bytes();path=tmp_path/(name.rsplit('.',1)[-1]+'.py');path.write_bytes(raw)
        mod=types.ModuleType(name);mod.__file__=str(path);selected={}
        def visit(c):
            selected[c.co_qualname]=c
            for value in c.co_consts:
                if type(value) is types.CodeType:visit(value)
        # Source compiled only. No real SGLang function/module/class executed.
        visit(compile(raw,str(path),'exec',dont_inherit=True,optimize=0));modules[name]=mod;codes[name]=selected
    ns=vars(modules[RUNTIME]);getter=types.FunctionType(codes[RUNTIME]['get_exec'],ns);ns['get_exec']=getter
    bag=type('_ConfigBag',(),{'__module__':RUNTIME,**{n:types.FunctionType(codes[RUNTIME]['_ConfigBag.'+n],ns)
        for n in ('__init__','__getattr__','_set','_set_sub')}});ns['_ConfigBag']=bag
    ns2=vars(modules[CALLER]);ns2['get_exec']=getter;caller=types.FunctionType(codes[CALLER][POINT],ns2)
    return modules[RUNTIME],caller


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_Linux_fd_and_fixed_two_module_loaded_code_qualification_compile_only(version,tmp_path):
    mod,caller=fixed_functions(tmp_path,version)
    site=prepare_code_feature_site(mod,caller,version=version,dependency=_dependency,code_digest=code_digest)
    assert len(site.calls)==3 and site.code is mod.get_exec.__code__
    from guard_sglang.native_a.sglang_reuse_a_code_feature import validate_feature_site_descriptor
    validate_feature_site_descriptor(feature_site_descriptor(site),version=version)
    assert not feature_site_descriptor(site)['current_target_qualified']
    original=mod.get_exec.__code__
    mod.get_exec.__code__=original.replace(co_name='OWNED-changed-code')
    with pytest.raises(ValueError,match='LOADED_CODE_UNMATCHED'):
        prepare_code_feature_site(mod,caller,version=version,dependency=_dependency,code_digest=code_digest)
    mod.get_exec.__code__=original
    Path(mod.__file__).write_bytes(Path(mod.__file__).read_bytes()+b'\n')
    with pytest.raises(ValueError):prepare_code_feature_site(mod,caller,version=version,dependency=_dependency,code_digest=code_digest)


def selected_bundle(version,slot,physical):
    from guard_sglang.native_a.sglang_reuse_a_input_preparation import candidate_session,bind_cohort_selection
    assets,private,prepared=candidate_session(version,slot=slot)
    scope=deepcopy(fixture(version)[0].scope)
    scope.update(identity_session_sha256=prepared['private_files']['input-path-'+slot+'-key.json']['sha256'],
        context_sha256=sha256_hex(canonical_json(physical)),window_ns={'start_ns':0,'end_ns':2**63-1})
    prepared=bind_cohort_selection(prepared,{'0-before':scope})
    return assets,private,prepared,scope


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('qualification',['own-site','unavailable'])
def test_actual_configure_and_admitted_wrapper_install_passive_monitor_or_preserve_missing_source(version,qualification,tmp_path,monkeypatch):
    # The qualifier is replaced ONLY in this owned inert composition fixture.
    # Exact original fixed-source qualifier is tested above without executing it.
    import contextvars
    from guard_sglang.native_a import sglang_reuse_a_input_path_sensor as sensor
    from guard_sglang.native_a import sglang_reuse_a_code_feature as feature
    from test_native_a_input_path import fixture as input_fixture
    physical=dict(pid=os.getpid(),start_ticks=3,uid=1000,boot_sha256='e'*64,
        pid_namespace=4,time_namespace=5,time_offsets_sha256='f'*64)
    assets,private,prepared,scope=selected_bundle(version,'sup08',physical)
    membership=sensor.SglangReuseANativeMembershipCohort(str(tmp_path/'membership'),{'0-before':scope},prepared['session'])
    request=contextvars.ContextVar('OWNED-A81-request',default=None)
    parts=input_fixture(tmp_path,monkeypatch,version,'sup08',bundle=(assets,private,prepared),
        configure_kwargs=dict(request_context=request,asgi_middleware=lambda app:app,native_membership=membership))
    _,_,_,base,helper,observer,writer,modules=parts
    site,_,_,root,child,ns,owner=unit(tmp_path,version)
    def qualify(*args,**kwargs):
        if qualification=='unavailable':raise ValueError('OWNED missing source')
        return site
    monkeypatch.setattr(feature,'prepare_code_feature_site',qualify)
    wrapped=observer.wrap(sensor.TOKENIZER,POINT,ns['TokenizerManager']._validate_one_request)
    ctx=dict(pid=os.getpid(),closed=False,scope_id=1,request='1'*64,invocation='2'*64,
        selection_scope_sha256=sha256_hex(canonical_json(scope)))
    token=request.set(ctx)
    try:
        assert wrapped(owner) is root
        snapshots=[p for e,p in writer.events if e=='SG_CODE_FEATURE_SNAPSHOT']
        if qualification=='own-site':
            assert len(snapshots)==1 and snapshots[0]['context']==physical
            assert snapshots[0]['scope_sha256']==ctx['selection_scope_sha256']
            assert snapshots[0]['asgi_invocation_hmac_sha256']==ctx['invocation']
            assert not snapshots[0]['request_code_consumption_verified']
        else:
            assert snapshots==[] and ('SG_CODE_FEATURE_GAP',{'reason':'source_or_tool_unavailable'}) in writer.events
        assert sensor._CHAIN.get() is None
    finally:
        request.reset(token)
        if observer.code_feature_monitor is not None:observer.code_feature_monitor.close()
    before=len(writer.events)
    assert wrapped(owner) is root and len(writer.events)==before


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['none','site','context','request','operation','outside-call','unselected-slot','enforcement','no-site','sequence'])
def test_sealed_parser_requires_same_scope_open_ASGI_and_original_validator_not_just_boolean(version,damage,tmp_path,monkeypatch):
    from guard_sglang.native_a.sglang_reuse_a_input_recording import parse_recording
    from guard_sglang.native_a.sglang_reuse_a_code_feature import review_code_feature_projection
    from test_native_a_input_path import fixture as input_fixture,recording,input_obj,request
    import asyncio
    slot='req08' if damage=='unselected-slot' else 'sup08'
    parts=input_fixture(tmp_path,monkeypatch,version,slot)
    assets,private,prepared,base,helper,observer,writer,modules=parts
    _,_,prepared,scope=selected_bundle(version,slot,writer.context)
    # Keep the actual fixture session/assets/key; bind its scope explicitly.
    from guard_sglang.native_a.sglang_reuse_a_input_preparation import bind_cohort_selection
    original=parts[2];scope['identity_session_sha256']=original['private_files']['input-path-'+slot+'-key.json']['sha256']
    prepared=bind_cohort_selection(original,{'0-before':scope})
    async def app(*args):
        return modules[CALLER].TokenizerManager()._validate_one_request(input_obj(modules),[])
    asyncio.run(request(helper,slot,app))
    events=deepcopy(writer.events)
    descriptor=deepcopy(feature_source_release(version)['site'])
    descriptor.update(runtime_code_sha256='a'*64,caller_code_sha256='b'*64)
    call_index=next(n for n,(e,p) in enumerate(events) if e=='SG_INPUT_CALL' and p['point']==POINT and p['phase']=='CALL')
    metadata=events[call_index][1]
    for e,p in events:
        if e=='SG_IDENTITY_ASGI' and p['phase']=='APP_ENTER':p['selection_scope_sha256']=sha256_hex(canonical_json(scope))
    value=dict(schema='guard-sglang-code-feature-event/1',site_sha256=sha256_hex(canonical_json(descriptor)),feature=FEATURE,
        value=False,parent_call_offset=descriptor['calls'][0][0],return_offset=descriptor['returns'][0],sequence=1,
        monotonic_ns=100+call_index+3,thread_id=1,scope_sha256=sha256_hex(canonical_json(scope)),
        operation=metadata['operation'],asgi_request_hmac_sha256=metadata['asgi_request_hmac_sha256'],
        asgi_invocation_hmac_sha256=metadata['asgi_invocation_hmac_sha256'],context=writer.context,
        feature_enforcement_verified=False,request_code_consumption_verified=False,
        current_target_qualified=False,producer_authenticated=False,whole_scope_complete=False)
    extra=[('SG_CODE_FEATURE_SITE',descriptor),('SG_CODE_FEATURE_SNAPSHOT',value)]
    if damage=='site':descriptor['runtime_source_sha256']='0'*64
    elif damage=='context':value['context']={**writer.context,'pid':writer.context['pid']+1}
    elif damage=='request':value['asgi_request_hmac_sha256']='0'*64
    elif damage=='operation':value['operation']+=1
    elif damage=='enforcement':value['feature_enforcement_verified']=True
    elif damage=='no-site':extra.pop(0)
    elif damage=='sequence':extra.append(deepcopy(extra[-1]))
    index=call_index+2 if damage=='outside-call' else call_index+1
    events[index:index]=extra
    raw=recording(prepared,events,writer.context)
    if damage!='none':
        with pytest.raises(ValueError):parse_recording(raw,prepared)
    else:
        _,summary=parse_recording(raw,prepared)
        assert len(summary['code_feature_snapshots'])==1 and not summary['whole_check_complete']
        projection=dict(schema='guard-sglang-owned-a-input-capture-projection/1',slot=slot,recordings=[{'summary':summary}])
        review=review_code_feature_projection(projection,version=version,scopes={'0-before':scope})
        assert review['effective_configuration_observed'] and not review['feature_enforcement_verified']
        assert not review['request_code_consumption_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('slot',['sup08','req08','req09'])
def test_selected_target_assets_include_catalog_and_private_dependencies_without_Guard_or_engine(version,slot,tmp_path):
    from guard_sglang.native_a.sglang_reuse_a_input_preparation import candidate_session
    import subprocess
    assets,_,_=candidate_session(version,slot=slot)
    name='owned_a/sglang_reuse_a_code_feature.py'
    assert (name in assets)==(slot=='sup08')
    if slot!='sup08':return
    for name,raw in assets.items():
        path=tmp_path/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    script="""import sys,importlib.util
sys.path.insert(0,sys.argv[1]);assert importlib.util.find_spec('guard') is None
from owned_a.sglang_reuse_a_code_feature import feature_source_release
assert feature_source_release(sys.argv[2])['version']==sys.argv[2]
assert not {'guard','sglang','torch','vllm','pydantic'}&set(sys.modules)
"""
    result=subprocess.run([sys.executable,'-I','-S','-X','utf8','-c',script,str(tmp_path),version],capture_output=True)
    assert result.returncode==0,result.stderr.decode('utf8')


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_executor_draft_keeps_missing_feature_observation_explicit_in_original_artifact(version,tmp_path,monkeypatch):
    from test_native_a_reused_collection import setup
    from test_native_a_field_inputs import check,values
    from guard.models import DataOrigin
    import json
    _,collector,executor,env,_=setup(tmp_path,monkeypatch,version,identifier='SUP-08')
    draft=executor.run(check('SUP-08'),env,values('SUP-08'),None,tmp_path/'draft')
    report=json.loads(draft.artifacts[0].path.read_bytes())
    assert draft.data_origin==DataOrigin.EXAMPLE and not report['whole_scope_complete']
    rows=report['collection']['normal_receipts']
    assert len(rows)==4
    for row in rows.values():
        result=row['current_effective_feature_review']
        assert result['records']==[] and not result['effective_configuration_observed']
        assert not result['feature_enforcement_verified'] and not result['request_code_consumption_verified']
