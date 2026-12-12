"""Current metadata producer/closed collector on OWN examples, not engine evidence."""
from copy import deepcopy
from pathlib import Path
import ast,json,subprocess,sys,types
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_code_schema import (
    code_request_schema,validate_code_request_schema,review_code_request_schemas,PROTOCOL,IO,ROOTS,CLASSES)
from guard_sglang.native_a.sglang_reuse_a_input_sources import release
from guard_sglang.native_a.sglang_reuse_a_input_recording import parse_recording
from guard_sglang.native_a.sglang_reuse_a_input_preparation import candidate_session
from test_native_a_input_path import fixture,recording


def module(name=PROTOCOL,*,mm=True):
    value=types.ModuleType(name)
    class Trap:
        def __bool__(self):pytest.fail('field metadata value inspected')
        def __repr__(self):pytest.fail('field metadata value serialized')
    for point in CLASSES[name]:
        data={'custom_logit_processor':Trap()}
        if mm:data['mm_processor_kwargs']=Trap()
        cls=type(point,(),dict(__module__=name,__annotations__=data))
        setattr(value,point,cls)
    return value


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_selected_class_keys_only_never_infer_code_support_extra_defaults_or_consumption(version):
    current=module(mm=version=='0.5.23');pin=release(version)['sources'][PROTOCOL.replace('.','/')+'.py']
    value=code_request_schema(current,version=version,source_sha256=pin['sha256'],code_sha256='a'*64)
    assert validate_code_request_schema(value,version=version,source_sha256=pin['sha256']) is value
    for row in value['classes'].values():
        assert row['roots']['mm_processor_kwargs']==(version=='0.5.23')
        assert row['roots']['code_revision'] is False and row['roots']['custom_logit_processor'] is True
        assert row['field_metadata_kind']=='local_annotations' and row['extra_config_mode']=='unknown'
    assert not value['code_selector_semantics_verified'] and not value['request_value_consumption_verified']
    assert not value['current_target_qualified'] and not value['whole_scope_complete']


def test_pydantic_field_metadata_and_metaclass_properties_are_not_executed():
    current=module()
    class Meta(type):
        def __getattribute__(self,name):pytest.fail('custom metaclass attribute/property executed: '+name)
    cls=Meta('ChatCompletionRequest',(),dict(__module__=PROTOCOL,__pydantic_fields__={'mm_processor_kwargs':object()},
        model_config={},__pydantic_custom_init__=False))
    current.ChatCompletionRequest=cls
    value=code_request_schema(current,version='0.5.23',source_sha256='1'*64,code_sha256='2'*64)
    row=value['classes']['ChatCompletionRequest']
    assert row['field_metadata_kind']=='pydantic_fields' and row['roots']['mm_processor_kwargs'] is True
    assert row['extra_config_mode']=='unspecified' and row['custom_init'] is False
    # No assumption that an omitted config means ignore or refuse.
    assert not value['code_selector_semantics_verified']


def test_dataclass_generated_fields_include_inherited_roots_without_reading_Field_values():
    from dataclasses import dataclass
    @dataclass
    class Parent:
        mm_processor_kwargs:dict|None=None
    @dataclass
    class GenerateReqInput(Parent):
        custom_logit_processor:str|None=None
    GenerateReqInput.__module__=IO;current=types.ModuleType(IO);current.GenerateReqInput=GenerateReqInput
    value=code_request_schema(current,version='0.5.23',source_sha256='1'*64,code_sha256='2'*64)
    row=value['classes']['GenerateReqInput']
    assert row['field_metadata_kind']=='dataclass_fields' and row['roots']['mm_processor_kwargs'] is True
    assert row['roots']['custom_logit_processor'] is True and not value['code_selector_semantics_verified']


@pytest.mark.parametrize('damage',['missing','other-module','custom-container','large'])
def test_unknown_or_unbounded_metadata_is_explicitly_unknown_without_touching_user_container(damage):
    current=module()
    class Trap(dict):
        def __len__(self):pytest.fail('custom metadata container read')
        def __contains__(self,key):pytest.fail('custom metadata container searched')
    if damage=='missing':del current.ChatCompletionRequest
    elif damage=='other-module':current.ChatCompletionRequest.__module__='OWNED.other'
    elif damage=='custom-container':current.ChatCompletionRequest.__annotations__=Trap()
    else:current.ChatCompletionRequest.__annotations__={str(i):object() for i in range(513)}
    value=code_request_schema(current,version='0.5.23',source_sha256='1'*64,code_sha256='2'*64)
    row=value['classes']['ChatCompletionRequest']
    assert not row['field_metadata_available'] and all(v is None for v in row['roots'].values())


@pytest.mark.parametrize('damage',['source','version','claim','raw','bool-value','root-extra','kind-type','extra-type','unavailable'])
def test_closed_schema_rejects_unverified_claims_source_changes_and_raw_fields(damage):
    value=code_request_schema(module(),version='0.5.23',source_sha256='1'*64,code_sha256='2'*64)
    row=value['classes']['ChatCompletionRequest']
    if damage=='source':value['source_sha256']='0'*64
    elif damage=='version':value['version']='0.5.22'
    elif damage=='claim':value['code_selector_semantics_verified']=True
    elif damage=='raw':value['request']={'OWNED':'unaccepted'}
    elif damage=='bool-value':row['roots']['code_revision']=0
    elif damage=='root-extra':row['roots']['unselected']=False
    elif damage=='kind-type':row['field_metadata_kind']=[]
    elif damage=='extra-type':row['extra_config_mode']={}
    else:row['class_available']=False
    with pytest.raises(ValueError):validate_code_request_schema(value,version='0.5.23',source_sha256='1'*64)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('slot',['sup08','req08','req09'])
def test_exact_bootstrap_asset_is_selected_only_for_SUP08_and_imports_without_Guard_or_engine(version,slot,tmp_path):
    assets,private,prepared=candidate_session(version,slot=slot)
    name='owned_a/sglang_reuse_a_code_schema.py'
    assert (name in assets)==(slot=='sup08')
    if slot!='sup08':return
    for name,raw in assets.items():
        path=tmp_path/'engine-only'/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    script="import sys,importlib.util;sys.path.insert(0,sys.argv[1]);assert importlib.util.find_spec('guard') is None;from owned_a.sglang_reuse_a_code_schema import code_request_schema;assert not {'guard','sglang','torch','vllm','pydantic'}&set(sys.modules)"
    result=subprocess.run([sys.executable,'-I','-S','-X','utf8','-c',script,str(tmp_path/'engine-only')],capture_output=True)
    assert result.returncode==0,result.stderr.decode('utf-8')


@pytest.mark.parametrize('slot',['sup08','req08'])
def test_real_selected_Writer_override_preserves_original_return_and_exceptions_with_inert_parent(slot,tmp_path,monkeypatch):
    assets,private,prepared,base,helper,observer,writer,modules=fixture(tmp_path,monkeypatch,slot=slot)
    current=module();monkeypatch.setitem(sys.modules,PROTOCOL,current)
    captured=[];sentinel=object();parent=base.Writer.__mro__[1]
    # Private fixture executes its own copy of the immutable base; no common
    # class/module or active engine is changed.
    monkeypatch.setattr(parent,'write',lambda self,e,p:(captured.append((e,deepcopy(p))),sentinel)[1])
    actual=object.__new__(base.Writer);pin=release(prepared['version'])['sources'][PROTOCOL.replace('.','/')+'.py']
    original=dict(module=PROTOCOL,verified=True,source_sha256=pin['sha256'],code_sha256='a'*64,inherited=True)
    assert actual.write('MODULE',original) is sentinel
    assert [name for name,value in captured]==(['MODULE','SG_CODE_SCHEMA'] if slot=='sup08' else ['MODULE'])
    marker=RuntimeError('OWNED writer error')
    def raising(*a):raise marker
    monkeypatch.setattr(parent,'write',raising)
    with pytest.raises(RuntimeError) as error:actual.write('MODULE',original)
    assert error.value is marker


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['none','before-module','code','source','slot'])
def test_sealed_schema_event_is_bound_to_prior_exact_module_and_remains_process_metadata(version,damage,tmp_path,monkeypatch):
    slot='req08' if damage=='slot' else 'sup08'
    assets,private,prepared,base,helper,observer,writer,modules=fixture(tmp_path,monkeypatch,version,slot)
    pin=release(version)['sources'][PROTOCOL.replace('.','/')+'.py'];code='b'*64
    shape=code_request_schema(module(mm=version=='0.5.23'),version=version,source_sha256=pin['sha256'],code_sha256=code)
    events=[('MODULE',dict(module=PROTOCOL,verified=True,source_sha256=pin['sha256'],code_sha256=code)),('SG_CODE_SCHEMA',shape)]
    if damage=='before-module':events.reverse()
    elif damage=='code':shape['code_sha256']='0'*64
    elif damage=='source':shape['source_sha256']='0'*64
    raw=recording(prepared,events,writer.context)
    if damage!='none':
        with pytest.raises(ValueError):parse_recording(raw,prepared)
    else:
        _,summary=parse_recording(raw,prepared)
        assert len(summary['code_request_schemas'])==1 and not summary['whole_check_complete']
        projection=dict(schema='guard-sglang-owned-a-input-capture-projection/1',slot='sup08',recordings=[{'summary':summary}])
        result=review_code_request_schemas(projection,version=version)
        assert result['schema_metadata_observed'] and not result['native_route_applicability_resolved']
        assert not result['code_selector_semantics_verified'] and not result['whole_scope_complete']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_fixed_source_declarations_differ_without_executing_engine_source(version):
    # Existing local bare repository only; no remote access or new dependency.
    root=Path(__file__).resolve().parents[4];repo=root/'output/sglang-source-review-20261130.git'
    commits={'0.5.22':'baa9befa381511cd4d56f83980951e5a45fffc6d','0.5.23':'297e54fd105e974cdf401e5b4d20253a22c16f90'}
    sources=release(version)['sources']
    for name in (PROTOCOL,IO):
        path=name.replace('.','/')+'.py';raw=subprocess.run(['git','-C',str(repo),'show',commits[version]+':python/'+path],capture_output=True,check=True).stdout
        assert sha256_hex(raw)==sources[path]['sha256'] and len(raw)==sources[path]['size']
        classes={node.name:node for node in ast.parse(raw).body if type(node) is ast.ClassDef}
        for point in CLASSES[name]:
            fields={n.target.id for n in classes[point].body if type(n) is ast.AnnAssign and type(n.target) is ast.Name}
            assert 'code_revision' not in fields
            assert ('mm_processor_kwargs' in fields)==(version=='0.5.23')
            assert 'custom_logit_processor' in fields
