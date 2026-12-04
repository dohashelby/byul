"""Actual private reader/constructor callbacks cooperate only by identity."""
from copy import deepcopy
import ast,hashlib,importlib.machinery,json
from pathlib import Path
import sys,types
import pytest
from guard.adapters import sglang_supply_sensor as sensor,sglang_supply_recording as parser
from guard.adapters import sglang_profiler_sensor as dispatch,sglang_request_identity_sensor as helper
from guard.adapters.sglang_supply_preparation import candidate_session,release
from tests import test_sglang_reuse_b_r38_field_consumption as fields
from tests import test_sglang_reuse_b_r38_model_selection as selection
from tests.test_sglang_initialization_sensor import load
from tests.test_sglang_initialization_recording import wire
from tests.test_sglang_supply_metadata import recording
from tests.test_sglang_reuse_b_dev_first_consumption import CONTEXT

ROOT=Path(__file__).resolve().parents[1]
WEIGHTS=b"def read_keys(): return safe_open('/models/EXAMPLE-weight').keys()\n"


def world(tmp_path,monkeypatch,version,shared=True,replace_hook=None):
    # Same source loaded into another private module, as in combined bootstrap.
    private=types.ModuleType('_EXAMPLE_supply_registry_copy');private.__file__=sensor.__file__
    exec(compile(Path(sensor.__file__).read_bytes(),sensor.__file__,'exec',dont_inherit=True,optimize=0),vars(private))
    registry=private.sglang_reuse_b_profile_registry();state={'registry':registry,'reader_events':[]}
    original_configure=sensor.configure
    def configured(*args,**kwargs):
        if shared:kwargs['profile_registry']=registry
        return original_configure(*args,**kwargs)
    monkeypatch.setattr(sensor,'configure',configured)
    row=deepcopy(release(version));row['sources'][sensor.WEIGHTS.replace('.','/')+'.py']['sha256']=hashlib.sha256(WEIGHTS).hexdigest()
    monkeypatch.setattr(selection,'release',lambda version:deepcopy(row))
    effect=b'READ()\n        ' + (b'REPLACE()\n        ' if replace_hook is not None else b'')
    monkeypatch.setattr(fields,'EMBEDDING',fields.EMBEDDING.replace(b'self.num_embeddings=num_embeddings',effect+b'self.num_embeddings=num_embeddings'))
    dependency=types.ModuleType('safetensors')
    class Reader(dict):
        def __init__(self,path):super().__init__({'EXAMPLE-key':None})
    dependency.safe_open=Reader;monkeypatch.setitem(sys.modules,'safetensors',dependency)
    original_load=fields.derived.load
    def loading(base,obs,path,name,raw,**values):
        if name==sensor.FIELD_EMBEDDING:
            rb=types.ModuleType('_EXAMPLE_reader_base');rb.__file__=str(ROOT/'src/guard/adapters/vllm_lifecycle_sensor.py')
            exec(compile(Path(rb.__file__).read_bytes(),rb.__file__,'exec',dont_inherit=True,optimize=0),vars(rb))
            _,key,prepared=candidate_session(version,'sup12');rrow=deepcopy(row)
            rrow['sources'][sensor.MODEL_RUNNER.replace('.','/')+'.py']['sha256']=hashlib.sha256(fields.WORKER).hexdigest()
            configured(rb,rrow,key['sup12-supply-key.json'],helper,'sup12',dispatch_probe=dispatch.sglang_reuse_b_dispatch_probe)
            ro=rb.Observer({'session':prepared['session']},'b'*64);ro.emit=lambda e,p:state['reader_events'].append((e,p))
            weights=load(rb,ro,tmp_path/'EXAMPLE-weights.py',sensor.WEIGHTS,WEIGHTS,safe_open=Reader)
            state.update(reader_base=rb,reader=ro,prepared=prepared,row=rrow)
            values['READ']=weights.read_keys
            if replace_hook is not None:values['REPLACE']=lambda:sys.setprofile(replace_hook)
        if name==sensor.MODEL_RUNNER:
            # Reuse the actual common one-exec SharedLoader/SharedObserver;
            # neither source trust nor installation is fabricated by the test.
            namespace={'hashlib':hashlib,'types':types,'ENGINE_MODULE':'EXAMPLE-other-engine','HTTP_MODULE':'EXAMPLE-other-http'}
            tree=ast.parse((ROOT/'src/guard/adapters/assets/sglang_combined_bootstrap_v1.py.txt').read_bytes())
            nodes=[n for n in tree.body if isinstance(n,ast.ClassDef) and n.name in {'SharedObserver','SharedLoader'}]
            exec(compile(ast.Module(body=nodes,type_ignores=[]),'<EXAMPLE-existing-shared-loader>','exec'),namespace)
            rb=state['reader_base'];rb._OBSERVER=state['reader'];base._OBSERVER=obs
            path.write_bytes(raw);base.SOURCE_SHA[name]=rb.SOURCE_SHA[name]=hashlib.sha256(raw).hexdigest()
            module=types.ModuleType(name);vars(module).update(values)
            namespace['SharedLoader'](name,importlib.machinery.SourceFileLoader(name,str(path)),[rb,base]).exec_module(module)
            return module
        return original_load(base,obs,path,name,raw,**values)
    monkeypatch.setattr(fields.derived,'load',loading)
    return selection.world(tmp_path,monkeypatch,version,'normal'),state


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('shared',[False,True])
def test_reader_callback_receives_events_during_constructor_and_is_restored_exactly(tmp_path,monkeypatch,version,shared):
    data,state=world(tmp_path,monkeypatch,version,shared)
    _,getter,model,worker,result,events,header,prepared=data
    first=model.ModelConfig('/models');runner=worker.ModelRunner();runner.model_config=model.ModelConfig('/models')
    previous=sys.getprofile();assert runner.load_model() is result and sys.getprofile() is previous
    assert runner.model.forward() is result
    summary,config,use=fields.analyzed(events,header,prepared)
    ctor,=[c for c in summary['consumption_calls'] if c['point']=='Qwen2_5_VLForConditionalGeneration.__init__']
    assert ctor['profile_hook_installed'] is shared
    assert ctor['profile_hook_context']['mode']==('owned_nested' if shared else 'foreign_unmodified')
    assert ctor['profile_hook_context']['previous_callback_preserved'] is True
    assert config['normal_correspondence']['approved_config_model_fields_observed'] is shared
    assert use['normal_correspondence']['approved_class_selection_to_loaded_forward_call_count']==int(shared)
    end,=[p for e,p in state['reader_events'] if e=='SG_SUPPLY_READER_SCOPE' and p['phase']=='RETURN']
    assert end['dispatch']['profile_hook_installed'] is end['dispatch']['profile_hook_restored'] is True
    assert end['dispatch']['dispatches']['keys']['native_c_entries']==end['dispatch']['dispatches']['keys']['native_c_returns']==1
    if shared:assert ctor['profile_hook_context']['owner_scope_reference']==end['profile_owner_scope_hmac_sha256']
    # Verify the new closed reader payload with the same actual producer data.
    header12=json.loads(recording({'version':version,'supply':{'sup12':state['prepared']}},'sup12',CONTEXT,calls_observed=False,module_observed=False).splitlines()[0])['payload']
    orig=parser.release
    monkeypatch.setattr(parser,'release',lambda tag:state['row'])
    parser.parse_recording(wire([('START',header12),*state['reader_events'],('END',{'reason':'SEALED'})]),state['prepared'])
    assert not state['registry'].records
    assert config['whole_scope_complete'] is use['native_producer_registered'] is False
    if shared:
        proof,=[fact for row in config['observations'] for lineage in row['derived_worker_lineage']
            for fact in lineage['model_constructor_field_consumption']]
        assert proof['profile_hook_context']==ctor['profile_hook_context']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_unregistered_callback_with_matching_label_is_left_untouched(tmp_path,monkeypatch,version):
    data,state=world(tmp_path,monkeypatch,version)
    _,getter,model,worker,result,events,header,prepared=data
    first=model.ModelConfig('/models');runner=worker.ModelRunner();runner.model_config=model.ModelConfig('/models')
    def unknown(frame,event,result):pass
    unknown.__qualname__='sglang_reuse_b_dispatch_probe.<locals>.Probe.observe'
    previous=sys.getprofile()
    try:
        sys.setprofile(unknown);assert runner.load_model() is result
        assert sys.getprofile() is unknown
    finally:sys.setprofile(previous)
    summary,config,use=fields.analyzed(events,header,prepared)
    ctor,=[c for c in summary['consumption_calls'] if c.get('model_field_consumption')]
    assert ctor['profile_hook_context']['mode']=='foreign_unmodified' and not ctor['profile_hook_installed']
    assert not config['normal_correspondence']['approved_config_model_fields_observed']
    assert not state['registry'].records


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_callback_replaced_during_local_example_work_is_never_overwritten_on_exit(tmp_path,monkeypatch,version):
    def replacement(frame,event,result):pass
    data,state=world(tmp_path,monkeypatch,version,replace_hook=replacement)
    _,getter,model,worker,result,events,header,prepared=data
    first=model.ModelConfig('/models');runner=worker.ModelRunner();runner.model_config=model.ModelConfig('/models')
    previous=sys.getprofile()
    try:
        assert runner.load_model() is result and sys.getprofile() is replacement
    finally:sys.setprofile(previous)
    summary,config,use=fields.analyzed(events,header,prepared)
    ctor,=[c for c in summary['consumption_calls'] if c.get('model_field_consumption')]
    assert ctor['profile_hook_restored'] is ctor['profile_hook_context']['previous_callback_preserved'] is False
    assert 'supply_previous_profile_callback_changed' in summary['gaps']
    assert not config['normal_correspondence']['approved_config_model_fields_observed']
    assert not state['registry'].records


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_inactive_reader_scope_does_not_install_an_unrecorded_competing_hook(tmp_path,monkeypatch,version):
    data,state=world(tmp_path,monkeypatch,version)
    _,getter,model,worker,result,events,header,prepared=data
    state['reader'].disabled_pid=sensor.os.getpid()
    runner=worker.ModelRunner();runner.model_config=model.ModelConfig('/models')
    previous=sys.getprofile();assert runner.load_model() is result and sys.getprofile() is previous
    summary,config,use=fields.analyzed(events,header,prepared)
    ctor,=[c for c in summary['consumption_calls'] if c.get('model_field_consumption')]
    assert ctor['profile_hook_context']['mode']=='standalone' and ctor['profile_hook_installed']
    assert not any(e=='SG_SUPPLY_READER_SCOPE' for e,p in state['reader_events'])
    assert config['normal_correspondence']['approved_config_model_fields_observed']


def test_registry_rejects_unverified_implementations_and_cross_thread_or_fork_ownership(monkeypatch):
    from guard.adapters.vllm_lifecycle_sensor import code_digest
    with pytest.raises(ValueError,match='REGISTRY_UNVERIFIED'):
        sensor.sglang_reuse_b_check_profile_registry(types.SimpleNamespace(pid=1,records={}),code_digest)
    registry=sensor.sglang_reuse_b_profile_registry()
    def owned(frame,event,result):pass
    previous=sys.getprofile()
    try:
        sys.setprofile(owned);assert registry.register(owned,'a'*64,'supply_consumption',1)
        assert registry.lookup(owned)
        monkeypatch.setattr(sensor.threading,'get_ident',lambda:-1)
        assert registry.lookup(owned) is None
        monkeypatch.undo()
        monkeypatch.setattr(sensor.os,'getpid',lambda:registry.pid+1)
        assert registry.lookup(owned) is None and not registry.records
    finally:sys.setprofile(previous)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('check',['SUP-05','SUP-09'])
def test_owned_callback_provenance_survives_actual_product_sessions(tmp_path,monkeypatch,version,check):
    monkeypatch.setattr(fields,'world',lambda path,patch,tag:world(path,patch,tag)[0])
    fields.test_original_constructor_field_evidence_reaches_final_sessions_without_device_qualification(tmp_path,monkeypatch,version,check)
    artifact,=tmp_path.rglob('supply_input_snapshot.json')
    consumed=json.loads(artifact.read_bytes())['observation']['source_consumption']
    if check=='SUP-05':proofs=[fact for row in consumed['observations'] for d in row['derived_worker_lineage'] for fact in d['model_constructor_field_consumption']]
    else:proofs=[fact for row in consumed['observations'] for d in row['approved_configuration_lineage'] for fact in d['model_class_selection']]
    assert proofs and all(fact['profile_hook_context']['mode']=='owned_nested' for fact in proofs)
    assert all(fact['profile_hook_context']['previous_callback_preserved'] for fact in proofs)
    assert consumed['whole_scope_complete'] is False
