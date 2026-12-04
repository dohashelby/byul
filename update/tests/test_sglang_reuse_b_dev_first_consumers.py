"""Opt-in product consumption receives actual EXAMPLE producer summaries."""
from copy import deepcopy
import json
import types
import pytest

from guard.models import canonical_json,sha256_hex,ExecStatus
from guard.adapters import sglang_supply_recording as parser
from guard.adapters.sglang_supply_collection import sglang_reuse_b_analyze_consumption
from tests.test_sglang_reuse_b_dev_first_consumption import observer
from tests.test_sglang_initialization_recording import wire
from tests.test_sglang_record_consumers import PACK


def source_capture(tmp_path,monkeypatch,env,target,point):
    module='sglang.srt.entrypoints.openai.serving_chat' if point=='template' else 'sglang.srt.configs.model_config'
    source=(b'class OpenAIServingChat:\n    def _render_and_encode_chat_template(self): return self.tokenizer_manager.tokenizer.apply_chat_template()\n'
        if point=='template' else b'class ModelConfig:\n    def __init__(self,model_path): self.value=None\n')
    _,mod,events,header,selected=observer(tmp_path,monkeypatch,'0.5.23',module,source)
    if point=='template':
        class Tokenizer:
            def __init__(self):self.chat_template='EXAMPLE-template'
            def apply_chat_template(self):return 'EXAMPLE-output'
        owner=mod.OpenAIServingChat();owner.tokenizer_manager=types.SimpleNamespace(tokenizer=Tokenizer())
        assert owner._render_and_encode_chat_template()=='EXAMPLE-output'
    else:mod.ModelConfig('/models')
    _,summary=parser.parse_recording(wire([('START',header),*events,('END',{'reason':'SEALED'})]),selected)
    summary['physical_process_binding_verified']=True
    return {'schema':'guard-bound-candidate-supply-collection/1','environment_ref':env.ref().model_dump(mode='json'),
        'target_sha256':target,'container_identity_stable':True,'binding_sha256':'c'*64,
        'projection':{'slot':'supconsumption','all_current_process_contexts_verified':True,
            'sealed_observer_files_collected':True,'recordings':[{'summary':summary,'sha256':'e'*64}]}}


@pytest.mark.parametrize('binding_changed',[False,True])
def test_template_opt_in_preserves_renderer_dependency_gap_and_rejects_foreign_collection(tmp_path,monkeypatch,binding_changed):
    from guard.executors import kubernetes_model_template_snapshot as product
    from tests.builders import environment
    import hashlib
    env=environment();consumed=source_capture(tmp_path,monkeypatch,env,'a'*64,'template')
    binding='c'*64
    if binding_changed:consumed['binding_sha256']='d'*64
    selected=hashlib.sha256(b'EXAMPLE-template').hexdigest()
    expected={name:{'bytes':10,'sha256':'d'*64} for name in product.FILES}
    actual={'schema':'guard-model-template-inventory/1','files':{
        name:{**value,'template_text_sha256':selected} for name,value in expected.items()}}
    model_reader=object()
    monkeypatch.setattr(product,'capture',lambda transport,reader,**kw:{'inventory':actual if reader is model_reader else {},
        'inventory_sha256':'e'*64,'binding_sha256':binding})
    stage,consumption=object(),object()
    monkeypatch.setattr(product,'collect',lambda transport,contract,**kw:consumed if contract is consumption else {'binding_sha256':binding})
    prepared=tmp_path/'EXAMPLE-prepared.json';prepared.write_bytes(canonical_json({'session':'EXAMPLE'}))
    strategy={'source_profile':{},'source_group':'EXAMPLE','assess_inventory':lambda *a:{'source_groups':{'EXAMPLE':{'source_bytes_match':True}}},
        'bootstrap_assets':{'reader':{},'assess':lambda *a:None},'model_reader':model_reader,
        'startup_inputs':{'collection':lambda p:stage,'analyze':lambda *a:{'observations':[],'gaps':[]},
            'consumption_collection':lambda p:consumption,'analyze_consumption':lambda c,t:sglang_reuse_b_analyze_consumption(
                c,t,environment_ref=env.ref().model_dump(mode='json'),check_id='SUP-13')}}
    transport=types.SimpleNamespace(target_sha256='a'*64,injected=True,report=lambda:{'cleanup_errors':[]})
    obj=product.KubernetesModelTemplateSnapshotExecutor({'prepared':str(prepared),'observe_source_consumption':True})
    monkeypatch.setattr(obj,'_configure',lambda *a:(tmp_path/'unused',strategy))
    monkeypatch.setattr(obj,'_bound_target',lambda *a:({},transport,expected))
    monkeypatch.setattr(obj,'_verify_mount',lambda *a:None)
    output=tmp_path/'result';output.mkdir()
    draft=obj.run(PACK.checks['SUP-13'],env,{'forbidden_template_attributes':['__class__']},None,output)
    value=json.loads(draft.artifacts[0].path.read_bytes())
    assert value['normal_rendering_verified'] is False
    if binding_changed:assert draft.status==ExecStatus.ABORTED
    else:
        row,=value['provenance']['source_consumption']['observations']
        assert row['actual_renderer_dispatch_return_observed'] and row['selected_template_matches_declared_text']
        assert row['renderer_dependency_source_verified'] is row['template_rendering_verified'] is False


def test_supply_opt_in_preparation_builds_sealed_read_contract(tmp_path):
    from guard.executors.kubernetes_supply_input_snapshot import KubernetesSupplyInputSnapshotExecutor
    from tests.test_sglang_supply_load import world
    env,target,prepared,_,_,_=world(tmp_path,'0.5.23')
    from guard.adapters.sglang_supply_input_snapshot import MODEL
    from guard.adapters.sglang_combined_preparation import candidate_session
    env=env.model_copy(update={'model':env.model.model_copy(update={
        'id':MODEL[0],'revision':MODEL[1],'inventory_sha256':'f'*64})}).seal()
    prepared=candidate_session('0.5.23',include_initialization=True,include_supply=True)[2]
    raw=canonical_json(prepared);path=tmp_path/(sha256_hex(raw)+'.json');path.write_bytes(raw)
    obj=KubernetesSupplyInputSnapshotExecutor({'normal_supply_input_snapshot_only':True,'target':str(tmp_path/'unused'),
        'prepared':str(path),'observe_source_consumption':True})
    strategy=obj.prepared_declaration(PACK.checks['SUP-05'],env,{})
    assert strategy['consumption_collection']['project'].keywords['slot']=='supconsumption'
    assert strategy['consumption_collection']['project'].keywords['action']=='read'
    obj.cfg.pop('prepared')
    with pytest.raises(ValueError,match='SCOPE_INVALID'):obj.validate_policy(PACK.checks['SUP-05'],{})
