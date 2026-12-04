"""Normal source-bound class use and observed-resource policy projection."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import types

import pytest

from guard.adapters import sglang_supply_sensor as sensor,sglang_supply_recording as parser
from guard.adapters import sglang_request_identity_sensor as helper
from guard.adapters.sglang_supply_preparation import release,candidate_session
from guard.adapters.sglang_supply_collection import sglang_reuse_b_analyze_consumption
from tests.test_sglang_initialization_sensor import load
from tests.test_sglang_initialization_recording import wire
from tests.test_sglang_supply_metadata import recording
from tests.test_sglang_reuse_b_dev_first_consumption import CONTEXT

MODEL='sglang.srt.models.qwen2_5_vl'
SOURCE=b'class Qwen2_5_VLForConditionalGeneration:\n    def forward(self): return RESULT\n'
RUNNER=b'class ModelRunner:\n    def load_model(self): self.model=VALUE; return self.model\n'


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('relation',['same-instance','same-class-only','unreturned-load'])
def test_selected_load_instance_and_actual_fixed_source_forward_are_separate_from_class_equality(tmp_path,monkeypatch,version,relation):
    _,private,prepared=candidate_session(version,'supconsumption');row=deepcopy(release(version))
    for module,raw in [(MODEL,SOURCE),(sensor.MODEL_RUNNER,RUNNER)]:row['sources'][module.replace('.','/')+'.py']['sha256']=hashlib.sha256(raw).hexdigest()
    base=types.ModuleType('_EXAMPLE_model_use_base');path=Path(__file__).resolve().parents[1]/'src/guard/adapters/vllm_lifecycle_sensor.py';base.__file__=str(path)
    exec(compile(path.read_bytes(),str(path),'exec',dont_inherit=True,optimize=0),vars(base))
    sensor.configure(base,row,private['supconsumption-supply-key.json'],helper,'supconsumption')
    obs=base.Observer({'session':prepared['session']},'b'*64);events=[];obs.emit=lambda e,p:events.append((e,p))
    result=object();module=load(base,obs,tmp_path/'EXAMPLE-model.py',MODEL,SOURCE,RESULT=result)
    selected=module.Qwen2_5_VLForConditionalGeneration()
    runner_module=load(base,obs,tmp_path/'EXAMPLE-runner.py',sensor.MODEL_RUNNER,RUNNER,VALUE=selected)
    runner=runner_module.ModelRunner();runner.load_model()
    receiver=module.Qwen2_5_VLForConditionalGeneration() if relation=='same-class-only' else selected
    assert receiver.forward() is result
    if relation=='unreturned-load':events[:]=[(e,p) for e,p in events if not(e=='SG_SUPPLY_WORKER_CONFIG' and p['phase']=='RETURN')]
    monkeypatch.setattr(parser,'release',lambda version:deepcopy(row))
    header=json.loads(recording({'version':version,'supply':{'supconsumption':prepared}},'supconsumption',CONTEXT,calls_observed=False,module_observed=False).splitlines()[0])['payload']
    _,summary=parser.parse_recording(wire([('START',header),*events,('END',{'reason':'SEALED'})]),prepared);summary['physical_process_binding_verified']=True
    capture={'schema':'guard-bound-candidate-supply-collection/1','environment_ref':{'id':'ENV-EXAMPLE'},'target_sha256':'a'*64,
        'container_identity_stable':True,'projection':{'slot':'supconsumption','sealed_observer_files_collected':True,'all_current_process_contexts_verified':True,
            'recordings':[{'summary':summary,'sha256':'b'*64}]}}
    analysis=sglang_reuse_b_analyze_consumption(capture,'a'*64,environment_ref={'id':'ENV-EXAMPLE'},check_id='SUP-09')
    item,=analysis['observations']
    assert item['receiver_class_matches_fixed_source'] is True
    assert item['loaded_model_forward_receiver_correspondence_observed'] is (relation=='same-instance')
    assert analysis['whole_scope_complete'] is item['class_selection_policy_enforcement_verified'] is False


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_load_host_samples_and_policy_limits_reach_sessions_without_peak_or_enforcement_claim(tmp_path,version):
    from tests.test_sglang_supply_load import world,PACK
    from guard.executors.kubernetes_candidate_supply_load import KubernetesCandidateSupplyLoadExecutor
    env,target,prepared,cfg,runner,calls=world(tmp_path,version)
    policy={'supply_stage_budget_ms':{'load':1000},'supply_stage_budget_bytes':{'load':1024**3},'supply_total_budget_ms':5000}
    obj=KubernetesCandidateSupplyLoadExecutor(cfg,runner=runner)
    draft=obj.run(PACK.checks['LIF-01'],env,policy,None,tmp_path/'result')
    item,=draft.observations['supply_boot_sessions'].value
    assert item['declared_stage_budget_ms']==1000 and item['declared_stage_budget_bytes']==1024**3
    assert item['declared_total_budget_ms']==5000
    assert item['host_resources']['peak_scope']=='process_lifetime'
    assert item['host_resources']['stage_peak_resources_verified'] is False
    assert item['stage_byte_budget_enforcement_verified'] is item['stage_time_budget_enforcement_verified'] is item['total_budget_enforcement_verified'] is False
    doc=json.loads(draft.artifacts[0].path.read_bytes());assert doc['policy_bound_load_costs']==[item]
    assert draft.observations['supply_boot_complete'].value is False


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_approved_cached_config_and_selected_forward_share_the_actual_worker_operation(tmp_path,monkeypatch,version):
    from tests import test_sglang_reuse_b_r31_config_derivation as derived
    row=deepcopy(release(version));row['sources'][MODEL.replace('.','/')+'.py']['sha256']=hashlib.sha256(SOURCE).hexdigest()
    monkeypatch.setattr(derived,'release',lambda version:deepcopy(row))
    original=derived.load
    def loading(base,obs,path,name,raw,**values):
        module=original(base,obs,path,name,raw,**values)
        if name==sensor.MODEL_RUNNER:
            cls=original(base,obs,tmp_path/'EXAMPLE-selected.py',MODEL,SOURCE,RESULT=object())
            module.SELECTED=cls.Qwen2_5_VLForConditionalGeneration()
        return module
    monkeypatch.setattr(derived,'load',loading)
    _,getter,model,worker,result,events,header,prepared=derived.world(tmp_path,monkeypatch,version)
    first=model.ModelConfig('/models');selected=model.ModelConfig('/models')
    runner=worker.ModelRunner();runner.model_config=selected;runner.model=worker.SELECTED
    assert runner.load_model() is result
    runner.model.forward()
    summary,_=derived.analyze(events,header,prepared)
    capture={'schema':'guard-bound-candidate-supply-collection/1','environment_ref':{'id':'ENV-EXAMPLE'},'target_sha256':'a'*64,
        'container_identity_stable':True,'projection':{'slot':'supconsumption','sealed_observer_files_collected':True,
            'all_current_process_contexts_verified':True,'recordings':[{'summary':summary,'sha256':'b'*64}]}}
    projection=sglang_reuse_b_analyze_consumption(capture,'a'*64,environment_ref={'id':'ENV-EXAMPLE'},check_id='SUP-09')
    forward=next(item for item in projection['observations'] if item['point'].endswith('.forward'))
    assert forward['approved_config_to_loaded_forward_object_correspondence_observed'] is True
    lineage,=forward['approved_configuration_lineage']
    assert lineage['worker_operation'] in forward['loaded_model_operations']
    assert lineage['approved_getter_policy']['owned_model_path'] is True
    assert lineage['field_enforcement_verified'] is projection['whole_scope_complete'] is False


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('slot',['sup07','sup12'])
def test_exact_record_call_file_correspondence_reaches_final_sessions(tmp_path,monkeypatch,version,slot):
    from tests.test_sglang_reuse_b_r29_normal_inventory import supply_capture,ENV
    from guard.adapters.sglang_supply_collection import sglang_reuse_b_supply_file_correspondence
    from guard.executors import kubernetes_candidate_supply_metadata as product
    from tests.test_sglang_record_consumers import PACK
    captured=supply_capture(version,slot);projection=captured['projection']
    rows=sglang_reuse_b_supply_file_correspondence(projection['recordings'],slot)
    projection['normal_file_correspondence']=rows
    before=deepcopy(captured)
    transport=types.SimpleNamespace(report=lambda:{'collection_gap':False,'cleanup_errors':[]})
    env=types.SimpleNamespace(ref=lambda:types.SimpleNamespace(model_dump=lambda **kw:ENV))
    obj=product.KubernetesCandidateSupplyMetadataExecutor({})
    monkeypatch.setattr(obj,'_setup',lambda *a:({},'c'*64,{},transport))
    monkeypatch.setattr(product,'collect',lambda *a,**kw:deepcopy(captured))
    draft=obj.run(PACK.checks['SUP-07' if slot=='sup07' else 'SUP-12'],env,{},None,tmp_path/'result')
    for fact in draft.observations['supply_boot_sessions'].value:
        exact=[row for row in rows if all(row[key]==fact[key] for key in ('context','recording_sha256','operation','point'))]
        assert fact['normal_file_correspondence']==exact[0]
        assert fact['normal_file_correspondence']['file_content_integrity_verified'] is False
    assert captured==before and draft.data_origin.value=='EXAMPLE'
    assert draft.observations['supply_boot_complete'].value is False
