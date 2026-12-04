"""Existing actual EXAMPLE producers feed the final direct/derived summary."""
from copy import deepcopy
import json
import pytest
from tests import test_sglang_reuse_b_r31_config_derivation as derived
from tests import test_sglang_reuse_b_r31_model_load as model_use
from guard.adapters.sglang_supply_collection import sglang_reuse_b_analyze_consumption


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('constructors',[1,2])
def test_approved_cached_derivation_is_not_reported_as_missing_direct_reference(tmp_path,monkeypatch,version,constructors):
    _,getter,model,worker,result,events,header,prepared=derived.world(tmp_path,monkeypatch,version)
    first=model.ModelConfig('/models');selected=model.ModelConfig('/models') if constructors==2 else first
    runner=worker.ModelRunner();runner.model_config=selected;assert runner.load_model() is result
    _,projection=derived.analyze(events,header,prepared)
    summary=projection['normal_correspondence']
    assert summary['direct_worker_reference_observed'] is (constructors==1)
    assert summary['derived_worker_reference_observed'] is True
    assert summary['worker_reference_observed'] is True
    assert 'approved_config_worker_load_reference_unobserved' not in projection['gaps']
    # This fixture has no independent startup journal. Derived object evidence
    # alone must not turn the missing startup return into an observation.
    assert summary['startup_load_return_observed'] is False
    assert 'approved_config_startup_load_return_correspondence_unobserved' in projection['gaps']
    assert 'effective_worker_config_consumption_unverified' in projection['gaps']
    assert summary['field_enforcement_verified'] is projection['whole_scope_complete'] is False


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('relation',['same-instance','same-class-only','unreturned-load'])
def test_forward_summary_uses_existing_actual_receiver_producer(tmp_path,monkeypatch,version,relation):
    observed=[]
    def collect(*args,**kwargs):
        result=sglang_reuse_b_analyze_consumption(*args,**kwargs);observed.append(deepcopy(result));return result
    monkeypatch.setattr(model_use,'sglang_reuse_b_analyze_consumption',collect)
    model_use.test_selected_load_instance_and_actual_fixed_source_forward_are_separate_from_class_equality(tmp_path,monkeypatch,version,relation)
    summary=observed[-1]['normal_correspondence']
    assert summary['normal_forward_call_count']==1
    assert summary['loaded_model_forward_call_count']==int(relation=='same-instance')
    assert summary['approved_config_to_loaded_forward_call_count']==0
    assert summary['class_selection_policy_enforcement_verified'] is False


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_producer_summary_survives_existing_executor_normalization_and_unknown_judgment(tmp_path,monkeypatch,version):
    observed=[];original=derived.analyze
    def analyze(*args,**kwargs):
        summary,projection=original(*args,**kwargs);observed.append(deepcopy(projection));return summary,projection
    monkeypatch.setattr(derived,'analyze',analyze)
    derived.test_actual_producer_lineage_reaches_existing_judge_input_without_qualifying_scope(tmp_path,monkeypatch,version)
    assert observed[-1]['normal_correspondence']['worker_reference_observed'] is True
    assert observed[-1]['normal_correspondence']['direct_worker_reference_observed'] is False
    document,=tmp_path.rglob('supply_input_snapshot.json')
    assert json.loads(document.read_bytes())['observation']['source_consumption']['normal_correspondence']==observed[-1]['normal_correspondence']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('context',['unique-nested','other-process','ambiguous'])
def test_derived_startup_summary_requires_the_existing_unique_bound_load_interval(tmp_path,monkeypatch,version,context):
    from guard.adapters.sglang_initialization_preparation import candidate_session as stages
    from guard.adapters.sglang_initialization_recording import parse_recording as parse_stages
    from tests.test_sglang_initialization_recording import packets,wire
    from tests.test_sglang_reuse_b_r26_worker_config import analyze
    _,getter,model,worker,result,events,header,prepared=derived.world(tmp_path,monkeypatch,version)
    first=model.ModelConfig('/models');runner=worker.ModelRunner();runner.model_config=model.ModelConfig('/models')
    assert runner.load_model() is result
    summary,_=derived.analyze(events,header,prepared)
    reference,=summary['worker_config_references']
    selected=stages(version)[2];_,stage=parse_stages(wire(packets(selected)),selected)
    # Local EXAMPLE startup boundary input from the existing closed parser.
    # No GPU clock, target or actual physical-role qualification is claimed.
    stage['physical_process_binding_verified']=True;stage['context']=dict(summary['context'])
    load=next(c for c in stage['calls'] if c['point']=='ModelRunner.load_model')
    load.update(started_ns=reference['started_ns']-1,finished_ns=reference['finished_ns']+1)
    if context=='other-process':stage['context']['pid']+=1
    if context=='ambiguous':stage['calls'].append(deepcopy(load))
    _,projection=analyze(events,header,prepared,startup=[{'summary':stage,'sha256':'d'*64}])
    flags=projection['normal_correspondence']
    assert flags['direct_worker_reference_observed'] is flags['direct_startup_load_return_observed'] is False
    assert flags['derived_worker_reference_observed'] is True
    assert flags['derived_startup_load_return_observed'] is (context=='unique-nested')
    assert flags['startup_load_return_observed'] is (context=='unique-nested')
    assert ('approved_config_startup_load_return_correspondence_unobserved' in projection['gaps']) is (context!='unique-nested')
    assert projection['whole_scope_complete'] is flags['gpu_completion_verified'] is False


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_approved_config_model_use_summary_keeps_existing_verified_object_chain(tmp_path,monkeypatch,version):
    observed=[]
    def collect(*args,**kwargs):
        result=sglang_reuse_b_analyze_consumption(*args,**kwargs);observed.append(deepcopy(result));return result
    monkeypatch.setattr(model_use,'sglang_reuse_b_analyze_consumption',collect)
    model_use.test_approved_cached_config_and_selected_forward_share_the_actual_worker_operation(tmp_path,monkeypatch,version)
    flags=observed[-1]['normal_correspondence']
    assert flags['normal_forward_call_count']==flags['loaded_model_forward_call_count']==flags['approved_config_to_loaded_forward_call_count']==1
    assert flags['class_selection_policy_enforcement_verified'] is False
