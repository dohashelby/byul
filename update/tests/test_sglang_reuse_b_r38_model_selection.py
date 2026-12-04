"""Original normal selected-class callsite identity, not import/device policy."""
from copy import deepcopy
import hashlib
import types
import pytest
from tests import test_sglang_reuse_b_r38_field_consumption as fields
from guard.adapters import sglang_supply_sensor as sensor
from guard.adapters.sglang_supply_preparation import release
FIELD_WORLD=fields.world

SELECTOR=b'''def _initialize_model(model_config):
    model_class=MODEL
    return model_class(config=model_config.hf_config)
'''
WORKER=b'''class ModelRunner:
    def load_model(self):
        self.model=INITIALIZE(self.model_config)
        return RESULT
'''


def world(tmp_path,monkeypatch,version,mode):
    source=SELECTOR
    if mode=='different-selected-class':source=source.replace(b'model_class=MODEL',b'model_class=OTHER').replace(b'return model_class(',b'return MODEL(')
    if mode=='different-model-config':source=source.replace(b'model_class=MODEL',b'model_config=PROXY(model_config)\n    model_class=MODEL')
    if mode=='unqualified-caller':source=b'def _initialize_model(model_config): return forwarding(model_config)\ndef forwarding(model_config): return MODEL(config=model_config.hf_config)\n'
    row=deepcopy(release(version));row['sources'][sensor.FIELD_SELECTOR.replace('.','/')+'.py']['sha256']=hashlib.sha256(source).hexdigest()
    monkeypatch.setattr(fields,'release',lambda version:deepcopy(row));monkeypatch.setattr(fields,'WORKER',WORKER)
    if mode=='different-layer-state':
        monkeypatch.setattr(fields,'EMBEDDING',fields.EMBEDDING.replace(b'self.num_embeddings=num_embeddings',b'self.num_embeddings=num_embeddings+1').replace(b'self.embedding_dim=embedding_dim',b'self.embedding_dim=embedding_dim+1'))
    original=fields.derived.load
    def loading(base,obs,path,name,raw,**values):
        if name==sensor.MODEL_RUNNER:
            selector=original(base,obs,tmp_path/'EXAMPLE-selection.py',sensor.FIELD_SELECTOR,source,
                MODEL=values['MODEL'],OTHER=object(),PROXY=lambda config:types.SimpleNamespace(hf_config=config.hf_config))
            values['INITIALIZE']=selector._initialize_model
        return original(base,obs,path,name,raw,**values)
    monkeypatch.setattr(fields.derived,'load',loading)
    return FIELD_WORLD(tmp_path,monkeypatch,version)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('mode',['normal','different-selected-class','different-model-config','unqualified-caller','different-layer-state'])
def test_exact_selected_class_and_modelconfig_callsite_is_separate_from_field_state_and_policy(tmp_path,monkeypatch,version,mode):
    _,getter,model,worker,result,events,header,prepared=world(tmp_path,monkeypatch,version,mode)
    first=model.ModelConfig('/models');runner=worker.ModelRunner();runner.model_config=model.ModelConfig('/models')
    assert runner.load_model() is result and runner.model.forward() is result
    _,config,use=fields.analyzed(events,header,prepared)
    expected=mode in {'normal','different-layer-state'}
    assert config['normal_correspondence']['approved_config_class_selection_observed'] is expected
    assert use['normal_correspondence']['approved_class_selection_to_loaded_forward_call_count']==int(expected)
    assert config['normal_correspondence']['approved_config_model_fields_observed'] is (mode!='different-layer-state')
    if expected:
        facts=[item for row in config['observations'] for lineage in row['derived_worker_lineage'] for item in lineage['model_class_selection']]
        fact,=facts
        assert fact['callsite']['selected_class_matches_constructed_type'] is True
        assert fact['class_selection_policy_enforcement_verified'] is fact['device_completion_verified'] is False
    assert use['whole_scope_complete'] is use['native_producer_registered'] is False


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_selected_class_source_callsite_is_preserved_by_product_executor_and_normalization(tmp_path,monkeypatch,version):
    import json
    monkeypatch.setattr(fields,'world',lambda path,patch,tag:world(path,patch,tag,'normal'))
    fields.test_original_constructor_field_evidence_reaches_final_sessions_without_device_qualification(tmp_path,monkeypatch,version,'SUP-09')
    artifact,=tmp_path.rglob('supply_input_snapshot.json')
    consumed=json.loads(artifact.read_bytes())['observation']['source_consumption']
    assert consumed['normal_correspondence']['approved_class_selection_to_loaded_forward_call_count']==1
    assert consumed['whole_scope_complete'] is False
