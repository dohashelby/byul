"""Normal CPU EXAMPLE constructor argument/state lineage; no device API."""
from copy import deepcopy
import hashlib
import sys
import types
import pytest
from tests import test_sglang_reuse_b_r31_config_derivation as derived
from guard.adapters import sglang_supply_sensor as sensor
from guard.adapters.sglang_supply_collection import sglang_reuse_b_analyze_consumption
from guard.adapters.sglang_supply_preparation import release
DERIVED_WORLD=derived.world

QWEN='sglang.srt.models.qwen2_5_vl'
EMBEDDING=b'''class VocabParallelEmbedding:
    def __init__(self,num_embeddings,embedding_dim):
        self.num_embeddings=num_embeddings
        self.embedding_dim=embedding_dim
'''
MODEL=b'''class Qwen2Model:
    def __init__(self,config):
        self.config=config
        self._modules={'embed_tokens':VocabParallelEmbedding(config.vocab_size,config.hidden_size)}
'''
OUTER=b'''class Qwen2_5_VLForConditionalGeneration:
    def __init__(self,config):
        self.config=config
        self._modules={'model':Qwen2Model(config)}
    def forward(self): return RESULT
'''
WORKER=b'''class ModelRunner:
    def load_model(self):
        self.model=MODEL(self.model_config.hf_config)
        return RESULT
'''


def world(tmp_path,monkeypatch,version,mode='normal'):
    embedding=EMBEDDING.replace(b'self.embedding_dim=embedding_dim',b'self.embedding_dim=embedding_dim+1') if mode=='different-state' else EMBEDDING
    outer=OUTER.replace(b'self.config=config',b'config=OTHER\n        self.config=config') if mode=='equal-but-different-config' else OUTER
    row=deepcopy(release(version))
    for name,raw in [(sensor.FIELD_MODEL,MODEL),(sensor.FIELD_EMBEDDING,embedding),(QWEN,outer)]:
        row['sources'][name.replace('.','/')+'.py']['sha256']=hashlib.sha256(raw).hexdigest()
    monkeypatch.setattr(derived,'release',lambda version:deepcopy(row));monkeypatch.setattr(derived,'WORKER',WORKER)
    original=derived.load
    def loading(base,obs,path,name,raw,**values):
        if name==sensor.MODEL_RUNNER:
            e=original(base,obs,tmp_path/'EXAMPLE-embedding.py',sensor.FIELD_EMBEDDING,embedding)
            m=original(base,obs,tmp_path/'EXAMPLE-model-body.py',sensor.FIELD_MODEL,MODEL,VocabParallelEmbedding=e.VocabParallelEmbedding)
            other=types.SimpleNamespace(vocab_size=256,hidden_size=16)
            q=original(base,obs,tmp_path/'EXAMPLE-selected-model.py',QWEN,outer,Qwen2Model=m.Qwen2Model,OTHER=other,RESULT=values['RESULT'])
            values['MODEL']=q.Qwen2_5_VLForConditionalGeneration
        return original(base,obs,path,name,raw,**values)
    monkeypatch.setattr(derived,'load',loading)
    return DERIVED_WORLD(tmp_path,monkeypatch,version)


def analyzed(events,header,prepared):
    summary,config=derived.analyze(events,header,prepared)
    capture={'schema':'guard-bound-candidate-supply-collection/1','environment_ref':{'id':'ENV-EXAMPLE'},
        'target_sha256':'a'*64,'container_identity_stable':True,'projection':{'slot':'supconsumption',
        'sealed_observer_files_collected':True,'all_current_process_contexts_verified':True,
        'recordings':[{'summary':summary,'sha256':'b'*64}]}}
    model=sglang_reuse_b_analyze_consumption(capture,'a'*64,environment_ref={'id':'ENV-EXAMPLE'},check_id='SUP-09')
    return summary,config,model


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('mode',['normal','equal-but-different-config','different-state','existing-profile'])
def test_actual_config_to_embedding_arguments_and_state_remains_distinct_from_device_effect(tmp_path,monkeypatch,version,mode):
    _,getter,model,worker,result,events,header,prepared=world(tmp_path,monkeypatch,version,mode)
    first=model.ModelConfig('/models');selected=model.ModelConfig('/models')
    runner=worker.ModelRunner();runner.model_config=selected
    previous=sys.getprofile()
    def existing(frame,event,result):pass
    try:
        if mode=='existing-profile':sys.setprofile(existing)
        assert runner.load_model() is result and runner.model.forward() is result
        if mode=='existing-profile':assert sys.getprofile() is existing
    finally:sys.setprofile(previous)
    summary,config,use=analyzed(events,header,prepared)
    observed=mode in {'normal','different-state'}
    assert config['normal_correspondence']['approved_config_model_fields_observed'] is observed
    assert use['normal_correspondence']['approved_config_fields_to_loaded_forward_call_count']==int(observed)
    assert config['normal_correspondence']['observed_model_field_names']==(
        ['hidden_size','vocab_size'] if mode=='normal' else ['vocab_size'] if mode=='different-state' else [])
    assert use['normal_correspondence']['approved_config_fields_to_loaded_forward_counts']=={
        'vocab_size':int(observed),'hidden_size':int(mode=='normal')}
    if observed:
        applied=[d for r in config['observations'] for line in r['derived_worker_lineage'] for d in line['model_constructor_field_consumption']]
        fact,=applied
        assert fact['observed_applied_fields']['vocab_size']=={'constructor_argument':256,'stored_layer_scalar':256}
        assert ('hidden_size' in fact['observed_applied_fields']) is (mode=='normal')
        assert fact['field_enforcement_verified'] is fact['device_allocation_verified'] is fact['whole_scope_complete'] is False
    assert config['whole_scope_complete'] is use['native_producer_registered'] is False
    assert 'EXAMPLE-private-config-never-emitted' not in repr(events)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_new_constructor_profile_does_not_retain_original_model_or_config(tmp_path,monkeypatch,version):
    import gc,weakref
    _,getter,model,worker,result,events,header,prepared=world(tmp_path,monkeypatch,version)
    runner=worker.ModelRunner();runner.model_config=model.ModelConfig('/models');runner.load_model()
    selected=runner.model;sub=selected._modules['model'];embedding=sub._modules['embed_tokens']
    refs=[weakref.ref(v) for v in (runner.model_config,runner.model_config.hf_config,selected,sub,embedding)]
    getter.get_config.cache_clear();del runner,selected,sub,embedding;gc.collect()
    assert all(ref() is None for ref in refs)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('check',['SUP-05','SUP-09'])
def test_original_constructor_field_evidence_reaches_final_sessions_without_device_qualification(tmp_path,monkeypatch,version,check):
    import json
    from tests.test_sglang_reuse_b_r15_supply_preservation import harness,product,PACK
    from guard.core.run import _normalize
    from guard.judges.rule_table import RuleTableJudge
    from tests.builders import evidence
    from guard.models import Verdict
    transaction=tmp_path/'transaction';transaction.mkdir()
    run,state,_,_=harness(transaction,monkeypatch,check=check,version=version,startup='valid',consumption='valid')
    source=tmp_path/'source';source.mkdir()
    _,getter,model,worker,result,events,header,prepared=world(source,monkeypatch,version)
    first=model.ModelConfig('/models');runner=worker.ModelRunner();runner.model_config=model.ModelConfig('/models')
    assert runner.load_model() is result and runner.model.forward() is result
    summary,_,_=analyzed(events,header,prepared)
    original=product.collect
    def collected(*args,**kwargs):
        capture=original(*args,**kwargs)
        if capture['schema']=='guard-bound-candidate-supply-collection/1':
            capture['projection']['recordings']=[{'summary':deepcopy(summary),'sha256':'b'*64}]
        return capture
    monkeypatch.setattr(product,'collect',collected)
    draft,document=run();consumed=document['observation']['source_consumption']
    flags=consumed['normal_correspondence']
    if check=='SUP-05':assert flags['approved_config_model_fields_observed'] is True
    else:assert flags['approved_config_fields_to_loaded_forward_call_count']==1
    normalized=_normalize(PACK.checks[check],draft)['observations']
    assert normalized['supply_boot_sessions']['value'][0]['observation']['source_consumption']==consumed
    result=RuleTableJudge().judge(PACK.checks[check],evidence(check_id=check,observations=normalized),PACK.checks[check].judge.params,{})
    assert result.verdicts['security']==Verdict.UNKNOWN
    assert draft.observations['supply_boot_complete'].value is False
