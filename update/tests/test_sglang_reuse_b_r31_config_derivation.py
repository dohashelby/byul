"""Real observer->closed parser->consumer on owned EXAMPLE cached configs."""
from copy import deepcopy
import gc
import hashlib
import json
import os
from pathlib import Path
import sys
import types
import weakref

import pytest

from guard.adapters import sglang_supply_sensor as sensor,sglang_supply_recording as parser
from guard.adapters import sglang_request_identity_sensor as helper
from guard.adapters.sglang_supply_preparation import candidate_session,release
from guard.adapters.sglang_supply_collection import sglang_reuse_b_analyze_consumption
from tests.test_sglang_initialization_sensor import load
from tests.test_sglang_initialization_recording import wire
from tests.test_sglang_supply_metadata import recording
from tests.test_sglang_reuse_b_dev_first_consumption import CONTEXT,MODEL

GETTER=b'''import json
from functools import lru_cache
class Config: pass
@lru_cache(maxsize=32)
def get_config(model_path):
    with open(CONFIG,encoding='utf-8') as stream: data=json.load(stream)
    result=Config()
    result.hidden_size=data['hidden_size']
    result.max_position_embeddings=data['max_position_embeddings']
    result.vocab_size=data['vocab_size']
    return result
'''
MODEL_SOURCE=b'''import copy
class ModelConfig:
    def __init__(self,model_path):
        self.hf_config=copy.deepcopy(get_config(model_path))
        self.context_len=64
'''
WORKER=b'''class ModelRunner:
    def load_model(self): return RESULT
'''


def world(tmp_path,monkeypatch,version,model_source=MODEL_SOURCE):
    _,private,prepared=candidate_session(version,'supconsumption')
    row=deepcopy(release(version))
    for name,raw in [(MODEL,model_source),(sensor.HF_CONFIG,GETTER),(sensor.MODEL_RUNNER,WORKER)]:
        row['sources'][name.replace('.','/')+'.py']['sha256']=hashlib.sha256(raw).hexdigest()
    base=types.ModuleType('_EXAMPLE_derived_base')
    path=Path(__file__).resolve().parents[1]/'src/guard/adapters/vllm_lifecycle_sensor.py';base.__file__=str(path)
    exec(compile(path.read_bytes(),str(path),'exec',dont_inherit=True,optimize=0),vars(base))
    sensor.configure(base,row,private['supconsumption-supply-key.json'],helper,'supconsumption')
    obs=base.Observer({'session':prepared['session']},'b'*64);events=[];obs.emit=lambda e,p:events.append((e,p))
    cfg=tmp_path/'EXAMPLE-config.json';cfg.write_text(json.dumps({'hidden_size':16,'max_position_embeddings':128,
        'vocab_size':256,'private':'EXAMPLE-private-config-never-emitted'}),encoding='utf-8')
    with cfg.open() as f:info=os.fstat(f.fileno())
    snapshot={'identity':[info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_size,info.st_mtime_ns,info.st_ctime_ns],
        'sha256':hashlib.sha256(cfg.read_bytes()).hexdigest()}
    monkeypatch.setattr(sensor,'sglang_reuse_b_config_file',lambda:deepcopy(snapshot))
    from guard.adapters import sglang_supply_input_snapshot as inputs
    monkeypatch.setattr(inputs,'CONFIG',{'sha256':snapshot['sha256'],'bytes':info.st_size})
    getter=load(base,obs,tmp_path/'EXAMPLE-getter.py',sensor.HF_CONFIG,GETTER,CONFIG=str(cfg))
    model=load(base,obs,tmp_path/'EXAMPLE-model.py',MODEL,model_source,get_config=getter.get_config,CONFIG=str(cfg))
    result=object();worker=load(base,obs,tmp_path/'EXAMPLE-worker.py',sensor.MODEL_RUNNER,WORKER,RESULT=result)
    monkeypatch.setattr(parser,'release',lambda version:deepcopy(row))
    header=json.loads(recording({'version':version,'supply':{'supconsumption':prepared}},'supconsumption',CONTEXT,
        calls_observed=False,module_observed=False).splitlines()[0])['payload']
    return obs,getter,model,worker,result,events,header,prepared


def analyze(events,header,prepared):
    _,summary=parser.parse_recording(wire([('START',header),*events,('END',{'reason':'SEALED'})]),prepared)
    summary['physical_process_binding_verified']=True
    cap={'schema':'guard-bound-candidate-supply-collection/1','environment_ref':{'id':'ENV-EXAMPLE'},
        'target_sha256':'a'*64,'container_identity_stable':True,'projection':{'slot':'supconsumption',
            'sealed_observer_files_collected':True,'all_current_process_contexts_verified':True,
            'recordings':[{'sha256':'b'*64,'summary':summary}]}}
    return summary,sglang_reuse_b_analyze_consumption(cap,'a'*64,environment_ref={'id':'ENV-EXAMPLE'},check_id='SUP-05')


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('constructors',[1,2])
def test_file_get_config_cached_base_copy_and_worker_reference_are_causally_joined(tmp_path,monkeypatch,version,constructors):
    obs,getter,model,worker,result,events,header,prepared=world(tmp_path,monkeypatch,version)
    origin=model.ModelConfig('/models')
    selected=model.ModelConfig('/models') if constructors==2 else origin
    assert origin.hf_config is not selected.hf_config if constructors==2 else origin is selected
    runner=worker.ModelRunner();runner.model_config=selected;assert runner.load_model() is result
    summary,projection=analyze(events,header,prepared)
    derived=[r for r in projection['observations'] if r['approved_config_derived_worker_reference_observed']]
    assert len(derived)==1
    row=derived[0];lineage,=row['derived_worker_lineage']
    assert lineage['origin_operation']!=lineage['destination_operation'] if constructors==2 else lineage['origin_operation']==lineage['destination_operation']
    assert lineage['worker_config_fields_after']['hidden_size']==16 and lineage['worker_config_fields_after']['context_len']==64
    assert row['observed_derived_worker_fields_available'] is True
    assert 'EXAMPLE-private-config-never-emitted' not in repr(events)
    assert not projection['whole_scope_complete'] and not projection['native_producer_registered']
    assert all(x['field_enforcement_verified'] is False for x in row['derived_worker_lineage'])
    if constructors==2:
        assert not any(r['worker_load_wrapper_reference_observed'] for r in projection['observations'])
        assert 'approved_parse_to_worker_config_derivation_unobserved' not in projection['gaps']


@pytest.mark.parametrize('case',['different-cache-input','no-observed-getter-parse','existing-profile','missing-copy-reference'])
def test_only_same_observed_base_copy_and_worker_qualifies(tmp_path,monkeypatch,case):
    source=MODEL_SOURCE
    if case=='no-observed-getter-parse':
        source=b'import json\n'+source.replace(b'self.hf_config=copy.deepcopy',b"with open(CONFIG) as f: json.load(f)\n        self.hf_config=copy.deepcopy")
    _,getter,model,worker,result,events,header,prepared=world(tmp_path,monkeypatch,'0.5.23',source)
    if case=='no-observed-getter-parse':getter.get_config('/models')
    previous=sys.getprofile()
    def busy(frame,event,result):pass
    try:
        if case=='existing-profile':sys.setprofile(busy)
        origin=model.ModelConfig('/models');selected=model.ModelConfig('/other') if case=='different-cache-input' else model.ModelConfig('/models')
        runner=worker.ModelRunner();runner.model_config=selected;assert runner.load_model() is result
        if case=='existing-profile':assert sys.getprofile() is busy
    finally:sys.setprofile(previous)
    if case=='missing-copy-reference':
        for event,p in events:
            if event=='SG_SUPPLY_CONSUMPTION' and p.get('config_derivation'):
                p['config_derivation']['deepcopy_input_reference']=None
    _,projection=analyze(events,header,prepared)
    assert not any(r['approved_config_derived_worker_reference_observed'] for r in projection['observations'])


def test_derivation_does_not_retain_original_or_copied_configs(tmp_path,monkeypatch):
    obs,getter,model,worker,result,events,*_=world(tmp_path,monkeypatch,'0.5.23')
    config=model.ModelConfig('/models');runner=worker.ModelRunner();runner.model_config=config
    assert runner.load_model() is result
    refs=[weakref.ref(x) for x in (config,config.hf_config,runner,getter.get_config('/models'))]
    getter.get_config.cache_clear();del config,runner;gc.collect()
    assert all(r() is None for r in refs)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_producer_lineage_reaches_existing_judge_input_without_qualifying_scope(tmp_path,monkeypatch,version):
    from tests.test_sglang_reuse_b_r15_supply_preservation import harness,product,PACK
    from guard.core.run import _normalize
    from guard.judges.rule_table import RuleTableJudge
    from tests.builders import evidence
    from guard.models import Verdict
    transaction=tmp_path/'transaction';transaction.mkdir()
    run,state,_,_=harness(transaction,monkeypatch,version=version,startup='valid',consumption='valid')
    source=tmp_path/'source';source.mkdir()
    _,getter,model,worker,result,events,header,prepared=world(source,monkeypatch,version)
    first=model.ModelConfig('/models');second=model.ModelConfig('/models')
    runner=worker.ModelRunner();runner.model_config=second;assert runner.load_model() is result
    summary,_=analyze(events,header,prepared)
    original=product.collect
    def collected(*args,**kwargs):
        cap=original(*args,**kwargs)
        if cap['schema']=='guard-bound-candidate-supply-collection/1':
            cap['projection']['recordings']=[{'summary':deepcopy(summary),'sha256':'b'*64}]
        return cap
    monkeypatch.setattr(product,'collect',collected)
    draft,document=run()
    rows=document['observation']['source_consumption']['observations']
    assert any(row['approved_config_derived_worker_reference_observed'] for row in rows)
    sessions=draft.observations['supply_boot_sessions'].value
    assert sessions[0]['observation']['source_consumption']['observations']==rows
    normalized=_normalize(PACK.checks['SUP-05'],draft)['observations']
    judged=RuleTableJudge().judge(PACK.checks['SUP-05'],evidence(check_id='SUP-05',observations=normalized),PACK.checks['SUP-05'].judge.params,{})
    assert judged.verdicts['security']==Verdict.UNKNOWN
    assert draft.observations['supply_boot_complete'].value is False
