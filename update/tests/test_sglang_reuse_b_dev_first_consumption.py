"""Source/code-qualified EXAMPLE consumers, no engine imports or exploit trials."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import sys
import types

import pytest

from guard.adapters import sglang_supply_sensor as sensor, sglang_supply_recording as parser
from guard.adapters.sglang_supply_preparation import candidate_session, release
from guard.adapters import sglang_request_identity_sensor as helper
from tests.test_sglang_initialization_sensor import load
from tests.test_sglang_initialization_recording import wire
from tests.test_sglang_supply_metadata import recording

CONTEXT = {'pid': 42, 'start_ticks': 3, 'uid': 1000, 'boot_sha256': 'e'*64,
           'pid_namespace': 4, 'time_namespace': 5, 'time_offsets_sha256': 'f'*64}
MODEL = 'sglang.srt.configs.model_config'
MODEL_SOURCE = b'''import json
class ModelConfig:
    def __init__(self, model_path):
        if ERROR is not None: raise ERROR
        with open(CONFIG, encoding='utf-8') as stream:
            self.config = json.load(stream)
'''


def observer(tmp_path, monkeypatch, version, module_name=MODEL, source=MODEL_SOURCE, **values):
    assets, private, selected = candidate_session(version, 'supconsumption')
    p = Path(__file__).resolve().parents[1]/'src/guard/adapters/vllm_lifecycle_sensor.py'
    base = types.ModuleType('_EXAMPLE_consumption_base'); base.__file__ = str(p)
    exec(compile(p.read_bytes(),str(p),'exec',dont_inherit=True,optimize=0),vars(base))
    row = deepcopy(release(version))
    row['sources'][module_name.replace('.','/')+'.py']['sha256'] = hashlib.sha256(source).hexdigest()
    sensor.configure(base,row,private['supconsumption-supply-key.json'],helper,'supconsumption')
    obs = base.Observer({'session': selected['session']},'b'*64)
    events = [];obs.emit=lambda e,p:events.append((e,p))
    mod=load(base,obs,tmp_path/'EXAMPLE-source.py',module_name,source,**values)
    monkeypatch.setattr(parser,'release',lambda version:deepcopy(row))
    prepared={'version':version,'supply':{'supconsumption':selected}}
    header=json.loads(recording(prepared,'supconsumption',CONTEXT,calls_observed=False,module_observed=False).splitlines()[0])['payload']
    return obs,mod,events,header,selected


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('existing_profile',[False,True])
@pytest.mark.parametrize('parse_style',['load','read-loads'])
def test_actual_json_file_parse_is_distinct_from_source_call_and_hook_conflict(tmp_path,monkeypatch,version,existing_profile,parse_style):
    cfg=tmp_path/'EXAMPLE-config.json';cfg.write_text('{"architectures":["EXAMPLE"],"private":"EXAMPLE-private-config"}',encoding='utf-8')
    with cfg.open(encoding='utf-8') as stream: info=os.fstat(stream.fileno())
    snapshot={'identity':[info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_size,info.st_mtime_ns,info.st_ctime_ns],
              'sha256':hashlib.sha256(cfg.read_bytes()).hexdigest()}
    monkeypatch.setattr(sensor,'sglang_reuse_b_config_file',lambda:deepcopy(snapshot))
    source=MODEL_SOURCE if parse_style=='load' else MODEL_SOURCE.replace(b'self.config = json.load(stream)',
        b'text = stream.read()\n            self.config = json.loads(text)')
    obs,mod,events,header,selected=observer(tmp_path,monkeypatch,version,source=source,CONFIG=str(cfg),ERROR=None)
    previous=sys.getprofile()
    def busy(frame,event,arg): pass
    try:
        if existing_profile:sys.setprofile(busy)
        value=mod.ModelConfig('/models')
        assert value.config['private']=='EXAMPLE-private-config'
        assert sys.getprofile() is (busy if existing_profile else previous)
    finally:sys.setprofile(previous)
    _,summary=parser.parse_recording(wire([('START',header),*events,('END',{'reason':'SEALED'})]),selected)
    call,=summary['consumption_calls']
    assert call['file_bytes_consumed_verified'] is (not existing_profile), call
    assert call['actual_body_execution_observed'] is (not existing_profile)
    assert summary['gpu_completion_verified'] is summary['whole_scope_complete'] is False
    assert 'EXAMPLE-private-config' not in repr(events)
    if existing_profile:assert 'supply_consumption_profile_hook_unavailable' in summary['gaps']
    from guard.adapters.sglang_supply_collection import sglang_reuse_b_analyze_consumption
    summary['physical_process_binding_verified']=True
    capture={'schema':'guard-bound-candidate-supply-collection/1','environment_ref':{'id':'ENV-EXAMPLE'},
        'target_sha256':'a'*64,'container_identity_stable':True,'projection':{'slot':'supconsumption',
            'sealed_observer_files_collected':True,'all_current_process_contexts_verified':True,
            'recordings':[{'summary':summary,'sha256':'b'*64}]}}
    result=sglang_reuse_b_analyze_consumption(capture,'a'*64,environment_ref={'id':'ENV-EXAMPLE'},check_id='SUP-05')
    assert result['source_body_observed'] is (not existing_profile)
    if not existing_profile:
        row,=result['observations']
        assert row['actual_source_body_execution_observed'] and not row['approved_config_file_parse_observed']
    assert 'approved_config_file_parse_unobserved' in result['gaps']
    if existing_profile:assert 'supply_consumption_profile_hook_unavailable' in result['gaps']
    assert result['whole_scope_complete'] is False


@pytest.mark.parametrize('failure',['native','writer'])
def test_consumption_observation_restores_hook_and_preserves_native_behavior(tmp_path,monkeypatch,failure):
    cfg=tmp_path/'EXAMPLE-config.json';cfg.write_text('{}')
    error=RuntimeError('EXAMPLE-private-native-error')
    obs,mod,events,_,_=observer(tmp_path,monkeypatch,'0.5.23',CONFIG=str(cfg),ERROR=error if failure=='native' else None)
    if failure=='writer':
        def fail(*a):raise OSError('EXAMPLE-private-observation-error')
        obs.emit=fail
    previous=sys.getprofile()
    if failure=='native':
        with pytest.raises(RuntimeError) as caught:mod.ModelConfig('/models')
        assert caught.value is error
    else:assert mod.ModelConfig('/models').config=={}
    assert sys.getprofile() is previous
    assert 'EXAMPLE-private-native-error' not in repr(events)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_renderer_dispatch_is_observed_without_recording_messages_or_claiming_dependency_source(tmp_path,monkeypatch,version):
    module='sglang.srt.entrypoints.openai.serving_chat'
    source=b'''class OpenAIServingChat:
    def _render_and_encode_chat_template(self, messages):
        return self.tokenizer_manager.tokenizer.apply_chat_template(messages)
'''
    _,mod,events,header,selected=observer(tmp_path,monkeypatch,version,module,source)
    class Tokenizer:
        chat_template='EXAMPLE-selected-template'
        def __init__(self):self.chat_template='EXAMPLE-selected-template'
        def apply_chat_template(self,messages):return 'EXAMPLE-private-rendered-output'
    owner=mod.OpenAIServingChat();owner.tokenizer_manager=types.SimpleNamespace(tokenizer=Tokenizer())
    assert owner._render_and_encode_chat_template(['EXAMPLE-private-message'])=='EXAMPLE-private-rendered-output'
    _,summary=parser.parse_recording(wire([('START',header),*events,('END',{'reason':'SEALED'})]),selected)
    call,=summary['consumption_calls']
    assert call['actual_body_execution_observed'] is True
    assert call['renderer_calls']==call['renderer_returns']==1
    assert call['selected_template_sha256']==hashlib.sha256(b'EXAMPLE-selected-template').hexdigest()
    assert call['renderer_dependency_source_verified'] is False
    assert 'EXAMPLE-private-message' not in repr(events) and 'EXAMPLE-private-rendered-output' not in repr(events)


def test_changed_source_is_rejected_before_installation(tmp_path,monkeypatch):
    _,mod,events,_,_=observer(tmp_path,monkeypatch,'0.5.23',CONFIG='EXAMPLE-unused',ERROR=None)
    assert hasattr(mod.ModelConfig.__init__,'__wrapped__')
    # Directly qualify a different fixed-source digest; the production gate
    # stays closed and no source/code comparison is disabled for this check.
    with pytest.raises(ValueError,match='SOURCE_UNVERIFIED'):
        sensor.sglang_reuse_b_body(mod.ModelConfig.__init__,'0'*64,lambda code:'a'*64)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('execute_body',[False,True])
def test_decorated_forward_requires_underlying_body_execution(tmp_path,monkeypatch,version,execute_body):
    module='sglang.srt.models.qwen2_5_vl'
    source=b'''import functools
def decorate(function):
    @functools.wraps(function)
    def wrapped(self):
        if EXECUTE_BODY: return function(self)
        return RESULT
    return wrapped
class Qwen2_5_VLForConditionalGeneration:
    @decorate
    def forward(self): return RESULT
'''
    result=object()
    _,mod,events,header,selected=observer(tmp_path,monkeypatch,version,module,source,
        EXECUTE_BODY=execute_body,RESULT=result)
    assert mod.Qwen2_5_VLForConditionalGeneration().forward() is result
    _,summary=parser.parse_recording(wire([('START',header),*events,('END',{'reason':'SEALED'})]),selected)
    call,=summary['consumption_calls']
    assert call['actual_body_execution_observed'] is execute_body
    assert call['phase']=='RETURN' and call['gpu_completion_verified'] is False
