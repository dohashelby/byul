"""Exact private raw assets + Main callback order; never vendor/engine exec."""
import json
import os
from pathlib import Path
import sys
import types
from copy import deepcopy
import pytest
from guard_sglang.native_b import plugin_actor_runtime as subject,parser_support,supply
from test_native_b_startup_inputs import prepare
from test_native_b_process import world_process


def setup(tmp_path,version='0.5.23'):
    preparation=prepare(version);recipe=parser_support.parser_support_contract(preparation,'normal_start')
    def load(name,raw):
        path=tmp_path/(name+'.py');path.write_bytes(raw)
        module=types.ModuleType(name);module.__file__=str(path)
        exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=sys.flags.optimize),vars(module));return module
    module=load('_guard_sglang_b49_probe',recipe['source'])
    base=load('_guard_sglang_b49_loader',recipe['loader_base_source'])
    _,env,_=world_process();context={**env['packet']['observed_identity']['context'],'pid':os.getpid(),
        'uid':os.geteuid() if hasattr(os,'geteuid') else env['packet']['observed_identity']['context']['uid']}
    lines=[];events=[]
    def read(path,pin):
        value=Path(path).read_bytes();assert supply.sha256_hex(value)==pin;return value
    def record(raw):events.append('record');lines.append(raw)
    def barrier(value):
        assert len(lines)==1 and json.loads(lines[0])['event']=='START'
        assert value['context']==context and not value['execution_authorized']
        events.append('protected-barrier')
    kwargs={'context_reader':lambda:deepcopy(context),'source_reader':read,'on_record':record,'before_vendor':barrier}
    return module,base,recipe['config'],kwargs,context,lines,events


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_source_validated_private_observer_and_sink_precede_protected_barrier(tmp_path,version):
    module,base,config,kwargs,context,lines,events=setup(tmp_path,version)
    probe,delegate,receipt=subject.create_current_actor_probe(module,base,config,**kwargs)
    assert events==['record','protected-barrier']
    assert delegate._OBSERVER is probe and probe.context==context
    assert probe.on_snapshot is None and probe.on_prepare_return is None
    assert receipt['protected_barrier_returned'] and not receipt['delegate_attached']
    assert not receipt['independent_actor_before_verified'] and not receipt['vendor_code_executed']
    assert not receipt['execution_authorized'] and not receipt['worker_role_verified']
    assert not any(name.startswith(('sglang.','torch.','vllm.')) for name in sys.modules)


def test_main_barrier_exception_is_preserved_and_never_swallowed_as_observer_error(tmp_path):
    module,base,config,kwargs,_,lines,events=setup(tmp_path);error=RuntimeError('EXAMPLE-private-Main-abort')
    def fail(value):events.append('Main-abort');raise error
    kwargs['before_vendor']=fail
    with pytest.raises(RuntimeError) as caught:subject.create_current_actor_probe(module,base,config,**kwargs)
    assert caught.value is error and events==['record','Main-abort']
    assert len(lines)==1 and b'EXAMPLE-private-Main-abort' not in lines[0]


@pytest.mark.parametrize('damage',['sink','context','source-after','foreign-class','loader','no-controller','json-approval'])
def test_failed_current_bootstrap_never_returns_a_delegate(tmp_path,damage):
    module,base,config,kwargs,context,lines,events=setup(tmp_path)
    if damage=='sink':
        def fail(raw):raise OSError('EXAMPLE-private-sink-failure')
        kwargs['on_record']=fail
    elif damage=='context':
        def change(value):context['start_ticks']+=1
        kwargs['before_vendor']=change
    elif damage=='source-after':
        def change(value):Path(module.__file__).write_bytes(Path(module.__file__).read_bytes()+b'\n')
        kwargs['before_vendor']=change
    elif damage=='foreign-class':module.ParserSupportProbe=type('Foreign',(),{})
    elif damage=='loader':base.code_digest=lambda code:'0'*64
    elif damage=='no-controller':kwargs['before_vendor']=None
    else:kwargs['before_vendor']=lambda value:True
    with pytest.raises((ValueError,AssertionError)):subject.create_current_actor_probe(module,base,config,**kwargs)
    if damage in ('foreign-class','loader','no-controller'):assert 'protected-barrier' not in events


def test_preexisting_sglang_module_is_not_reinstrumented_or_replaced(tmp_path,monkeypatch):
    module,base,config,kwargs,_,lines,_=setup(tmp_path)
    # Read-only lookup in production. This is a temporary owned EXAMPLE module.
    own=types.ModuleType('sglang.srt.plugins');monkeypatch.setitem(sys.modules,'sglang.srt.plugins',own)
    with pytest.raises(ValueError,match='PREIMPORT_REQUIRED'):subject.create_current_actor_probe(module,base,config,**kwargs)
    assert sys.modules['sglang.srt.plugins'] is own and not lines
