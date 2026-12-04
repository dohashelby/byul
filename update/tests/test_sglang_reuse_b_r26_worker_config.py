"""EXAMPLE producer/parser linkage; no SGLang, GPU or external target runs."""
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

from guard.adapters import sglang_supply_sensor as sensor, sglang_supply_recording as parser
from guard.adapters import sglang_request_identity_sensor as helper
from guard.adapters.sglang_supply_preparation import candidate_session, release
from guard.adapters.sglang_supply_collection import sglang_reuse_b_analyze_consumption
from tests.test_sglang_initialization_sensor import load
from tests.test_sglang_initialization_recording import wire
from tests.test_sglang_reuse_b_dev_first_consumption import CONTEXT, MODEL, MODEL_SOURCE
from tests.test_sglang_supply_metadata import recording

WORKER = b'''class ModelRunner:
    def load_model(self):
        if ERROR is not None: raise ERROR
        return RESULT
'''


def setup(tmp_path, monkeypatch, version):
    _, private, prepared = candidate_session(version, 'supconsumption')
    row = deepcopy(release(version))
    for module, raw in ((MODEL, MODEL_SOURCE), (sensor.MODEL_RUNNER, WORKER)):
        row['sources'][module.replace('.', '/')+'.py']['sha256'] = hashlib.sha256(raw).hexdigest()
    base = types.ModuleType('_EXAMPLE_r26_base')
    path = Path(__file__).resolve().parents[1]/'src/guard/adapters/vllm_lifecycle_sensor.py'
    base.__file__ = str(path)
    exec(compile(path.read_bytes(),str(path),'exec',dont_inherit=True,optimize=0),vars(base))
    sensor.configure(base,row,private['supconsumption-supply-key.json'],helper,'supconsumption')
    obs = base.Observer({'session':prepared['session']}, 'b'*64)
    events = []; obs.emit = lambda e,p:events.append((e,p))
    cfg = tmp_path/'EXAMPLE-config.json'; cfg.write_text('{"private":"EXAMPLE-config-value"}')
    with cfg.open(encoding='utf-8') as stream:
        info = os.fstat(stream.fileno())
    snapshot = {'sha256':hashlib.sha256(cfg.read_bytes()).hexdigest(),
        'identity':[info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_size,info.st_mtime_ns,info.st_ctime_ns]}
    monkeypatch.setattr(sensor,'sglang_reuse_b_config_file',lambda:deepcopy(snapshot))
    from guard.adapters import sglang_supply_input_snapshot as inputs
    monkeypatch.setattr(inputs,'CONFIG',{'sha256':snapshot['sha256'],'bytes':info.st_size})
    model = load(base,obs,tmp_path/'EXAMPLE-model.py',MODEL,MODEL_SOURCE,CONFIG=str(cfg),ERROR=None)
    result = object()
    worker = load(base,obs,tmp_path/'EXAMPLE-worker.py',sensor.MODEL_RUNNER,WORKER,ERROR=None,RESULT=result)
    monkeypatch.setattr(parser,'release',lambda version:deepcopy(row))
    header = json.loads(recording({'version':version,'supply':{'supconsumption':prepared}},
        'supconsumption',CONTEXT,calls_observed=False,module_observed=False).splitlines()[0])['payload']
    return obs,model,worker,result,events,header,prepared


def analyze(events, header, prepared, *, physical=True, startup=None):
    _, summary = parser.parse_recording(wire([('START',header),*events,('END',{'reason':'SEALED'})]),prepared)
    summary['physical_process_binding_verified'] = physical
    capture = {'schema':'guard-bound-candidate-supply-collection/1','environment_ref':{'id':'ENV-EXAMPLE'},
        'target_sha256':'a'*64,'container_identity_stable':True,'projection':{'slot':'supconsumption',
            'sealed_observer_files_collected':True,'all_current_process_contexts_verified':True,
            'recordings':[{'summary':summary,'sha256':'e'*64}],
            'startup_role_context_recordings':startup or []}}
    return summary, sglang_reuse_b_analyze_consumption(capture,'a'*64,
        environment_ref={'id':'ENV-EXAMPLE'},check_id='SUP-05')


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('scenario',['same','unobserved','raised','no-physical','legacy','missing-return'])
def test_config_reference_links_only_same_completed_parse_in_same_bound_record(tmp_path,monkeypatch,version,scenario):
    obs,model,worker,result,events,header,prepared = setup(tmp_path,monkeypatch,version)
    config = model.ModelConfig('/models')
    runner = worker.ModelRunner()
    runner.model_config = object() if scenario=='unobserved' else config
    error = RuntimeError('EXAMPLE-private-error')
    if scenario=='raised':
        worker.ERROR = error
        with pytest.raises(RuntimeError) as caught: runner.load_model()
        assert caught.value is error
    else: assert runner.load_model() is result
    if scenario=='legacy':
        events[:] = [(e,{k:v for k,v in p.items() if k!='config_reference_hmac_sha256'})
            for e,p in events if e!='SG_SUPPLY_WORKER_CONFIG']
    if scenario=='missing-return':
        events[:] = [(e,p) for e,p in events if not (e=='SG_SUPPLY_WORKER_CONFIG' and p['phase']=='RETURN')]
    summary,projection = analyze(events,header,prepared,physical=scenario!='no-physical')
    observed = any(r['worker_load_wrapper_reference_observed'] for r in projection['observations'])
    assert observed is (scenario=='same'), (summary, projection)
    assert projection['whole_scope_complete'] is projection['native_producer_registered'] is False
    assert 'effective_worker_config_consumption_unverified' in projection['gaps']
    assert 'worker_config_reference_body_correspondence_unverified' in projection['gaps']
    assert summary['gpu_completion_verified'] is False
    assert 'EXAMPLE-config-value' not in repr(events)
    if scenario=='missing-return': assert 'supply_worker_config_return_unobserved' in summary['gaps']


def test_worker_metadata_wrapper_preserves_existing_profile_and_does_not_retain_owners(tmp_path,monkeypatch):
    obs,model,worker,result,events,_,_ = setup(tmp_path,monkeypatch,'0.5.23')
    config = model.ModelConfig('/models'); runner = worker.ModelRunner(); runner.model_config = config
    config_ref,worker_ref = weakref.ref(config),weakref.ref(runner)
    def existing(frame,event,arg): pass
    previous = sys.getprofile()
    try:
        sys.setprofile(existing)
        assert runner.load_model() is result
        assert sys.getprofile() is existing
    finally: sys.setprofile(previous)
    del config,runner; gc.collect()
    assert config_ref() is worker_ref() is None
    assert all(e[1]['actual_worker_body_execution_verified'] is False
        for e in events if e[0]=='SG_SUPPLY_WORKER_CONFIG')


def test_weak_reference_registry_is_bounded_distinct_and_resets_after_fork(tmp_path,monkeypatch):
    obs,*_ = setup(tmp_path,monkeypatch,'0.5.23')
    class Config:
        __hash__ = None
        def __eq__(self,other): pytest.fail('config equality inspected')
    values = [Config() for _ in range(129)]
    tokens = [obs.sglang_reuse_b_config_reference(v,create=True) for v in values]
    assert len(set(tokens[:128]))==128 and tokens[-1] is None
    assert obs.sglang_reuse_b_config_reference(values[0])==tokens[0]
    assert obs.sglang_reuse_b_config_reference(object(),create=True) is None
    original_pid = os.getpid(); monkeypatch.setattr(sensor.os,'getpid',lambda:original_pid+1)
    obs.serial()
    assert obs.sglang_reuse_b_config_reference(values[0]) is None
    assert obs.sglang_reuse_b_config_reference(values[0],create=True)!=tokens[0]


def test_worker_writer_failure_keeps_original_result(tmp_path,monkeypatch):
    obs,model,worker,result,*_ = setup(tmp_path,monkeypatch,'0.5.23')
    runner = worker.ModelRunner(); runner.model_config = model.ModelConfig('/models')
    def failed(*args): raise OSError('EXAMPLE-private-writer-error')
    obs.emit = failed
    assert runner.load_model() is result


@pytest.mark.parametrize('case',['nested','reverse-nested','overlap','other-process','unbound','cutoff','ambiguous'])
def test_startup_role_correspondence_requires_unique_nested_same_process_return(tmp_path,monkeypatch,case):
    # EXAMPLE boundary inputs from the existing closed startup parser; the
    # new config/worker pair itself comes from the real observer above.
    from guard.adapters.sglang_initialization_preparation import candidate_session as stages
    from guard.adapters.sglang_initialization_recording import parse_recording as parse_stages
    from tests.test_sglang_initialization_recording import packets
    _,model,worker,result,events,header,prepared = setup(tmp_path,monkeypatch,'0.5.23')
    runner = worker.ModelRunner(); runner.model_config = model.ModelConfig('/models')
    assert runner.load_model() is result
    selected = stages('0.5.23')[2]
    _,stage = parse_stages(wire(packets(selected)),selected)
    stage['physical_process_binding_verified'] = case!='unbound'
    stage['context'] = dict(CONTEXT)
    if case=='other-process': stage['context']['pid']+=1
    if case=='cutoff': stage['gaps'].append('sealed_cutoff_unverified')
    load_call = next(c for c in stage['calls'] if c['point']=='ModelRunner.load_model')
    summary,_ = analyze(events,header,prepared)
    ref, = summary['worker_config_references']
    start,finish = ref['started_ns'],ref['finished_ns']
    load_call.update(started_ns=start-1,finished_ns=finish+1)
    if case=='reverse-nested':load_call.update(started_ns=start,finished_ns=finish)
    if case=='overlap':load_call.update(started_ns=start-1,finished_ns=start)
    if case=='ambiguous':stage['calls'].append(deepcopy(load_call))
    _,projection = analyze(events,header,prepared,startup=[{'summary':stage,'sha256':'d'*64}])
    row, = projection['observations']
    assert row['source_bound_startup_load_return_correspondence_observed'] is (case in {'nested','reverse-nested'})
    assert row['actual_worker_body_execution_verified'] is row['effective_config_consumption_verified'] is False


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_catalog_worker_source_and_ast_pin_matches_preserved_fixture(version):
    import ast
    row = release(version); item = row['consumption_points']['ModelRunner.load_model']
    raw = (Path(__file__).parent/'fixtures'/('sglang-'+version)/'model_runner.py').read_bytes()
    assert hashlib.sha256(raw).hexdigest()==row['sources'][sensor.MODEL_RUNNER.replace('.','/')+'.py']['sha256']
    cls = next(n for n in ast.parse(raw).body if isinstance(n,ast.ClassDef) and n.name=='ModelRunner')
    fn = next(n for n in cls.body if isinstance(n,ast.FunctionDef) and n.name=='load_model')
    assert hashlib.sha256(ast.dump(fn,include_attributes=False).encode()).hexdigest()==item['ast_sha256']
    assert bool(fn.decorator_list) is item['decorated']
