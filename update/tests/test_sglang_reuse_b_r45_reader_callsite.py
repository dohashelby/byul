"""Owned EXAMPLE readers: source/thread facts are not native file effects."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import sys
import threading
import types

import pytest

from guard.adapters import sglang_supply_sensor as sensor, sglang_supply_recording as parser
from guard.adapters import sglang_profiler_sensor as dispatch, sglang_request_identity_sensor as helper
from guard.adapters.sglang_supply_preparation import candidate_session, release
from guard.adapters.sglang_supply_collection import sglang_reuse_b_supply_file_correspondence
from tests.test_sglang_initialization_sensor import load
from tests.test_sglang_initialization_recording import wire
from tests.test_sglang_supply_metadata import recording
from tests.test_sglang_reuse_b_dev_first_consumption import CONTEXT


def produced(tmp_path, monkeypatch, version, threaded=True):
    _, private, selected = candidate_session(version, 'sup12')
    filename = Path(__file__).resolve().parents[1]/'src/guard/adapters/vllm_lifecycle_sensor.py'
    base = types.ModuleType('_EXAMPLE_r45_reader'); base.__file__ = str(filename)
    exec(compile(filename.read_bytes(),str(filename),'exec',dont_inherit=True,optimize=0),vars(base))
    row = deepcopy(release(version))
    weights = b'''from safetensors import safe_open
from concurrent.futures import ThreadPoolExecutor
def read(path):
    def _load_file(path):
        reader = safe_open(path)
        reader.keys()
        return reader
    if THREADED:
        with ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(_load_file, path).result()
    return _load_file(path)
'''
    runner = b'class ModelRunner:\n    def load_model(self): return read("/models/EXAMPLE-private.safetensors")\n'
    for name, raw in ((sensor.WEIGHTS,weights),(sensor.MODEL_RUNNER,runner)):
        row['sources'][name.replace('.','/')+'.py']['sha256'] = hashlib.sha256(raw).hexdigest()
    sensor.configure(base,row,private['sup12-supply-key.json'],helper,'sup12',
        dispatch_probe=dispatch.sglang_reuse_b_dispatch_probe)
    obs = base.Observer({'session':selected['session']},'b'*64)
    events=[]; obs.emit=lambda e,p:events.append((e,p))
    constructed=[]
    class Reader(dict):
        def __init__(self,path): constructed.append((self,threading.get_ident()))
    dependency=types.ModuleType('safetensors'); dependency.safe_open=Reader
    monkeypatch.setitem(sys.modules,'safetensors',dependency)
    identity={'root':'models','kind':'file','identity':[1,2,0o100444,1000,1000,128,3,4]}
    monkeypatch.setattr(sensor,'sglang_reuse_b_path_metadata',lambda value:deepcopy(identity) if type(value) is str else None)
    w=load(base,obs,tmp_path/'EXAMPLE-weights.py',sensor.WEIGHTS,weights,THREADED=threaded)
    r=load(base,obs,tmp_path/'EXAMPLE-runner.py',sensor.MODEL_RUNNER,runner,read=w.read)
    original_profile=sys.getprofile()
    result=r.ModelRunner().load_model()
    assert result is constructed[0][0] and sys.getprofile() is original_profile
    assert dependency.safe_open is Reader
    monkeypatch.setattr(parser,'release',lambda tag:row)
    header=json.loads(recording({'version':version,'supply':{'sup12':selected}},'sup12',CONTEXT,
        calls_observed=False,module_observed=False).splitlines()[0])['payload']
    entries=[('START',header),*events,('END',{'reason':'SEALED'})]
    return selected,entries,base,constructed[0][1]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('threaded',[False,True])
def test_original_constructor_code_and_thread_reach_parser_and_file_correspondence(tmp_path,monkeypatch,version,threaded):
    selected,entries,base,actual_thread=produced(tmp_path,monkeypatch,version,threaded)
    _,summary=parser.parse_recording(wire(entries),selected)
    call,=summary['calls']; scope,=summary['reader_scopes']
    site=call['reader_callsite']
    assert site['thread_id']==actual_thread
    assert (actual_thread==threading.get_ident()) is (not threaded)
    assert site['source_sha256']==base.SOURCE_SHA[sensor.WEIGHTS]
    assert site['caller_qualname_sha256']==hashlib.sha256(b'read.<locals>._load_file').hexdigest()
    assert call['source_pair_verified'] and call['expected_reader_type']
    assert (call['parent_operation']==scope['operation']) is (not threaded)
    if threaded: assert call['parent_operation'] is None
    summary['physical_process_binding_verified']=True
    fact,=sglang_reuse_b_supply_file_correspondence([{'summary':summary,'sha256':'c'*64}],'sup12')
    assert fact['reader_constructor_source_callsite']==site and fact['reader_constructor_callsite_observed']
    assert fact['native_reader_implementation_verified'] is fact['reader_closed_verified'] is False
    assert fact['native_reader_get_tensor_return_observed'] is fact['whole_scope_complete'] is False
    assert fact['reader_scope_operation']==(None if threaded else scope['operation'])
    assert 'EXAMPLE-private' not in repr(entries)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_old_reader_recording_does_not_gain_a_new_callsite_fact(tmp_path,monkeypatch,version):
    selected,entries,_,_=produced(tmp_path,monkeypatch,version)
    for event,p in entries:
        if event=='SG_SUPPLY_CALL': p.pop('reader_callsite')
    _,summary=parser.parse_recording(wire(entries),selected)
    summary['physical_process_binding_verified']=True
    fact,=sglang_reuse_b_supply_file_correspondence([{'summary':summary,'sha256':'c'*64}],'sup12')
    assert fact['reader_constructor_source_callsite'] is None and not fact['reader_constructor_callsite_observed']


@pytest.mark.parametrize('boundary',['source','thread','unknown_field','pair','presence'])
def test_owned_wire_boundary_is_closed_and_pair_immutable(tmp_path,monkeypatch,boundary):
    selected,entries,_,_=produced(tmp_path,monkeypatch,'0.5.23')
    calls=[p for event,p in entries if event=='SG_SUPPLY_CALL']
    # Owned EXAMPLE wire checks; no real engine, input or permissions changed.
    if boundary=='source': calls[1]['reader_callsite']={**calls[1]['reader_callsite'],'source_sha256':'0'*64}
    elif boundary=='thread': calls[1]['reader_callsite']={**calls[1]['reader_callsite'],'thread_id':True}
    elif boundary=='unknown_field': calls[1]['reader_callsite']={**calls[1]['reader_callsite'],'device_complete':True}
    elif boundary=='pair': calls[1]['reader_callsite']={**calls[1]['reader_callsite'],'thread_id':calls[1]['reader_callsite']['thread_id']+1}
    else: calls[1].pop('reader_callsite')
    with pytest.raises(ValueError,match='SGLANG_SUPPLY_(READER_CALLSITE|PAIR)_INVALID'):
        parser.parse_recording(wire(entries),selected)


def originals():
    name=os.environ.get('BYUL_B_R45_INPUT_INDEX')
    if not name: pytest.skip('explicit R45 preserved input index required')
    index=json.loads(Path(name).read_bytes()); assert index['cycle_id']=='R45'
    return index


@pytest.mark.parametrize('side',['candidate','baseline'])
@pytest.mark.parametrize('check',['SUP-05','SUP-09'])
def test_preserved_R45_reader_summary_retains_facts_without_reconstructing_new_events(side,check):
    ref=next(r for r in originals()['originals'] if r['side']==side and r['check_id']==check)
    raw=Path(ref['path']).read_bytes(); assert hashlib.sha256(raw).hexdigest()==ref['sha256']
    original=json.loads(raw); saved=deepcopy(original)
    capture=original['observation']['source_consumption_reader_capture']
    projection=capture['projection']; records=projection['recordings']
    now=sglang_reuse_b_supply_file_correspondence(records,'sup12')
    assert len(now)==2 and len(projection['normal_file_correspondence'])==2
    additions={'reader_constructor_source_callsite','reader_constructor_callsite_observed','native_reader_implementation_verified'}
    for before,after in zip(projection['normal_file_correspondence'],now):
        assert after['reader_constructor_source_callsite'] is None
        assert after['reader_constructor_callsite_observed'] is after['native_reader_implementation_verified'] is False
        assert {k:v for k,v in after.items() if k not in additions}==before
    assert original==saved and hashlib.sha256(Path(ref['path']).read_bytes()).hexdigest()==ref['sha256']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_fixed_source_contains_original_threaded_and_direct_reader_callers_without_importing_engine(version):
    ref=next(r for r in originals()['fixed_weights_sources'] if r['version']==version)
    raw=Path(ref['path']).read_bytes(); assert hashlib.sha256(raw).hexdigest()==ref['sha256']
    assert ref['sha256']==release(version)['sources'][sensor.WEIGHTS.replace('.','/')+'.py']['sha256']
    def walk(code):
        yield code
        for constant in code.co_consts:
            if type(constant) is types.CodeType: yield from walk(constant)
    # Compile public pinned source only. No imports or engine body execution.
    codes={c.co_qualname:c for c in walk(compile(raw,'EXAMPLE-fixed-weight-utils.py','exec',dont_inherit=True,optimize=0))}
    assert 'safe_open' in codes['safetensors_weights_iterator'].co_names
    assert 'safe_open' in codes['buffered_multi_thread_safetensors_weights_iterator.<locals>._load_file'].co_names
