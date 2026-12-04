"""Actual local CPython C events, with owned EXAMPLE inputs, never SGLang/GPU."""
from copy import deepcopy
from concurrent.futures import ThreadPoolExecutor
import gc
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import threading
import types
import weakref

import pytest

from guard.adapters import sglang_supply_sensor as sensor, sglang_supply_recording as parser
from guard.adapters import sglang_profiler_sensor as dispatch, sglang_request_identity_sensor as helper
from guard.adapters.vllm_lifecycle_sensor import code_digest
from guard.adapters.sglang_supply_preparation import candidate_session,release
from guard.adapters.sglang_supply_collection import sglang_reuse_b_supply_file_correspondence
from tests.test_sglang_initialization_sensor import load
from tests.test_sglang_initialization_recording import wire
from tests.test_sglang_supply_metadata import recording
from tests.test_sglang_reuse_b_dev_first_consumption import CONTEXT


class Events:
    def __init__(self):self.events=[];self.i=1
    def digest(self,d,v):return hashlib.sha256(d.encode()+v).hexdigest()
    def serial(self):self.i+=1;return self.i
    def emit(self,e,p):self.events.append((e,p))
    def active(self):return True


@pytest.fixture
def monitor_api():
    if sys.implementation.name!='cpython' or sys.version_info[:2]!=(3,12) or not hasattr(sys,'monitoring'):
        pytest.skip('actual local CPython3.12 monitoring required')
    if sys.monitoring.get_tool(3) is not None:pytest.skip('existing tool3 is left unchanged')
    yield sys.monitoring
    assert sys.monitoring.get_tool(3) is None


@pytest.mark.parametrize('bound',[False,True])
def test_actual_native_descriptor_and_bound_receiver_on_pool_thread(monitor_api,bound):
    def original(owner):
        if bound:
            method=owner.get
            return method('EXAMPLE')
        return owner.get('EXAMPLE')
    events=Events();probe=sensor.sglang_reuse_b_reader_native_probe(events,'a'*64,code_digest,1,methods=('get',))
    prior=sys.getprofile();probe.start((original.__code__,),dict)
    owner={}
    try:
        owner.get('EXAMPLE') # Unapproved caller code is not observed.
        with ThreadPoolExecutor(max_workers=1) as pool:assert pool.submit(original,owner).result() is None
    finally:probe.close()
    assert sys.getprofile() is prior and probe.summary()['released']
    assert len(events.events)==2
    first,last=[p for e,p in events.events]
    assert first['phase']=='CALL' and last['phase']=='RETURN'
    assert first['thread_id']!=threading.get_ident()
    assert first['reader_object_hmac_sha256']==events.digest('reader-object',f'{__import__("os").getpid()}:{id(owner)}'.encode())
    assert first['operand']==('bound_method' if bound else 'unbound_descriptor')
    assert not last['file_content_consumed_verified'] and not last['native_dependency_source_verified']
    # Generic dict.get capability does not enter the closed production enum.
    assert first['method']=='get' and first['method'] not in {'get_tensor','__exit__'}


def test_bounded_normal_getters_leave_capacity_for_original_native_exit(monitor_api):
    def original(owner):
        with owner:
            for _ in range(130):owner.getvalue()
    events=Events();probe=sensor.sglang_reuse_b_reader_native_probe(events,'a'*64,code_digest,1,
        methods=('getvalue','__exit__'))
    probe.start((original.__code__,),io.BytesIO)
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:assert pool.submit(original,io.BytesIO(b'EXAMPLE')).result() is None
    finally:probe.close()
    status=probe.summary();returns=[p for _,p in events.events if p['phase']=='RETURN']
    assert status['bound_reached'] and status['released'] and status['unfinished_calls']==0
    assert sum(p['method']=='getvalue' for p in returns)==128
    assert sum(p['method']=='__exit__' for p in returns)==1


def produced(tmp_path,monkeypatch,version,*,enabled=True,late=False):
    _,private,selected=candidate_session(version,'sup12')
    filename=Path(__file__).resolve().parents[1]/'src/guard/adapters/vllm_lifecycle_sensor.py'
    base=types.ModuleType('_EXAMPLE_r46_reader');base.__file__=str(filename)
    exec(compile(filename.read_bytes(),str(filename),'exec',dont_inherit=True,optimize=0),vars(base))
    row=deepcopy(release(version))
    weights=b'''from safetensors import safe_open
from concurrent.futures import ThreadPoolExecutor
def read():
    def _load_file(path):
        with safe_open(path) as reader:
            reader.get_tensor()
            return reader
    with ThreadPoolExecutor(max_workers=2) as pool:
        return list(pool.map(_load_file, ['/models/EXAMPLE-a','/models/EXAMPLE-b']))
'''
    runner=b'class ModelRunner:\n    def load_model(self): return READ()\n'
    for name,raw in ((sensor.WEIGHTS,weights),(sensor.MODEL_RUNNER,runner)):
        row['sources'][name.replace('.','/')+'.py']['sha256']=hashlib.sha256(raw).hexdigest()
    sensor.configure(base,row,private['sup12-supply-key.json'],helper,'sup12',
        dispatch_probe=dispatch.sglang_reuse_b_dispatch_probe,reader_native_monitor=enabled)
    obs=base.Observer({'session':selected['session']},'b'*64);events=[];obs.emit=lambda e,p:events.append((e,p))
    references=[]
    class Reader(io.BytesIO):
        # The real C name remains getvalue: it must not become get_tensor evidence.
        get_tensor=io.BytesIO.getvalue
        def __init__(self,path):super().__init__(b'EXAMPLE');references.append(weakref.ref(self))
    dependency=types.ModuleType('safetensors');dependency.safe_open=Reader
    monkeypatch.setitem(sys.modules,'safetensors',dependency)
    identity={'root':'models','kind':'file','identity':[1,2,0o100444,1000,1000,128,3,4]}
    monkeypatch.setattr(sensor,'sglang_reuse_b_path_metadata',lambda value:deepcopy(identity) if type(value) is str else None)
    def weights_module():return load(base,obs,tmp_path/'EXAMPLE-weights.py',sensor.WEIGHTS,weights)
    read=(lambda:weights_module().read()) if late else weights_module().read
    r=load(base,obs,tmp_path/'EXAMPLE-runner.py',sensor.MODEL_RUNNER,runner,READ=read)
    prior=sys.getprofile();result=r.ModelRunner().load_model()
    assert len(result)==2 and all(type(v) is Reader and v.closed for v in result)
    assert sys.getprofile() is prior and dependency.safe_open is Reader
    del result;gc.collect();assert all(ref() is None for ref in references)
    monkeypatch.setattr(parser,'release',lambda tag:row)
    header=json.loads(recording({'version':version,'supply':{'sup12':selected}},'sup12',CONTEXT,
        calls_observed=False,module_observed=False).splitlines()[0])['payload']
    return selected,[('START',header),*events,('END',{'reason':'SEALED'})]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('late',[False,True])
def test_original_native_exit_reaches_closed_parser_and_file_projection_without_getter_or_device_claim(monitor_api,tmp_path,monkeypatch,version,late):
    selected,events=produced(tmp_path,monkeypatch,version,late=late)
    _,summary=parser.parse_recording(wire(events),selected)
    scope,=summary['reader_scopes'];monitor=scope['native_reader_monitor']
    assert monitor['installed'] and monitor['released'] and monitor['profile_callback_preserved']
    assert monitor['call_count']==2 and monitor['unfinished_calls']==0 and not monitor['gaps']
    assert all(n['method']=='__exit__' and n['phase']=='RETURN' for n in summary['reader_native_calls'])
    summary['physical_process_binding_verified']=True
    files=sglang_reuse_b_supply_file_correspondence([{'summary':summary,'sha256':'c'*64}],'sup12')
    assert len(files)==2
    for file in files:
        assert file['code_local_exit_return_observed'] is (not late)
        assert file['code_local_get_tensor_return_observed'] is False
        assert file['native_reader_task_parent_verified'] is file['reader_closed_verified'] is False
        assert file['reader_object_lifetime_verified'] is file['whole_scope_complete'] is False
    assert 'EXAMPLE-a' not in repr(events) and 'EXAMPLE-b' not in repr(events)


def test_default_disabled_preserves_existing_wire(monitor_api,tmp_path,monkeypatch):
    selected,events=produced(tmp_path,monkeypatch,'0.5.23',enabled=False)
    _,summary=parser.parse_recording(wire(events),selected)
    assert 'reader_native_calls' not in summary
    assert all('native_reader_monitor' not in p for e,p in events if e=='SG_SUPPLY_READER_SCOPE')


def test_occupied_owned_example_slot_is_left_unchanged(monitor_api,tmp_path,monkeypatch):
    monitor_api.use_tool_id(3,'EXAMPLE-existing-owner')
    try:
        selected,events=produced(tmp_path,monkeypatch,'0.5.23')
        assert monitor_api.get_tool(3)=='EXAMPLE-existing-owner'
        _,summary=parser.parse_recording(wire(events),selected)
        status=summary['reader_scopes'][0]['native_reader_monitor']
        assert status['installed'] is status['released'] is False and status['gaps']==['tool_occupied']
        assert not summary['reader_native_calls']
    finally:monitor_api.free_tool_id(3)


def test_existing_foreign_profile_is_preserved_and_native_return_remains_independent(monitor_api,tmp_path,monkeypatch):
    def existing(frame,event,value):pass
    prior=sys.getprofile();sys.setprofile(existing)
    try:
        selected,events=produced(tmp_path,monkeypatch,'0.5.23')
        assert sys.getprofile() is existing
    finally:sys.setprofile(prior)
    _,summary=parser.parse_recording(wire(events),selected)
    assert summary['reader_scopes'][0]['native_reader_monitor']['profile_callback_preserved']
    assert 'supply_reader_dispatch_unavailable' in summary['gaps']
    assert len(summary['reader_native_calls'])==2


def test_tool4_owner_is_independent(monitor_api,tmp_path,monkeypatch):
    if monitor_api.get_tool(4) is not None:pytest.skip('existing tool4 owner is left unchanged')
    monitor_api.use_tool_id(4,'EXAMPLE-independent-body-owner')
    try:
        selected,events=produced(tmp_path,monkeypatch,'0.5.23')
        _,summary=parser.parse_recording(wire(events),selected)
        assert len(summary['reader_native_calls'])==2
        assert monitor_api.get_tool(4)=='EXAMPLE-independent-body-owner'
    finally:monitor_api.free_tool_id(4)


@pytest.mark.parametrize('slot,enabled',[('sup07',True),('supconsumption',True),('sup12',1)])
def test_explicit_monitor_option_keeps_slot_and_boolean_boundary(slot,enabled):
    with pytest.raises(ValueError,match='SGLANG_SUPPLY_READER_MONITOR_SLOT_INVALID'):
        sensor.configure(None,None,None,None,slot,reader_native_monitor=enabled)


def test_explicit_local_linux_capability_report_is_not_installed_safetensors_or_gpu():
    filename=os.environ.get('BYUL_B_R46_CPU_NATIVE_REPORT')
    if not filename:pytest.skip('explicit B-owned local Linux capability report required')
    report=json.loads(Path(filename).read_bytes())
    assert report['cycle_id']=='R46' and report['runtime']=='cpython-3.12.3'
    assert report['b_sensor_sha256']==hashlib.sha256(Path(sensor.__file__).read_bytes()).hexdigest()
    assert report['used_safetensors'] is report['used_engine'] is report['used_gpu'] is False
    assert len(report['rows'])==3
    for row in report['rows']:
        assert row['summary']['installed'] and row['summary']['released']
        assert row['summary']['unfinished_calls']==0 and not row['summary']['gaps']
        assert [p['phase'] for p in row['events']]==['CALL','RETURN']


@pytest.mark.parametrize('boundary',['thread','source','scope','claim','pair','accounting'])
def test_owned_native_wire_boundary_is_closed(monitor_api,tmp_path,monkeypatch,boundary):
    selected,events=produced(tmp_path,monkeypatch,'0.5.23')
    rows=[p for e,p in events if e=='SG_SUPPLY_READER_NATIVE'];assert rows
    row=rows[-1]
    if boundary=='thread':row['thread_id']=True
    elif boundary=='source':row['source_sha256']='0'*64
    elif boundary=='scope':row['scope_operation']+=10000
    elif boundary=='claim':row['file_content_consumed_verified']=True
    elif boundary=='pair':row['reader_object_hmac_sha256']='0'*64
    else:
        scope=[p for e,p in events if e=='SG_SUPPLY_READER_SCOPE'][-1]
        scope['native_reader_monitor']['call_count']+=1
    with pytest.raises(ValueError,match='SGLANG_SUPPLY_READER_'):
        parser.parse_recording(wire(events),selected)


@pytest.mark.parametrize('boundary',['duplicate','thread','caller','window','interval','physical'])
def test_owned_projection_requires_unambiguous_constructor_code_thread_and_window(monitor_api,tmp_path,monkeypatch,boundary):
    selected,events=produced(tmp_path,monkeypatch,'0.5.23')
    _,summary=parser.parse_recording(wire(events),selected)
    summary['physical_process_binding_verified']=True
    call=summary['calls'][0];target=call['operation'];scope=summary['reader_scopes'][0]
    if boundary=='duplicate':summary['calls'].append(deepcopy(call))
    elif boundary=='thread':call['reader_callsite']['thread_id']+=1
    elif boundary=='caller':call['reader_callsite']['caller_code_sha256']='0'*64
    elif boundary=='window':scope['phase']='RAISE'
    elif boundary=='interval':scope['finished_ns']=scope['started_ns']
    else:summary['physical_process_binding_verified']=False
    facts=sglang_reuse_b_supply_file_correspondence([{'summary':summary,'sha256':'c'*64}],'sup12')
    assert all(not f['code_local_exit_return_observed'] for f in facts if f['operation']==target)
    assert len(summary['reader_native_calls'])==2 # Actual separate facts retained.


@pytest.mark.parametrize('side',['baseline','candidate'])
@pytest.mark.parametrize('check',['SUP-05','SUP-09','SUP-12'])
def test_preserved_R46_original_does_not_gain_native_monitor_events(side,check):
    filename=os.environ.get('BYUL_B_R46_INPUT_INDEX')
    if not filename:pytest.skip('explicit R46 preserved input index required')
    index=json.loads(Path(filename).read_bytes());assert index['cycle_id']=='R46'
    ref=next(r for r in index['originals'] if r['side']==side and r['check_id']==check)
    p=Path(ref['path']);raw=p.read_bytes();assert hashlib.sha256(raw).hexdigest()==ref['sha256']
    original=json.loads(raw);saved=deepcopy(original)
    capture=original['capture'] if check=='SUP-12' else original['observation']['source_consumption_reader_capture']
    records=capture['projection']['recordings']
    files=sglang_reuse_b_supply_file_correspondence(records,'sup12')
    assert files==capture['projection']['normal_file_correspondence'] and len(files)==2
    assert all(f['reader_constructor_callsite_observed'] for f in files)
    assert len({f['reader_constructor_source_callsite']['thread_id'] for f in files})==2
    assert all('code_local_native_returns' not in f for f in files)
    assert original==saved and hashlib.sha256(p.read_bytes()).hexdigest()==ref['sha256']
