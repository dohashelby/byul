"""Owned EXAMPLE C events and closed accounting; no engine or weight reads."""
from copy import deepcopy
import os
from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import json
from pathlib import Path
import sys
import types

import pytest

from guard.adapters import sglang_supply_sensor as sensor,sglang_supply_recording as parser
from guard.adapters import sglang_profiler_sensor as dispatch,sglang_request_identity_sensor as helper
from guard.adapters.vllm_lifecycle_sensor import code_digest
from guard.adapters.sglang_supply_preparation import candidate_session,release
from guard.adapters.sglang_supply_collection import sglang_reuse_b_normal_call_inventory,sglang_reuse_b_native_accounting
from tests.test_sglang_initialization_sensor import load
from tests.test_sglang_initialization_recording import wire
from tests.test_sglang_supply_metadata import recording
from tests.test_sglang_reuse_b_dev_first_consumption import CONTEXT
from tests.test_sglang_reuse_b_r46_native_reader import Events,monitor_api,produced


def test_all_ordinary_calls_are_counted_after_detail_prefix_without_growing_pending(monitor_api):
    def read(owner):
        with owner:
            for _ in range(1000):owner.getvalue()
    events=Events();probe=sensor.sglang_reuse_b_reader_native_probe(events,'a'*64,code_digest,1,
        methods=('getvalue','__exit__'))
    probe.start((read.__code__,),io.BytesIO)
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            assert list(pool.map(read,[io.BytesIO(b'EXAMPLE'),io.BytesIO(b'EXAMPLE')]))==[None,None]
    finally:probe.close()
    s=probe.summary();a=s['accounting']
    assert a['methods']['getvalue']=={'calls':2000,'returns':2000,'raises':0,'detail_calls':128,'detail_omitted_calls':1872}
    assert a['methods']['__exit__']['calls']==a['methods']['__exit__']['returns']==2
    assert a['counts_complete'] is True and a['details_complete'] is False
    assert s['bound_reached'] and s['call_count']==130 and len(events.events)==260
    assert probe.pending==probe.suppressed=={} and probe.reader_type is None and not probe.codes
    assert s['file_content_consumed_verified'] is s['gpu_completion_verified'] is False


def test_other_pid_never_acquires_parent_accounting_lock(monkeypatch):
    probe=sensor.sglang_reuse_b_reader_native_probe(Events(),'a'*64,code_digest,1)
    class ForbiddenLock:
        def __enter__(self):raise AssertionError('inherited lock must not be acquired')
        def __exit__(self,*args):raise AssertionError
    probe.accounting_lock=ForbiddenLock()
    monkeypatch.setattr(os,'getpid',lambda:probe.pid+1)
    assert probe.callback('CALL',None,0,None,None) is None
    assert probe.count==0 and not probe.pending


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_main_base_missing_slot_guard_is_preserved_after_session_validation(monkeypatch,version):
    from guard.adapters import sglang_supply_collection as collection
    prepared={'version':version,'supply':{}};validated=[]
    monkeypatch.setattr(collection,'validate_session',lambda value:validated.append(value))
    env=types.SimpleNamespace(engine=types.SimpleNamespace(name='sglang',version=version))
    with pytest.raises(ValueError,match='^SGLANG_SUPPLY_COLLECTION_SLOT_NOT_PREPARED$'):
        collection.contract(env,prepared,'sup12')
    assert validated==[prepared]


def produce_many_exits(tmp_path,monkeypatch,version):
    _,private,selected=candidate_session(version,'sup12')
    filename=Path(__file__).resolve().parents[1]/'src/guard/adapters/vllm_lifecycle_sensor.py'
    base=types.ModuleType('_EXAMPLE_r48');base.__file__=str(filename)
    exec(compile(filename.read_bytes(),str(filename),'exec',dont_inherit=True,optimize=0),vars(base))
    row=deepcopy(release(version))
    # Repeated idempotent BytesIO context exits are this fixture's ordinary C
    # method. No source or output is relabelled as get_tensor or GPU evidence.
    weights=b'''from safetensors import safe_open
def read():
    owner=safe_open('/models/EXAMPLE')
    for _ in range(20):owner.__exit__(None,None,None)
    return owner
'''
    runner=b'class ModelRunner:\n    def load_model(self):return READ()\n'
    for name,raw in ((sensor.WEIGHTS,weights),(sensor.MODEL_RUNNER,runner)):
        row['sources'][name.replace('.','/')+'.py']['sha256']=hashlib.sha256(raw).hexdigest()
    sensor.configure(base,row,private['sup12-supply-key.json'],helper,'sup12',
        dispatch_probe=dispatch.sglang_reuse_b_dispatch_probe,reader_native_monitor=True)
    obs=base.Observer({'session':selected['session']},'b'*64);events=[];obs.emit=lambda e,p:events.append((e,p))
    class Reader(io.BytesIO):
        def __init__(self,path):super().__init__(b'EXAMPLE')
    dependency=types.ModuleType('safetensors');dependency.safe_open=Reader
    monkeypatch.setitem(sys.modules,'safetensors',dependency)
    identity={'root':'models','kind':'file','identity':[1,2,0o100444,1000,1000,128,3,4]}
    monkeypatch.setattr(sensor,'sglang_reuse_b_path_metadata',lambda v:deepcopy(identity) if type(v) is str else None)
    module=load(base,obs,tmp_path/'weights.py',sensor.WEIGHTS,weights)
    model=load(base,obs,tmp_path/'runner.py',sensor.MODEL_RUNNER,runner,READ=module.read)
    result=model.ModelRunner().load_model();assert result.closed
    monkeypatch.setattr(parser,'release',lambda tag:row)
    header=json.loads(recording({'version':version,'supply':{'sup12':selected}},'sup12',CONTEXT,
        calls_observed=False,module_observed=False).splitlines()[0])['payload']
    return selected,[('START',header),*events,('END',{'reason':'SEALED'})]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_real_producer_summary_and_sample_pairs_reach_parser_and_separate_normal_inventory(monitor_api,tmp_path,monkeypatch,version):
    selected,events=produce_many_exits(tmp_path,monkeypatch,version)
    _,summary=parser.parse_recording(wire(events),selected)
    monitor=summary['reader_scopes'][0]['native_reader_monitor'];a=monitor['accounting']
    assert a['methods']['__exit__']=={'calls':20,'returns':20,'raises':0,'detail_calls':16,'detail_omitted_calls':4}
    assert len(summary['reader_native_calls'])==16 and a['counts_complete'] and not a['details_complete']
    assert 'supply_reader_native_detail_omitted' in summary['gaps']
    assert 'supply_reader_native_monitor_bound_reached' not in summary['gaps']
    summary['physical_process_binding_verified']=True # EXAMPLE owned collection input only.
    records=[{'sha256':'c'*64,'summary':summary}]
    projected=sglang_reuse_b_normal_call_inventory(records,[],'sup12')
    assert projected['normal_call_collection_complete'] and projected['normal_call_count']==1
    assert projected['native_reader_detail_complete'] is False
    assert projected['supplemental_detail_gaps']==['supply_reader_native_detail_omitted']
    totals,=sglang_reuse_b_native_accounting(records)
    assert totals['scope_operation']==summary['reader_scopes'][0]['operation']
    assert totals['aggregate_file_or_object_attribution_verified'] is totals['whole_scope_complete'] is False
    assert summary['whole_scope_complete'] is summary['gpu_completion_verified'] is False


@pytest.mark.parametrize('kind',['total','detail','method','complete','limits','detail_complete','raises','counter','bool','extra'])
def test_inconsistent_aggregate_or_detail_claim_is_rejected(monitor_api,tmp_path,monkeypatch,kind):
    selected,events=produced(tmp_path,monkeypatch,'0.5.23')
    monitor=[p['native_reader_monitor'] for e,p in events if e=='SG_SUPPLY_READER_SCOPE' and p['phase']=='RETURN'][0]
    a=monitor['accounting']
    if kind=='total':a['total_calls']+=1
    elif kind=='detail':a['methods']['__exit__']['detail_calls']-=1;a['methods']['__exit__']['detail_omitted_calls']+=1
    elif kind=='method':a['methods']['bad']=a['methods'].pop('get_tensor')
    elif kind=='complete':a['counts_complete']=False
    elif kind=='limits':a['detail_limits']['get_tensor']=129
    elif kind=='detail_complete':a['details_complete']=False
    elif kind=='raises':a['methods']['__exit__']['raises']=3
    elif kind=='counter':a['counter_saturated']=True
    elif kind=='bool':a['total_calls']=True
    else:a['unexpected']=0
    with pytest.raises(ValueError,match='^SGLANG_SUPPLY_READER_MONITOR_ACCOUNTING_INVALID$'):
        parser.parse_recording(wire(events),selected)


def test_legacy_bound_record_retains_original_integrity_gap_and_unknown_detail_scope(monitor_api,tmp_path,monkeypatch):
    selected,events=produce_many_exits(tmp_path,monkeypatch,'0.5.23')
    for e,p in events:
        if e=='SG_SUPPLY_READER_SCOPE' and p['phase']=='RETURN':del p['native_reader_monitor']['accounting']
    _,summary=parser.parse_recording(wire(events),selected)
    assert 'supply_reader_native_monitor_bound_reached' in summary['gaps']
    summary['physical_process_binding_verified']=True
    result=sglang_reuse_b_normal_call_inventory([{'sha256':'c'*64,'summary':summary}],[],'sup12')
    assert result['normal_call_collection_complete'] is False and result['native_reader_detail_complete'] is None
    assert 'supply_reader_native_monitor_bound_reached' in result['integrity_gaps']


def test_incomplete_counter_is_still_an_integrity_failure(monitor_api,tmp_path,monkeypatch):
    selected,events=produce_many_exits(tmp_path,monkeypatch,'0.5.23')
    monitor=next(p['native_reader_monitor'] for e,p in events if e=='SG_SUPPLY_READER_SCOPE' and p['phase']=='RETURN')
    monitor['gaps']=['callback_unavailable'];monitor['accounting']['counts_complete']=False
    monitor['accounting']['details_complete']=False
    _,summary=parser.parse_recording(wire(events),selected)
    summary['physical_process_binding_verified']=True
    result=sglang_reuse_b_normal_call_inventory([{'sha256':'c'*64,'summary':summary}],[],'sup12')
    assert not result['normal_call_collection_complete']
    assert 'supply_reader_native_counts_incomplete' in result['integrity_gaps']


def test_reported_native_error_beyond_detail_prefix_is_not_hidden(monitor_api,tmp_path,monkeypatch):
    selected,events=produce_many_exits(tmp_path,monkeypatch,'0.5.23')
    # Owned protocol fixture: an aggregate C_RAISE outside the 16 recorded
    # returns. This is not an executed SafeTensors or GPU exception.
    monitor=next(p['native_reader_monitor'] for e,p in events if e=='SG_SUPPLY_READER_SCOPE' and p['phase']=='RETURN')
    a=monitor['accounting'];a['methods']['__exit__']['returns']-=1;a['methods']['__exit__']['raises']+=1
    a['total_returns']-=1;a['total_raises']+=1
    _,summary=parser.parse_recording(wire(events),selected)
    assert all(p['phase']=='RETURN' for p in summary['reader_native_calls'])
    assert 'supply_reader_native_call_raised' in summary['gaps']
    summary['physical_process_binding_verified']=True
    result=sglang_reuse_b_normal_call_inventory([{'sha256':'c'*64,'summary':summary}],[],'sup12')
    assert not result['normal_call_collection_complete']
    assert 'supply_reader_native_call_raised' in result['integrity_gaps']
