"""Own wrapper/parser diagnostics with explicit body/runtime protocol doubles."""
from copy import deepcopy
import json
import os
import sys
import threading
import time
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import sensor,recording,supply
from test_native_b_source_files import produce


def example(tmp_path,monkeypatch,version='0.5.23',mode='export'):
    status={'attempted':False,'export_callback_returned':False,'gap':None};calls=[]
    def callback(trigger):
        calls.append(trigger);status['attempted']=True
        if mode=='error':
            status['gap']='dependency_collection_or_private_export_unconfirmed'
            raise RuntimeError('EXAMPLE-private-DO-NOT-RECORD')
        status['export_callback_returned']=True
        return {'gaps':['EXAMPLE-current-worker-unverified'] if mode=='packet-gap' else []}
    callback.status=status
    monkeypatch.setattr(sensor,'sglang_reuse_b_worker_dependency_probe',lambda *args:callback)
    def runtime():
        return {'schema':'guard-sglang-model-load-runtime-support/1','runtime':'cpython-3.12.14','optimize':sys.flags.optimize,
            'pid':os.getpid(),'thread_id':threading.get_ident(),'observed_ns':time.monotonic_ns(),'scope':'calling_process_only',
            'monitor_api_available':True,'tool_id':4,'tool_slot_available':mode!='unsupported','protected_source_read_available':True,
            'supported_at_observation':mode!='unsupported','gaps':['monitor_slot_unavailable'] if mode=='unsupported' else [],
            'tool_reserved':False,'callbacks_installed':False,'installed_engine_source_verified':False,'device_execution_verified':False,'whole_check_complete':False}
    def probe(body,owner,*,expected_source_sha256,code_digest):
        entered=time.monotonic_ns()
        def finish():
            return {'schema':'guard-sglang-model-load-body-boundary/1','status':'python_body_return_observed',
                'source_sha256':expected_source_sha256,'body_code_sha256':code_digest(body.__code__),'source_code_match':True,
                'runtime':'cpython-3.12.14','pid':os.getpid(),'thread_id':threading.get_ident(),'entered_ns':entered,'returned_ns':time.monotonic_ns(),
                'entry_count':1,'return_count':1,'monitor_installed':True,'monitor_released':True,'existing_profile_preserved':True,
                'python_body_return_observed':True,'actual_weight_bytes_consumed_verified':False,'approved_revision_verified':False,
                'device_execution_verified':False,'whole_check_complete':False}
        return None,finish
    monkeypatch.setattr(sensor,'sglang_reuse_b_load_probe',lambda *args:{'probe':probe,'runtime_support':runtime})
    receipt,capture,raw,filename=produce(tmp_path,monkeypatch,version,body_receipt=False)
    return receipt,capture,raw,calls


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('mode',['export','packet-gap','error','unsupported'])
def test_real_owned_wrapper_diagnostic_reaches_original_parser_without_changing_native_result(tmp_path,monkeypatch,version,mode):
    receipt,capture,original,calls=example(tmp_path,monkeypatch,version,mode)
    s=capture['projection']['recordings'][0]['summary'];row,=s['worker_dependency_status']
    assert row['source_pair_verified'] and row['native_return_seq']==s['worker_config_references'][0]['return_seq']
    assert row['export_for_this_call'] is (mode in ('export','packet-gap'))
    assert row['invocation_requested'] is (mode!='unsupported')
    assert row['callback_raised'] is (mode=='error')
    assert row['export_packet_has_gaps']==(mode=='packet-gap') if mode in ('export','packet-gap') else row['export_packet_has_gaps'] is None
    assert len(calls)==(mode!='unsupported') and b'EXAMPLE-private-DO-NOT-RECORD' not in original
    assert not row['private_file_durability_verified'] and not row['actual_device_completion_verified']
    assert s['worker_config_references'][0]['phase']=='RETURN' and not s['whole_scope_complete']


def rechain(rows):
    previous='0'*64;result=b''
    for index,row in enumerate(rows):
        row['seq']=index;row['previous_sha256']=previous;line=canonical_json(row)+b'\n'
        result+=line;previous=sha256_hex(line)
    return result


@pytest.mark.parametrize('damage',['operation','promote-body','hash','gap-list','decision-list','export-counter','duplicate'])
def test_unverified_status_shapes_and_causal_accounting_are_rejected(tmp_path,monkeypatch,damage):
    receipt,capture,original,_=example(tmp_path,monkeypatch,mode='unsupported');rows=[json.loads(line) for line in original.splitlines()]
    index=next(i for i,r in enumerate(rows) if r['event']=='SG_SUPPLY_DEPENDENCY_STATUS');p=rows[index]['payload']
    if damage=='operation':p['operation']+=1
    if damage=='promote-body':p['positive_python_body_return']=True
    if damage=='hash':p['collector_source_sha256']='0'*64
    if damage=='gap-list':p['collector_gap']=[]
    if damage=='decision-list':p['decision']=[]
    if damage=='export-counter':p['export_for_this_call']=True
    if damage=='duplicate':rows.insert(index+1,deepcopy(rows[index]))
    with pytest.raises(ValueError,match='STATUS_'):recording.parse_recording(rechain(rows),receipt)


def test_cumulative_export_is_not_an_export_for_the_next_or_concurrent_call():
    def callback():pass
    callback.status={'attempted':True,'export_callback_returned':True,'gap':None}
    result=sensor.sglang_reuse_b_dependency_status(callback,positive_body=True,invoked=True,result=None,raised=False)
    assert not result['export_for_this_call'] and result['export_packet_has_gaps'] is None
    assert result['export_callback_returned_cumulative'] and result['decision']=='already_attempted_or_in_progress'


def test_default_path_and_previous_5356_source_receipt_remain_supported():
    old='53560a1c681874283616575bd1d1feaad325ad35239ccc750efa71c0be4044f2'
    assert sha256_hex(supply._sensor_resource(old))==old
    a,p,r=supply.prepare_supply_session('0.5.22','supconsumption');original=supply._sensor_resource(old)
    r['assets']['guard_supply_sensor.py']={'sha256':old,'bytes':len(original)}
    assert supply.validate_supply_receipt(r)['guard_source_provenance.py']==a['guard_source_provenance.py']
