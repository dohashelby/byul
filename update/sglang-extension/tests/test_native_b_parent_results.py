"""Actual own CPython producer -> strict parser -> parent-result consumer.

No real SGLang/Safetensors/Torch/native parser/GPU is executed. Secondary file
detail fixtures below are synthetic typed data, never new field evidence.
"""
import ast
import base64
from copy import deepcopy
import hashlib
import inspect
import json
from pathlib import Path
import pytest
from guard_sglang.native_b import supply,sensor,recording,reader_parent_results as consumer
from test_native_b_live import ENV


def world(monkeypatch,name='0.5.23'):
    out=Path(__file__).resolve().parents[4]/'output/sglang-session-workorders-20261204/B/increment-18'
    leaf='native-parent-result-retried-tool-occupied.json' if name=='tool-occupied' else 'native-parent-result-final-'+name+'.json'
    fixture=json.loads((out/leaf).read_text(encoding='utf8'));raw=base64.b64decode(fixture['wire_b64'],validate=True)
    assert hashlib.sha256(raw).hexdigest()==fixture['wire_sha256']
    supply.validate_supply_receipt(fixture['receipt']);monkeypatch.setattr(recording,'release',lambda v:deepcopy(fixture['fixture_profile']))
    _,summary=recording.parse_recording(raw,fixture['receipt']);summary['physical_process_binding_verified']=True
    version=fixture['receipt']['version']
    capture={'schema':'guard-sglang-bound-native-candidate-capture/1','environment_ref':ENV,'target_sha256':'b'*64,'binding_sha256':'c'*64,
        'collection_usable':True,'producer_authenticated':False,'runtime_qualified':False,'data_origin':'EXAMPLE',
        'source_assessments':[{'engine_version':version} for _ in range(2)],'projection':{'component':'sup12',
            'current_target_and_assets_verified':True,'sealed_observer_files_collected':True,'all_current_process_contexts_verified':True,
            'recordings':[{'summary':summary,'sha256':fixture['wire_sha256']}],'gaps':summary['gaps']}}
    return fixture,capture,raw


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_cpython_task_dict_keys_return_to_parser_and_consumer_retains_no_values(monkeypatch,version):
    fixture,capture,_=world(monkeypatch,version)
    result=consumer.analyze_parent_results(capture,environment_ref=ENV,target_sha256='b'*64)
    assert len(result['observations'])==2 and fixture['owned_values_release_after_original_del_preserved']
    for row in result['observations']:
        assert row['same_task_result_object_observed_in_parent_iterator']
        assert row['parent_result']['consumer_method']=='keys' and row['parent_result']['source_pair_verified']
        assert not row['future_identity_verified'] and not row['model_or_device_consumption_verified']
        assert not row['reader_constructors'] # No actual native reader in this fixture.
    assert not result['whole_scope_complete'] and not result['gpu_completion_verified'] and not result['result_values_collected']
    assert result['evidence_observations']['supply_boot_complete']=={'value':False,'collected':True}
    assert result['evidence_observations']['supply_boot_violations']=={'value':None,'collected':False}


@pytest.mark.parametrize('mode',['shared-result','no-parent-consumer','many','tool-occupied'])
def test_ambiguity_missing_consumer_detail_budget_and_foreign_tool_are_distinct(monkeypatch,mode):
    _,capture,_=world(monkeypatch,mode);summary=capture['projection']['recordings'][0]['summary']
    monitor=summary['reader_scopes'][0]['native_reader_monitor'];group=monitor['parent_results']
    result=consumer.analyze_parent_results(capture,environment_ref=ENV,target_sha256='b'*64)
    assert not group['coverage_complete']
    if mode=='many':
        assert len(result['observations'])==64 and group['observed_calls']==70
        assert group['unmatched_calls']+group['omitted_calls']==6
    else:assert not result['observations']
    assert monitor['accounting']['counts_complete']==(mode!='tool-occupied')
    assert monitor['accounting']['total_calls']==0 # Zero native parsing, not an actual parser PASS.


@pytest.mark.parametrize('damage',['task','object','thread','effect','private','count'])
def test_invalid_wire_pair_or_effect_claim_is_rejected_without_changing_originals(monkeypatch,damage):
    fixture,_,raw=world(monkeypatch)
    rows=[json.loads(line) for line in raw.splitlines()]
    payload=next(r['payload'] for r in rows if r['event']=='SG_SUPPLY_READER_PARENT_RESULT')
    if damage=='task':payload['task_operation']+=10000
    elif damage=='object':payload['result_object_hmac_sha256']='0'*64
    elif damage=='thread':payload['worker_thread_id']+=1
    elif damage=='effect':payload['gpu_completion_verified']=True
    elif damage=='private':payload['tensor']='EXAMPLE-private'
    else:
        monitor=next(r['payload']['native_reader_monitor'] for r in rows if r['event']=='SG_SUPPLY_READER_SCOPE' and r['payload']['phase']=='RETURN')
        monitor['parent_results']['recorded_returns']-=1
    wire=b'';previous='0'*64
    for row in rows:
        row['previous_sha256']=previous;line=recording.canonical(row);wire+=line;previous=hashlib.sha256(line).hexdigest()
    with pytest.raises(ValueError):recording.parse_recording(wire,fixture['receipt'])


def test_producer_parent_callback_does_not_materialize_or_store_frame_locals():
    tree=ast.parse(inspect.getsource(sensor.sglang_reuse_b_reader_native_probe))
    fn=next(n for n in ast.walk(tree) if isinstance(n,ast.FunctionDef) and n.name=='parent_callback')
    assert not any(isinstance(n,ast.Attribute) and n.attr=='f_locals' for n in ast.walk(fn))


@pytest.mark.parametrize('damage',['task','thread','owner','time','raise'])
def test_synthetic_secondary_reader_return_prefix_cannot_cross_task_thread_owner_or_time(damage):
    parent={'task_operation':1,'worker_thread_id':2,'task_started_ns':1,'task_finished_ns':10,'observed_ns':11}
    call={'source_pair_verified':True,'phase':'RETURN','operation':3,'reader_object_hmac_sha256':'a'*64,
        'reader_callsite':{'loader_task_operation':1,'thread_id':2},'input_path_hmac_sha256':'b'*64,
        'input_file_before':None,'input_file_after':None,'expected_reader_type':True,'reader_constructor':True,
        'started_ns':2,'finished_ns':3}
    detail={'source_pair_verified':True,'phase':'RETURN','loader_task_operation':1,
        'reader_object_hmac_sha256':'a'*64,'started_ns':4,'finished_ns':9,'method':'get_tensor'}
    valid=consumer.review_reader_return_details({'calls':[call],'reader_native_calls':[detail]},parent,{'accounting':{'details_complete':False}})
    assert valid[0]['get_tensor_native_returns']==1 and valid[0]['native_detail_prefix_only']
    assert not valid[0]['actual_file_content_consumed_verified'] and not valid[0]['reader_close_lifetime_verified']
    if damage=='task':detail['loader_task_operation']=4
    elif damage=='thread':call['reader_callsite']['thread_id']=4
    elif damage=='owner':detail['reader_object_hmac_sha256']='0'*64
    elif damage=='time':detail['finished_ns']=12
    else:detail['phase']='RAISE'
    result=consumer.review_reader_return_details({'calls':[call],'reader_native_calls':[detail]},parent,{})
    assert not result or result[0]['get_tensor_native_returns']==0


def test_opt_in_requires_native_monitor_and_the_exact_owned_supply_slot():
    with pytest.raises(ValueError,match='PARENT_RESULT_MONITOR_SLOT_INVALID'):
        sensor.configure(None,None,None,None,'sup12',reader_task_result_monitor=True)
    with pytest.raises(ValueError,match='PARENT_RESULT_MONITOR_SLOT_INVALID'):
        sensor.configure(None,None,None,None,'supconsumption',reader_native_monitor=True,reader_task_result_monitor=True)


def test_new_parent_events_cannot_be_relabelled_as_the_previous_b92_receipt(monkeypatch):
    fixture,_,raw=world(monkeypatch)
    old_assets=supply._assets('0.5.23','sup12',fixture['receipt']['session'],sensor_sha256=supply.PINS['sglang_supply_sensor_b92ca5d89ec2.py.txt'])
    old=supply._receipt('0.5.23','sup12',fixture['receipt']['session'],old_assets,fixture['receipt']['private_files'])
    supply.validate_supply_receipt(old)
    rows=[json.loads(line) for line in raw.splitlines()];rows[0]['payload']['sensor_sha256']=old['assets']['guard_supply_sensor.py']['sha256']
    wire=b'';previous='0'*64
    for row in rows:
        row['previous_sha256']=previous;line=recording.canonical(row);wire+=line;previous=hashlib.sha256(line).hexdigest()
    with pytest.raises(ValueError,match='PARENT_RESULT_INVALID'):recording.parse_recording(wire,old)


def test_unhashable_or_private_parent_event_fields_fail_cleanly(monkeypatch):
    _,capture,_=world(monkeypatch);row=capture['projection']['recordings'][0]['summary']['reader_parent_results'][0]
    source={k:row[k] for k in consumer.FIELDS}
    for key in ('consumer_operand','consumer_method','source_module'):
        changed=deepcopy(source);changed[key]={}
        assert consumer.valid_event(changed) is False
