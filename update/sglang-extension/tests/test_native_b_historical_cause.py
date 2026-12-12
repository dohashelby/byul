"""B31 producer -> B36 retained fixture -> B40 EVD-shape; no engine claims."""
from copy import deepcopy
import json
import pytest
from guard.models import sha256_hex
from guard_sglang.native_b import historical_cause as consumer
from guard_sglang.native_b import initialization_recording
import test_native_b_startup_exit as exit_fixture


def example(tmp_path,monkeypatch,version='0.5.23'):
    original=exit_fixture.produce;prepared={}
    def produce(*args,**kwargs):
        result=original(*args,**kwargs);prepared.update(private=result[1],messages=result[4]);return result
    monkeypatch.setattr(exit_fixture,'produce',produce)
    config,receipt,envelope,raw=exit_fixture.example(tmp_path,monkeypatch,version=version,closed=False)
    message={'context':deepcopy(config['watch']['expected']['source_process_context']),
        'message_bytes':prepared['messages'][0].encode(),
        'origin_raw_sha256':sha256_hex(b'EXAMPLE-own-message-origin'),'record_index':0,
        'observed_started_ns':envelope['packet']['finished_ns']+1,'observed_finished_ns':envelope['packet']['finished_ns']+2}
    return config,receipt,envelope,raw,message,prepared['private']['startup-cause-key.json']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_cause_fixture_reaches_historical_consumer_without_current_actor_or_log_authority(tmp_path,monkeypatch,version):
    config,receipt,env,raw,message,key=example(tmp_path,monkeypatch,version)
    before=deepcopy(env);value=consumer.historical_startup_cause_evidence_inputs(env,config=config,receipt=receipt,
        messages=[message],private_key_raw=key);review=value['review']
    assert env==before # no temporary physical-binding flag to pass live gates
    cause,=review['caught_exception_formatting'];end,=review['source_function_exits'];link,=review['formatted_log_correspondences']
    assert cause['eligible_historical_source_pair'] and cause['unique_historical_stage_raise_fingerprint_correspondence']
    assert end['eligible_historical_source_pair'] and end['observed_return_meaning']=='returned_after_caught_exception_formatting'
    assert link['unique_historical_formatted_message_correspondence'] and link['log_read_interval_is_not_emission_time']
    assert review['function_exit_to_independent_process_exit'][0]['source_function_event_not_after_exit_upper']
    assert review['historical_collection']['facts']['historical_recording_summary']['physical_process_binding_verified'] is False
    assert not review['historical_collection']['facts']['historical_recording_summary']['recording_closed']
    assert 'recording_end_unobserved' in review['missing']
    assert all(group['source_bound_stage_raise_observed'] is False for group in review['historical_stage_raise_groups'])
    assert not review['current_actor_binding_after_exit_verified'] and not review['actual_engine_log_same_cause_verified']
    assert not review['process_termination_cause_verified'] and not review['cleanup_verified']
    assert not value['whole_scope_complete'] and value['observations']['activation_violations']['collected'] is False
    assert isinstance(value['observations']['activation_steps']['value'],list)
    assert 'EXAMPLE-sensitive' not in json.dumps(value) and key.decode() not in json.dumps(value)
    assert json.loads(json.dumps(value))==value


@pytest.mark.parametrize('damage',['binding','transport','cleanup','prefix-cutoff','inode','exit-clock'])
def test_unverified_historical_collection_preserves_original_but_has_no_eligible_cause_link(tmp_path,monkeypatch,damage):
    config,receipt,env,raw,message,key=example(tmp_path,monkeypatch)
    if damage=='binding':env['binding_after_sha256']='0'*64
    elif damage=='transport':env['transport_report']['capture_complete']=False
    elif damage=='cleanup':env['transport_report']['cleanup_errors']=['EXAMPLE-not-confirmed']
    elif damage=='prefix-cutoff':
        env['packet'].update(prefix_bytes=len(raw),prefix_sha256=sha256_hex(raw))
        env['packet']['file_identity_before'][5]=len(raw)
    elif damage=='inode':env['packet']['file_identity_after'][1]+=1
    else:env['packet']['watch_packet']['exit_between_monotonic_ns'][1]=env['packet']['prefix_read_finished_ns']+4
    value=consumer.review_historical_startup_cause(env,config=config,receipt=receipt,messages=[message],private_key_raw=key)
    assert value['historical_collection']['facts']['original_recording_sha256']==sha256_hex(raw)
    assert not any(c['eligible_historical_source_pair'] for c in value['caught_exception_formatting'])
    assert not value['formatted_log_correspondences'][0]['unique_historical_formatted_message_correspondence']
    assert not value['whole_scope_complete']


@pytest.mark.parametrize('change',['other-context','different-message','early-read','no-message'])
def test_message_equality_is_local_to_context_and_source_order_not_sufficient_cause(tmp_path,monkeypatch,change):
    config,receipt,env,raw,message,key=example(tmp_path,monkeypatch)
    messages=[message]
    if change=='other-context':message['context']['start_ticks']+=1
    elif change=='different-message':message['message_bytes']=b'EXAMPLE-different'
    elif change=='early-read':message.update(observed_started_ns=0,observed_finished_ns=1)
    else:messages=[];key=None
    value=consumer.review_historical_startup_cause(env,config=config,receipt=receipt,messages=messages,private_key_raw=key)
    assert not any(link['unique_historical_formatted_message_correspondence'] for link in value['formatted_log_correspondences'])
    assert any(cause['eligible_historical_source_pair'] for cause in value['caught_exception_formatting'])
    assert not value['actual_engine_log_same_cause_verified']


@pytest.mark.parametrize('damage',['key-missing','key-changed','message-shape','message-private-field','message-text','message-oversize',
    'origin','index','clock','duplicate','messages-wire','source-wire'])
def test_missing_key_or_bad_source_log_wire_rejected_without_default_or_raw_disclosure(tmp_path,monkeypatch,damage):
    config,receipt,env,raw,message,key=example(tmp_path,monkeypatch);messages=[message]
    if damage=='key-missing':key=None
    elif damage=='key-changed':key=b'EXAMPLE-not-the-selected-key'
    elif damage=='message-shape':messages=[[]]
    elif damage=='message-private-field':message['prompt']='EXAMPLE-rejected'
    elif damage=='message-text':message['message_bytes']='EXAMPLE-not-bytes'
    elif damage=='message-oversize':message['message_bytes']=b'x'*70000
    elif damage=='origin':message['origin_raw_sha256']='bad'
    elif damage=='index':message['record_index']=True
    elif damage=='clock':message['observed_started_ns']=message['observed_finished_ns']+1
    elif damage=='duplicate':messages.append(deepcopy(message))
    elif damage=='messages-wire':messages={}
    else:env['source_after_sha256']='0'*64
    with pytest.raises(ValueError):consumer.review_historical_startup_cause(env,config=config,receipt=receipt,messages=messages,private_key_raw=key)


def test_original_live_parser_and_historical_review_keep_identical_source_event_summary(tmp_path,monkeypatch):
    config,receipt,env,raw,_,_=example(tmp_path,monkeypatch)
    _,summary=initialization_recording.parse_recording(raw,receipt)
    value=consumer.review_historical_startup_cause(env,config=config,receipt=receipt)
    assert summary==value['historical_collection']['facts']['historical_recording_summary']
    assert not summary['physical_process_binding_verified'] and summary['startup_cause_calls']
