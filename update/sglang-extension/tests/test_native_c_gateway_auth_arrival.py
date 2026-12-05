"""Actual independent file-reader clock; library events remain non-HTTP EXAMPLE."""
import copy,json,subprocess,sys
import pytest
from guard.models import canonical_json
from test_native_c_gateway_auth import record
from guard_sglang.native_c.gateway_auth_collection import gateway_reader,project_gateway_packet
from guard_sglang.native_c.gateway_auth_arrival import selection,review_gateway_arrivals


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exact_original_event_has_independent_reader_interval_without_delivery_or_actor_promotion(version,tmp_path):
    env,pol,original,prepared=record(tmp_path,version)
    child=subprocess.run([sys.executable,'-c',gateway_reader(prepared,env=env,policy=pol)],capture_output=True,timeout=10)
    assert child.returncode==0,child.stderr.decode()
    packet=json.loads(child.stdout);summary,_=project_gateway_packet(packet,prepared,env=env,policy=pol)
    keys=selection(packet,summary);raw=canonical_json(packet)
    reviewed=review_gateway_arrivals(raw,prepared,env=env,policy=pol,event_keys=keys)
    assert len(reviewed['events'])==3 and reviewed['selected_read_intervals_complete']
    for row in reviewed['events']:
        assert row['reader_context']['pid']!=row['source_context']['pid']
        assert row['independent_read_interval_verified'] and row['source_row_stamp_to_read_delay_bounds_ns']['upper']>=0
        assert row['source_row_stamp_to_read_delay_bounds_ns']['upper']>=row['source_row_stamp_to_read_delay_bounds_ns']['lower']>=0
        assert not row['source_gate_observed_real_connection'] and not row['client_http_event_correlation_verified']
        assert not row['original_runtime_push_delivery_verified'] and not row['actual_event_occurrence_verified']
    assert reviewed['record_kind_coverage']==[] and not reviewed['whole_check_verified']
    # Reader metadata is captured by the unchanged program, not sender time.
    assert reviewed['events'][0]['read_interval_ns']=={'start':packet['started_ns'],'end':packet['finished_ns']}
    assert not review_gateway_arrivals(raw,prepared,env=env,policy=pol,event_keys=[])['selected_read_intervals_complete']
    changed=copy.deepcopy(keys);changed[0]['request_sha256']='0'*64
    missing=review_gateway_arrivals(raw,prepared,env=env,policy=pol,event_keys=changed)
    assert missing['events'][0]['state']=='SELECTED_KEY_NOT_UNIQUE_IN_VERIFIED_CUTOFF'
    assert not missing['events'][0]['actual_event_occurrence_verified']
    changed=copy.deepcopy(keys);changed[0]['file_sha256']='0'*64
    with pytest.raises(ValueError,match='SOURCE_FILE_CHANGED'):
        review_gateway_arrivals(raw,prepared,env=env,policy=pol,event_keys=changed)
    with pytest.raises(ValueError,match='SELECTION_DUPLICATE'):
        review_gateway_arrivals(raw,prepared,env=env,policy=pol,event_keys=[keys[0],keys[0]])
    for field in ('pid','time_offsets_sha256'):
        changed=copy.deepcopy(packet);changed['reader_context'][field]=prepared['scope']['context'][field] if field=='pid' else '0'*64
        if field=='pid':changed['reader_context']['start_ticks']=prepared['scope']['context']['start_ticks']
        bad=review_gateway_arrivals(canonical_json(changed),prepared,env=env,policy=pol,event_keys=keys)
        assert not bad['selected_read_intervals_complete']
        assert all('source_row_stamp_to_read_delay_bounds_ns' not in r for r in bad['events'])
