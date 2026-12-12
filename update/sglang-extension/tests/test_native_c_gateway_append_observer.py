"""Real own temporary Runtime JSONL appends, no Gateway/engine/issuer."""
from copy import deepcopy
import json
import sys
import time
import pytest
from guard.adapters import vllm_lifecycle_sensor as base
from guard.models import canonical_json
from guard_sglang.native_c import gateway_auth_monitor as helpers
from guard_sglang.native_c.gateway_append_observer import GatewayAppendObserver, join_gateway_append_witness
from guard_sglang.native_c.gateway_record_originals import review_gateway_records
from guard_sglang.obs11_notice_contract import scope_digest
from test_native_c_gateway_record_originals import data


@pytest.mark.parametrize('version', ['0.5.22','0.5.23'])
@pytest.mark.parametrize('state', ['normal','partial','other_instance','wrong_scope','changed_digest','source_gap'])
def test_actual_selected_append_and_child_serialization_match_only_exact_original_lines(tmp_path,version,state,monkeypatch):
    args=data(version,monkeypatch); reviewed=review_gateway_records(**args)
    from serving_runtime.gateway.request_records import RequestRecords
    writer=RequestRecords(tmp_path/'owned-records','2'*32,lambda:None,'sglang')
    other=RequestRecords(tmp_path/'other-own-records','2'*32,lambda:None,'sglang')
    now=time.monotonic_ns(); observer=GatewayAppendObserver(writer,scope_sha256=scope_digest(args['scope']),
        version=version,context=base._context(),window_ns=[now,now+30*10**9],base=base,helpers=helpers)
    original_append=type(writer).append
    assert observer.start()
    try:
        rows=[json.loads(line) for line in args['journal_raw'].splitlines()]
        for row in rows[:1] if state=='partial' else rows:
            assert (other if state=='other_instance' else writer).append(row) is True
    finally:packet=observer.stop()
    assert type(writer).append is original_append and sys.monitoring.get_tool(5) is None
    if state=='wrong_scope':
        packet=deepcopy(packet);packet['scope_sha256']='0'*64
        with pytest.raises(ValueError):join_gateway_append_witness(packet,reviewed,scope=args['scope'])
        return
    if state=='changed_digest':packet=deepcopy(packet);packet['events'][0]['line_sha256']='0'*64
    if state=='source_gap':packet=deepcopy(packet);packet['source_files_unchanged']=False
    joined=join_gateway_append_witness(packet,reviewed,scope=args['scope'])
    assert joined['native_append_trace_matches_selected_gateway_lines'] is (state=='normal')
    if state=='normal':
        raw=(tmp_path/'owned-records/gateway_records.jsonl').read_bytes()
        assert raw==args['journal_raw'] and packet['child_calls']==packet['child_returns']==2
        assert packet['metadata_losses']==0 and packet['open_calls']==0
    assert b'EXAMPLE-PRIVATE' not in canonical_json(packet)
    assert not joined['actual_producer_authenticated'] and not joined['independent_sink_verified']
    assert not joined['physical_storage_effect_verified'] and not joined['whole_check_verified']


def test_unselected_non_Runtime_object_is_rejected_before_attachment(monkeypatch):
    args=data('0.5.23',monkeypatch);now=time.monotonic_ns()
    with pytest.raises(ValueError,match='SELECTED_INSTANCE_REQUIRED'):
        GatewayAppendObserver(object(),scope_sha256=scope_digest(args['scope']),version='0.5.23',
            context=base._context(),window_ns=[now,now+10**9],base=base,helpers=helpers)
    assert sys.monitoring.get_tool(5) is None


@pytest.mark.parametrize('window',[[-2*10**9,-10**9],[1,2]])
def test_expired_or_invalid_window_is_rejected_before_source_attachment(window):
    with pytest.raises(ValueError,match='CURRENT_SELECTION_REQUIRED'):
        GatewayAppendObserver(object(),scope_sha256='a'*64,version='0.5.23',
            context=base._context(),window_ns=window,base=base,helpers=helpers)
    assert sys.monitoring.get_tool(5) is None
