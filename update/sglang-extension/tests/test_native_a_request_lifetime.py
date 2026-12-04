"""Read-only real same-cycle request lifetimes; no new engine/GPU execution."""
import json
import os
from pathlib import Path
import pytest
from guard.models import sha256_hex
from guard_sglang.native_a.sglang_reuse_a_request_lifetime import analyze
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract

PINS={'baseline': '87d4fd4af12f9d9fa5e1eb5dc5b057cff77961db6080747da3bfde0cb22625f3', 'candidate': 'd267be1a17dad4a4af44f034936b350e8305ab877cfbbb73d0ea766353cdc5e5'}

@pytest.mark.parametrize('side,version',[('baseline','0.5.22'),('candidate','0.5.23')])
def test_original_r29_cancel_worker_query_and_client_receipt_remain_distinct(side,version):
    path=Path(os.environ['BYUL_A_R29_INPUT_ROOT'])/side/'restored-evidence/LIF-10/request-control.json'
    raw=path.read_bytes();assert sha256_hex(raw)==PINS[side]
    original=json.loads(raw);native=original['native']
    prepared={'version':version,'request_identity':{'lif10':{'native_scheduler_flow_enabled':True,
        'session':native['projection']['session']}}}
    result=evidence_contract('sglang_owned_request_lifetime',prepared,native,original['trials'],'lif10')
    assert set(result['trials'])=={trial['case_id'] for trial in original['trials']}
    assert result['gpu_completion_verified'] is result['actual_worker_consumption_verified'] is False
    for boundaries in result['passive_resource_boundaries'].values():
        assert boundaries['device_completion_verified'] is boundaries['allocator_return_verified'] is False
        assert boundaries['request_exclusive_return_verified'] is boundaries['client_termination_deadline_verified'] is False
        assert all('original_copy_dispatch' not in row for row in boundaries['copy_observations'])
    assert len(original['transport']['client_close_clock_receipts'])==1
    assert result['automatic_retry_observation']['automatic_retry_verified'] is False
    assert sha256_hex(path.read_bytes())==PINS[side]


def test_empty_current_source_does_not_become_a_terminal_or_retry_result():
    result=analyze({'version':'0.5.23','request_identity':{'lif10':{
        'native_scheduler_flow_enabled':True,'session':'a'*32}}},None,[],'lif10')
    assert result['trials']=={} and result['gpu_completion_verified'] is False
    assert result['automatic_retry_observation']['producer_selected'] is False
