"""FORBID selected-probe evidence is not whole-path retry nonoccurrence."""
from copy import deepcopy
from pathlib import Path
import json

import pytest

from guard.adapters.sglang_request_identity_control import _probe_single_dispatch_source, forbid_nonuse_observation
from guard.adapters.sglang_scheduler_flow_analysis import normal_collection_attribution
from guard.executors import stream_probe
from guard.models import sha256_hex
from tests.test_sglang_reuse_a_normal_collection_scope import normal_metadata


def source():
    inner = Path(stream_probe.__file__).read_text(encoding='utf-8')
    prefix = ('import math,os,sys,threading\nlimit=float(sys.argv[1])\n'
        'if not math.isfinite(limit) or not 0 < limit <= 120: sys.exit(124)\n'
        'watchdog=threading.Timer(limit,lambda:os._exit(124))\n'
        'watchdog.daemon=True\nwatchdog.start()\n')
    return prefix + "exec(compile(" + repr(inner) + ",\'guard-stream-probe\',\'exec\'),{\'__name__\':\'__main__\'})\n"


def policy(mode='FORBID'):
    return {'retry_policy_mode': mode, 'retry_limits': {k: None for k in (
        'max_attempts', 'max_overlap_ms', 'max_remaining_ms', 'remaining_anchor',
        'max_return_ms', 'return_anchor', 'max_cost')}, 'retry_max_record_delay_ms': 1000}


def inputs():
    native, trials, analysis = normal_metadata()
    trials[0]['attempt_invocation_hmac_sha256'] = analysis['trial_invocations']['before']
    transport = {'probe_source_sha256': sha256_hex(source().encode()),
        'profile': 'kubernetes-candidate-request-control/1', 'collection_gap': False, 'cleanup_errors': [],
        'requests': [{'id': 'lif10-before', 'outcome': 200, 'capture_complete': True,
                      'binding_verified_before_after': True}]}
    attribution = normal_collection_attribution(native, trials, analysis)
    return trials, native, transport, source(), policy(), attribution


def test_actual_pinned_stdlib_probe_has_one_dispatch_and_no_sdk_in_that_program():
    raw = source()
    # The same wrapped source SHA is present in both preserved R38 transports.
    assert sha256_hex(raw.encode()) == 'a84a47605aa38cb36303acc2b6c5f90e19e217be21cf476445f1b535f455a62d'
    result = _probe_single_dispatch_source(raw, sha256_hex(raw.encode()))
    assert result['source_bound'] is True and result['dispatches_per_prepared_request'] == 1
    assert result['sdk_used_by_selected_probe'] is result['automatic_redispatch_in_selected_probe'] is False


def test_forbid_probe_and_initial_attempt_preserve_missing_layers_and_null_limits():
    args = inputs()
    before = deepcopy(args)
    result = forbid_nonuse_observation(*args)
    assert args == before and result['policy_limits'] == policy()['retry_limits']
    assert result['selected_probe_one_initial_dispatch_observed'] is True
    assert result['same_attempt_initial_assignment_count'] == 1
    assert result['same_attempt_additional_assignments_observed'] == 0
    assert result['request_source_references']['worker_runner']['source_references']
    assert 'SAME_REQUEST_GATEWAY_ROUTE_UNVERIFIED' in result['missing']
    assert result['retry_nonoccurrence_verified'] is result['automatic_retry_verified'] is False
    assert result['whole_scope_complete'] is result['producer_authenticated'] is False


def test_missing_source_identity_does_not_turn_missing_sdk_or_redispatch_data_into_zero():
    args = list(inputs())
    args[3] = None
    result = forbid_nonuse_observation(*args)
    assert result['selected_probe_one_initial_dispatch_observed'] is False
    assert result['selected_probe_source']['sdk_used_by_selected_probe'] is None
    assert result['selected_probe_source']['automatic_redispatch_in_selected_probe'] is None
    assert result['retry_nonoccurrence_verified'] is False


def test_other_policy_mode_is_not_normalized_to_forbid():
    args = list(inputs())
    args[4] = policy('UNRESOLVED')
    result = forbid_nonuse_observation(*args)
    assert result['policy_mode'] == 'UNRESOLVED'
    assert result['missing'] == ['FORBID_POLICY_REQUIRED_FOR_NONUSE_SCOPE']
    assert result['selected_probe_one_initial_dispatch_observed'] is False


def test_explicit_forbid_limits_and_null_cost_are_preserved():
    args = list(inputs())
    actual = {'retry_policy_mode': 'FORBID', 'retry_limits': {'max_attempts': 1,
        'max_cost': None, 'max_overlap_ms': 0, 'max_remaining_ms': 1000, 'max_return_ms': 5000,
        'remaining_anchor': 'RETRY_DECISION', 'return_anchor': 'CALL_START'}, 'retry_max_record_delay_ms': 5000}
    args[4] = deepcopy(actual)
    result = forbid_nonuse_observation(*args)
    assert args[4] == actual and result['policy_limits'] == actual['retry_limits']
    assert result['policy_limits']['max_cost'] is None and result['policy_values_inferred_or_filled'] is False
    assert result['policy_subset_sha256'] and result['full_policy_authority_ref_supplied_by_this_observation'] is False
    assert result['retry_nonoccurrence_verified'] is False


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_existing_single_normal_executor_carries_scoped_nonuse_into_rule_inputs(tmp_path, monkeypatch, version):
    from tests.test_sglang_reuse_a_normal_collection_scope import (
        test_existing_executor_collects_one_normal_attempt_with_an_idle_process,
    )
    test_existing_executor_collects_one_normal_attempt_with_an_idle_process(tmp_path, monkeypatch, version, 'LIF-12')
    artifact = json.loads((tmp_path / 'work/request-control.json').read_bytes())
    result = artifact['forbid_nonuse_observation']
    assert artifact['trials'][0]['forbid_nonuse_observation'] == result
    assert result['selected_probe_one_initial_dispatch_observed'] is True
    assert result['selected_probe_source']['source_bound'] is True
    assert artifact['collection_blocking_gaps'] == []
    assert artifact['automatic_retry_verified'] is result['retry_nonoccurrence_verified'] is False
    assert artifact['whole_scope_complete'] is result['whole_scope_complete'] is False
