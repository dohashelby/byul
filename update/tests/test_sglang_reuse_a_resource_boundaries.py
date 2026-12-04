"""Passive normal boundary contracts; own EXAMPLE metadata, no device/engine."""
from copy import deepcopy
import json

import pytest

from guard.adapters.sglang_scheduler_flow_analysis import passive_resource_boundaries
from guard.models import sha256_hex, utcnow
from tests.test_sglang_reuse_a_lifetime_evidence import sample


def rows():
    _, _, result = sample()
    row = result[0]
    row.update(point='SchedulerBatchResultProcessor.process_batch_result_decode',
        forward_step_hmac_sha256='3' * 64,
        native_completion={'kind': 'existing_cuda_copy_done_query', 'status': 'observed',
            'event_hmac_sha256': '4' * 64, 'initialized_handle_observed': True,
            'query_result': True, 'query_started_ns': 11, 'query_finished_ns': 12,
            'copy_source_verified': True, 'added_synchronization': False,
            'allocator_return_verified': False})
    return result


def test_repeated_event_hmac_has_distinct_record_boundaries_without_generation_claim():
    result = rows();second = deepcopy(result[0])
    second.update(operation=9, forward_step_hmac_sha256='5' * 64)
    second['source_reference'].update(call_seq=7, return_seq=8)
    result.append(second);original = deepcopy(result)
    scope = passive_resource_boundaries(result)
    assert result == original
    copies = scope['copy_observations']
    assert len({r['observation_boundary_sha256'] for r in copies}) == 2
    assert all(r['same_event_hmac_other_observation_boundaries'] == 1 for r in copies)
    assert all(r['query']['query_result'] is True and r['event_record_generation_verified'] is False for r in copies)
    assert 'copy_event_hmac_does_not_identify_record_generation' in scope['gaps']
    for key in ('event_record_generation_verified', 'device_completion_verified', 'allocator_return_verified',
                'request_exclusive_return_verified', 'selected_model_revision_verified',
                'client_termination_deadline_verified', 'producer_authenticated', 'added_device_query',
                'added_synchronization', 'whole_scope_complete'):
        assert scope[key] is False


def test_no_existing_resource_events_stays_empty_and_unverified():
    scope = passive_resource_boundaries([])
    assert scope['copy_observations'] == scope['allocator_observations'] == []
    assert scope['gaps'] and scope['whole_scope_complete'] is False


def test_shared_allocator_metadata_is_never_request_exclusive_return():
    result = rows();row = result[0]
    row['allocator_observation_before'] = {'allocator_hmac_sha256': '6' * 64, 'free_page_id_count': 9}
    row['allocator_observation'] = {'allocator_hmac_sha256': '6' * 64, 'free_page_id_count': 10}
    scope = passive_resource_boundaries(result)
    allocation, = scope['allocator_observations']
    assert allocation['after']['free_page_id_count'] - allocation['before']['free_page_id_count'] == 1
    assert allocation['counter_scope'] == 'shared_allocator_boundary'
    assert allocation['allocation_identities_observed'] is allocation['request_exclusive_return_verified'] is False


@pytest.mark.parametrize('qualification', ['source_pair_verified', 'source_reference'])
def test_unqualified_own_test_metadata_cannot_invent_resource_reference(qualification):
    result = rows();result[0][qualification] = False if qualification == 'source_pair_verified' else None
    scope = passive_resource_boundaries(result)
    assert scope['copy_observations'] == [] and scope['device_completion_verified'] is False


def test_observation_bound_is_explicit_without_completeness_claim():
    result = []
    for operation in range(257):
        row = deepcopy(rows()[0]);row['operation'] = operation + 1;result.append(row)
    scope = passive_resource_boundaries(result)
    assert len(scope['copy_observations']) == 256 and scope['truncated'] is True
    assert 'passive_resource_observation_limit' in scope['gaps']


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_existing_normal_control_connects_resource_boundaries_to_trial(tmp_path, monkeypatch, version):
    from guard.adapters.engine_provider import get_provider
    from guard.executors import kubernetes_candidate_request_control as implementation
    from guard.executors.registry import build_executor
    from guard.executors.run_binding import effective_values
    from guard.models import DataOrigin
    from tests.test_sglang_request_identity_control import world, PACK, PRIVATE
    from tools.sglang_reuse_a_r30_contracts import review_evidence
    env, _, _, cfg, policy, _, runner, calls, _ = world(tmp_path, monkeypatch, version, 'LIF-10',
        include_request_flow=True, include_scheduler_flow=True)
    monkeypatch.setattr(implementation, 'sleep', lambda duration: None)
    executor = build_executor('request_termination', 'kubernetes', {'request_termination': cfg},
        engine='sglang', version=version)
    executor.runner = runner
    _, values = effective_values(PACK.checks['LIF-10'], cfg, env, policy, side='baseline',
        attempt_id='EXAMPLE-r30-resource-boundaries', issued_at=utcnow())
    draft = executor.run(PACK.checks['LIF-10'], env, values, get_provider('sglang').adapter(), tmp_path / 'work')
    path = draft.artifacts[0].path;digest = sha256_hex(path.read_bytes());summary = json.loads(path.read_bytes())
    assert calls['http'] == ['before', 'disconnect', 'after'] and draft.data_origin == DataOrigin.EXAMPLE
    for trial in summary['trials']:
        scope = trial['passive_resource_boundaries']
        assert scope == passive_resource_boundaries(trial['scheduler_flow_candidates'])
        assert scope['added_synchronization'] is scope['device_completion_verified'] is False
    derived = review_evidence(path)
    assert derived['trials'] == {t['case_id']: t['passive_resource_boundaries'] for t in summary['trials']}
    assert derived['sha256'] == digest == sha256_hex(path.read_bytes())
    assert summary['whole_scope_complete'] is False and PRIVATE not in json.dumps(summary)


def test_source_inventory_records_existing_calls_without_executing_source():
    from tools.sglang_reuse_a_r30_contracts import inventory
    raw = b'class Result:\n def copy_to_cpu(self):\n  self.copy_done.record()\n'
    item, = inventory(raw)
    assert item['point'] == 'Result.copy_to_cpu'
    assert item['calls'] == [{'line': 3, 'callee': 'self.copy_done.record'}]
