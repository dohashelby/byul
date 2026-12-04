"""Closed normal/idle EXAMPLE files; no engine, retry or injected runtime failure."""
import base64
from copy import deepcopy
import json

import pytest

from guard.adapters.sglang_combined_preparation import candidate_session
from guard.adapters.sglang_request_identity_collection import observation_scope, parse_packet
from guard.models import sha256_hex, utcnow
from tests.test_sglang_request_identity_collection import packet
from tests.test_sglang_request_identity_recording import events, wire


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_closed_idle_process_does_not_erase_frontend_assignment_scope(version):
    _, _, prepared = candidate_session(version)
    document = packet(prepared, 'lif10', 'seal')
    identity = prepared['request_identity']['lif10']
    values = deepcopy(events(identity))
    values[0][1]['context']['pid'] += 1
    idle = [item for item in values if item[0] in {'START', 'MODULE', 'END'}]
    raw = wire(idle)
    context = values[0][1]['context']
    row = deepcopy(document['files'][0])
    row.update(name=f"pid-{context['pid']}-{context['start_ticks']}.jsonl",
        sha256=sha256_hex(raw), bytes=len(raw), wire_b64=base64.b64encode(raw).decode(),
        context_before=context, context_after=deepcopy(context))
    row['identity'][1] += 1;row['identity'][4] = len(raw)
    document['files'].append(row)
    result = parse_packet(document, prepared, slot='lif10', action='seal')
    scope = result['observation_scope']
    assert scope['qualified_candidate_counts']['assignments'] == 1
    absence = scope['file_absence_scope']['request_assignment_unobserved']
    assert absence['recording_names'] == [row['name']]
    assert absence['qualified_collection_event_present'] is True
    assert absence['file_absence_proves_collection_absence'] is False
    # All original source/context/permission checks and raw diagnostics remain.
    assert result['all_current_process_contexts_verified'] is True
    assert 'request_assignment_unobserved' in result['gaps']
    assert 'request_assignment_unobserved' in result['recordings'][1]['summary']['gaps']
    assert result['gpu_execution'] is result['runtime_qualified'] is result['whole_scope_complete'] is False


def records():
    summary = {'recording_closed': True, 'physical_process_binding_verified': True,
        'assignments': [{'source_verified': True, 'scope_identity_matched': True}],
        'native_flow': [{'phase': 'RETURN', 'source_pair_verified': True,
            'selection_complete': True, 'requests': [{'native_request_hmac_sha256': 'a' * 64}]}],
        'scheduler_flow': [], 'gaps': []}
    idle = {**summary, 'assignments': [], 'native_flow': [],
        'gaps': ['request_assignment_unobserved', 'request_native_flow_unobserved']}
    return [{'name': 'normal.jsonl', 'sha256': 'b' * 64, 'bytes': 100, 'summary': summary},
        {'name': 'idle.jsonl', 'sha256': 'c' * 64, 'bytes': 100, 'summary': idle}]


def test_file_absence_and_qualified_native_presence_are_both_retained():
    source = records();before = deepcopy(source)
    scope = observation_scope(source)
    assert source == before
    assert scope['qualified_candidate_counts'] == {'assignments': 1, 'native_flow': 1, 'scheduler_flow': 0}
    assert all(r['qualified_collection_event_present'] for r in scope['file_absence_scope'].values())
    assert scope['recording_gap_sources']['request_native_flow_unobserved'] == ['idle.jsonl']
    assert scope['legacy_gap_union_preserved'] is scope['per_trial_attribution_required'] is True
    for key in ('producer_authenticated', 'actual_worker_consumption_verified', 'device_completion_verified',
                'allocator_return_verified', 'termination_deadline_verified', 'whole_scope_complete'):
        assert scope[key] is False


@pytest.mark.parametrize('boundary', ['recording_closed', 'physical_process_binding_verified'])
def test_unqualified_test_data_is_not_counted_as_observed(boundary):
    source = records();source[0]['summary'][boundary] = False
    scope = observation_scope(source)
    assert not any(scope['qualified_candidate_counts'].values())
    assert not any(r['qualified_collection_event_present'] for r in scope['file_absence_scope'].values())


def test_scheduler_return_is_reported_separately_from_frontend_flow():
    source = records();source[0]['summary']['native_flow'] = []
    source[0]['summary']['scheduler_flow'] = [{'phase': 'RETURN', 'source_pair_verified': True}]
    scope = observation_scope(source)
    assert scope['qualified_candidate_counts'] == {'assignments': 1, 'native_flow': 0, 'scheduler_flow': 1}
    assert scope['file_absence_scope']['request_native_flow_unobserved']['qualified_collection_event_present'] is True


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_existing_normal_control_artifact_exposes_scope_without_promoting_evidence(tmp_path, monkeypatch, version):
    from guard.adapters.engine_provider import get_provider
    from guard.executors import kubernetes_candidate_request_control as implementation
    from guard.executors.registry import build_executor
    from guard.executors.run_binding import effective_values
    from guard.models import DataOrigin
    from tests.test_sglang_request_identity_control import world, PACK, PRIVATE
    env, _, _, cfg, policy, _, runner, calls, _ = world(tmp_path, monkeypatch, version, 'LIF-10',
        include_request_flow=True, include_scheduler_flow=True)
    monkeypatch.setattr(implementation, 'sleep', lambda duration: None)
    executor = build_executor('request_termination', 'kubernetes', {'request_termination': cfg},
        engine='sglang', version=version)
    executor.runner = runner
    _, values = effective_values(PACK.checks['LIF-10'], cfg, env, policy, side='baseline',
        attempt_id='EXAMPLE-r29-observation-scope', issued_at=utcnow())
    draft = executor.run(PACK.checks['LIF-10'], env, values, get_provider('sglang').adapter(), tmp_path / 'work')
    summary = json.loads(draft.artifacts[0].path.read_bytes())
    assert summary['native_observation_scope'] == summary['native']['projection']['observation_scope']
    assert summary['native_observation_scope']['qualified_candidate_counts']['assignments'] == 3
    assert summary['native_observation_scope']['device_completion_verified'] is False
    assert summary['whole_scope_complete'] is summary['worker_gpu_release_verified'] is False
    assert draft.data_origin == DataOrigin.EXAMPLE and calls['http'] == ['before', 'disconnect', 'after']
    assert PRIVATE not in json.dumps(summary)
    from tools.sglang_reuse_a_r29_scope import review
    derived = review(summary)
    assert derived['observation_scope'] == summary['native_observation_scope']
    assert derived['original_missing'] == summary['missing']
    assert derived['original_status_or_gaps_changed'] is derived['new_gpu_execution'] is False
