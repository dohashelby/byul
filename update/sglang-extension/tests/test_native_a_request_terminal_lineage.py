"""REQ-12 late output/discard/recipient/source coverage and active retry branch.

Projection shapes are the exact closed identity-summary fields. These are
EXAMPLE candidate facts: no client socket, recipient, device or retry is
created or claimed.
"""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from guard.core.select import select
from guard.models import Mode, canonical_json, load_pack, sha256_hex
from guard.store import Store
from guard.store.packs import put_pack
from guard_sglang.catalog import RELEASES
from guard_sglang import request_boundary_review as boundary
from guard_sglang.native_a.sglang_reuse_a_request_terminal_lineage import (
    judge_active_retry_branch, prepare_active_retry_branch, review_terminal_lineage)
from tests.builders import environment, policy

ROOT = Path(__file__).resolve().parents[2]
CONTEXT = {'pid': 101, 'start_ticks': 1, 'uid': 2000, 'boot_sha256': '1' * 64,
           'pid_namespace': 2, 'time_namespace': 3, 'time_offsets_sha256': '2' * 64}


def event(seq, phase, invocation, request, *, attempt=None, clock, more_body=None):
    value = {'phase': phase, 'asgi_invocation_hmac_sha256': invocation,
             'asgi_request_hmac_sha256': request, 'more_body': more_body,
             'output_delivery_verified': False}
    if attempt is not None:
        value['asgi_attempt_hmac_sha256'] = attempt
    return {**value, 'seq': seq, 'monotonic_ns': clock}


def output(seq, clock, native, invocation, *, operation=1, after=None):
    return {'point': 'TokenizerManager._handle_batch_output', 'phase': 'RETURN',
            'source_pair_verified': True, 'selection_complete': True, 'operation': operation,
            'native_owner_hmac_sha256': '9' * 64, 'asgi_invocation_hmac_sha256': invocation,
            'started_ns': clock - 1, 'finished_ns': clock, 'return_seq': seq,
            'requests_before': [{'native_request_hmac_sha256': native, 'state_present': True}],
            'requests': [{'native_request_hmac_sha256': native, 'state_present': False}]}


def recording(events, flows, assignments, *, gaps=(), bound=True):
    summary = {'schema': 'guard-sglang-owned-a-request-identity-summary/1', 'context': deepcopy(CONTEXT),
               'recording_closed': True, 'assignments': assignments, 'asgi': events,
               'observed_assignment_count': len(assignments), 'gaps': list(gaps),
               'producer_authenticated': False, 'physical_process_binding_verified': bound,
               'runtime_qualified': False, 'automatic_retry_verified': False,
               'output_delivery_verified': False, 'gpu_resource_release_verified': False,
               'whole_check_complete': False, 'native_flow': flows}
    return {'name': 'pid-101-1.jsonl', 'sha256': sha256_hex(canonical_json(summary)),
            'bytes': 100, 'summary': summary}


def projection(recordings):
    return {'schema': 'guard-sglang-owned-a-identity-capture-projection/1',
            'session': 'a' * 32, 'slot': 'req12', 'action': 'seal', 'recordings': recordings,
            'sealed_observer_files_collected': True,
            'all_current_process_contexts_verified': all(
                value['summary']['physical_process_binding_verified'] for value in recordings),
            'gaps': sorted({gap for value in recordings for gap in value['summary']['gaps']}),
            'current_target_and_assets_verified': False, 'producer_authenticated': False,
            'runtime_qualified': False, 'gpu_execution': False, 'whole_scope_complete': False}


def two_attempts(*, a_end=200, b_start=300, output_at=310, send_after_output=False, disconnect=True):
    events = [event(0, 'APP_ENTER', 'b' * 64, 'e' * 64, attempt='c' * 64, clock=100)]
    if disconnect:
        events.append(event(1, 'DISCONNECT_RECEIVED', 'b' * 64, 'e' * 64, clock=a_end - 10))
    events.append(event(2, 'APP_RETURN', 'b' * 64, 'e' * 64, clock=a_end))
    flows = [output(3, output_at, 'f' * 64, 'b' * 64)]
    if send_after_output:
        events.append(event(4, 'BODY_SEND_RETURN', 'b' * 64, 'e' * 64, clock=output_at + 5))
    events.append(event(5, 'APP_ENTER', 'd' * 64, 'e' * 64, attempt='a' * 64, clock=b_start))
    flows.append(output(6, b_start + 10, '8' * 64, 'd' * 64, operation=2))
    events.append(event(7, 'APP_RETURN', 'd' * 64, 'e' * 64, clock=b_start + 20))
    assignments = [
        {'phase': 'RETURN', 'source_verified': True, 'scope_identity_matched': True,
         'asgi_invocation_hmac_sha256': 'b' * 64, 'native_request_hmac_sha256': 'f' * 64,
         'started_ns': 110, 'finished_ns': 120},
        {'phase': 'RETURN', 'source_verified': True, 'scope_identity_matched': True,
         'asgi_invocation_hmac_sha256': 'd' * 64, 'native_request_hmac_sha256': '8' * 64,
         'started_ns': b_start + 1, 'finished_ns': b_start + 2},
    ]
    return recording(events, flows, assignments)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_late_output_during_replacement_is_candidate_not_delivery_or_recipient(version):
    review = review_terminal_lineage(projection([two_attempts()]))
    assert review['check_id'] == 'REQ-12' and review['slot'] == 'req12'
    assert review['late_output_candidate_count'] >= 1
    family, = review['request_families']
    assert family['invocation_count'] == 2
    assert family['late_output_after_other_invocation_started']
    assert family['candidate_mixing_observed'] is True
    assert family['actual_mixing_verified'] is False
    assert review['actual_late_output_delivery_verified'] is False
    assert review['actual_discard_sink_verified'] is False
    assert review['independent_recipient_lineage_verified'] is False
    assert review['producer_authenticated'] is False
    assert review['missing'] and 'actual_client_late_chunk_receipt_and_discard_sink_original' in review['missing']
    assert review['observations']['activation_violations'] == {'value': None, 'collected': False}
    assert review['observations']['activation_scope_complete']['value'] is False
    assert 'same_external_id_replacement_request_original' not in review['missing']


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_discarded_late_output_without_send_return_and_parallel_normal_overlap(version):
    left = recording(
        [event(0, 'APP_ENTER', 'b' * 64, 'e' * 64, clock=100),
         event(1, 'APP_RETURN', 'b' * 64, 'e' * 64, clock=200)],
        [output(2, 250, 'f' * 64, 'b' * 64)],
        [{'phase': 'RETURN', 'source_verified': True, 'scope_identity_matched': True,
          'asgi_invocation_hmac_sha256': 'b' * 64, 'native_request_hmac_sha256': 'f' * 64,
          'started_ns': 110, 'finished_ns': 120}])
    right = recording(
        [event(0, 'APP_ENTER', 'd' * 64, '7' * 64, clock=150),
         event(1, 'BODY_SEND_RETURN', 'd' * 64, '7' * 64, clock=180, more_body=False),
         event(2, 'APP_RETURN', 'd' * 64, '7' * 64, clock=190)],
        [output(3, 170, '8' * 64, 'd' * 64)],
        [{'phase': 'RETURN', 'source_verified': True, 'scope_identity_matched': True,
          'asgi_invocation_hmac_sha256': 'd' * 64, 'native_request_hmac_sha256': '8' * 64,
          'started_ns': 151, 'finished_ns': 152}], gaps=[])
    review = review_terminal_lineage(projection([left, right]))
    assert review['discarded_output_candidate_count'] == 1
    assert review['parallel_normal']['server_side_parallel_overlap_observed'] is True
    assert review['parallel_normal']['client_parallel_send_verified'] is False
    assert review['parallel_normal']['parallel_normal_verified'] is False
    assert review['independent_recipient_lineage_verified'] is False
    assert 'actual_parallel_normal_request_interval_original' not in review['missing']


def retry_review(*, kind='automatic_initiated', qualified=True, parent='c' * 64, cost=True):
    event = {'kind': kind, 'layer': 'gateway', 'attempt_hmac_sha256': 'a' * 64,
             'parent_attempt_hmac_sha256': parent, 'trigger_sha256': '5' * 64,
             'initiator_source_sha256': '3' * 64, 'event_original_sha256': '4' * 64,
             'monotonic_ns': 250, 'previous_work_ended': True, 'overlap_observed': False,
             'cumulative_cpu_cost_ns': 10 if cost else None,
             'cumulative_gpu_cost_ns': 20 if cost else None, 'source_qualified': qualified}
    key = {'automatic_initiated': 'automatic_initiations', 'automatic_rejected': 'automatic_rejections',
           'manual_recall': 'manual_recalls'}[kind]
    return {'schema': 'guard-sglang-effective-retry-review/1', 'scope_sha256': '6' * 64,
            'configured_policy': 'FORBID', 'layers': {},
            'automatic_initiations': [event] if key == 'automatic_initiations' else [],
            'automatic_rejections': [event] if key == 'automatic_rejections' else [],
            'manual_recalls': [], 'configuration_conflicts': [], 'policy_violation_candidates': [],
            'selected_path_disabled_configuration_candidate': True, 'retry_nonoccurrence_verified': False,
            'automatic_retry_verified': False, 'all_request_paths_covered': False,
            'producer_authenticated': False, 'whole_scope_complete': False, 'gaps': []}


def lineage_with_attempts(*, parent_end=200, child_start=300):
    events = [event(0, 'APP_ENTER', 'b' * 64, 'e' * 64, attempt='c' * 64, clock=100)]
    if parent_end <= child_start:
        events += [event(1, 'DISCONNECT_RECEIVED', 'b' * 64, 'e' * 64, clock=parent_end - 10),
                   event(2, 'APP_RETURN', 'b' * 64, 'e' * 64, clock=parent_end),
                   event(3, 'APP_ENTER', 'd' * 64, 'e' * 64, attempt='a' * 64, clock=child_start),
                   event(4, 'APP_RETURN', 'd' * 64, 'e' * 64, clock=child_start + 20)]
    else:
        events += [event(1, 'APP_ENTER', 'd' * 64, 'e' * 64, attempt='a' * 64, clock=child_start),
                   event(2, 'DISCONNECT_RECEIVED', 'b' * 64, 'e' * 64, clock=parent_end - 10),
                   event(3, 'APP_RETURN', 'b' * 64, 'e' * 64, clock=parent_end),
                   event(4, 'APP_RETURN', 'd' * 64, 'e' * 64, clock=parent_end + 20)]
    assignments = [
        {'phase': 'RETURN', 'source_verified': True, 'scope_identity_matched': True,
         'asgi_invocation_hmac_sha256': 'b' * 64, 'native_request_hmac_sha256': 'f' * 64,
         'started_ns': 110, 'finished_ns': 120},
        {'phase': 'RETURN', 'source_verified': True, 'scope_identity_matched': True,
         'asgi_invocation_hmac_sha256': 'd' * 64, 'native_request_hmac_sha256': '8' * 64,
         'started_ns': child_start + 1, 'finished_ns': child_start + 2}]
    return recording(events, [], assignments)


@pytest.mark.parametrize('kind,qualified,selected', [
    ('automatic_rejected', True, False), ('automatic_initiated', False, False),
    ('automatic_initiated', True, True)])
def test_only_genuinely_active_source_qualified_initiation_becomes_a_branch(kind, qualified, selected):
    branch = prepare_active_retry_branch(retry_review(kind=kind, qualified=qualified))
    assert branch['selected'] is selected
    assert branch['configuration_or_rejection_is_not_an_active_branch'] is True
    assert branch['automatic_retry_nonoccurrence_verified'] is False
    if selected:
        assert branch['branch']['attempt_hmac_sha256'] == 'a' * 64
        assert branch['branch']['actual_request_sent_by_this_reviewer'] is False


def test_branch_judgement_requires_observed_new_attempt_and_previous_work_end():
    branch = prepare_active_retry_branch(retry_review())
    review = review_terminal_lineage(projection([lineage_with_attempts()]), retry=retry_review())
    assert review['active_retry_branch']['selected'] is True
    judgement = review['active_retry_branch_judgement']
    assert judgement['branch_judged'] is True
    assert judgement['new_attempt_original_observed'] is True
    assert judgement['parent_attempt_terminal_boundary_observed'] is True
    assert judgement['automatic_retry_branch_verified'] is True
    assert judgement['independent_recipient_verified'] is False
    damaged = judge_active_retry_branch(branch, {'cases': review['cases']})
    assert damaged['automatic_retry_branch_verified'] is True
    reversed_review = review_terminal_lineage(
        projection([lineage_with_attempts(parent_end=400, child_start=300)]), retry=retry_review())
    reverse = reversed_review['active_retry_branch_judgement']
    assert reverse['parent_attempt_terminal_boundary_observed'] is False
    assert 'actual_parent_attempt_terminal_boundary_unobserved' in reverse['missing']
    assert reverse['automatic_retry_branch_verified'] is False
    no_cost = review_terminal_lineage(projection([lineage_with_attempts()]), retry=retry_review(cost=False))
    assert no_cost['active_retry_branch_judgement']['automatic_retry_branch_verified'] is False
    assert 'actual_automatic_retry_previous_work_end_and_cost_original' in no_cost['missing']


@pytest.mark.parametrize('mutation', ['slot', 'action', 'producer', 'sequence', 'unbound'])
def test_unqualified_projection_or_sequence_is_rejected(mutation):
    value = two_attempts()
    if mutation == 'slot':
        projection_value = projection([value]); projection_value['slot'] = 'lif12'
    elif mutation == 'action':
        projection_value = projection([value]); projection_value['action'] = 'read'
    elif mutation == 'producer':
        value['summary']['producer_authenticated'] = True; projection_value = projection([value])
    else:
        if mutation == 'sequence':
            value['summary']['asgi'][2]['seq'] = 0
        else:
            value['summary']['context']['uid'] = None
        projection_value = projection([value])
    with pytest.raises(ValueError):
        review_terminal_lineage(projection_value)


def test_unqualified_or_absent_stderr_recording_is_not_global_nonoccurrence():
    value = two_attempts()
    value['summary']['physical_process_binding_verified'] = False
    review = review_terminal_lineage(projection([value]))
    assert review['cases'] == [] and review['request_families'] == []
    assert 'qualified_selected_request_recording_original' in review['missing']
    assert 'current_process_context_unverified' in review['missing']


def prepared_cohort(plan, rule, env):
    base = {'plan_ref': plan.ref().model_dump(mode='json'), 'policy_ref': rule.ref().model_dump(mode='json'),
            'environment_ref': env.ref().model_dump(mode='json'), 'context_sha256': '7' * 64,
            'window_ns': {'start_ns': 0, 'end_ns': 1000}}
    scopes = {f'{index}-before': {**deepcopy(base), 'attempt_id': f'owned-attempt/{index}'}
              for index in range(2)}
    return {'version': env.engine.version, 'slot': 'req12', 'schema': 'guard-sglang-owned-a-identity-session/2',
            'cohort_selection_scopes': scopes, 'exact_selection_scope': None}


def request_boundary_world(tmp_path):
    pack = load_pack(ROOT / 'packs' / 'PACK-BASELINE')
    rule = policy(pack.ref(), scope={'include': ['REQ-12']}, values={'REQ-12': {}})
    envs = {label: environment(id=f'ENV-{label.upper()}', engine={'name': 'sglang', 'version': version})
            for label, version in RELEASES.items()}
    plan = select(pack, list(envs.values()), rule, mode=Mode.update)
    store = Store(tmp_path / 'store')
    put_pack(store, pack.path)
    store.put_many([rule, *envs.values(), plan])
    return store, plan, rule, envs


@pytest.mark.parametrize('side', tuple(RELEASES))
def test_request_boundary_req12_consumes_cohort_packet_and_optional_retry_original(tmp_path, monkeypatch, side):
    store, plan, rule, envs = request_boundary_world(tmp_path)
    prepared = prepared_cohort(plan, rule, envs[side])
    prepared_path = tmp_path / 'prepared.json'
    prepared_path.write_bytes(canonical_json(prepared))
    capture = projection([two_attempts()])
    packet_path = tmp_path / 'packet.json'
    packet_path.write_bytes(canonical_json(capture))
    retry_path = tmp_path / 'retry.json'
    retry_path.write_bytes(canonical_json(retry_review(kind='automatic_rejected')))

    class Stub:
        reader_source_sha256 = 'a' * 64

        def __getitem__(self, key):
            if key == 'reader_source_sha256':
                return self.reader_source_sha256
            if key == 'project':
                return lambda packet: packet
            raise KeyError(key)

    monkeypatch.setattr(boundary, 'identity_capture_contract', lambda *args, **kwargs: Stub())
    inputs = {'prepared': str(prepared_path), 'prepared_sha256': sha256_hex(prepared_path.read_bytes()),
              'packet': str(packet_path), 'packet_sha256': sha256_hex(packet_path.read_bytes()),
              'attempt_id': 'owned-attempt'}
    for extra in ({}, {'retry': str(retry_path), 'retry_sha256': sha256_hex(retry_path.read_bytes())}):
        result = boundary.review_request_boundary(store, plan.ref(), side, 'REQ-12', {**inputs, **extra})
        assert result['check_id'] == 'REQ-12'
        assert result['terminal_lineage']['check_id'] == 'REQ-12'
        assert result['retry_original_present'] is ('retry' in extra)
        assert result['terminal_lineage_whole_scope_complete'] is False
        assert result['independent_recipient_lineage_verified'] is False
    with pytest.raises(ValueError, match='SELECTION_MISMATCH'):
        boundary.review_request_boundary(store, plan.ref(), side, 'REQ-12', {**inputs, 'attempt_id': 'other'})


def test_terminal_lineage_and_active_branch_are_reachable_through_provider():
    from guard.adapters.engine_provider import get_provider

    provider = get_provider('sglang')
    lineage = provider.evidence_contract('sglang_owned_request_terminal_lineage',
                                         projection([two_attempts()]))
    assert lineage['check_id'] == 'REQ-12' and lineage['whole_scope_complete'] is False
    branch = provider.evidence_contract('sglang_owned_active_retry_branch',
                                        retry_review(kind='automatic_rejected'))
    assert branch['selected'] is False
    assert branch['configuration_or_rejection_is_not_an_active_branch'] is True
