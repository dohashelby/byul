"""Normal initial EXAMPLE collection with idle files; no engine or new request."""
import base64
from copy import deepcopy
import json

import pytest

from guard.adapters.sglang_scheduler_flow_analysis import (
    _source_reference, _request_lifetime_evidence, normal_collection_attribution,
)
from guard.executors.kubernetes_candidate_request_control import candidate_native_collection_gaps
from guard.models import ExecStatus, canonical_json, sha256_hex
from tests.test_sglang_reuse_a_lifetime_evidence import sample

ABSENCE = ['request_assignment_unobserved', 'request_native_flow_unobserved']


def normal_metadata():
    records, trial, rows = sample()
    frontend = records[0]
    summary = frontend['summary']
    assignment = summary['assignments'][0]
    assignment.update(started_ns=20, finished_ns=21, native_owner_hmac_sha256='9' * 64)
    trial.update(normal_shape_verified=True, capture_complete=True, binding_verified_before_after=True,
                 outcome=200, expected_attempt_hmac_sha256='3' * 64)
    summary['asgi'][0]['asgi_attempt_hmac_sha256'] = '3' * 64
    summary['asgi'].append({**summary['asgi'][0], 'phase': 'APP_RETURN', 'seq': 8, 'monotonic_ns': 100})
    summary.update(gaps=[], native_flow=[dict(point='TokenizerManager._handle_batch_output', phase='RETURN',
        source_pair_verified=True, selection_complete=True, native_owner_hmac_sha256='9' * 64,
        asgi_invocation_hmac_sha256=None, started_ns=50, finished_ns=60, call_seq=5, return_seq=6,
        requests=[{'native_request_hmac_sha256': 'e' * 64}])], scheduler_flow=[])
    worker = deepcopy(frontend)
    worker['summary']['context']['pid'] += 10
    worker['name'] = 'pid-11-2.jsonl'
    worker['summary'].update(assignments=[], asgi=[], native_flow=[], scheduler_flow=[
        {'phase': 'RETURN', 'source_pair_verified': True}], gaps=[])
    worker['sha256'] = '6' * 64
    records.append(worker)
    runner = rows[0]
    runner.update(process_context=worker['summary']['context'], parent_encloses_call=True,
        started_ns=30, finished_ns=40, source_reference=_source_reference(worker, call_seq=5, return_seq=6))
    rows.append({**runner, 'point': 'TpModelWorker.forward_batch_generation', 'operation': 7,
        'parent_operation': None, 'started_ns': 25, 'finished_ns': 45,
        'source_reference': _source_reference(worker, call_seq=4, return_seq=7)})
    idle = deepcopy(worker)
    idle['summary']['context']['pid'] += 10
    idle['name'] = 'pid-21-2.jsonl'
    idle['sha256'] = '7' * 64
    idle['summary'].update(scheduler_flow=[], gaps=list(ABSENCE))
    records.append(idle)
    native = {'container_identity_stable': True, 'projection': {'action': 'seal',
        'sealed_observer_files_collected': True, 'recordings': records}}
    analysis = {'trial_invocations': {'before': 'd' * 64}, 'trials': {'before': rows},
        'request_lifetime_evidence': {'before': _request_lifetime_evidence(records, trial, rows, 'd' * 64)}}
    return native, [trial], analysis


def test_same_attempt_source_references_explain_idle_files_without_changing_legacy_gaps():
    native, trials, analysis = normal_metadata()
    before = deepcopy((native, trials, analysis))
    result = normal_collection_attribution(native, trials, analysis)
    assert result['all_normal_boundaries_observed'] is True and result['first_unobserved_stage'] is None
    assert list(result['stages']) == ['asgi_attempt', 'tokenizer_assignment', 'worker_runner', 'native_output_processing']
    sources = {r['name']: r['sha256'] for r in native['projection']['recordings']}
    for stage in result['stages'].values():
        assert stage['candidate_boundary_observed'] is True
        assert all(sources[r['recording_name']] == r['recording_sha256'] for r in stage['source_references'])
    assert result['file_local_absence_gaps'] == ABSENCE
    assert candidate_native_collection_gaps(ABSENCE, result, normal_only=True) == ([], ABSENCE)
    assert candidate_native_collection_gaps(ABSENCE, result) == (ABSENCE, ABSENCE)
    assert (native, trials, analysis) == before
    assert result['automatic_retry_verified'] is result['actual_client_receipt_verified'] is False
    assert result['device_completion_verified'] is result['allocator_return_verified'] is result['whole_scope_complete'] is False


@pytest.mark.parametrize('unavailable,stage', [
    ('http_capture', 'normal_initial_request'), ('closed_collection', 'closed_collection'),
    ('worker', 'worker_runner'), ('native_output', 'native_output_processing'),
])
def test_unavailable_normal_boundary_remains_an_explicit_collection_blocker(unavailable, stage):
    native, trials, analysis = normal_metadata()
    if unavailable == 'http_capture': trials[0]['capture_complete'] = False
    if unavailable == 'closed_collection': native['projection']['sealed_observer_files_collected'] = False
    if unavailable == 'worker': analysis['trials']['before'] = []
    if unavailable == 'native_output': native['projection']['recordings'][0]['summary']['native_flow'] = []
    result = normal_collection_attribution(native, trials, analysis)
    assert result['first_unobserved_stage'] == stage and result['all_normal_boundaries_observed'] is False
    assert candidate_native_collection_gaps(ABSENCE, result, normal_only=True) == (ABSENCE, ABSENCE)


def test_unrelated_collection_gap_is_not_reclassified_by_complete_normal_observations():
    result = normal_collection_attribution(*normal_metadata())
    gaps = [*ABSENCE, 'source_module_unverified']
    blockers, legacy = candidate_native_collection_gaps(gaps, result, normal_only=True)
    assert blockers == ['source_module_unverified'] and set(legacy) == set(gaps)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('check', ['LIF-12', 'REQ-12'])
def test_existing_executor_collects_one_normal_attempt_with_an_idle_process(tmp_path, monkeypatch, version, check):
    from tests import test_sglang_reuse_a_normal_attempt as normal
    from tests import test_sglang_request_identity_control as shared
    from tests.test_sglang_request_identity_recording import wire as original_wire, events
    from guard.executors.kubernetes_candidate_request_control import KubernetesCandidateRequestControlExecutor

    # Keep the synthetic frontend/worker in one normal clock interval. The
    # old shared fixture places its worker after APP_RETURN; it predates this
    # stronger interval contract. Only this test's generated wire is adapted.
    def normal_wire(records, **kwargs):
        if not any(event == 'SG_IDENTITY_ASGI' for event, _ in records):
            return original_wire(records, **kwargs)
        previous, lines = '0' * 64, []
        after_assignment = False
        for seq, (event, payload) in enumerate(records):
            if event == 'SG_ASSIGNMENT' and payload['phase'] == 'RETURN': after_assignment = True
            timestamp = (3000 if event == 'SG_IDENTITY_ASGI' and payload['phase'] == 'APP_RETURN'
                         else 3001 if event == 'END' else 2000 + seq if after_assignment and event != 'SG_ASSIGNMENT'
                         else 100 + seq)
            line = canonical_json({'seq': seq, 'event': event, 'payload': payload,
                'previous_sha256': previous, 'monotonic_ns': timestamp}) + b'\n'
            lines.append(line)
            previous = sha256_hex(line)
        return b''.join(lines)

    monkeypatch.setattr(shared, 'wire', normal_wire)
    original_world = normal.world

    def world(*args, **kwargs):
        result = list(original_world(*args, **kwargs))
        runner, prepared = result[6], result[2]
        slot = check.lower().replace('-', '')

        def with_idle(argv, **options):
            response = runner(argv, **options)
            if 'stdout_bytes' not in response: return response
            try: document = json.loads(response['stdout_bytes'])
            except (ValueError, UnicodeError): return response
            if type(document) is not dict or 'files' not in document: return response
            values = deepcopy(events(prepared['request_identity'][slot])[:3])
            context = values[0][1]['context']
            context['pid'] += 1000
            raw = original_wire(values + [('END', {'reason': 'SEALED'})])
            idle = deepcopy(document['files'][0])
            idle.update(name=f"pid-{context['pid']}-{context['start_ticks']}.jsonl", bytes=len(raw),
                sha256=sha256_hex(raw), wire_b64=base64.b64encode(raw).decode(),
                context_before=context, context_after=deepcopy(context))
            idle['identity'][1] += 1000
            idle['identity'][4] = len(raw)
            document['files'].append(idle)
            return {**response, 'stdout_bytes': canonical_json(document)}

        result[6] = with_idle
        return tuple(result)

    monkeypatch.setattr(normal, 'world', world)
    original_run = KubernetesCandidateRequestControlExecutor.run
    drafts = []

    def capture(self, *args, **kwargs):
        draft = original_run(self, *args, **kwargs)
        drafts.append(draft)
        return draft

    monkeypatch.setattr(KubernetesCandidateRequestControlExecutor, 'run', capture)
    normal.test_only_existing_initial_normal_request_reaches_control_and_collection(tmp_path, monkeypatch, version, check)
    draft, = drafts
    artifact = json.loads(draft.artifacts[0].path.read_bytes())
    assert draft.status == ExecStatus.COMPLETED and artifact['collection_blocking_gaps'] == []
    assert artifact['normal_collection_attribution']['all_normal_boundaries_observed'] is True
    assert set(ABSENCE) <= set(artifact['missing'])
    assert draft.observations['activation_missing'].value == artifact['missing']
    assert draft.observations['activation_scope_complete'].value is False
    assert draft.observations['activation_scope_complete'].collected is True
    assert artifact['whole_scope_complete'] is artifact['automatic_retry_verified'] is artifact['late_output_delivery_verified'] is False
