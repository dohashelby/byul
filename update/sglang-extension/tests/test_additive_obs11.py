"""Archived OBS-11 supplemental reporting without changing Guard reports."""
from datetime import timedelta
import json
from pathlib import Path

import pytest

from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.core.select import select
from guard.models import Evidence, Mode, SecurityFailureTag, Side, Verdict, canonical_json, load_pack, sha256_hex
from guard.store import Store
from guard.store.bundle import export_bundle, restore_bundle
from guard.store.packs import put_pack
from guard_sglang.native_c.collection_capture import VerifiedCapture
from guard_sglang.obs11_dependencies import review_report
from guard_sglang.obs11_originals import (
    ARTIFACT as WITNESS_ARTIFACT, CAPTURE_ROLES, DEPENDENT_EVENT_ARTIFACT,
    DEPENDENCY_ARTIFACT, STATUS_ORIGINAL_ARTIFACT, dependency_projection, receipt_artifact,
)
from tests.builders import T0, environment, policy

PACK = load_pack(Path(__file__).resolve().parents[2] / "packs" / "PACK-BASELINE")


@pytest.mark.parametrize('case,expected', [
    ('missing', 'PASS_WITHHELD'), ('confirmed', 'CONFIRMED_FAILURE_RETAINED'),
    ('other-attempt', 'DEPENDENT_RESULT_UNAVAILABLE'), ('after-recovery', 'DEPENDENT_OUTAGE_WINDOW_UNVERIFIED'),
    ('collected', 'REQUIRED_OBSERVATION_COLLECTED'),
    ('extra-result-in-manifest', 'PASS_WITHHELD'),
    ('original-matched', 'PASS_WITHHELD'),
    ('original-other-timeline', 'COLLECTION_DEPENDENCY_ARTIFACT_UNVERIFIED'),
    ('witness-matched', 'collection_live_witness_receipts=VERIFIED'),
    ('witness-issuer', 'collection_live_witness_receipts=VERIFIED'),
    ('witness-access-only', 'collection_live_witness_scope=access'),
    ('witness-other-record-clock', 'collection_live_witness_scope=access'),
    ('witness-other-receipt', 'COLLECTION_WITNESS_RECEIPTS_UNVERIFIED'),
    ('witness-other-result', 'collection_live_witness_dependency=UNVERIFIED'),
    ('witness-other-event', 'collection_live_witness_dependency=UNVERIFIED'),
])
def test_same_attempt_dependency_uses_persisted_result_and_can_be_replayed(tmp_path, case, expected):
    store = Store(tmp_path / 'store')
    env, candidate = (environment(id='ENV-' + side, engine={'name': 'sglang', 'version': version})
                      for side, version in (('BASELINE', '0.5.22'), ('CANDIDATE', '0.5.23')))
    records = (['access', 'request', 'policy', 'execution', 'result']
               if case in {'witness-access-only', 'witness-other-record-clock'} else ['access'])
    values = {'required_records': records, 'collection_deadline_ms': dict.fromkeys(records, 4000),
              'max_clock_uncertainty_ms': dict.fromkeys(records, 100), 'detection_deadline_ms': dict.fromkeys(records, 4000),
              'alert_deadline_ms': dict.fromkeys(records, 4000)}
    if case == 'witness-other-record-clock':
        values['max_clock_uncertainty_ms']['policy'] = 55
    witness_case = case.startswith('witness-')
    check_id, observation = ('PLT-09', 'record_transport_trials') if witness_case else ('OBS-01', 'required_event_records')
    dependent_values = ({'record_transport_segments': ['engine-collector'], 'record_tls_required_segments': ['engine-collector']}
                        if witness_case else {'observation_required_events': ['ACCESS_ALLOWED'],
                        'observation_required_fields': ['run_sha256'], 'observation_max_delay_ms': 5000})
    pol = policy(PACK.ref(), scope={'include': [check_id, 'OBS-11']}, values={'OBS-11': values, check_id: dependent_values})
    put_pack(store, PACK.path)
    store.put_many([env, candidate, pol])
    plan = select(PACK, [env, candidate], pol, mode=Mode.update)
    store.put(plan)
    attempt = 'ATTEMPT-DEPENDENCY-EXAMPLE'
    judged_at = T0 + timedelta(seconds=20)
    t0_ms = int(T0.timestamp()) * 1000
    dependency = {'access': {'check_id': check_id, 'observation': observation}}
    packet = {'schema': 'guard-collection-status/2', 'session': 'a' * 32, 'environment_ref': env.ref().model_dump(mode='json'),
              'events': [{'record': 'access', 'event_at_ms': t0_ms, 'arrived_at_ms': t0_ms + 15000,
                          'gap_marked_at_ms': None, 'alert_at_ms': None, 'dependent_result': None,
                          'clock_uncertainty_ms': 50, 'absence_confirmed_through_ms': t0_ms + 10000,
                          'collector_storage_error_at_ms': t0_ms, 'collector_recovered_at_ms': t0_ms + 15000}]}
    if case == 'witness-other-record-clock':
        dependency['policy'] = dependency['access']
        packet['events'].append({**packet['events'][0], 'record': 'policy'})
    payload = canonical_json(dependency_projection(packet, dependency))
    saved = store.put_artifact(payload)
    attachment = {'name': DEPENDENCY_ARTIFACT, 'path': saved.path, 'sha256': saved.sha256, 'bytes': saved.bytes,
                  'collected_at': T0, 'collector': 'log_integrity/EXAMPLE'}
    artifacts = [attachment]
    has_original = witness_case or case in {'original-matched', 'original-other-timeline'}
    if has_original:
        if case == 'original-other-timeline':
            packet['events'][0]['absence_confirmed_through_ms'] += 1
        original = store.put_artifact(json.dumps(packet, indent=2).encode())
        artifacts.append({**attachment, 'name': STATUS_ORIGINAL_ARTIFACT, 'path': original.path,
                          'sha256': original.sha256, 'bytes': original.bytes})
    origin = env.data_origin
    common = dict(created_at=T0, data_origin=origin, refs=[plan.ref(), env.ref()], plan=plan.ref(), environment=env.ref(),
                  side=Side.baseline, normal_control={'attempted': False})
    observed = {observation: {'value': [] if case == 'collected' else None, 'collected': case == 'collected'}}
    if case == 'confirmed':
        observed.update(required_event_missing={'value': [{'reason': 'EXAMPLE confirmed'}], 'collected': True},
                        required_event_producer_authenticated={'value': True, 'collected': True})
    shift = 12 if case == 'after-recovery' else 6
    scope_sha, event_key = '5' * 64, '6' * 64
    peer_artifacts = []
    if witness_case:
        event = store.put_artifact(canonical_json({'schema': 'guard-collection-event-dependency/1',
            'scope_sha256': scope_sha, 'record': 'access', 'event_key': '7' * 64 if case == 'witness-other-event' else event_key,
            'observation': observation, 'source_read_state': 'EVENT_ABSENT_IN_VERIFIED_JOURNAL'}))
        peer_artifacts.append({**attachment, 'name': DEPENDENT_EVENT_ARTIFACT, 'path': event.path,
                               'sha256': event.sha256, 'bytes': event.bytes})
    peer = Evidence(id='EVD-PEER-EXAMPLE', check_id=check_id, observations=observed, artifacts=peer_artifacts, **common, execution={
        'status': 'COMPLETED', 'attempt_id': 'ATTEMPT-OLDER' if case == 'other-attempt' else attempt,
        'started_at': T0 + timedelta(seconds=shift), 'finished_at': T0 + timedelta(seconds=shift + 1)}).seal()
    store.put(peer)
    claims = {}
    if witness_case:
        peer_result, = judge_plan(store, PACK, plan, judged_at, evidence=[peer])
        whole_scope = case not in {'witness-access-only', 'witness-other-record-clock'}
        claims = {key: {'value': whole_scope, 'collected': True} for key in
                  ('collection_producer_authenticated', 'collection_independent_event_verified')}
        captures = []
        status_original_sha = original.sha256
        for role in CAPTURE_ROLES:
            receipt = store.put_artifact(canonical_json({'example_role': role}))
            artifacts.append({**attachment, 'name': receipt_artifact(role), 'path': receipt.path,
                              'sha256': receipt.sha256, 'bytes': receipt.bytes})
            captures.append({'role': role, 'verification_receipt_sha256':
                             'a' * 64 if case == 'witness-other-receipt' else receipt.sha256,
                             'source_sha256': 'b' * 64, 'boot_sha256': 'd' * 64})
        witness = {**dict.fromkeys(claims, whole_scope), 'data_origin': 'EXAMPLE', 'clock_uncertainty_ms': 60,
                   'access_producer_authenticated': True, 'access_independent_event_verified': True, 'supported_records': ['access'],
                   'scope_sha256': scope_sha, 'request_matches': [{'record': 'access', 'case': 'outage', 'event_key': event_key}],
                   'status_original_sha256': original.sha256, 'verified_producer_captures': captures}
        review = {'witness': witness, 'review_sha256': sha256_hex(canonical_json(witness)), 'attempt_id': attempt,
                  'dependent_evidence': peer.ref().model_dump(mode='json'),
                  'dependent_result': (peer.ref() if case == 'witness-other-result' else peer_result.ref()).model_dump(mode='json'),
                  'dependent_result_as_of': judged_at.isoformat(), 'dependencies': {'access': 'PASS_WITHHELD'}}
        saved_review = store.put_artifact(canonical_json(review))
        artifacts.append({**attachment, 'name': WITNESS_ARTIFACT, 'path': saved_review.path,
                          'sha256': saved_review.sha256, 'bytes': saved_review.bytes})
    source = Evidence(id='EVD-OBS11-EXAMPLE', check_id='OBS-11', artifacts=artifacts, **common, observations=claims,
                      execution={'status': 'COMPLETED', 'attempt_id': attempt, 'executor': {'name': 'log_integrity',
                                 'version': 'EXAMPLE', 'config_sha256': 'b' * 64}}).seal()
    store.put(source)
    role_issuers = None
    if case == 'witness-issuer':
        role_issuers = {source.id: {capture['role']: VerifiedCapture(
            scope_sha, capture['role'], frozenset((status_original_sha,
                capture['verification_receipt_sha256'])),
            sha256_hex(capture['role'].encode()), 'd' * 64, 'b' * 64,
            capture['verification_receipt_sha256']) for capture in captures}}
    results = judge_plan(store, PACK, plan, judged_at, evidence=[source, peer])
    result = next(row for row in results if row.check_id == check_id)
    assert result.verdicts.security == Verdict.FAIL
    assert (SecurityFailureTag.CONFIRMED_VIOLATION in result.security_failure_tags) == (case == 'confirmed')
    cited_evidence = [source] if case == 'other-attempt' else [source, peer]
    cited_results = [row for row in results if row.evidence in [evd.ref() for evd in cited_evidence]]
    report = build_report(store, PACK, plan, judged_at, evidence=cited_evidence,
                          judged=cited_results, attempt_id=attempt)
    assert not any(item.startswith('OBS-11/baseline ') for item in report.limitations)
    if case == 'extra-result-in-manifest':
        alternative = result.model_copy(update={
            'revision': result.revision + 1, 'reasons': [*result.reasons, 'EXAMPLE alternate review'],
        }).seal()
        store.put(alternative)
        report = report.model_copy(update={
            'inputs_manifest': [*report.inputs_manifest, alternative.ref()],
            'refs': [*report.refs, alternative.ref()],
        }).seal()
    store.put(report)
    supplement = review_report(store, report.ref(), role_issuers=role_issuers)
    notes = supplement['dependency_notes']
    note = notes[-1]
    assert any(expected in item for item in notes)
    if case == 'extra-result-in-manifest':
        assert f"result={alternative.id}@{alternative.revision}" not in note
        assert f"result={result.id}@{result.revision}" in note
    if witness_case:
        assert any('collection_live_witness_receipts=VERIFIED' in item for item in notes) == (
            case in {'witness-matched', 'witness-issuer', 'witness-access-only', 'witness-other-record-clock'})
        dependency, = (row for row in supplement['dependencies'] if row['record'] == 'access')
        assert dependency['source_evidence'] == source.ref().model_dump(mode='json')
        assert dependency['evidence'] == peer.ref().model_dump(mode='json')
        assert dependency['result'] == peer_result.ref().model_dump(mode='json')
        assert dependency['same_attempt'] is True
        assert supplement['source_report'] == report.ref().model_dump(mode='json')
    if case == 'witness-issuer':
        assert supplement['actual_issuer_verified'] is True
        assert any('collection_live_witness_issuer=VERIFIED' in item for item in notes)
    else:
        assert supplement['actual_issuer_verified'] is False
    if case == 'witness-other-record-clock':
        policy_note, = (item for item in notes if ' record=policy ' in item)
        assert 'PASS_WITHHELD' in policy_note
        assert 'collection_live_witness' not in policy_note
    if case == 'witness-access-only':
        assert source.observations['collection_producer_authenticated'].value is False
        assert next(row for row in results if row.check_id == 'OBS-11').verdicts.security == Verdict.FAIL
    if case == 'original-other-timeline':
        assert 'PASS_WITHHELD' not in note and result.id not in note
    else:
        assert 'origin=EXAMPLE' in note
        assert (result.id in note) != (case == 'other-attempt')
    assert ('collection_status_original=VERIFIED' in note) == (has_original and case != 'original-other-timeline')
    if case != 'other-attempt':
        assert next(row for row in report.by_check if row.check_id == check_id).baseline.result == result.ref()
        assert result.ref() in report.inputs_manifest
    else:
        assert result.ref() not in report.inputs_manifest
    assert source.ref() in report.inputs_manifest
    if case in {'missing', 'original-matched', 'witness-matched'}:
        bundle, restored_path = tmp_path / 'bundle.zip', tmp_path / 'restored'
        export_bundle(store.root, bundle, report_ref=report.ref())
        restore_bundle(bundle, restored_path)
        restored = Store.read_only(restored_path)
        assert restored.resolve(report.ref()) == report
        assert note in review_report(restored, report.ref())['dependency_notes']
