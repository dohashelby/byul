"""OBS-11 dependency notes use the exact sealed result and its outage window."""

from datetime import timedelta

import pytest

from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.core.select import select
from guard.executors.log_collection_gap import DEPENDENCY_ARTIFACT, dependency_projection
from guard.models import Evidence, Mode, SecurityFailureTag, Side, Verdict, canonical_json
from guard.store import Store
from guard.store.bundle import export_bundle, restore_bundle
from guard.store.packs import put_pack
from tests.builders import T0, environment, policy
from tests.test_sglang_record_consumers import PACK


@pytest.mark.parametrize('case,expected', [
    ('missing', 'PASS_WITHHELD'), ('confirmed', 'CONFIRMED_FAILURE_RETAINED'),
    ('other-attempt', 'DEPENDENT_RESULT_UNAVAILABLE'), ('after-recovery', 'DEPENDENT_OUTAGE_WINDOW_UNVERIFIED'),
    ('collected', 'REQUIRED_OBSERVATION_COLLECTED'),
])
def test_same_attempt_dependency_uses_persisted_result_and_can_be_replayed(tmp_path, case, expected):
    store = Store(tmp_path / 'store')
    env, candidate = (environment(id='ENV-' + side) for side in ('BASELINE', 'CANDIDATE'))
    values = {'required_records': ['access'], 'collection_deadline_ms': {'access': 4000},
              'max_clock_uncertainty_ms': {'access': 100}, 'detection_deadline_ms': {'access': 4000},
              'alert_deadline_ms': {'access': 4000}}
    pol = policy(PACK.ref(), scope={'include': ['OBS-01', 'OBS-11']}, values={'OBS-11': values,
        'OBS-01': {'observation_required_events': ['ACCESS_ALLOWED'], 'observation_required_fields': ['run_sha256'],
                   'observation_max_delay_ms': 5000}})
    put_pack(store, PACK.path)
    store.put_many([env, candidate, pol])
    plan = select(PACK, [env, candidate], pol, mode=Mode.update)
    store.put(plan)
    attempt = 'ATTEMPT-DEPENDENCY-EXAMPLE'
    judged_at = T0 + timedelta(seconds=20)
    t0_ms = int(T0.timestamp()) * 1000
    dependency = {'access': {'check_id': 'OBS-01', 'observation': 'required_event_records'}}
    packet = {'schema': 'guard-collection-status/2', 'events': [{'record': 'access', 'event_at_ms': t0_ms,
              'absence_confirmed_through_ms': t0_ms + 10000, 'clock_uncertainty_ms': 50}]}
    payload = canonical_json(dependency_projection(packet, dependency))
    saved = store.put_artifact(payload)
    attachment = {'name': DEPENDENCY_ARTIFACT, 'path': saved.path, 'sha256': saved.sha256, 'bytes': saved.bytes,
                  'collected_at': T0, 'collector': 'log_integrity/EXAMPLE'}
    origin = env.data_origin
    common = dict(created_at=T0, data_origin=origin, refs=[plan.ref(), env.ref()], plan=plan.ref(), environment=env.ref(),
                  side=Side.baseline, normal_control={'attempted': False})
    source = Evidence(id='EVD-OBS11-EXAMPLE', check_id='OBS-11', artifacts=[attachment], **common, execution={
        'status': 'COMPLETED', 'attempt_id': attempt, 'executor': {'name': 'log_integrity', 'version': 'EXAMPLE',
        'config_sha256': 'b' * 64}}).seal()
    observed = {'required_event_records': {'value': [] if case == 'collected' else None, 'collected': case == 'collected'}}
    if case == 'confirmed':
        observed.update(required_event_missing={'value': [{'reason': 'EXAMPLE confirmed'}], 'collected': True},
                        required_event_producer_authenticated={'value': True, 'collected': True})
    shift = 12 if case == 'after-recovery' else 6
    peer = Evidence(id='EVD-OBS01-EXAMPLE', check_id='OBS-01', observations=observed, **common, execution={
        'status': 'COMPLETED', 'attempt_id': 'ATTEMPT-OLDER' if case == 'other-attempt' else attempt,
        'started_at': T0 + timedelta(seconds=shift), 'finished_at': T0 + timedelta(seconds=shift + 1)}).seal()
    store.put_many([source, peer])
    results = judge_plan(store, PACK, plan, judged_at, evidence=[source, peer])
    result = next(row for row in results if row.check_id == 'OBS-01')
    assert result.verdicts.security == Verdict.FAIL
    assert (SecurityFailureTag.CONFIRMED_VIOLATION in result.security_failure_tags) == (case == 'confirmed')
    report = build_report(store, PACK, plan, judged_at, evidence=[source, peer], judged=results, attempt_id=attempt)
    note, = [item for item in report.limitations if item.startswith('OBS-11/baseline ')]
    assert expected in note and 'origin=EXAMPLE' in note
    assert (result.id in note) != (case == 'other-attempt')
    assert next(row for row in report.by_check if row.check_id == 'OBS-01').baseline.result == result.ref()
    assert result.ref() in report.inputs_manifest and source.ref() in report.inputs_manifest
    if case == 'missing':
        store.put(report)
        bundle, restored_path = tmp_path / 'bundle.zip', tmp_path / 'restored'
        export_bundle(store.root, bundle, report_ref=report.ref())
        restore_bundle(bundle, restored_path)
        restored = Store.read_only(restored_path)
        assert restored.resolve(report.ref()) == report
        same = build_report(restored, PACK, plan, judged_at, evidence=[source, peer], judged=results, attempt_id=attempt)
        assert note in same.limitations
