"""Closed EXAMPLE activity shapes -> original Guard graph; no observer install."""
from copy import deepcopy
from pathlib import Path
import base64
import pytest

from guard.models import Evidence, canonical_json, sha256_hex, load_pack
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from guard.store.packs import put_pack
from tests.builders import ROOT, T0, environment, policy
from guard_sglang.native_c.trial_scope import MODEL_ID, MODEL_REVISION
from guard_sglang.native_c.usage_selection import prepare_exporter_selection
from guard_sglang.native_c.usage_activity import prepare_usage_activity
from guard_sglang.native_c import usage_activity_sensor as sensor
from guard_sglang.native_c.sglang_response_recording import canonical
from guard_sglang.native_c.usage_activity_execution import PROFILE
from guard_sglang.native_c.usage_activity_bound import bound_file_activity_executor, review_bound_file_activity_report, ARTIFACT


def packet(prepared, state):
    # Explicit structural fixtures, never represented as actual engine records.
    context = {'pid': 17, 'start_ticks': 19, 'uid': 1000, 'boot_sha256': 'a' * 64,
        'pid_namespace': 21, 'time_namespace': 22, 'time_offsets_sha256': 'b' * 64}
    s = prepared['scope']; assets = prepared['assets']
    events = [('START', {'schema': 'guard-sglang-usage-activity/1', 'scope_sha256': prepared['scope_sha256'],
        'session': s['activity_session'], 'settings_sha256': assets['usage-activity-settings.json']['sha256'],
        'sensor_sha256': assets['usage-activity-sensor.py']['sha256'], 'context': context,
        'producer_authenticated': False, 'report_scope': s['report_scope']}),
        ('USAGE_ACTIVITY_SOURCE', {'module': sensor.MODULE, 'source_sha256': sensor.SOURCE_SHA256,
            'code_sha256': {p: 'c' * 64 for p in sensor.POINTS}, 'module_code_sha256': 'd' * 64,
            'whole_module_code_verified': False, 'producer_authenticated': False}),
        ('USAGE_ACTIVITY_MODULE_VERIFIED', {'module': sensor.MODULE, 'source_sha256': sensor.SOURCE_SHA256,
            'code_sha256': 'd' * 64, 'producer_authenticated': False})]
    points = [] if state == 'zero' else ['manager_init', 'manager_enabled']
    if state == 'write_called': points.append('manager_write')
    for op, point in enumerate(points, 1):
        for phase in ('CALL', 'RETURN'):
            events.append(('USAGE_ACTIVITY', {'operation': op, 'point': point, 'phase': phase,
                'manager_hmac_sha256': 'e' * 64, 'constructor_return_observed': point != 'manager_init' or phase == 'RETURN',
                'settings': {'export_metrics_to_file': False, 'directory_configured': False, 'snapshot_complete': True},
                'selection': {'count': 0, 'file_exporters': 0, 'other_exporters': 0},
                'enabled_decision': False if point == 'manager_enabled' and phase == 'RETURN' else None,
                'whole_module_code_verified': True, 'wall_time_ns': 100,
                'producer_authenticated': False, 'file_or_network_effect_verified': False, 'all_reporting_paths_observed': False}))
    events.extend([('USAGE_ACTIVITY_ACCOUNTING', {'calls': len(points), 'returns': len(points),
        'metadata_failures': int(state == 'loss'), 'unbound_calls': 0, 'bound_reached': False,
        'open_calls': 0, 'source_code_unchanged': True, 'tool_still_owned': True, 'producer_authenticated': False}),
        ('END', {'reason': 'SEALED'})])
    raw = b''; previous = '0' * 64
    for seq, (event, payload) in enumerate(events):
        line = canonical({'seq': seq, 'event': event, 'payload': payload, 'monotonic_ns': seq + 10, 'previous_sha256': previous})
        previous = sha256_hex(line); raw += line
    return {'schema': 'guard-sglang-usage-activity-capture/1', 'session': s['activity_session'],
        'settings_sha256': assets['usage-activity-settings.json']['sha256'], 'action': 'seal',
        'sealed_marker_verified': True, 'directory_identity': [1, 2, 1000, 0o40700, 0, 0, 0],
        'reader_context': {**context, 'pid': 18}, 'started_ns': 40, 'finished_ns': 100,
        'files': [{'name': 'pid-17-19.jsonl', 'sha256': '0' * 64 if state == 'raw_changed' else sha256_hex(raw),
            'bytes': len(raw), 'identity': [1, 3, 1000, 0o100600, len(raw), 0, 0],
            'wire_b64': base64.b64encode(raw).decode(), 'context_before': context, 'context_after': context,
            'same_executable_before': True, 'same_executable_after': True}], 'producer_authenticated': False}


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('state', ['complete', 'zero', 'loss', 'write_called', 'wrong_attempt', 'missing_scope', 'claimed_absence', 'raw_changed', 'retained_review'])
def test_same_attempt_activity_source_loss_windows_replay_without_global_absence_promotion(tmp_path, version, state, monkeypatch):
    pack = load_pack(ROOT / 'packs/PACK-BASELINE'); check = pack.checks['OBS-04']
    env = environment(engine={'name': 'sglang', 'version': version}, model={'id': MODEL_ID, 'revision': MODEL_REVISION},
        runtime={'gpu_count': 1, 'gpu_model': 'L4', 'tp_size': 1, 'pp_size': 1, 'dp_size': 1})
    values = {'usage_allowed': False, 'usage_report_paths': [], 'usage_settings_fresh_process': True}
    pol = policy(pack.ref(), scope={'include': ['OBS-04']}, values={'OBS-04': values}); plan = select(pack, [env], pol)
    attempt = 'EXAMPLE-bound-file-activity'; target = {'schema': 'guard-kubernetes-request-binding-target/1',
        'environment_ref': env.ref().model_dump(mode='json')}; target_sha = sha256_hex(canonical_json(target))
    _, selection = prepare_exporter_selection(version, '1' * 32)
    _, prepared = prepare_usage_activity(env=env, policy=pol, selection_prepared=selection, activity_session='2' * 32,
        plan_sha256=plan.ref().sha256, target_sha256=target_sha, attempt_sha256=sha256_hex(attempt.encode()))
    docs = {'prepared': prepared, 'packet': packet(prepared, state), 'policy': pol.to_dict(), 'selected_plan': plan.to_dict(), 'target': target}
    cfg = {'profile': PROFILE}
    for key, doc in docs.items():
        raw = canonical_json(doc); path = tmp_path / (key + '.json'); path.write_bytes(raw); cfg[key] = str(path)
        cfg[{'selected_plan': 'selected_plan_raw_sha256', 'target': 'target_raw_sha256'}.get(key, key + '_sha256')] = sha256_hex(raw)
    executor = bound_file_activity_executor(cfg, plan=plan, attempt_id=attempt + ('-other' if state == 'wrong_attempt' else ''), target_sha256=target_sha)
    if state == 'retained_review':
        workdir = tmp_path / 'capture'; workdir.mkdir()
        old = workdir / 'file-export-activation-review.json'; old.write_bytes(b'EXAMPLE-retained-review')
        def unexpected(*args): raise AssertionError('input decoder ran before output preflight')
        monkeypatch.setattr(executor, '_selected', unexpected)
        with pytest.raises(ValueError): executor.run(check, env, values, None, workdir)
        assert old.read_bytes() == b'EXAMPLE-retained-review'
        return
    if state in {'wrong_attempt', 'raw_changed'}:
        with pytest.raises(ValueError): executor.run(check, env, values, None, tmp_path / 'capture')
        assert not (tmp_path / 'capture/source-originals').exists()
        return
    draft = executor.run(check, env, values, None, tmp_path / 'capture')
    store = Store(tmp_path / 'store'); put_pack(store, pack.path)
    for obj in (env, pol, plan): store.put(obj)
    artifacts = []
    for a in draft.artifacts:
        if state == 'missing_scope' and a.name == ARTIFACT: continue
        body = a.path.read_bytes(); blob = store.put_artifact(body)
        artifacts.append({'name': a.name, 'path': blob.path, 'sha256': blob.sha256,
            'bytes': blob.bytes, 'collected_at': T0, 'collector': a.collector})
    obs = deepcopy(draft.observations)
    if state == 'claimed_absence': obs['usage_new_local_reports'] = {'value': [], 'collected': True}
    evd = Evidence(id='EVD-EXAMPLE-bound-file-activity', created_at=T0, data_origin=draft.data_origin, plan=plan.ref(),
        check_id=check.id, side='single', environment=env.ref(), execution={'status': draft.status, 'attempt_id': attempt},
        normal_control=draft.normal_control, challenges=draft.challenges, observations=obs, artifacts=artifacts).seal()
    store.put(evd); result, = judge_plan(store, pack, plan, as_of=T0, attempt_id=attempt)
    report = build_report(store, pack, plan, as_of=T0, attempt_id=attempt); store.put(report)
    if state in {'missing_scope', 'claimed_absence'}:
        with pytest.raises(ValueError): review_bound_file_activity_report(store, report.ref(), evd.ref())
        assert result.verdicts.security.value != 'PASS'
        return
    review = review_bound_file_activity_report(store, report.ref(), evd.ref())
    assert review['original_security_verdict'] == result.verdicts.security.value != 'PASS'
    assert review['same_selected_attempt_originals_correlated']
    assert review['observed_local_file_activity_usable'] is (state not in {'zero', 'loss'})
    assert review['file_activation_projections'][0]['file_export_activation_suppressed_in_observed_decisions'] is (state == 'complete')
    assert review['recording_windows'][0]['reader_interval_ns'] == [40, 100]
    for key in ('whole_check_verified', 'independent_clock_verified', 'all_reporting_paths_observed',
            'actual_sender_verified', 'actual_initial_periodic_report_absence_verified'):
        assert review[key] is False
