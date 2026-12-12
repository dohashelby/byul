"""Saved own fixture claims on a real Guard graph, never worker permission."""
from copy import deepcopy
from pathlib import Path
import pytest

from guard.models import Evidence, canonical_json, sha256_hex, load_pack
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from guard.store.packs import put_pack
from tests.builders import ROOT, policy, T0
from test_native_c_permission_effects import example
from guard_sglang.native_c.permission_effects import prepare_permission_effects
from guard_sglang.native_c.permission_bound_execution import (bound_permission_executor,
    review_bound_permission_report, ARTIFACT)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('state', ['complete', 'wrong_attempt', 'wrong_target', 'wrong_plan',
    'missing_scope', 'claimed_worker'])
def test_selected_permission_originals_bind_actual_PLAN_attempt_and_unchanged_judge_report(tmp_path, version, state):
    env, old_policy, _, old, value = example(version)
    pack = load_pack(ROOT / 'packs/PACK-BASELINE'); check = pack.checks['PLT-01']
    pol = policy(pack.ref(), scope={'include': ['PLT-01']}, values=deepcopy(old_policy.values))
    plan = select(pack, [env], pol); attempt = 'EXAMPLE-bound-permission-originals'; target = 'f' * 64
    _, prepared = prepare_permission_effects(env=env, policy=pol, inputs=old['input'],
        target_sha256=target, plan_sha256=plan.ref().sha256, attempt_sha256=sha256_hex(attempt.encode()))
    if state == 'wrong_plan':
        _, prepared = prepare_permission_effects(env=env, policy=pol, inputs=old['input'],
            target_sha256=target, plan_sha256='1' * 64, attempt_sha256=sha256_hex(attempt.encode()))
    cfg = {'profile': 'sglang-owned-permission-effects/1'}
    for name, body in {'prepared': canonical_json(prepared), 'original': canonical_json(value), 'policy': canonical_json(pol.to_dict())}.items():
        path = tmp_path / (name + '.json'); path.write_bytes(body)
        cfg[name] = str(path); cfg[name + '_sha256'] = sha256_hex(body)
    executor = bound_permission_executor(cfg, plan=plan, attempt_id=attempt + ('-other' if state == 'wrong_attempt' else ''),
        target_sha256='0' * 64 if state == 'wrong_target' else target)
    if state in {'wrong_attempt', 'wrong_target', 'wrong_plan'}:
        with pytest.raises(ValueError, match='PLAN_ATTEMPT_CHANGED'):
            executor.run(check, env, pol.values['PLT-01'], None, tmp_path / 'capture')
        assert not (tmp_path / 'capture').exists()
        return
    draft = executor.run(check, env, pol.values['PLT-01'], None, tmp_path / 'capture')
    with pytest.raises((ValueError, FileExistsError)):
        executor.run(check, env, pol.values['PLT-01'], None, tmp_path / 'capture')
    store = Store(tmp_path / 'store'); put_pack(store, pack.path)
    for obj in (env, pol, plan): store.put(obj)
    artifacts = []
    for a in draft.artifacts:
        if state == 'missing_scope' and a.name == ARTIFACT: continue
        body = a.path.read_bytes(); blob = store.put_artifact(body)
        artifacts.append({'name': a.name, 'path': blob.path, 'sha256': blob.sha256,
            'bytes': blob.bytes, 'collected_at': T0, 'collector': a.collector})
        assert b'/guard-lifecycle/permission-fixtures/' not in body or a.name == 'permission-preparation.json'
    observations = deepcopy(draft.observations)
    if state == 'claimed_worker': observations['permission_scan_complete'] = {'value': True, 'collected': True}
    evd = Evidence(id='EVD-EXAMPLE-bound-permission', created_at=T0, data_origin='EXAMPLE', plan=plan.ref(),
        check_id=check.id, side='single', environment=env.ref(), execution={'status': draft.status, 'attempt_id': attempt},
        normal_control=draft.normal_control, challenges=draft.challenges, observations=observations, artifacts=artifacts).seal()
    store.put(evd); result, = judge_plan(store, pack, plan, as_of=T0, attempt_id=attempt)
    report = build_report(store, pack, plan, as_of=T0, attempt_id=attempt); store.put(report)
    if state in {'missing_scope', 'claimed_worker'}:
        with pytest.raises(ValueError, match='ORIGINAL_NOT_UNIQUE|SCOPE_UPGRADED'):
            review_bound_permission_report(store, report.ref(), evd.ref())
        assert result.verdicts.security.value != 'PASS'
        return
    review = review_bound_permission_report(store, report.ref(), evd.ref())
    assert review['same_selected_plan_attempt_originals_correlated']
    assert review['original_security_verdict'] == result.verdicts.security.value != 'PASS'
    assert not review['worker_or_capture_authority_verified'] and not review['whole_check_verified']
    assert not evd.observations['permission_scan_complete'].value
    assert not evd.observations['process_scan_complete'].value
    assert not evd.observations['sentinel_results'].collected
