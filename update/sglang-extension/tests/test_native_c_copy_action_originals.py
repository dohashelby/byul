"""Both-release EXAMPLE descriptor originals; no issuer or credential access."""
from copy import deepcopy
import pytest
from guard.models import Evidence, canonical_json, load_pack
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from guard.store.packs import put_pack
from tests.builders import ROOT, T0, policy
from test_native_c_copy_inputs import inputs
from guard_sglang.native_c.copy_inputs import prepare_copy_inputs, review_copy_action_inputs
from guard_sglang.native_c.copy_action_originals import collect_copy_action_inputs, review_copy_action_report, ARTIFACT


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('state', ['complete_claims', 'no_action', 'bool_generation', 'other_target', 'missing_artifact', 'upgraded_gate'])
def test_copy_declaration_bytes_reach_original_Guard_report_without_enforcement_claim(tmp_path, version, state):
    kw = inputs(version); env = kw['env']; pack = load_pack(ROOT / 'packs/PACK-BASELINE'); check = pack.checks['PLT-12']
    pol = policy(pack.ref(), scope={'include': ['PLT-12']}, values=kw['policy'].values)
    kw['policy'] = pol; prepared = prepare_copy_inputs(**kw); plan = select(pack, [env], pol)
    copy = kw['copies'][0]; attempt = 'EXAMPLE-copy-inputs'
    actions = [{'schema': 'guard-owned-copy-action/1', 'operation_id': n * 32,
        **{k: copy[k] for k in ('copy_id', 'generation', 'location_id', 'recipient_id')},
        'at': kw['validity_start'], 'action': action, 'outcome': 'completed'} for n, action in [('1', 'create'), ('2', 'delete')]]
    if state == 'no_action': actions = []
    if state == 'bool_generation': actions[0]['generation'] = True
    raws = [canonical_json(a) for a in actions]; before = deepcopy(prepared)
    args = dict(check=check, env=env, policy=pol, plan=plan, attempt_id=attempt,
        target_sha256='0' * 64 if state == 'other_target' else kw['target_sha256'],
        prepared=prepared, raw_actions=raws, workdir=tmp_path / 'capture')
    if state in {'bool_generation', 'other_target'}:
        with pytest.raises(ValueError): collect_copy_action_inputs(**args)
        assert not (tmp_path / 'capture' / ARTIFACT).exists(); return
    draft = collect_copy_action_inputs(**args); assert prepared == before
    store = Store(tmp_path / 'store'); put_pack(store, pack.path)
    for obj in (env, pol, plan): store.put(obj)
    artifacts = []
    for a in draft.artifacts:
        if state == 'missing_artifact': continue
        blob = store.put_artifact(a.path.read_bytes()); artifacts.append({'name': a.name, 'path': blob.path,
            'sha256': blob.sha256, 'bytes': blob.bytes, 'collected_at': T0, 'collector': a.collector})
    if state == 'upgraded_gate': draft.observations['copy_reuse_enforcer_verified'] = {'value': True, 'collected': True}
    evd = Evidence(id='EVD-EXAMPLE-copy-action-inputs', created_at=T0, data_origin='EXAMPLE', plan=plan.ref(),
        check_id=check.id, side='single', environment=env.ref(), execution={'status': draft.status, 'attempt_id': attempt},
        normal_control=draft.normal_control, challenges=draft.challenges, observations=draft.observations, artifacts=artifacts).seal()
    store.put(evd); result, = judge_plan(store, pack, plan, as_of=T0, attempt_id=attempt)
    report = build_report(store, pack, plan, as_of=T0, attempt_id=attempt); store.put(report)
    if state in {'missing_artifact', 'upgraded_gate'}:
        with pytest.raises(ValueError): review_copy_action_report(store, report.ref(), evd.ref())
        return
    reviewed = review_copy_action_report(store, report.ref(), evd.ref())
    assert reviewed['selected_collection_graph_verified']
    assert reviewed['original_security_verdict'] == result.verdicts.security.value != 'PASS'
    assert [a['original_sha256'] for a in reviewed['action_input_review']['actions']] == [
        __import__('hashlib').sha256(a).hexdigest() for a in raws]
    assert not reviewed['actual_issuer_verified'] and not reviewed['action_attempt_or_target_attribution_verified']
    assert not reviewed['actual_treatment_or_reuse_enforcement_verified'] and not reviewed['whole_check_verified']


@pytest.mark.parametrize('change', ['string_bytes', 'identity_type', 'action_type'])
def test_action_input_error_keeps_closed_original_types(change):
    kw = inputs('0.5.23'); prepared = prepare_copy_inputs(**kw); copy = kw['copies'][0]
    action = {'schema': 'guard-owned-copy-action/1', 'operation_id': '1' * 32,
        **{k: copy[k] for k in ('copy_id', 'generation', 'location_id', 'recipient_id')},
        'at': kw['validity_start'], 'action': 'create', 'outcome': 'completed'}
    if change == 'identity_type': action['copy_id'] = []
    if change == 'action_type': action['action'] = []
    raw = canonical_json(action)
    if change == 'string_bytes': raw = raw.decode()
    with pytest.raises(ValueError, match='ACTION_ORIGINAL_INVALID'): review_copy_action_inputs(prepared, [raw])
