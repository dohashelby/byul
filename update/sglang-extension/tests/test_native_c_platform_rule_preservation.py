"""Guard rule-table calibration only; no global pack or engine result changes."""
from copy import deepcopy
import pytest
from guard.models import Evidence, load_pack
from guard.judges.rule_table import RuleTableJudge
from tests.builders import ROOT, T0, environment, dummy_ref
from guard_sglang.native_c.sglang_audit_auth_platform_rules import PROFILE, FIELDS, selected_rules
from guard_sglang.native_c.trial_scope import MODEL_ID, MODEL_REVISION


def selected_env(version):
    return environment(engine={'name': 'sglang', 'version': version}, model={'id': MODEL_ID, 'revision': MODEL_REVISION},
        runtime={'gpu_count': 1, 'gpu_model': 'L4', 'tp_size': 1, 'pp_size': 1, 'dp_size': 1})


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('check_id', ['PLT-02', 'PLT-07', 'PLT-08'])
@pytest.mark.parametrize('state', ['all_declared_conditions', 'original_gate_missing', 'original_functional_refusal'])
def test_explicit_contribution_preserves_existing_security_and_functional_conditions(version, check_id, state):
    pack = load_pack(ROOT / 'packs/PACK-BASELINE'); check = deepcopy(pack.checks[check_id])
    env = selected_env(version)
    # Private calibration definitions model a pre-existing additional rule.
    # They are never written to PACK-BASELINE or selected for field execution.
    original_pass = {'obs': 'existing_guard', 'op': 'eq', 'value': True}
    original_functional_fail = {'obs': 'existing_functional_refusal', 'op': 'eq', 'value': True}
    check.judge.params.setdefault('pass_when_all', []).append(original_pass)
    functional = check.judge.params.setdefault('axes', {}).setdefault('functional', {})
    functional.setdefault('pass_when_all', []).append(deepcopy(original_pass))
    functional.setdefault('fail_when_any', []).append(original_functional_fail)
    before = deepcopy(check.model_dump(mode='json'))
    contribution = selected_rules(check, env, selected_profile=PROFILE); params = contribution['params']
    assert check.model_dump(mode='json') == before
    assert original_pass in params['pass_when_all'] and original_functional_fail in params['axes']['functional']['fail_when_any']
    assert params.get('fail_when_any') == check.judge.params.get('fail_when_any')
    trial, coverage, violations = FIELDS[check_id]
    observed = {trial: {'value': [{'EXAMPLE_rule_calibration': True}], 'collected': True},
        coverage: {'value': True, 'collected': True}, violations: {'value': [], 'collected': True},
        'functional_probes_planned': {'value': ['EXAMPLE-normal'], 'collected': True},
        'functional_probe_results': {'value': {'EXAMPLE-normal': 'pass'}, 'collected': True},
        'existing_guard': {'value': None if state == 'original_gate_missing' else True, 'collected': state != 'original_gate_missing'},
        'existing_functional_refusal': {'value': state == 'original_functional_refusal', 'collected': True}}
    evd = Evidence(id='EVD-EXAMPLE-rule-calibration', created_at=T0, data_origin='EXAMPLE', plan=dummy_ref('PLAN'),
        check_id=check_id, side='single', environment=env.ref(), execution={'status': 'COMPLETED'},
        normal_control={'attempted': False, 'succeeded': None}, challenges=[], observations=observed).seal()
    judged = RuleTableJudge().judge(check, evd, params, {})
    if state == 'original_gate_missing': assert judged.verdicts['security'].value != 'PASS'
    else: assert judged.verdicts['security'].value == 'PASS'
    assert judged.verdicts['functional'].value == ('FAIL' if state == 'original_functional_refusal' else 'UNKNOWN' if state == 'original_gate_missing' else 'PASS')
    # Plugin calibration bypasses Core's normal/challenge/admission gates;
    # none of these EXAMPLE values qualifies actual scope or a field verdict.


@pytest.mark.parametrize('check_id', ['PLT-02', 'PLT-07', 'PLT-08'])
def test_wrong_observation_type_and_malformed_original_rule_are_not_normalized(check_id):
    env = selected_env('0.5.23')
    check = deepcopy(load_pack(ROOT / 'packs/PACK-BASELINE').checks[check_id])
    coverage = FIELDS[check_id][1]
    next(o for o in check.required_observations if o.key == coverage).type = 'list[str]'
    with pytest.raises(ValueError, match='CONTRACT_MISMATCH'): selected_rules(check, env, selected_profile=PROFILE)
    check = deepcopy(load_pack(ROOT / 'packs/PACK-BASELINE').checks[check_id]); check.judge.params['pass_when_all'] = None
    with pytest.raises(ValueError, match='ORIGINAL_RULES_INVALID'): selected_rules(check, env, selected_profile=PROFILE)
