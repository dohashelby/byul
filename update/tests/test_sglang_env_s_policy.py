"""Policy materialization for the full environment S trial scope without live inputs."""
from copy import deepcopy
import json

import pytest

from guard.collectors.file import load_environment, load_policy
from guard.executors import credential_copy_contract, run_binding
from guard.models import DataOrigin, PolicyStatus, canonical_json, load_pack, sha256_hex
from tools import campaign_config, sglang_campaign as campaign, sglang_env_s_policy as env_s, sglang_env_s_workloads


EXAMPLE = campaign.ROOT / 'examples/sglang-aws/environment-s-policy.example.json'


def test_trial_cli_materializes_all_reviewed_business_values(tmp_path):
    output = tmp_path / 'round-policy'
    args = ['environment-s-policy', '--declarations', str(EXAMPLE), '--out', str(output)]
    campaign.main(args)
    pack = load_pack(campaign.ROOT / 'packs/PACK-BASELINE')
    spec = campaign.read_spec()
    policy = load_policy(output / 'policy.json', pack)
    environments = [load_environment(output / f'{side}.example.env.json') for side in campaign.SIDES]
    declarations = json.loads(EXAMPLE.read_bytes())
    report = json.loads((output / 'policy-preparation.json').read_bytes())
    selected = campaign_config.selected_checks(pack, environments, policy)
    assert selected == campaign.checks(pack, spec) == report['selected_checks']
    assert len(selected) == 44 and report['execution_rows'] == 88
    assert policy.status is PolicyStatus.DRAFT and policy.data_origin is DataOrigin.EXAMPLE
    assert all(env.data_origin is DataOrigin.EXAMPLE and env.runtime.tp_size == 1 and env.hash_ok() for env in environments)
    assert all(env.model.inventory_sha256 is None and env.engine.source_commit is None for env in environments)
    assert all(sha256_hex((output / name).read_bytes()) == digest for name, digest in report['files'].items())
    assert not report['policy_approved_for_environment_s'] and not report['gpu_execution']
    for cid in selected:
        owned = run_binding.owned_keys(pack.checks[cid])
        expected = {param.key for param in pack.checks[cid].policy_params if param.required} - set(owned)
        assert expected <= policy.values.get(cid, {}).keys()
        assert not set(owned) & policy.values.get(cid, {}).keys()
    inventory = json.loads((output / 'copy-inventory.json').read_bytes())
    assert inventory['policy_sha256'] == run_binding.policy_document_sha256('PLT-12', 'copy_policy_sha256', policy.values['PLT-12'])
    assert credential_copy_contract.treatments(inventory) == policy.values['PLT-12']['copy_treatments']
    assert inventory['copies'][0]['deadline_at'] == '2026-12-01T00:00:30+00:00'
    principal = declarations['model_principals']['allowed']
    grant = f'{principal}:{sha256_hex(sglang_env_s_workloads.MODEL_ID.encode())}:{sha256_hex(sglang_env_s_workloads.MODEL_REVISION.encode())}'
    assert policy.values['REQ-05']['selected_model_grants'] == [grant]
    assert policy.values['LIF-07']['init_expected_ranks'] == ['0']
    assert policy.values['LIF-07']['init_phase'] == 'normal'
    assert policy.values['LIF-14']['profiler_required_ranks'] == ['0']
    assert policy.values['LIF-14']['profiler_control_owner_ref'] == declarations['profiler_control_owner_ref']
    assert policy.values['LIF-14']['profiler_case'] == 'normal'
    inherited, _ = campaign_config.enterprise_policy_values(pack, selected)
    assert policy.values['PLT-06']['worker_isolation_requirement'] == inherited['PLT-06']['worker_isolation_requirement']
    assert policy.values['PLT-06']['worker_trust_group_markers'] == ['sglang::schedul']
    assert report['adapted_checks']['PLT-06'] == ['worker_trust_group_markers']
    for version in ('0.5.22', '0.5.23'):
        source = campaign.ROOT / 'tests' / 'fixtures' / f'sglang-{version}' / 'scheduler.py'
        assert 'setproctitle.setproctitle(f"sglang::scheduler' in source.read_text(encoding='utf-8')
    fragment = json.loads((output / 'policy-fragment.json').read_bytes())
    for side in campaign.SIDES:
        settings = fragment['sides'][side]
        assert settings['check_config']['REQ-05']['roles'] == declarations['model_key_env']
        assert settings['check_config']['LIF-14']['admin_key_env'] == declarations['profiler_admin_key_env']
        assert settings['check_config']['PLT-12']['copy_inventory'] == str(output / 'copy-inventory.json')
        assert settings['run_binding']['OBS-01'] == {'test_actors': declarations['audit_actors']}
    with pytest.raises(SystemExit, match='SGLANG_CAMPAIGN_OUTPUT_EXISTS'):
        campaign.main(args)


@pytest.mark.parametrize('bad', ['key-value', 'shared-actor', 'invalid-start', 'empty-copies', 'wrong-stage',
                                 'profiler-owner', 'profiler-shared-key'])
def test_invalid_trial_declaration_does_not_write_output(tmp_path, bad):
    data = deepcopy(json.loads(EXAMPLE.read_bytes()))
    if bad == 'key-value':
        data['model_key_env']['allowed'] = 'Bearer some-example-key'
    elif bad == 'shared-actor':
        data['audit_actors']['denied'] = data['audit_actors']['allowed']
    elif bad == 'invalid-start':
        data['copy_selection']['started_at'] = '2026-12-01T00:00:00'
    elif bad == 'empty-copies':
        data['copy_selection']['copies'] = []
    elif bad == 'wrong-stage':
        data['startup_stage'] = 'tp2'
    elif bad == 'profiler-owner':
        data['profiler_control_owner_ref'] = 'no scoped owner reference'
    else:
        data['profiler_admin_key_env'] = data['model_key_env']['allowed']
    path = tmp_path / 'invalid.json'
    path.write_text(json.dumps(data), encoding='utf-8')
    target = tmp_path / 'policy'
    with pytest.raises(ValueError):
        env_s.prepare(load_pack(campaign.ROOT / 'packs/PACK-BASELINE'), campaign.read_spec(), path, target)
    assert not target.exists()


def test_full_sglang_transition_uses_owned_identity_without_an_unsupported_input_transport(tmp_path):
    from guard.application import _kubernetes_transition, _kubernetes_transition_configurations, update_inputs, update_readiness
    from guard.runtime.kubernetes_http import REQUEST_BINDING_PROFILE
    from tests.test_model_preparation_integration import full_inputs

    pack = load_pack(campaign.ROOT / 'packs/PACK-BASELINE')
    spec = campaign.read_spec()
    policy, _, declared, _ = env_s.build(pack, spec, json.loads(EXAMPLE.read_bytes()))
    envs = list(declared.values())
    env = envs[0]
    _, target = full_inputs()
    image = env.engine.image_digest
    target.update(lab=False, synthetic=True, engine_kind='sglang', observed_version=env.engine.version,
                  environment_ref=env.ref().model_dump(mode='json'))
    target['model_mapping'] = {'repository_id': env.model.id, 'revision': env.model.revision, 'api_model': 'test-model'}
    target['engine']['image_digest'] = image
    target['kubernetes']['engine'].update(image=image, image_id=image)
    targets = {side: tmp_path / f'{side}.target.json' for side in campaign.SIDES}
    targets['baseline'].write_bytes(canonical_json(target))
    settings = campaign.configure(pack, spec, envs, policy, targets)
    mode, sides, _ = update_inputs(envs, settings)
    configurations, executors = _kubernetes_transition_configurations(sides)
    transition = _kubernetes_transition(envs, configurations, settings['update'])
    assert mode == 'external' and 'input_validation' in executors
    assert transition.profiles['input_validation'] == REQUEST_BINDING_PROFILE
    assert set(transition.transports) == {'baseline'} and not targets['candidate'].exists()
    assert transition.transports['baseline'].target_sha256 == sha256_hex(canonical_json(target))
    for index, side in enumerate(campaign.SIDES, 1):
        settings['sides'][side]['run_binding'] = {'OBS-11': {'record_session': f'{index:032x}'}}
        settings['sides'][side]['check_config'] = {'REQ-08': {'prepared': str(tmp_path / f'{side}.prepared.json')}}
    readiness = update_readiness(pack, envs, policy, settings)
    assert sorted(readiness['selected_checks']) == campaign.checks(pack, spec)
    preparation_errors = {row['check']: row['detail'] for row in readiness['checks'] if not row['ok']}
    assert 'inputs:baseline/REQ-08' not in preparation_errors
    assert 'inputs:candidate/REQ-08' not in preparation_errors
