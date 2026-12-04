"""A constructed factory cannot hide absent source contracts or missing inputs."""
from copy import deepcopy
import json

import pytest

from guard.models import load_pack
from tools import sglang_stage1 as stage1


def test_real_44_scope_separates_factory_availability_from_preparation():
    pack = load_pack(stage1.ROOT / 'packs/PACK-BASELINE')
    report = stage1.audit(pack, stage1.campaign.read_spec())
    assert report['check_count'] == 44
    assert report['constructed_execution_rows'] == 88
    gaps = {row['check_id'] for row in report['checks'] if row['proven_code_gaps']}
    assert not {'LIF-01', 'SUP-07', 'SUP-12'} & gaps
    supply = {row['check_id']: row for row in report['checks']}
    for cid in ('LIF-01', 'SUP-07', 'SUP-12', 'PLT-09'):
        assert supply[cid]['implementation_status'] == 'PARTIAL_SCOPED_PATH'
    assert not report['ready_for_first_gpu_campaign']
    assert not report['gpu_executed']
    assert not report['run_inputs_assessed']
    for row in report['checks']:
        definition = pack.checks[row['check_id']]
        assert row['required_observations'] == [x.key for x in definition.required_observations]
        assert row['input_status'] == 'NOT_ASSESSED_NO_RUN_INPUTS'


def test_registered_supply_executor_reports_missing_own_target_validator(monkeypatch):
    provider = stage1.get_provider('sglang')
    original = provider.evidence_contract

    def contract(name, *args):
        if name == 'normal_compile_cache_target_validator':
            return None
        return original(name, *args)

    monkeypatch.setattr(provider, 'evidence_contract', contract)
    pack = load_pack(stage1.ROOT / 'packs/PACK-BASELINE')
    report = stage1.audit(pack, stage1.campaign.read_spec())
    row = next(row for row in report['checks'] if row['check_id'] == 'SUP-07')
    assert all(side['constructed_without_io'] for side in row['sides'].values())
    assert row['implementation_status'] == 'CODE_GAP'
    assert [gap['contracts'] for gap in row['proven_code_gaps']] == [
        ['normal_compile_cache_target_validator'], ['normal_compile_cache_target_validator']]


def test_unknown_release_is_not_hidden_by_static_registry_shape():
    spec = deepcopy(stage1.campaign.read_spec())
    spec['releases']['candidate']['version'] = 'unreviewed'
    pack = load_pack(stage1.ROOT / 'packs/PACK-BASELINE')
    with pytest.raises(ValueError, match='SGLANG_STAGE1_RELEASE_BINDING_INVALID'):
        stage1.audit(pack, spec)


def test_modified_scope_cannot_emit_a_44_check_readiness_report():
    spec = deepcopy(stage1.campaign.read_spec())
    spec['expected_checks'] = 45
    with pytest.raises(ValueError, match='SGLANG_CAMPAIGN_SCOPE_CHANGED'):
        stage1.audit(load_pack(stage1.ROOT / 'packs/PACK-BASELINE'), spec)


def test_existing_audit_is_never_overwritten(tmp_path):
    target = tmp_path / 'audit.json'
    target.write_bytes(b'original evidence')
    with pytest.raises(FileExistsError):
        stage1.main(['--out', str(target)])
    assert target.read_bytes() == b'original evidence'


def _paired_inputs(tmp_path):
    from tests.test_sglang_campaign import inputs, PACK

    spec, environments, policy = inputs()
    model = json.loads((stage1.LOCKS / 'model-lock-env-s.json').read_bytes())
    images = json.loads((stage1.LOCKS / 'image-lock.json').read_bytes())['releases']
    for index, (side, env) in enumerate(zip(stage1.campaign.SIDES, environments, strict=True)):
        env.id = 'ENV-EXAMPLE-' + side.upper()
        env.engine.image_digest = images[side]['pinned_image']
        env.model.id, env.model.revision = model['model_id'], model['revision']
        env.runtime.gpu_count = env.runtime.tp_size = env.runtime.pp_size = env.runtime.dp_size = 1
        environments[index] = env.seal()
    config = stage1.campaign.configure(PACK, spec, environments, policy,
        {side: str(tmp_path / f'{side}-target.json') for side in stage1.campaign.SIDES})
    return PACK, spec, environments, policy, config


def test_audit_uses_product_preflight_for_all_88_rows_and_retains_missing_inputs(tmp_path, monkeypatch):
    from guard import application

    def unexpected_docker(*args, **kwargs):
        pytest.fail('Kubernetes preparation opened the local Docker path')

    monkeypatch.setattr(application, 'Docker', unexpected_docker)
    pack, spec, envs, policy, config = _paired_inputs(tmp_path)
    report = stage1.audit(pack, spec, inputs=(envs, policy, config))
    assert report['run_inputs_assessed'] is True
    assert report['input_assessment']['static_preparation_passed'] is False
    assert not report['ready_for_first_gpu_campaign']
    assert not report['gpu_executed']
    assert len([entry for check in report['checks'] for entry in check['sides'].values()
                if 'input_assessment' in entry]) == 88
    assert any(not finding['ok'] for finding in report['input_assessment']['declared_inputs'])


@pytest.mark.parametrize('mismatch', ['image', 'model', 'managed-side'])
def test_audit_rejects_out_of_scope_inputs_before_preflight(tmp_path, mismatch):
    pack, spec, envs, policy, config = _paired_inputs(tmp_path)
    if mismatch == 'image':
        envs[0].engine.image_digest = envs[1].engine.image_digest
    elif mismatch == 'model':
        envs[0].model.revision = 'wrong'
    else:
        config['sides']['baseline']['update'] = {'mode': 'managed'}
    with pytest.raises(ValueError, match='SGLANG_ENV_S_(ENVIRONMENT|CAMPAIGN_CONFIG)_MISMATCH:baseline'):
        stage1.assess_inputs(pack, spec, envs, policy, config)
