"""Paired supply_boot sessions bind a comparison condition without their run identity.

Two sides compare only when everything except run identity and the declared per-version
difference is equal. A missing role input keeps the condition unknown (never comparable).
"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path

import pytest

from guard.collectors.file import load_environment
from guard.core.compare import comparison_differences
from guard.executors import supply_boot_contract as contract
from guard.executors.kubernetes_supply_boot import KubernetesSupplyBootExecutor, role_conditions
from guard.models import load_pack, utcnow
from guard.models.objects import Comparability

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = Path(__file__).parent / 'fixtures/b3_supply_retained_cpu_records.json'
SOURCE = 'a' * 64
SENSOR = 'b' * 64


def _env(tmp_path):
    raw = json.loads(FIXTURE.read_bytes())['cases']['SUP-15']['environment_utf8'].encode()
    path = tmp_path / 'environment.json'
    path.write_bytes(raw)
    return load_environment(path)


def _target(run, side, pod):
    return {'schema': 'guard-kubernetes-lifecycle-target/1', 'run_id': run, 'lab': True,
            'environment_ref': {'kind': 'ENV', 'id': 'ENV-' + side, 'sha256': hashlib.sha256(side.encode()).hexdigest()},
            'kubernetes': {'context': 'ctx-' + side, 'engine': {'namespace': run, 'pod': 'engine',
                           'pod_uid': pod, 'container_id': 'containerd://' + pod, 'container': 'engine'}}}


def _prepared(session, *, sensor=SENSOR, scope=False):
    value = {'schema': 'guard-lifecycle-assets/1', 'profile': 'vllm-native-lifecycle-metadata/8', 'session': session,
             'public_commit': 'c' * 40, 'source_sha256': {'vllm/entry.py': 'd' * 64},
             'assets': {'guard_lifecycle_sensor.py': {'sha256': sensor, 'bytes': 100},
                        'sitecustomize.py': {'sha256': 'e' * 64, 'bytes': 200},
                        'settings.json': {'sha256': hashlib.sha256(session.encode()).hexdigest(), 'bytes': 120}},
             'engine_started': False, 'image_contents_verified': False, 'product_connected': False}
    if scope:
        value['assets']['model-read-scope.json'] = {'sha256': hashlib.sha256(b'scope' + session.encode()).hexdigest(),
                                                    'bytes': 300 + len(session)}
        value['model_read_scope'] = {'environment_ref': {'id': 'ENV-' + session}, 'target_sha256': session * 2,
                                     'inventory_sha256': 'f' * 64, 'manifest_bytes_sha256': '1' * 64,
                                     'hash_model_bytes': True, 'max_hash_bytes': 1024,
                                     'files': [{'normalized_path_sha256': '2' * 64, 'reference_sha256': '3' * 64,
                                                'bytes': 10}]}
    return value


def _side(side, *, sensor=SENSOR, scope=False):
    run = 'run-' + side
    return {role: {'conditions': role_conditions(_target(run, side, f'{side}-{role}-pod'),
                                                  _prepared(hashlib.md5((side + role).encode()).hexdigest(),
                                                            sensor=sensor, scope=scope), {})}
            for role in contract.ROLES}


def _values(check_id, **changes):
    values = {'supply_record_source_sha256': SOURCE, 'supply_environment_sha256': '9' * 64,
              'supply_validity_start': '2026-12-01T00:00:00Z', 'supply_validity_end': '2026-12-31T00:00:00Z'}
    if check_id == 'SUP-12':
        values['supply_allowed_readers'] = ['reader-a']
    values.update(changes)
    return values


def _check(check_id):
    return load_pack(ROOT / 'packs/PACK-BASELINE').checks[check_id]


@pytest.mark.parametrize('check_id', ['SUP-05', 'SUP-09', 'SUP-10', 'SUP-11', 'SUP-12'])
@pytest.mark.parametrize('scope', [False, True])
def test_run_identity_alone_keeps_the_condition_equal(tmp_path, check_id, scope):
    env, executor, check = _env(tmp_path), KubernetesSupplyBootExecutor({}), _check(check_id)
    baseline = executor.conditions_sha256(check, env, _values(check_id), _side('baseline', scope=scope))
    candidate = executor.conditions_sha256(check, env, _values(check_id, supply_environment_sha256='8' * 64,
                                                                supply_validity_start='2026-12-02T00:00:00Z'),
                                           _side('candidate', scope=scope))
    assert baseline is not None and len(baseline) == 64
    assert baseline == candidate


def test_conditions_drop_session_bytes_but_keep_other_asset_bytes():
    value = role_conditions(_target('run', 'side', 'pod'), _prepared('0' * 32, scope=True), {'worker_shard_input': {}})
    assets = value['prepared']['assets']
    assert assets['settings.json'] == assets['model-read-scope.json'] == {'session_bound': True}
    assert assets['guard_lifecycle_sensor.py'] == {'sha256': SENSOR, 'bytes': 100}
    assert 'session' not in value['prepared']
    assert set(value['prepared']['model_read_scope']) & {'environment_ref', 'target_sha256'} == set()
    assert value['target'] == {'schema': 'guard-kubernetes-lifecycle-target/1', 'lab': True}
    assert value['worker_shard_input'] is True


def _differs(tmp_path, check_id, mutate):
    env, executor, check = _env(tmp_path), KubernetesSupplyBootExecutor({}), _check(check_id)
    baseline = executor.conditions_sha256(check, env, _values(check_id), _side('baseline', scope=True))
    candidate_side, candidate_values = _side('candidate', scope=True), _values(check_id)
    candidate_env = mutate(candidate_side, candidate_values, env) or env
    candidate = executor.conditions_sha256(check, candidate_env, candidate_values, candidate_side)
    assert baseline is not None and candidate is not None
    return baseline != candidate


def test_changed_sensor_asset_bytes_differ(tmp_path):
    def mutate(side, values, env):
        side['challenge']['conditions']['prepared']['assets']['guard_lifecycle_sensor.py']['sha256'] = '7' * 64
    assert _differs(tmp_path, 'SUP-09', mutate)


def test_changed_source_pin_differs(tmp_path):
    def mutate(side, values, env):
        side['normal']['conditions']['prepared']['source_sha256'] = {'vllm/entry.py': '6' * 64}
    assert _differs(tmp_path, 'SUP-10', mutate)


def test_changed_model_read_scope_differs(tmp_path):
    def mutate(side, values, env):
        side['normal']['conditions']['prepared']['model_read_scope']['files'][0]['reference_sha256'] = '5' * 64
    assert _differs(tmp_path, 'SUP-05', mutate)


def test_changed_record_producer_differs(tmp_path):
    def mutate(side, values, env):
        values['supply_record_source_sha256'] = '4' * 64
    assert _differs(tmp_path, 'SUP-11', mutate)


def test_changed_check_policy_differs(tmp_path):
    def mutate(side, values, env):
        values['supply_allowed_readers'] = ['reader-a', 'reader-b']
    assert _differs(tmp_path, 'SUP-12', mutate)


def test_changed_deployment_shape_differs(tmp_path):
    def mutate(side, values, env):
        return env.model_copy(update={'runtime': env.runtime.model_copy(update={'tp_size': 2})})
    assert _differs(tmp_path, 'SUP-09', mutate)


def test_changed_runtime_platform_differs(tmp_path):
    def mutate(side, values, env):
        return env.model_copy(update={'runtime': env.runtime.model_copy(update={'platform': 'eager=True'})})
    assert _differs(tmp_path, 'SUP-09', mutate)


def test_declared_engine_version_difference_is_not_a_condition(tmp_path):
    def mutate(side, values, env):
        return env.model_copy(update={'engine': env.engine.model_copy(update={'version': '9.9.9', 'image_digest': 'sha256:' + '3' * 64})})
    assert not _differs(tmp_path, 'SUP-09', mutate)


@pytest.mark.parametrize('missing', ['normal', 'challenge'])
def test_missing_role_input_keeps_the_condition_unknown(tmp_path, missing):
    env, executor, check = _env(tmp_path), KubernetesSupplyBootExecutor({}), _check('SUP-09')
    collected = _side('baseline')
    collected[missing]['conditions'] = None
    assert executor.conditions_sha256(check, env, _values('SUP-09'), collected) is None
    del collected[missing]['conditions']
    assert executor.conditions_sha256(check, env, _values('SUP-09'), collected) is None


def test_missing_policy_value_keeps_the_condition_unknown(tmp_path):
    env, executor, check = _env(tmp_path), KubernetesSupplyBootExecutor({}), _check('SUP-12')
    values = _values('SUP-12')
    del values['supply_allowed_readers']
    assert executor.conditions_sha256(check, env, values, _side('baseline')) is None
    assert executor.conditions_sha256(check, env, {}, _side('baseline')) is None


def test_unknown_condition_is_still_not_comparable():
    side = {'fixture_sha256': '1' * 64, 'model_inventory_sha256': '2' * 64, 'gpu': 'L4', 'driver': '1'}
    known = Comparability(**side, config_sha256='3' * 64)
    assert comparison_differences(known, Comparability(**side, config_sha256=None)) == ['config_sha256']
    assert comparison_differences(known, Comparability(**side, config_sha256='3' * 64)) == []


def _parts(side):
    result = {}
    for role, item in _side(side).items():
        result[role] = {'packet': None, 'native': None, 'evaluated': None, 'conditions': item['conditions'],
                        'row': {'role': role, 'collected': False, 'sealed': False, 'record_sha256': None,
                                'owner_binding_verified': False, 'native_files_covered': False,
                                'diagnostic_codes': ['SUPPLY_BOOT_RECORD_UNAVAILABLE']}}
    return result


def test_draft_binds_the_condition_and_keeps_it_unknown_without_inputs(tmp_path):
    env, executor, check = _env(tmp_path), KubernetesSupplyBootExecutor({}), _check('SUP-09')
    baseline = executor._draft(check, env, _values('SUP-09'), tmp_path / 'b', utcnow(), _parts('baseline'))
    candidate = executor._draft(check, env, _values('SUP-09'), tmp_path / 'c', utcnow(), _parts('candidate'))
    assert baseline.comparability.config_sha256 is not None
    assert baseline.comparability.config_sha256 == candidate.comparability.config_sha256
    parts = _parts('candidate')
    parts['challenge']['conditions'] = None
    missing = executor._draft(check, env, _values('SUP-09'), tmp_path / 'm', utcnow(), parts)
    assert missing.comparability.config_sha256 is None
    legacy = deepcopy(_parts('baseline'))
    for part in legacy.values():
        del part['conditions']
    assert executor._draft(check, env, _values('SUP-09'), tmp_path / 'l', utcnow(), legacy).comparability.config_sha256 is None
