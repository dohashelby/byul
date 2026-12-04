"""Owned EXAMPLE controls only; no denied request, runtime or external engine."""
from copy import deepcopy
import json

import pytest

from guard.adapters import sglang_input_field_control as input_control
from guard.adapters.engine_provider import get_provider
from guard.adapters.sglang_combined_preparation import candidate_session, asset_inventory_profile
from guard.executors.registry import build_executor
from guard.executors.run_binding import effective_values
from guard.models import DataOrigin, ExecStatus, canonical_json, utcnow
from tests.test_sglang_input_field_executor import world as input_world
from tests.test_sglang_model_selection_executor import world as model_world
from tests.test_sglang_record_consumers import PACK


@pytest.fixture(autouse=True)
def select_only_owned_observers(monkeypatch):
    """Reuse fixture flow with a valid minimal session; keep all product gates.

    The broader legacy fixture selects an unrelated log observer whose shared
    helper pin is awaiting main integration. No product digest is substituted.
    """
    from tests import test_sglang_model_selection_collection as model_fixture
    from tests import test_sglang_input_path_collection as input_fixture
    from tests.test_sglang_graph_capture import inputs

    def metadata(tmp_path, version, action='seal', prepared=None):
        env, target, _, fallback, calls = inputs(tmp_path, version, bootstrap_mode=True)
        target['engine']['command'][:] = prepared['launch_command']
        profile = asset_inventory_profile(prepared)

        def runner(argv, **kwargs):
            if 'exec' in argv and argv[-1] == profile['reader']['inventory_script']:
                calls['assets'] += 1
                document = {'schema': 'guard-sglang-combined-asset-inventory/1',
                    'assets': {n: {**v, 'mount_readonly': True}
                        for n, v in {**prepared['assets'], **prepared['private_files']}.items()},
                    'mountinfo_sha256': 'a' * 64, 'producer_authenticated': False}
                return {'returncode': 0, 'stdout_bytes': canonical_json(document), 'stderr_bytes': b'',
                    'capture': {'complete': True}}
            return fallback(argv, **kwargs)

        return env, target, prepared, None, None, runner, calls

    monkeypatch.setattr(model_fixture, 'candidate_session', lambda version, **kw:
        candidate_session(version, include_model_selection=True))
    monkeypatch.setattr(input_fixture, 'candidate_session', lambda version, **kw:
        candidate_session(version, include_model_selection=True, include_input_path=True))
    monkeypatch.setattr(model_fixture, 'log_setup', metadata)
    monkeypatch.setattr(input_fixture, 'log_setup', metadata)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('legacy_roles', [False, True])
def test_normal_model_controls_use_only_allowed_credential(tmp_path, monkeypatch, version, legacy_roles):
    env, _, _, cfg, declared, _, runner, calls, state = model_world(tmp_path, monkeypatch, version)
    cfg['normal_model_selection_only'] = True
    if not legacy_roles:
        cfg['roles'] = {'allowed': cfg['roles']['allowed']}
    original = deepcopy(declared)
    accesses, requests = [], []

    class AllowedEnvironment:
        def get(self, name):
            accesses.append(name)
            assert name == 'BYUL_REQ05_ALLOWED'
            return 'EXAMPLE-allowed-key'

    def normal_runner(argv, **kwargs):
        if 'input_bytes' in kwargs:
            request, = json.loads(kwargs['input_bytes'])['requests']
            assert request['id'] in {'req05-model-before', 'req05-model-after'}
            assert request['headers']['Authorization'] == 'Bearer EXAMPLE-allowed-key'
            requests.append(request)
        return runner(argv, **kwargs)

    executor = build_executor('model_authorization', 'kubernetes', {'model_authorization': cfg},
        engine='sglang', version=version)
    executor.runner, executor.environ = normal_runner, AllowedEnvironment()
    _, values = effective_values(PACK.checks['REQ-05'], cfg, env, declared,
        side='baseline', attempt_id='EXAMPLE-r28-model-normal', issued_at=utcnow())
    draft = executor.run(PACK.checks['REQ-05'], env, values, None, tmp_path / 'work')
    assert draft.status == ExecStatus.COMPLETED and draft.data_origin == DataOrigin.EXAMPLE
    assert accesses == ['BYUL_REQ05_ALLOWED'] and calls['http'] == ['before', 'after']
    assert len(requests) == 2 and requests[0]['headers']['X-Request-Id'] != requests[1]['headers']['X-Request-Id']
    assert declared == original
    summary = json.loads(draft.artifacts[0].path.read_bytes())
    assert summary['normal_observation_only'] is True
    assert summary['challenge_scope_planned'] is summary['challenge_request_attempted'] is False
    assert [t['native_auth_decisions'] for t in summary['analysis']['trials']] == [[True], [True]]
    assert summary['source_before'] and summary['private_before'] and summary['native']
    assert summary['whole_check_complete'] is summary['final_model_identity_verified'] is False
    assert summary['declared_model_policy_binding']['gateway_principal_mapping_verified'] is False
    assert b'EXAMPLE-allowed-key' not in canonical_json(summary)
    for raw in state['private'].values():
        assert json.loads(raw)['key_hex'].encode() not in canonical_json(summary)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('cid', ['REQ-08', 'SUP-08'])
def test_normal_input_controls_omit_token_fixture_and_extra_fields(tmp_path, monkeypatch, version, cid):
    env, _, prepared, cfg, values, runner, calls, state = input_world(tmp_path, monkeypatch, version, cid)
    cfg['normal_input_path_only'] = True
    original = deepcopy(values)
    requests = []

    def no_extra_fields(*args):
        pytest.fail('normal mode constructed a challenge field')

    monkeypatch.setattr(input_control, 'nested_fields', no_extra_fields)
    strategy = input_control.contract(env, prepared, cfg['prepared'], PACK.checks[cid], values, True)
    assert strategy['field_control'](0, None)['http']['cases'] == ('before', 'after')

    def normal_runner(argv, **kwargs):
        if 'input_bytes' in kwargs:
            request, = json.loads(kwargs['input_bytes'])['requests']
            assert request['url'].endswith('/v1/chat/completions')
            assert request['id'].endswith(('-before', '-after'))
            assert set(request['body']) == {'model', 'messages', 'max_tokens', 'temperature', 'rid'}
            assert request['body']['rid'] == request['headers']['X-Request-Id']
            requests.append(request)
        return runner(argv, **kwargs)

    executor = build_executor('input_validation', 'kubernetes', {'input_validation': cfg},
        engine='sglang', version=version)
    executor.runner = normal_runner
    draft = executor.run(PACK.checks[cid], env, values, get_provider('sglang').adapter(), tmp_path / 'work')
    assert draft.status == ExecStatus.COMPLETED and draft.data_origin == DataOrigin.EXAMPLE
    assert calls['tokenize'] == 0 and calls['http'] == [(i, p) for i in range(2) for p in ('before', 'after')]
    assert len({r['headers']['X-Request-Id'] for r in requests}) == 4 and values == original
    summary = json.loads(draft.artifacts[0].path.read_bytes())
    assert summary['normal_observation_only'] is summary['field_labels_are_normal_control_slots'] is True
    assert summary['challenge_scope_planned'] is summary['challenge_request_attempted'] is False
    assert summary['owned_token_fixture_count'] is summary['tokenizer_control'] is None
    assert summary['source_before'] and summary['private_before'] and summary['native']
    assert summary['whole_check_complete'] is summary['gpu_execution'] is False
    assert summary['analysis']['actual_worker_consumption_verified'] is summary['analysis']['final_code_identity_verified'] is False
    assert all(t['validation_create_object_correspondence'] for t in summary['analysis']['trials'])
    if cid == 'REQ-08':
        assert draft.observations['reused_fields_tested'].value == []
        assert all(t['normal_input_transfer']['model_worker_calls'] for t in summary['analysis']['trials'])
    for raw in state['private'].values():
        assert json.loads(raw)['key_hex'].encode() not in canonical_json(summary)


def test_new_options_require_explicit_booleans_without_running_transport(tmp_path, monkeypatch):
    from guard.executors.kubernetes_candidate_model_selection import KubernetesCandidateModelSelectionExecutor
    from guard.executors.kubernetes_candidate_input_fields import KubernetesCandidateInputFieldsExecutor
    model_path, input_path = tmp_path / 'model', tmp_path / 'input'
    model_path.mkdir();input_path.mkdir()
    _, _, _, model_cfg, _, values, _, _, _ = model_world(model_path, monkeypatch)
    _, _, _, input_cfg, input_values, _, _, _ = input_world(input_path, monkeypatch)
    for option in ('true', 1, None):
        model = KubernetesCandidateModelSelectionExecutor({**model_cfg, 'normal_model_selection_only': option})
        with pytest.raises(ValueError, match='CANDIDATE_MODEL_MODE_UNSUPPORTED'):
            model.validate_policy(PACK.checks['REQ-05'], values)
        executor = KubernetesCandidateInputFieldsExecutor({**input_cfg, 'normal_input_path_only': option},
            policy_scope=input_control.validate_policy)
        with pytest.raises(ValueError, match='CANDIDATE_INPUT_FIELDS_MODE_UNSUPPORTED'):
            executor.validate_policy(PACK.checks['REQ-08'], input_values)


@pytest.mark.parametrize('cid', ['REQ-08', 'SUP-08'])
def test_default_contract_keeps_policy_selection_without_creating_trials(tmp_path, monkeypatch, cid):
    env, _, prepared, cfg, values, _, calls, _ = input_world(tmp_path, monkeypatch, cid=cid)
    strategy = input_control.contract(env, prepared, cfg['prepared'], PACK.checks[cid], values)
    explicit = input_control.contract(env, prepared, cfg['prepared'], PACK.checks[cid], values, False)
    assert strategy['fields'] == explicit['fields'] == input_control.validate_policy(PACK.checks[cid], values)
    assert strategy['preflight_profile'] == explicit['preflight_profile']
    assert strategy['collection']['source_profile'] == explicit['collection']['source_profile']
    assert strategy['collection']['reader_source'] == explicit['collection']['reader_source']
    assert calls['http'] == [] and calls['tokenize'] == 0
