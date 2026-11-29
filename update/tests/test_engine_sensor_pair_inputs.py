"""엔진 센서 두 판본 입력 결합(tools/engine_sensor_pair_inputs). 엔진·kubectl 없이 정적 결합만 본다."""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from guard.collectors import engine_callbacks
from guard.collectors.file import load_environment
from guard.executors import engine_callback_projection as projection
from guard.executors import engine_sensor, run_binding
from guard.models import canonical_json, load_pack, sha256_hex, utcnow
from guard.runtime.engine_http import KubernetesBindingError
from tests.builders import baseline_pack
from tests.test_gpu_a_run_inputs import deployed
from tests.test_req16_lab_contexts import CohortTransport
from tools import engine_sensor_pair_inputs as pair
from tools import gpu_a_run_inputs as inputs
from tools import j02_run_config

UPDATE = Path(__file__).resolve().parents[1]
POLICY = {'values': {'REQ-16': {'required_cache_contexts': ['cache_salt']}}}


def side(tmp_path, name, generation='v1-req16-lab', *, kernel_checks=True, identity=None, image=None):
    root = tmp_path / name
    root.mkdir()
    declared = json.loads(pair.CAMPAIGN.read_bytes())['version_pair'][identity or name]
    deployed(root, generation, engine_version=declared['version'], engine_image=image or declared['image'])
    inputs.main(['env', '--render', str(root / 'render.json'), '--gpu-model', 'NVIDIA L4', '--driver', 'EXAMPLE-driver',
        '--out', str(root / 'env.json')])
    inputs.main(['target', '--env', str(root / 'env.json'), '--render', str(root / 'render.json'),
        '--namespace', str(root / 'namespace.json'), '--engine-pod', str(root / 'engine-pod.json'),
        '--probe-pod', str(root / 'probe-pod.json'), '--context', 'byul-aws-lab', '--out', str(root / 'target.json')])
    engine_callbacks.prepare_assets(root / 'prepared', lab_kernel_checks=kernel_checks)
    return {'env': root / 'env.json', 'target': root / 'target.json', 'prepared': root / 'prepared'}


def policy_file(tmp_path):
    path = tmp_path / 'policy.yaml'
    path.write_text(yaml.safe_dump(POLICY))
    return path


def test_presets_pass_the_projection_contract():
    for check_id in pair.CHECKS:
        if check_id == 'REQ-15':
            with pytest.raises(ValueError, match='ENGINE_SENSOR_PAIR_CASES_UNAVAILABLE'):
                pair.case_list(check_id)
            continue
        cases = pair.case_list(check_id)
        projection.validate_cases(check_id, cases)
        if pair.lab_contexts(check_id) is not None:
            projection.validate_lab_contexts(pair.lab_contexts(check_id), cases)
    long_case, = (c for c in pair.case_list('REQ-19') if c['case_id'] == 'long')
    assert len(long_case['prompt']) <= 4096 - 33 and long_case['prompt'].count(' a') == 1500


def test_lab_pair_binds_each_side_and_writes_a_j02_fragment(tmp_path):
    sides = {'baseline': side(tmp_path, 'baseline'), 'candidate': side(tmp_path, 'candidate')}
    report = pair.pair(sides, tmp_path / 'out', policy_file=policy_file(tmp_path))
    assert report['ready_static_both_sides'] == ['REQ-14', 'REQ-16', 'REQ-18', 'REQ-19', 'REQ-21']
    assert report['ready_for_execution'] is False and report['engine_executed'] is False
    assert report['session_shared_across_sides'] is False and report['engine_restarting_checks'] == ['REQ-21']
    for name in pair.SIDES:
        assert report['rows'][name]['REQ-15']['codes'] == ['REQ15_GATEWAY_INPUTS_REQUIRED']
    pack = load_pack(UPDATE / 'packs/PACK-BASELINE')
    for check_id in report['ready_static_both_sides']:
        rows = [report['rows'][name][check_id] for name in pair.SIDES]
        # 두 판본은 같은 사례 bytes를 쓰고, manifest는 쪽마다 자기 세션·target·ENV에 묶인다.
        assert rows[0]['cases_sha256'] == rows[1]['cases_sha256'] and rows[0]['manifest_sha256'] != rows[1]['manifest_sha256']
        for name, row in zip(pair.SIDES, rows):
            manifest = json.loads(Path(row['executor']['manifest']).read_text())
            prepared = engine_callbacks.load_prepared(sides[name]['prepared'])
            target = json.loads(sides[name]['target'].read_text())
            assert manifest['session'] == prepared['session'] and manifest['target_sha256'] == sha256_hex(canonical_json(target))
            assert ('lab_contexts' in manifest) is (check_id == 'REQ-21')
            assert row['executor']['max_duration_seconds'] == (900 if check_id == 'REQ-21' else 300)
            env = load_environment(sides[name]['env'])
            binding, _ = run_binding.effective_values(pack.checks[check_id], row['executor'], env,
                POLICY['values'].get(check_id, {}), side=name, attempt_id=None, issued_at=utcnow())
            assert binding['files']['sensor_manifest_sha256'] == sha256_hex(canonical_json(manifest))
    spec = yaml.safe_load((tmp_path / 'out/j02-engine-sensor.yaml').read_text())
    config = j02_run_config.build_config(spec)
    assert config['executors'] == {'engine_sensor': 'kubernetes'}
    assert config['update']['allowed_checks'] == report['ready_static_both_sides']
    assert report['model_inventory_equal'] is None
    for name in pair.SIDES:
        assert sorted(config['sides'][name]['check_config']) == report['ready_static_both_sides']
        assert config['sides'][name]['check_config']['REQ-14'] == report['rows'][name]['REQ-14']['executor']


def test_bound_manifest_reaches_the_executor_without_binding_mismatch(tmp_path):
    sides = {'baseline': side(tmp_path, 'baseline'), 'candidate': side(tmp_path, 'candidate')}
    report = pair.pair(sides, tmp_path / 'out', checks=('REQ-14',))
    cfg = report['rows']['baseline']['REQ-14']['executor']
    env = load_environment(sides['baseline']['env'])
    check = load_pack(UPDATE / 'packs/PACK-BASELINE').checks['REQ-14']
    _, values = run_binding.effective_values(check, cfg, env, {}, side='baseline', attempt_id=None, issued_at=utcnow())
    executor = engine_sensor.EngineSensorExecutor(cfg)
    manifest = json.loads(Path(cfg['manifest']).read_text())
    executor.transport = CohortTransport(engine_callbacks.load_secret(sides['baseline']['prepared']), [0] * len(manifest['cases']))
    check_def = baseline_pack().checks['REQ-14'].model_copy(deep=True)
    check_def.executor = 'engine_sensor'; check_def.collection_profile = engine_sensor.PROFILES['REQ-14']
    draft = executor.run(check_def, env, values, None, tmp_path / 'work')
    assert draft.abort_reason != 'ENGINE_SENSOR_NATIVE_BINDING_MISMATCH'
    assert len(executor.transport.order) >= len(manifest['cases'])


@pytest.mark.parametrize('mode,trace,attribution,normal_success,call_count', [
    ('default', True, False, True, 5),
    ('invalid-response', False, False, False, 5),
    ('missing-output', True, False, True, 5),
    ('one-rank', False, False, True, 5),
    ('partial', False, False, False, 3),
])
def test_req14_fixed_normal_cohort_records_only_observed_steps(tmp_path, mode, trace, attribution, normal_success, call_count):
    sides = {name: side(tmp_path, name, 'v1-callback', kernel_checks=False) for name in pair.SIDES}
    report = pair.pair(sides, tmp_path / 'out', checks=('REQ-14',))
    cfg = report['rows']['baseline']['REQ-14']['executor']
    env = load_environment(sides['baseline']['env'])
    check = load_pack(UPDATE / 'packs/PACK-BASELINE').checks['REQ-14']
    _, values = run_binding.effective_values(check, cfg, env, {}, side='baseline', attempt_id=None, issued_at=utcnow())
    secret = engine_callbacks.load_secret(sides['baseline']['prepared'])
    callbacks, calls = [], []
    cases = pair.case_list('REQ-14')

    def record(point, phase, rank, fields):
        callbacks.append({'point': point, 'phase': phase, 'process_sha256': f'EXAMPLE-rank-{rank}',
                          'entry_qualified_before': True, 'entry_qualified_after': True, 'fields': fields})

    ranks = range(1 if mode == 'one-rank' else 2)
    transfer = {'communicator_token': 'EXAMPLE-communicator', 'buffer_sha256': 'EXAMPLE-buffer', 'live': True}
    for rank in ranks:
        record(projection.COMM_INIT, 'RETURN', rank, transfer)

    def send(network, requests, timeout):
        request, = requests
        calls.append(request['id'])
        prompt = 'barrier' if request['id'] == 'cb-9999' else cases[int(request['id'][3:])]['prompt']
        assert network == 'kubernetes-probe' and request['method'] == 'POST'
        assert set(request['body']) == {'model', 'messages', 'max_tokens', 'temperature', 'stream'}
        assert request['body']['messages'][0]['content'].split(' ', 1)[1] == prompt
        if mode == 'partial' and request['id'] == 'cb-1':
            raise KubernetesBindingError()
        digest = projection.tag_digest(secret, request['headers']['X-Request-Id'])
        for rank in ranks:
            rpc = {'rank': rank, 'rpc_method': 'execute_model', 'native_request_sha256': [digest],
                   'selected_output_rank': 0, 'configured_model_sha256': 'EXAMPLE-model',
                   'configured_revision_sha256': 'EXAMPLE-revision'}
            record('WorkerProc._execute_worker_rpc', 'CALL', rank, rpc)
            record('CustomAllreduce.all_reduce', 'CALL', rank, transfer)
            record('CustomAllreduce.all_reduce', 'RETURN', rank, {'completion_fence': None})
            record('WorkerProc._execute_worker_rpc', 'RETURN', rank, rpc)
        if mode != 'missing-output' or request['id'] != 'cb-3':
            record('WorkerProc.handle_output', 'CALL', 0, {'output_request_sha256': [digest]})
        body = {'model': 'fixture-model', 'choices': [
            {'message': {'role': 'assistant', 'content': 'ok'}, 'finish_reason': 'length'}],
            'usage': {'prompt_tokens': 12, 'completion_tokens': 1, 'total_tokens': 13}}
        if mode == 'invalid-response' and request['id'] == 'cb-1':
            body = {}
        return [{'outcome': 200, 'capture_complete': True, 'body': json.dumps(body)}]

    class NormalTransport:
        endpoint = SimpleNamespace(scheme='http', netloc='example.invalid')
        api_model = 'fixture-model'
        process_observation_origin = 'EXAMPLE'

        def __call__(self, network, requests, timeout):
            return send(network, requests, timeout)

        def engine_callback_events(self, session):
            return {'events': callbacks, 'truncated': False}

    executor = engine_sensor.EngineSensorExecutor(cfg)
    executor.transport = NormalTransport()
    draft = executor.run(check, env, values, None, tmp_path / 'work')

    assert len(calls) == call_count
    assert draft.normal_control.attempted is True and draft.normal_control.succeeded is normal_success
    assert {row.step: row.attempted for row in draft.challenges} == {
        '기본 TP 요청 추적': trace,
        '안전한 지연·실패를 한 구간에 주입': False,
        '중간 자료와 최종 결과의 귀속 확인': attribution,
    }
    assert draft.observations['engine_sensor_full_scope'].value is False


def test_non_lab_target_and_missing_kernel_checks_stay_missing(tmp_path):
    sides = {'baseline': side(tmp_path, 'baseline', 'v1-callback', kernel_checks=False),
             'candidate': side(tmp_path, 'candidate', kernel_checks=False)}
    report = pair.pair(sides, tmp_path / 'out', policy_file=policy_file(tmp_path))
    base, cand = report['rows']['baseline'], report['rows']['candidate']
    assert base['REQ-19']['codes'] == ['LAB_TARGET_REQUIRED', 'LAB_KERNEL_CHECKS_REQUIRED']
    assert base['REQ-21']['codes'] == ['LAB_TARGET_REQUIRED']
    assert cand['REQ-19']['codes'] == ['LAB_KERNEL_CHECKS_REQUIRED'] and cand['REQ-21']['status'] == 'READY_STATIC'
    assert base['REQ-19']['executor'] is None and not (tmp_path / 'out/baseline/REQ-19').exists()
    assert report['ready_static_both_sides'] == ['REQ-14', 'REQ-16', 'REQ-18']
    spec = yaml.safe_load((tmp_path / 'out/j02-engine-sensor.yaml').read_text())
    assert set(spec['sides']['baseline']['checks']) == {'REQ-14', 'REQ-16', 'REQ-18'}


@pytest.mark.parametrize('changed_inventory', [False, True])
def test_req14_normal_preparation_accepts_the_runtime_model_mapping(tmp_path, changed_inventory):
    sides = {name: side(tmp_path, name, 'v1-callback', kernel_checks=False) for name in pair.SIDES}
    for name, paths in sides.items():
        env = load_environment(paths['env'])
        inventory = 'a' * 64
        env = env.model_copy(update={'model': env.model.model_copy(update={'inventory_sha256': inventory})}).seal()
        paths['env'].write_bytes(canonical_json(env.model_dump(mode='json')))
        target = json.loads(paths['target'].read_bytes())
        target['environment_ref'] = env.ref().model_dump(mode='json')
        original_mapping = target['model_mapping']
        target['model_mapping'] = {
            'schema': 'guard.model-request-mapping/2', 'environment_ref': target['environment_ref'],
            'artifact': {'kind': 'hf-snapshot', 'identity': env.model.id, 'revision': env.model.revision,
                         'sha256': 'b' * 64 if name == 'candidate' and changed_inventory else inventory},
            **{key: original_mapping[key] for key in ('served_model_name', 'host_snapshot', 'container_mount')},
        }
        paths['target'].write_bytes(canonical_json(target))

    report = pair.pair(sides, tmp_path / 'out', checks=('REQ-14',))

    assert report['rows']['baseline']['REQ-14']['status'] == 'READY_STATIC'
    candidate = report['rows']['candidate']['REQ-14']
    assert candidate['codes'] == (['TARGET_BINDING_INVALID'] if changed_inventory else [])
    assert report['ready_static_both_sides'] == ([] if changed_inventory else ['REQ-14'])
    assert report['engine_executed'] is False and report['cluster_observed'] is False


def test_enterprise_policy_value_is_not_filled(tmp_path):
    sides = {'baseline': side(tmp_path, 'baseline'), 'candidate': side(tmp_path, 'candidate')}
    report = pair.pair(sides, tmp_path / 'out', checks=('REQ-16',))
    for name in pair.SIDES:
        row = report['rows'][name]['REQ-16']
        assert row['status'] == 'MISSING_INPUT' and row['codes'] == ['POLICY_VALUES_MISSING']
        assert row['missing_policy_keys'] == ['required_cache_contexts'] and row['run_binding_computed'] is True
    assert report['ready_static_both_sides'] == []


def test_req16_confirmed_policy_contexts_missing_from_existing_preset(tmp_path):
    sides = {name: side(tmp_path, name) for name in pair.SIDES}
    confirmed = json.loads((UPDATE / 'docs/dev-1/mvp-enterprise-policy-20261116.json').read_bytes())
    contexts, = (row['value'] for row in confirmed['decisions']
                 if row['check_id'] == 'REQ-16' and row['key'] == 'required_cache_contexts')
    policy_path = tmp_path / 'policy.yaml'
    policy_path.write_text(yaml.safe_dump({'values': {'REQ-16': {'required_cache_contexts': contexts}}}))

    report = pair.pair(sides, tmp_path / 'out', checks=('REQ-16',), policy_file=policy_path)

    for name in pair.SIDES:
        row = report['rows'][name]['REQ-16']
        assert row['status'] == 'MISSING_INPUT' and row['run_binding_computed'] is True
        assert row['codes'] == ['REQ16_REQUIRED_CONTEXTS_NOT_PREPARED']
        assert row['missing_cache_contexts'] == sorted(contexts)
    assert report['ready_static_both_sides'] == []
    spec = yaml.safe_load(Path(report['j02_spec_fragment']).read_text())
    assert spec['shared']['update']['allowed_checks'] == []
    assert all('REQ-16' not in spec['sides'][name]['checks'] for name in pair.SIDES)


def test_one_prepared_session_for_both_versions_is_refused(tmp_path):
    baseline = side(tmp_path, 'baseline')
    candidate = side(tmp_path, 'candidate')
    candidate['prepared'] = baseline['prepared']
    report = pair.pair({'baseline': baseline, 'candidate': candidate}, tmp_path / 'out', checks=('REQ-14',))
    assert report['session_shared_across_sides'] is True and report['ready_static_both_sides'] == []
    assert 'PREPARED_SESSION_SHARED_ACROSS_SIDES' in report['rows']['candidate']['REQ-14']['codes']


def test_target_for_another_environment_and_bad_inputs_are_reported(tmp_path):
    baseline = side(tmp_path, 'baseline')
    candidate = side(tmp_path, 'candidate')
    candidate['target'] = baseline['target']
    (tmp_path / 'broken').mkdir()
    report = pair.pair({'baseline': baseline, 'candidate': candidate}, tmp_path / 'out', checks=('REQ-14',))
    assert report['rows']['candidate']['REQ-14']['codes'] == ['TARGET_ENVIRONMENT_MISMATCH']
    bad = {'env': tmp_path / 'missing.json', 'target': tmp_path / 'missing-target.json', 'prepared': tmp_path / 'broken'}
    report = pair.pair({'baseline': bad, 'candidate': side(tmp_path, 'another', identity='candidate')}, tmp_path / 'out2', checks=('REQ-14',))
    assert report['rows']['baseline']['REQ-14']['codes'] == ['ENV_UNAVAILABLE', 'TARGET_UNAVAILABLE', 'PREPARED_INVALID']
    with pytest.raises(ValueError, match='ENGINE_SENSOR_PAIR_OUTPUT_EXISTS'):
        pair.pair({'baseline': baseline, 'candidate': candidate}, tmp_path / 'out', checks=('REQ-14',))
    with pytest.raises(ValueError, match='ENGINE_SENSOR_PAIR_CHECKS_INVALID'):
        pair.pair({'baseline': baseline, 'candidate': candidate}, tmp_path / 'out3', checks=('REQ-20',))


def test_paired_engine_sensor_inputs_pass_update_readiness_inputs(tmp_path):
    """Formal preparation calls executor.keys() for every executor; engine_sensor must answer it."""
    from guard import application
    from tests.builders import policy

    sides = {'baseline': side(tmp_path, 'baseline'), 'candidate': side(tmp_path, 'candidate')}
    report = pair.pair(sides, tmp_path / 'out', checks=('REQ-14', 'REQ-18'))
    assert report['ready_static_both_sides'] == ['REQ-14', 'REQ-18']
    assert engine_sensor.EngineSensorExecutor({}).keys() == {}
    pack = load_pack(UPDATE / 'packs/PACK-BASELINE')
    envs = [load_environment(sides[name]['env']) for name in pair.SIDES]
    cfg = {'adapter': {'name': 'vllm'}, 'executors': {'engine_sensor': 'kubernetes'},
           'update': {'mode': 'external', 'allowed_checks': ['REQ-14', 'REQ-18']},
           'sides': {name: {'check_config': {c: report['rows'][name][c]['executor'] for c in ('REQ-14', 'REQ-18')}}
                     for name in pair.SIDES}}
    pol = policy(pack.ref(), scope={'include': ['REQ-14', 'REQ-18']}, values={})
    data = application.update_readiness(pack, envs, pol, cfg)
    inputs_rows = [row for row in data['checks'] if row['check'] == 'inputs' or row['check'].startswith('inputs:')]
    assert inputs_rows and all(row['ok'] for row in inputs_rows), inputs_rows


@pytest.mark.parametrize('base_identity,candidate_identity,image,invalid', [
    ('candidate', 'candidate', None, {'baseline'}),
    ('candidate', 'baseline', None, {'baseline', 'candidate'}),
    ('baseline', 'candidate', 'docker.io/vllm/vllm-openai@sha256:' + '1' * 64, {'candidate'}),
])
def test_published_pair_requires_campaign_versions_and_images(tmp_path, base_identity, candidate_identity, image, invalid):
    sides = {'baseline': side(tmp_path, 'baseline', identity=base_identity),
             'candidate': side(tmp_path, 'candidate', identity=candidate_identity, image=image)}
    report = pair.pair(sides, tmp_path / 'out', checks=('REQ-14',))
    assert report['session_shared_across_sides'] is False
    assert {name for name in pair.SIDES if 'ENGINE_SENSOR_SIDE_IDENTITY_MISMATCH' in report['rows'][name]['REQ-14']['codes']} == invalid
    assert report['ready_static_both_sides'] == []
    fragment = yaml.safe_load(Path(report['j02_spec_fragment']).read_text())
    assert fragment['executors'] == {} and fragment['shared']['update']['allowed_checks'] == []


def test_incorrect_policy_type_and_unusable_target_are_reported(tmp_path):
    sides = {name: side(tmp_path, name) for name in pair.SIDES}
    path = sides['candidate']['target']
    target = json.loads(path.read_text())
    del target['kubernetes']['engine']
    path.write_text(json.dumps(target))
    policy_path = tmp_path / 'policy.yaml'
    policy_path.write_text(yaml.safe_dump({'values': {'REQ-16': {'required_cache_contexts': 'cache_salt'}}}))
    report = pair.pair(sides, tmp_path / 'out', checks=('REQ-16',), policy_file=policy_path)
    assert report['rows']['baseline']['REQ-16']['codes'] == ['POLICY_VALUES_INVALID']
    assert report['rows']['candidate']['REQ-16']['codes'] == ['TARGET_BINDING_INVALID']
    assert report['ready_static_both_sides'] == []


def test_prepared_assets_and_settings_must_agree_on_session(tmp_path):
    sides = {name: side(tmp_path, name) for name in pair.SIDES}
    path = sides['candidate']['prepared'] / 'settings.json'
    settings = json.loads(path.read_text())
    settings['session'] = 'f' * 32
    path.write_text(json.dumps(settings))
    report = pair.pair(sides, tmp_path / 'out', checks=('REQ-14',))
    assert report['rows']['candidate']['REQ-14']['codes'] == ['PREPARED_INVALID']
    assert report['ready_static_both_sides'] == []


def test_changed_target_cannot_be_rebound_to_the_original_manifest(tmp_path, monkeypatch):
    sides = {name: side(tmp_path, name) for name in pair.SIDES}
    effective_values = run_binding.effective_values

    def reread(check, settings, env, values, **kwargs):
        if kwargs['side'] == 'baseline':
            target_path = Path(settings['target'])
            target = json.loads(target_path.read_text())
            target['kubernetes']['context'] += '-changed'
            target_path.write_text(json.dumps(target))
        return effective_values(check, settings, env, values, **kwargs)

    monkeypatch.setattr(run_binding, 'effective_values', reread)
    report = pair.pair(sides, tmp_path / 'out', checks=('REQ-14',))
    assert report['rows']['baseline']['REQ-14']['codes'] == ['ENGINE_SENSOR_PAIR_INPUT_CHANGED']
    assert report['ready_static_both_sides'] == []
