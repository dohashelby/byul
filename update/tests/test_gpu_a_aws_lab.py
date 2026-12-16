"""A AWS lab 덧씌우기 렌더링. 인계 템플릿 사본(fixture)으로만 확인한다. kubectl·GPU 없음."""
import json
from pathlib import Path
import shutil

import pytest
import yaml

from guard.runtime.kubernetes_binding import verify_owned_pod
from tools import gpu_a_aws_lab as lab
from tools.mvp_versions import versions

HANDOFF = Path(__file__).parent / 'fixtures/aws-handoff-20261026'
IMAGE = 'docker.io/vllm/vllm-openai@sha256:' + 'a' * 64
REVISION = '7ae557604adf67be50417f59c2c2f167def9a775'


def rendered(generation, **options):
    if 'code-selection' in generation:
        options = {'engine_version': '0.30.0', 'model_id': 'microsoft/Phi-3-vision-128k-instruct',
                   'code_revision': 'b' * 40, **options}
    engine, probe, record = lab.render(HANDOFF, generation=generation, profile=options.pop('profile', 'dev'), run_id='a-run-1',
        engine_image=options.pop('engine_image', IMAGE), model_revision=REVISION, host_root='/srv/byul-a', **options)
    deployment, service = yaml.safe_load_all(engine)
    return deployment, service, yaml.safe_load(probe), record


@pytest.mark.parametrize('generation', sorted(lab.GENERATIONS))
def test_overlay_keeps_the_handoff_engine_and_adds_only_a_requirements(generation):
    normal_tp2 = generation == lab.NORMAL_TP2_V1_EAGER_GENERATION
    options = {}
    image = IMAGE
    if normal_tp2:
        release = versions()['candidate']
        image = release['image']
        options = {'normal_tp2': True, 'release_launch': True, 'engine_version': release['version'], 'engine_image': image}
    deployment, service, probe, record = rendered(generation, **options)
    original, original_service = yaml.safe_load_all(lab._fill((HANDOFF / 'engine.yaml.template').read_text(), {
        'ENGINE_IMAGE': image, 'MODEL_REVISION': REVISION, 'CACHE_PATH': record['cache_path'], 'LAB_PROFILE': 'dev',
        'ENGINE_CPU_REQUEST': '2', 'ENGINE_CPU_LIMIT': '4', 'ENGINE_MEMORY_REQUEST': '8Gi', 'ENGINE_MEMORY_LIMIT': '16Gi'}))
    assert service == original_service and deployment['spec']['strategy'] == {'type': 'Recreate'}
    pod, base = deployment['spec']['template'], original['spec']['template']
    engine, = pod['spec']['containers']; base_engine, = base['spec']['containers']
    if normal_tp2:
        for field in ('requests', 'limits'):
            base_engine['resources'][field]['nvidia.com/gpu'] = '2'
        tp = base_engine['args'].index('--tensor-parallel-size')
        assert base_engine['args'][tp + 1] == '1'
        del base_engine['args'][tp:tp + 2]
    assert engine['image'] == image and engine['resources'] == base_engine['resources']
    assert engine['securityContext'] == base_engine['securityContext'] and pod['spec']['securityContext'] == base['spec']['securityContext']
    command_prefix = []
    assert engine['args'][:len(base_engine['args']) + len(command_prefix)] == [*command_prefix, *base_engine['args']]
    assert engine['env'][:len(base_engine['env'])] == base_engine['env']
    assert pod['metadata']['labels'] == {**base['metadata']['labels'], 'guard.run': 'a-run-1', 'byul.a/generation': generation}
    assert pod['spec']['enableServiceLinks'] is False and 'enableServiceLinks' not in base['spec']
    added = engine['args'][len(base_engine['args']) + len(command_prefix):]
    expected = lab.GENERATIONS[generation]['args']
    if normal_tp2:
        expected = [*expected, *lab.NORMAL_TP2_ARGS]
    if 'code-selection' in generation:
        expected = [*expected, '--code-revision', 'b' * 40]
    assert added == expected
    env = {e['name']: e['value'] for e in engine['env']}
    if 'code-selection' in generation:
        assert env['BYUL_CODE_MARKER_ROOT'] == record['code_marker_root']
        assert record['engine_version'] == '0.30.0' and record['cache_path'].endswith('/dev-a-run-1')
        assert engine['command'] == record['launch']['command'] == ['/usr/local/bin/vllm-nonroot-entrypoint.sh']
    mounts = {m['mountPath']: m for m in engine['volumeMounts']}
    if lab.GENERATIONS[generation]['sensor']:
        # 센서 세대는 V1 runner 고정이다. P2 V2 runner 확인 세대만 V2를 명시한다.
        assert env['PYTHONPATH'] == lab.CALLBACKS and env['VLLM_USE_V2_MODEL_RUNNER'] == ('1' if generation == 'v2-producers' else '0')
        assert mounts[lab.CALLBACKS]['readOnly'] is True and not mounts[lab.DATA].get('readOnly')
        assert record['host_directories']['lifecycle_data'] == '/srv/byul-a/a-run-1/lifecycle-data'
    else:
        assert 'PYTHONPATH' not in env and lab.CALLBACKS not in mounts and record['host_directories'] == {}
    assert ('/guard-lora' in mounts) is (generation == 'v1-req16-lab') is record['lab_namespace_owner_label_required']
    if generation == 'v1-callback-sync':
        assert '--no-async-scheduling' in engine['args']
    # REQ-14 세대는 워커 프로세스 지점이 불리도록 MP backend로 띄운다.
    mp = engine['args'][engine['args'].index('--distributed-executor-backend') + 1] if '--distributed-executor-backend' in engine['args'] else None
    assert mp == ('mp' if normal_tp2 or generation in ('v1-callback', 'v1-callback-sync') else None)
    assert (lab.PROFILES_DIR in mounts) is generation.startswith('v1-producers')
    if generation.startswith('v1-producers'):
        assert env['VLLM_SERVER_DEV_MODE'] == '1' and json.loads(engine['args'][engine['args'].index('--profiler-config') + 1])['torch_profiler_dir'] == lab.PROFILES_DIR
    if generation == 'v1-req16-lab':
        assert env['VLLM_ALLOW_RUNTIME_LORA_UPDATING'] == 'True' and env['VLLM_SERVER_DEV_MODE'] == '1'


def test_probe_matches_the_handoff_test_exception_and_engine_policies():
    deployment, _, probe, _ = rendered('v1-callback')
    access = yaml.safe_load((HANDOFF / 'engine-test-access.yaml').read_text())
    isolation = yaml.safe_load((HANDOFF / 'engine-isolation.yaml').read_text())
    sources, = access['spec']['ingress'][0]['from']
    assert sources['podSelector']['matchLabels'].items() <= probe['metadata']['labels'].items()
    engine_labels = deployment['spec']['template']['metadata']['labels']
    for policy in (access, isolation):
        assert policy['spec']['podSelector']['matchLabels'].items() <= engine_labels.items()
    container, = probe['spec']['containers']
    assert container['image'] == IMAGE and 'nvidia.com/gpu' not in json.dumps(container) and 'runtimeClassName' not in probe['spec']
    assert probe['metadata']['labels']['guard.run'] == 'a-run-1' and probe['spec']['automountServiceAccountToken'] is False


def test_rendered_pods_satisfy_the_transport_ownership_check():
    deployment, _, probe, _ = rendered('v1-req16-lab')
    pods = {'engine': {'metadata': {**deployment['spec']['template']['metadata'], 'name': 'serving-engine-x', 'namespace': 'serving-lab', 'uid': 'u1'},
        'spec': deployment['spec']['template']['spec']}, 'probe': probe}
    pods['probe']['metadata'].update(uid='u2')
    for index, (role, pod) in enumerate(pods.items(), 1):
        container = pod['spec']['containers'][0]
        pod['spec']['nodeName'] = 'byul-gpu-01'
        pod['status'] = {'phase': 'Running', 'podIP': f'10.244.0.{index}', 'conditions': [{'type': 'Ready', 'status': 'True'}],
            'containerStatuses': [{'name': container['name'], 'containerID': f'containerd://{index}', 'imageID': IMAGE,
                'restartCount': 0, 'ready': True, 'state': {'running': {'startedAt': '2026-11-03T00:00:00Z'}}}]}
        expected = {'namespace': 'serving-lab', 'namespace_uid': 'ns', 'pod': pod['metadata']['name'], 'pod_uid': pod['metadata']['uid'],
            'container': container['name'], 'container_id': f'containerd://{index}', 'image': IMAGE, 'image_id': IMAGE,
            'restart_count': 0, 'node': 'byul-gpu-01', 'pod_ip': f'10.244.0.{index}', 'started_at': '2026-11-03T00:00:00Z'}
        verify_owned_pod(pod, {'uid': 'ns'}, expected, 'a-run-1')
        with pytest.raises(ValueError):
            verify_owned_pod(pod, {'uid': 'ns'}, expected, 'another-run')


@pytest.mark.parametrize('damage', ['template', 'test-access', 'tag-image', 'run-id', 'revision', 'generation'])
def test_render_refuses_changed_handoff_or_unpinned_inputs(tmp_path, damage):
    copy = tmp_path / 'handoff'; shutil.copytree(HANDOFF, copy)
    options = dict(generation='v1-callback', profile='dev', run_id='a-run-1', engine_image=IMAGE, model_revision=REVISION,
        host_root='/srv/byul-a')
    if damage == 'template': (copy / 'engine.yaml.template').write_text((HANDOFF / 'engine.yaml.template').read_text().replace('"0.70"', '"0.90"'))
    elif damage == 'test-access': (copy / 'engine-test-access.yaml').write_text('kind: NetworkPolicy\n')
    elif damage == 'tag-image': options['engine_image'] = 'docker.io/vllm/vllm-openai:v0.31.0'
    elif damage == 'run-id': options['run_id'] = 'A_RUN'
    elif damage == 'revision': options['model_revision'] = 'main'
    else: options['generation'] = 'v1-callback-tp2'
    with pytest.raises(ValueError, match='AWS_'):
        lab.render(copy, **options)


def test_cli_writes_engine_probe_and_record(tmp_path, capsys):
    out = tmp_path / 'render'
    lab.main(['--handoff-dir', str(HANDOFF), '--generation', 'v2-default', '--run-id', 'a-run-2', '--engine-image', IMAGE,
        '--profile', 'reference', '--enforce-eager', '--out', str(out)])
    record = json.loads((out / 'render.json').read_text())
    assert record['template_sha256'] == lab.TEMPLATE_SHA256 and record['profile'] == 'reference' and record['enforce_eager'] is True
    assert record['outputs_sha256']['engine.yaml'] == lab._sha((out / 'engine.yaml').read_bytes())
    deployment, _ = yaml.safe_load_all((out / 'engine.yaml').read_text())
    engine, = deployment['spec']['template']['spec']['containers']
    assert engine['args'][-1] == '--enforce-eager' and engine['resources']['limits']['memory'] == '24Gi'
    assert json.loads(capsys.readouterr().out)['probe.yaml'] == record['outputs_sha256']['probe.yaml']


def test_code_selection_requires_pinned_identity_and_preserves_model_mount():
    with pytest.raises(ValueError, match='AWS_CODE_SELECTION_IDENTITY_REQUIRED'):
        lab.render(HANDOFF, generation='v2-code-selection-trust', profile='dev', run_id='sup08-1',
                   engine_image=IMAGE, model_revision=REVISION, host_root='/srv/byul-a')
    deployment, _, _, record = rendered('v2-code-selection-trust', model_host_snapshot='/srv/serving/models/phi3v-test')
    pod = deployment['spec']['template']['spec']
    model, = (v for v in pod['volumes'] if v['name'] == 'model')
    assert model['hostPath']['path'] == record['model_host_snapshot'] == '/srv/serving/models/phi3v-test'
    assert record['launch']['argv'][-2:] == ['--code-revision', 'b' * 40]
    assert record['code_marker_root'] == '/cache/hf/byul-code-markers/a-run-1'
    with pytest.raises(ValueError, match='AWS_RENDER_INPUT_INVALID'):
        rendered('v2-code-selection-trust', extra_engine_args=['--trust-remote-code'])


@pytest.mark.parametrize('version,expected', [
    ('0.7.0', ['python3', '-m', 'vllm.entrypoints.openai.api_server']),
    ('0.30.0', ['/usr/local/bin/vllm-nonroot-entrypoint.sh']),
    ('0.31.0', ['/usr/local/bin/vllm-nonroot-entrypoint.sh']),
])
def test_code_selection_command_matches_pinned_image_family(version, expected):
    deployment, _, _, record = rendered('v2-code-selection-trust', engine_version=version)
    assert deployment['spec']['template']['spec']['containers'][0]['command'] == expected
    assert record['launch']['command'] == expected
    assert record['launch']['argv'][:2 if version == '0.7.0' else 1] == (
        ['--model', '/models'] if version == '0.7.0' else ['/models'])


def test_phi3_vision_can_use_measured_context_length():
    deployment, _, _, record = rendered('v2-code-selection-trust', max_model_len=4096)
    args = deployment['spec']['template']['spec']['containers'][0]['args']
    assert args[args.index('--max-model-len') + 1] == '4096'
    assert record['max_model_len'] == 4096 and record['launch']['argv'] == args


# --- SGLang 0.5.22·0.5.23 판본 행 기본 기동(2026-12-13). vLLM 렌더는 그대로다. ---
SGLANG_VERSIONS = ('0.5.22', '0.5.23')


def stock_rendered(version='0.5.22', **options):
    from guard.adapters.sglang_release_profiles import release_profile
    row = release_profile(version)
    options = {'generation': lab.STOCK_GENERATION, 'profile': 'reference', 'run_id': 'sg-run-1',
               'engine_image': row['images'][0], 'model_revision': REVISION, 'host_root': '/srv/byul-a',
               'engine': 'sglang', 'engine_version': version, 'release_launch': True, 'max_model_len': 4096, **options}
    engine_yaml, probe_yaml, record = lab.render(HANDOFF, **options)
    deployment, service = yaml.safe_load_all(engine_yaml)
    return row, deployment, service, yaml.safe_load(probe_yaml), record


@pytest.mark.parametrize('version', SGLANG_VERSIONS)
def test_release_stock_render_takes_the_sglang_row_launch(version):
    row, deployment, service, probe, record = stock_rendered(version, extra_engine_args=['--log-requests'])
    launch = row['launch']
    original, original_service = yaml.safe_load_all(lab._fill((HANDOFF / 'engine.yaml.template').read_text(), {
        'ENGINE_IMAGE': row['images'][0], 'MODEL_REVISION': REVISION, 'CACHE_PATH': record['cache_path'],
        'LAB_PROFILE': 'reference', 'ENGINE_CPU_REQUEST': '4', 'ENGINE_CPU_LIMIT': '8', 'ENGINE_MEMORY_REQUEST': '12Gi',
        'ENGINE_MEMORY_LIMIT': '24Gi'}))
    assert service == original_service
    pod, base = deployment['spec']['template'], original['spec']['template']
    engine, = pod['spec']['containers']; base_engine, = base['spec']['containers']
    assert engine['command'] == record['launch']['command'] == launch['command']
    assert engine['args'] == record['launch']['argv'] == [
        '--model-path', '/models', '--served-model-name', 'test-model', '--host', '0.0.0.0', '--port', '8000',
        '--tp-size', '1', '--context-length', '4096', '--max-running-requests', '2', '--mem-fraction-static', '0.70',
        '--log-requests']
    kept = [row_ for row_ in base_engine['env'] if row_['name'] not in launch['removed_env']]
    assert engine['env'] == kept + [{'name': k, 'value': v} for k, v in sorted(launch['env'].items())]
    assert not any(row_['name'].startswith('VLLM_') for row_ in engine['env'])
    for name in ('startupProbe', 'readinessProbe'):
        assert engine[name]['httpGet'] == {**base_engine[name]['httpGet'], 'path': '/ready'}
    for key in ('image', 'resources', 'securityContext', 'volumeMounts', 'workingDir', 'ports'):
        assert engine[key] == base_engine[key]
    assert pod['spec']['securityContext'] == base['spec']['securityContext'] and pod['spec']['volumes'] == base['spec']['volumes']
    assert pod['metadata']['labels'] == {**base['metadata']['labels'], 'guard.run': 'sg-run-1',
                                         'byul.a/generation': lab.STOCK_GENERATION}
    assert probe['spec']['containers'][0]['image'] == row['images'][0] and probe['spec']['securityContext']['runAsUser'] == 2000
    assert record['engine'] == 'sglang' and record['generation'] == lab.STOCK_GENERATION
    assert record['cache_path'].startswith('/srv/serving/cache/sglang/')
    assert record['launch']['engine'] == launch['engine'] == 'sglang-srt' and record['launch']['env'] == launch['env']
    assert record['launch']['runner'] == 'engine-default' and record['launch']['prefix_cache'] is None
    assert record['host_directories'] == {} and 'chat_template' not in record


@pytest.mark.parametrize('change,code', [
    ({'generation': 'v2-default'}, 'AWS_RENDER_INPUT_INVALID'),
    ({'release_launch': False}, 'AWS_RELEASE_STOCK_LAUNCH_UNAVAILABLE'),
    ({'enforce_eager': True}, 'AWS_RELEASE_STOCK_LAUNCH_UNAVAILABLE'),
    ({'check_id': 'REQ-17'}, 'AWS_RELEASE_STOCK_LAUNCH_UNAVAILABLE'),
    ({'engine_version': None}, 'AWS_RELEASE_STOCK_LAUNCH_UNAVAILABLE'),
    ({'engine': 'SGLang'}, 'AWS_RELEASE_STOCK_LAUNCH_UNAVAILABLE'),
    ({'engine': 'tensorrt-llm'}, 'AWS_RELEASE_LAUNCH_PROFILE_UNAVAILABLE'),
    ({'engine_image': IMAGE}, 'AWS_RELEASE_LAUNCH_PROFILE_UNAVAILABLE'),
    ({'extra_engine_args': ['--context-length', '9']}, 'AWS_RENDER_INPUT_INVALID'),
    ({'extra_engine_args': ['--model-path=/x']}, 'AWS_RENDER_INPUT_INVALID'),
    ({'extra_engine_args': ['--chat-template', '/x']}, 'AWS_RELEASE_LAUNCH_ARGUMENT_UNSUPPORTED'),
])
def test_release_stock_render_refuses_anything_outside_the_row_launch(change, code):
    with pytest.raises(ValueError, match='^' + code + '$'):
        stock_rendered(**change)


def test_the_default_engine_render_is_the_vllm_render():
    default = lab.render(HANDOFF, generation='v2-default', profile='reference', run_id='a-run-1', engine_image=IMAGE,
                         model_revision=REVISION, host_root='/srv/byul-a')
    explicit = lab.render(HANDOFF, generation='v2-default', profile='reference', run_id='a-run-1', engine_image=IMAGE,
                          model_revision=REVISION, host_root='/srv/byul-a', engine='vllm')
    assert default == explicit and 'engine' not in default[2]
    assert default[2]['cache_path'].startswith('/srv/serving/cache/vllm/')
    deployment, _ = yaml.safe_load_all(default[0])
    engine, = deployment['spec']['template']['spec']['containers']
    assert engine['args'][0] == '/models' and '--max-model-len' in engine['args']
    assert engine['readinessProbe']['httpGet']['path'] == '/health'
    # The release-row generation is not a vLLM generation.
    assert lab.STOCK_GENERATION not in lab.GENERATIONS
    with pytest.raises(ValueError, match='^AWS_RENDER_INPUT_INVALID$'):
        lab.render(HANDOFF, generation=lab.STOCK_GENERATION, profile='reference', run_id='a-run-1', engine_image=IMAGE,
                   model_revision=REVISION, host_root='/srv/byul-a')


@pytest.mark.parametrize('version', SGLANG_VERSIONS)
def test_release_stock_template_render_adds_only_the_approved_guard_template(version):
    # REQ-07·SUP-03: the same approved template launch as the vLLM `v2-template` generation, on the row's launch.
    row, plain, _, _, plain_record = stock_rendered(version, extra_engine_args=['--log-requests'])
    _, deployment, _, probe, record = stock_rendered(version, generation=lab.STOCK_TEMPLATE_GENERATION,
                                                     extra_engine_args=['--log-requests'])
    engine, = deployment['spec']['template']['spec']['containers']
    plain_engine, = plain['spec']['template']['spec']['containers']
    assert engine['args'] == record['launch']['argv'] == [
        *plain_engine['args'][:-1], '--chat-template', lab.CHAT_TEMPLATE_PATH, '--log-requests']
    assert '--chat-template' in row['launch']['forbidden_args'] and engine['args'].count('--chat-template') == 1
    mounts = {mount['mountPath']: mount for mount in engine['volumeMounts']}
    assert set(mounts) == {*(mount['mountPath'] for mount in plain_engine['volumeMounts']), lab.CHAT_TEMPLATE_PATH}
    assert mounts[lab.CHAT_TEMPLATE_PATH] == {'name': 'guard-chat-template', 'mountPath': lab.CHAT_TEMPLATE_PATH,
                                              'readOnly': True}
    volume, = (item for item in deployment['spec']['template']['spec']['volumes'] if item['name'] == 'guard-chat-template')
    assert volume['hostPath'] == {'path': '/srv/byul-a/sg-run-1/guard-text-chat-v1.jinja', 'type': 'File'}
    assert record['chat_template'] == {'host_file': '/srv/byul-a/sg-run-1/guard-text-chat-v1.jinja',
                                       'container_path': lab.CHAT_TEMPLATE_PATH, 'sha256': lab.CHAT_TEMPLATE_SHA256}
    assert 'chat_template' not in plain_record and plain_record['generation'] == lab.STOCK_GENERATION
    assert record['generation'] == lab.STOCK_TEMPLATE_GENERATION and record['engine'] == 'sglang'
    assert deployment['spec']['template']['metadata']['labels']['byul.a/generation'] == lab.STOCK_TEMPLATE_GENERATION
    assert probe['metadata']['labels']['byul.a/generation'] == lab.STOCK_TEMPLATE_GENERATION
    assert engine['env'] == plain_engine['env'] and engine['command'] == plain_engine['command']
    assert record['host_directories'] == {} and record['launch']['engine'] == 'sglang-srt'


@pytest.mark.parametrize('extra', [['--chat-template', '/tmp/other.jinja'], ['--chat-template=/tmp/other.jinja']])
def test_release_stock_template_render_takes_no_second_template(extra):
    with pytest.raises(ValueError, match='^AWS_RELEASE_LAUNCH_ARGUMENT_UNSUPPORTED$'):
        stock_rendered(generation=lab.STOCK_TEMPLATE_GENERATION, extra_engine_args=extra)
    # Without the template generation the row's forbidden `--chat-template` stays refused.
    with pytest.raises(ValueError, match='^AWS_RELEASE_LAUNCH_ARGUMENT_UNSUPPORTED$'):
        stock_rendered(extra_engine_args=extra)


def test_the_release_stock_generations_are_not_vllm_generations():
    assert set(lab.STOCK_GENERATIONS) == {lab.STOCK_GENERATION, lab.STOCK_TEMPLATE_GENERATION}
    assert not set(lab.STOCK_GENERATIONS) & set(lab.GENERATIONS)
    assert lab.STOCK_GENERATIONS[lab.STOCK_TEMPLATE_GENERATION]['args'] == lab.GENERATIONS['v2-template']['args']
    with pytest.raises(ValueError, match='^AWS_RENDER_INPUT_INVALID$'):
        lab.render(HANDOFF, generation=lab.STOCK_TEMPLATE_GENERATION, profile='reference', run_id='a-run-1',
                   engine_image=IMAGE, model_revision=REVISION, host_root='/srv/byul-a')
