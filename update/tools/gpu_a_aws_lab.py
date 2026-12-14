"""담당 A의 AWS GPU lab 배포 덧씌우기. 인계 묶음의 엔진 템플릿을 세대별로 렌더링한다.

인계 묶음(aws-handoff-20261026)은 읽기 전용이다. 템플릿 SHA가 고정값과 다르면 거부하고, 채우는 규칙은
인계 03 스크립트와 같다. 그 위에 A 실행에 필요한 것만 덧씌운다. kubectl은 실행하지 않고 YAML과 렌더
기록만 쓴다. 절차는 update/docs/gpu-a 의 AWS 절차서를 따른다.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re

import yaml

SCHEMA = 'byul-gpu-a-aws-render/2'
HANDOFF_ZIP_SHA256 = '717fa446e62588f39caaee0e159a354c344b5d64da082e9a52bfaa6f697c5445'
TEMPLATE_SHA256 = '09cd45a4e10fae83b2eed07c8c4d4490311da4cf98646b681b0c91405c1f6eda'
TEST_ACCESS_SHA256 = '043bd977d53eed7ed457de6d544e181af3fb13da6d65e81478ec4f3cb23e78cc'
NAMESPACE = 'serving-lab'
# 인계 profile.sh와 같은 값. dev와 reference 결과를 서로 비교쌍으로 쓰지 않는다.
PROFILES = {'dev': ('2', '4', '8Gi', '16Gi'), 'reference': ('4', '8', '12Gi', '24Gi')}
CALLBACKS, DATA = '/guard-lifecycle/engine-callbacks', '/guard-lifecycle/data'
MP = ('--distributed-executor-backend', 'mp')
GPU_RESOURCE = 'nvidia.com/gpu'
NORMAL_TP2_V1_EAGER_GENERATION = 'v1-eager-template'
NORMAL_TP2_TEMPLATE_GENERATIONS = frozenset({'v2-template', NORMAL_TP2_V1_EAGER_GENERATION})
NORMAL_TP2_GENERATIONS = NORMAL_TP2_TEMPLATE_GENERATIONS | {'v2-default'}
EAGER_WEIGHT_READ_ARG = '--safetensors-load-strategy=eager'
V2_MODEL_RUNNER_ENV = 'VLLM_USE_V2_MODEL_RUNNER'
NORMAL_TP2 = {'gpu_count': 2, 'tp_size': 2, 'pp_size': 1, 'dp_size': 1}
NORMAL_TP2_ARGS = ('--tensor-parallel-size', '2', '--pipeline-parallel-size', '1',
                   '--data-parallel-size', '1', *MP)
# guard 어댑터의 고정 SUP-03 템플릿(adapters/assets/chat). 호스트 사본은 실행 전에 같은 바이트로 둔다.
CHAT_TEMPLATE_PATH = '/guard-assets/chat/guard-text-chat-v1.jinja'
CHAT_TEMPLATE_SHA256 = 'e5b96cc7595d53305284a40f579747da846f01b566ad571ad2cb67526bdadc2e'
PROFILES_DIR = '/guard-profiles'
# k3d run 13과 같은 설정: with_stack·gzip·device time 표를 끈다(중지 때 trace 내보내기 메모리).
PROFILER_CONFIG = json.dumps({'profiler': 'torch', 'torch_profiler_dir': PROFILES_DIR, 'torch_profiler_with_stack': False,
    'torch_profiler_use_gzip': False, 'torch_profiler_dump_cuda_time_total': False}, sort_keys=True)
GENERATIONS = {
    # 콜백 센서는 V1 고정 소스 지점을 감싼다. REQ-14·16·17·18. TP1의 기본 executor는 워커를 따로 띄우지 않아
    # REQ-14가 감싸는 MultiprocExecutor·WorkerProc 지점이 불리지 않는다. 첫 실증과 같은 MP backend로 띄운다.
    'v1-callback': {'sensor': True, 'args': ['--enable-prefix-caching', *MP], 'env': {'VLLM_USE_V2_MODEL_RUNNER': '0'}},
    # REQ-14 동기 분기. async 기본 세대와 결과를 섞지 않는다.
    'v1-callback-sync': {'sensor': True, 'args': ['--enable-prefix-caching', *MP, '--no-async-scheduling'],
        'env': {'VLLM_USE_V2_MODEL_RUNNER': '0'}},
    # REQ-08·09·10, SUP-08. 기본 V2 runner, 센서 없음.
    'v2-default': {'sensor': False, 'args': [], 'env': {}},
    # SUP-08 코드 선택 PoC. 동적 처리기 코드(auto_map)를 실행하는 구성: --trust-remote-code 켬.
    # 성립 조건을 갖춘 취약 판본(예: 0.30)에서 FAIL을 보이는 세대다. 센서 없음.
    'v2-code-selection-trust': {'sensor': False, 'args': ['--trust-remote-code'], 'env': {}},
    # trust 비활성 대조. 동적 처리기가 필수라 기동 실패할 수도 있으므로 PASS를 가정하지 않는다.
    'v2-code-selection-notrust': {'sensor': False, 'args': [], 'env': {}},
    # SUP-03. guard 고정 템플릿 파일을 읽기 전용으로 마운트하고 --chat-template으로 고른다.
    'v2-template': {'sensor': False, 'template': True, 'args': ['--chat-template', CHAT_TEMPLATE_PATH], 'env': {}},
    # This selects the normal reader launch settings. Lifecycle preparation is separate.
    NORMAL_TP2_V1_EAGER_GENERATION: {'sensor': False, 'template': True,
        'args': ['--chat-template', CHAT_TEMPLATE_PATH, EAGER_WEIGHT_READ_ARG], 'env': {V2_MODEL_RUNNER_ENV: '0'}},
    # 2단계 P1·P2 생산자 GPU 확인. 콜백 센서의 선택 관측(prepare-engine-callbacks 플래그)을 한 엔진에서 함께 켠다.
    # 세대 전환을 직접 일으키는 개발 경로와 torch profiler를 켠다. 시험 예외로만 닿는 lab 엔진이다.
    'v1-producers': {'sensor': True, 'profiles': True,
        # MP backend를 쓰지 않는다: REQ-14 분산 관측(MultiprocExecutor·WorkerProc)이 프로세스마다 16 MiB 기록 한도를
        # 먼저 채워 생산자 행이 잘렸다(a-p1-20261105-1). TP1 기본 executor에서는 그 지점이 불리지 않는다.
        'args': ['--enable-prefix-caching', '--profiler-config', PROFILER_CONFIG],
        'env': {'VLLM_USE_V2_MODEL_RUNNER': '0', 'VLLM_SERVER_DEV_MODE': '1'}},
    # 같은 생산자 확인의 KV 압박 분기: KV 블록을 줄여 동시 요청 두 개가 선점(retry)·한도 집행 경로를 지나게 한다.
    # max_model_len 512·블록 40개(16토큰 기준 640토큰): 400토큰 요청 하나는 담고 두 개는 함께 못 담는다.
    # 처음 시도(2048·160블록·1,300토큰, a-p1-20261105-4)는 계약 사건 상한 4,096과 센서 파일 16 MiB를 넘었다.
    'v1-producers-kv': {'sensor': True, 'profiles': True,
        'args': ['--enable-prefix-caching', '--profiler-config', PROFILER_CONFIG, '--max-model-len', '512',
                 '--num-gpu-blocks-override', '40'],
        'env': {'VLLM_USE_V2_MODEL_RUNNER': '0', 'VLLM_SERVER_DEV_MODE': '1'}},
    # P2 runner-consumption의 V2 runner 경로 확인. 센서는 같은 준비 자산(--runner-consumption)으로 API 행과 V2 runner 행을 함께 남긴다.
    # V2 runner를 명시한다(0.31.0 기본값과 같다). lab kernel 대조는 같은 sample 지점을 감싸므로 이 세대에서 켜지 않는다.
    'v2-producers': {'sensor': True, 'args': ['--enable-prefix-caching'], 'env': {'VLLM_USE_V2_MODEL_RUNNER': '1'}},
    # REQ-16 lab 문맥. 소유 lab 네임스페이스에서만 띄운다.
    'v1-req16-lab': {'sensor': True, 'lab': True,
        'args': ['--enable-prefix-caching', '--enable-lora', '--max-lora-rank', '8', '--max-loras', '1'],
        'env': {'VLLM_USE_V2_MODEL_RUNNER': '0', 'VLLM_ALLOW_RUNTIME_LORA_UPDATING': 'True', 'VLLM_SERVER_DEV_MODE': '1'}},
}
_RUN_ID = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
_IMAGE = re.compile(r'[a-z0-9./_-]+@sha256:[a-f0-9]{64}')
_HOST_PATH = re.compile(r'(/[A-Za-z0-9][A-Za-z0-9._-]{0,63}){2,10}')
# 엔진 식별 계약(소문자 식별자). 기본 엔진(vllm)은 위 세대표와 고정 템플릿을 그대로 쓴다.
_ENGINE = re.compile(r'[a-z][a-z0-9_.-]{0,63}')
_OPTION = re.compile(r'--[a-z0-9][a-z0-9-]{0,62}')
_ROUTE = re.compile(r'/[A-Za-z0-9/_-]{0,127}')
# 판본 행 기동(2026-12-13, SGLang 기본 대상 일괄 실측): 다른 엔진의 기본 기동은 이 세대 하나로만 렌더링한다.
# 고정 템플릿의 엔진 컨테이너를 그 엔진 판본 행(launch)의 명령·인자 이름·환경·준비 경로로 바꾼다. 센서·lab 없음.
STOCK_GENERATION = 'release-stock'
STOCK_SPEC = {'sensor': False, 'args': [], 'env': {}}
# 같은 기본 기동에 기업 승인 guard chat template(REQ-07·SUP-03, vLLM `v2-template`과 같은 읽기 전용 파일 마운트와
# `--chat-template <경로>`)을 더한 세대. 행의 `forbidden_args`는 그대로 두고 이 세대의 그 한 인자만 예외로 받는다.
STOCK_TEMPLATE_GENERATION = 'release-stock-template'
STOCK_GENERATIONS = {STOCK_GENERATION: STOCK_SPEC,
                     STOCK_TEMPLATE_GENERATION: {'sensor': False, 'template': True,
                                                 'args': ['--chat-template', CHAT_TEMPLATE_PATH], 'env': {}}}
# 고정 템플릿(vLLM 철자)의 엔진 인자와 그 의미 이름. 판본 행 `launch.argument_names`가 같은 의미 이름을 그 엔진
# 철자로 준다. 순서는 템플릿 args의 순서와 같다(첫 자리는 모델 경로).
TEMPLATE_MODEL_PATH = '/models'
TEMPLATE_ARGUMENTS = (('--served-model-name', 'served_model_name'), ('--host', 'host'), ('--port', 'port'),
                      ('--tensor-parallel-size', 'tensor_parallel_size'), ('--max-model-len', 'max_model_len'),
                      ('--max-num-seqs', 'max_num_seqs'), ('--gpu-memory-utilization', 'gpu_memory_utilization'))
TEMPLATE_PROBE_PATH = '/health'
TEMPLATE_PROBES = ('startupProbe', 'readinessProbe')


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _fill(template, values):
    """인계 03 스크립트의 RENDER 단계와 같은 치환. 남은 자리표시자가 있으면 거부한다."""
    text = template
    for key, value in values.items():
        text = text.replace('__' + key + '__', value)
    if '__' in text:
        raise ValueError('AWS_RENDER_PLACEHOLDER_LEFT')
    return text


def normal_tp2_release(version, image):
    from tools.mvp_versions import versions

    return any((row['version'], row['image']) == (version, image) for row in versions().values())


def release_stock_container(container, release, extra_engine_args):
    """고정 템플릿의 엔진 컨테이너를 판본 행의 기본 기동으로 바꾼다(제자리). 바꾼 창 길이 인자 이름을 돌려준다.

    명령은 행의 `launch.command`, 모델 경로는 `launch.model_argument` 뒤에 두고, 템플릿의 vLLM 철자 인자는
    `launch.argument_names`의 같은 의미 이름으로 바꾼다(값은 그대로). 행의 `removed_env`(그 엔진에 없는 환경)를
    빼고 startup·readiness probe 경로를 행의 `readiness_path`로 둔다. 행·템플릿 모양이 다르면 거부한다.
    """
    launch = (release or {}).get('launch') or {}
    names, model_argument = launch.get('argument_names'), launch.get('model_argument')
    removed, command, ready = launch.get('removed_env'), launch.get('command'), launch.get('readiness_path')
    semantic = [name for _, name in TEMPLATE_ARGUMENTS]
    args = container.get('args')
    if (type(names) is not dict or sorted(names) != sorted(semantic)
            or any(type(value) is not str or not _OPTION.fullmatch(value) for value in names.values())
            or len(set(names.values())) != len(names)
            or type(model_argument) is not str or not _OPTION.fullmatch(model_argument) or model_argument in names.values()
            or type(command) is not list or not command or any(type(part) is not str or not part for part in command)
            or type(removed) is not list or any(type(name) is not str or not name for name in removed)
            or type(ready) is not str or not _ROUTE.fullmatch(ready)
            or type(args) is not list or len(args) != 1 + 2 * len(TEMPLATE_ARGUMENTS) or args[0] != TEMPLATE_MODEL_PATH
            or args[1::2] != [option for option, _ in TEMPLATE_ARGUMENTS]
            or any(container.get(probe, {}).get('httpGet', {}).get('path') != TEMPLATE_PROBE_PATH
                   for probe in TEMPLATE_PROBES)):
        raise ValueError('AWS_RELEASE_STOCK_LAUNCH_UNAVAILABLE')
    # 템플릿이 정하는 인자(모델 경로·의미 이름 인자)는 추가 인자로 다시 줄 수 없다.
    reserved = {model_argument, *names.values()}
    if any(arg.split('=', 1)[0] in reserved for arg in extra_engine_args):
        raise ValueError('AWS_RENDER_INPUT_INVALID')
    renamed = [model_argument, TEMPLATE_MODEL_PATH]
    for (_, name), value in zip(TEMPLATE_ARGUMENTS, args[2::2]):
        renamed += [names[name], value]
    container['command'] = list(command)
    container['args'] = renamed
    container['env'] = [row for row in container['env'] if row['name'] not in set(removed)]
    for probe in TEMPLATE_PROBES:
        container[probe]['httpGet']['path'] = ready
    return names['max_model_len']


def render(handoff_dir, *, generation, profile, run_id, engine_image, model_revision, host_root, enforce_eager=False,
           engine_version=None, model_id=None, model_host_snapshot=None,
           code_revision=None, extra_engine_args=(), max_model_len=2048, check_id=None, release_launch=False,
           normal_tp2=False, engine='vllm'):
    # `engine`: 기본(vllm)은 아래 vLLM 세대표·판본 profile 그대로다. 다른 엔진은 그 provider 판본 행의 기본 기동
    # (STOCK_GENERATIONS, `release_stock_container`)만 렌더링한다(2026-12-13 SGLang 일괄 실측).
    stock = engine != 'vllm'
    if ((generation not in STOCK_GENERATIONS if stock else generation not in GENERATIONS)
            or profile not in PROFILES or not _RUN_ID.fullmatch(run_id or '')
            or not _IMAGE.fullmatch(engine_image or '') or not re.fullmatch(r'[0-9a-f]{40}', model_revision or '')
            or not _HOST_PATH.fullmatch(host_root or '')):
        raise ValueError('AWS_RENDER_INPUT_INVALID')
    if stock and (type(engine) is not str or not _ENGINE.fullmatch(engine) or release_launch is not True
                  or normal_tp2 is not False or check_id is not None or code_revision is not None
                  or enforce_eager is not False or engine_version is None):
        raise ValueError('AWS_RELEASE_STOCK_LAUNCH_UNAVAILABLE')
    if generation == NORMAL_TP2_V1_EAGER_GENERATION and (normal_tp2 is not True or extra_engine_args):
        raise ValueError('AWS_NORMAL_TP2_V1_EAGER_LAUNCH_UNAVAILABLE')
    code_selection = generation in {'v2-code-selection-trust', 'v2-code-selection-notrust'}
    if code_selection and (engine_version is None or model_id is None or code_revision is None):
        raise ValueError('AWS_CODE_SELECTION_IDENTITY_REQUIRED')
    engine_version = engine_version or '0.31.0'
    model_id = model_id or 'Qwen/Qwen2.5-0.5B-Instruct'
    if (not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:[a-zA-Z0-9.+-]*)', engine_version or '')
            or not isinstance(model_id, str) or not _HOST_PATH.fullmatch('/' + model_id)
            or (model_host_snapshot is not None and not _HOST_PATH.fullmatch(model_host_snapshot))
            or (code_revision is not None and not re.fullmatch(r'[0-9a-f]{40}', code_revision))
            or type(max_model_len) is not int or not 256 <= max_model_len <= 131072
            or not isinstance(extra_engine_args, (list, tuple)) or len(extra_engine_args) > 32
            or any(not isinstance(arg, str) or not arg or '\x00' in arg or len(arg) > 2048 for arg in extra_engine_args)
            or any(arg in {'--model', '--revision', '--code-revision', '--trust-remote-code', '--served-model-name',
                           '--max-model-len'}
                   or arg.startswith(('--model=', '--revision=', '--code-revision=', '--trust-remote-code=',
                                      '--served-model-name=', '--max-model-len=')) for arg in extra_engine_args)):
        raise ValueError('AWS_RENDER_INPUT_INVALID')
    raw = (Path(handoff_dir) / 'engine.yaml.template').read_bytes()
    if _sha(raw) != TEMPLATE_SHA256:
        raise ValueError('AWS_HANDOFF_TEMPLATE_CHANGED')
    if _sha((Path(handoff_dir) / 'engine-test-access.yaml').read_bytes()) != TEST_ACCESS_SHA256:
        raise ValueError('AWS_HANDOFF_TEST_ACCESS_CHANGED')
    cpu_request, cpu_limit, memory_request, memory_limit = PROFILES[profile]
    cache_suffix = f'{profile}-{run_id}' if code_selection else f'{profile}-profile-01'
    cache = f'/srv/serving/cache/{engine}/{engine_image.rsplit("@sha256:", 1)[1]}/{model_revision}/{cache_suffix}'
    marker_root = f'/cache/hf/byul-code-markers/{run_id}' if code_selection else None
    text = _fill(raw.decode(), {'ENGINE_IMAGE': engine_image, 'MODEL_REVISION': model_revision, 'CACHE_PATH': cache,
        'LAB_PROFILE': profile, 'ENGINE_CPU_REQUEST': cpu_request, 'ENGINE_CPU_LIMIT': cpu_limit,
        'ENGINE_MEMORY_REQUEST': memory_request, 'ENGINE_MEMORY_LIMIT': memory_limit})
    deployment, service = yaml.safe_load_all(text)
    if deployment['kind'] != 'Deployment' or service['kind'] != 'Service' or deployment['metadata']['namespace'] != NAMESPACE:
        raise ValueError('AWS_HANDOFF_TEMPLATE_SHAPE_UNEXPECTED')
    spec = STOCK_GENERATIONS[generation] if stock else GENERATIONS[generation]
    pod = deployment['spec']['template']
    labels = {'guard.run': run_id, 'byul.a/generation': generation}
    pod['metadata']['labels'].update(labels)
    pod['spec']['enableServiceLinks'] = False  # Service 링크 환경 변수가 MP worker 초기화를 깨뜨렸다(첫 실증).
    engine_name = engine  # `engine` names the container dict from here on (as before).
    engine, = (c for c in pod['spec']['containers'] if c['name'] == 'engine')
    if stock:
        from guard.adapters.engine_provider import get_provider
        lookup = getattr(get_provider(engine_name), 'release_profile', None)
        release = lookup(engine_version) if callable(lookup) else None
    else:
        from guard.adapters.engine_provider import VllmProvider
        release = VllmProvider().release_profile(engine_version)
    if type(release_launch) is not bool or release_launch and (release is None or engine_image not in release['images']):
        raise ValueError('AWS_RELEASE_LAUNCH_PROFILE_UNAVAILABLE')
    # The engine window option keeps the template spelling unless the release row renames it.
    window_option = release_stock_container(engine, release, extra_engine_args) if stock else '--max-model-len'
    if type(normal_tp2) is not bool or normal_tp2 and (
            generation not in NORMAL_TP2_GENERATIONS or not release_launch or release['launch']['engine'] != 'V1'
            or not normal_tp2_release(engine_version, engine_image)
            or check_id is not None or code_revision is not None or enforce_eager
            or tuple(extra_engine_args) not in ((), (EAGER_WEIGHT_READ_ARG,))):
        raise ValueError('AWS_NORMAL_TP2_LAUNCH_UNAVAILABLE')
    check_args = []
    if check_id is not None:
        if (release is None or engine_image not in release['images']
                or check_id not in release['check_launch_args']):
            raise ValueError('AWS_CHECK_LAUNCH_PROFILE_UNAVAILABLE')
        check_args = release['check_launch_args'][check_id]
    if release and (release_launch or release['launch']['model_argument'] == '--model'):
        engine['command'] = list(release['launch']['command'])
        if release['launch']['model_argument'] == '--model':
            engine['args'] = [release['launch']['model_argument'], *engine['args']]
    # Engine selection belongs to the exact image/release profile, not generation names.
    launch_profile = release['launch'] if release and engine_image in release['images'] else {}
    release_env = dict(launch_profile.get('env') or {})
    engine['args'][engine['args'].index(window_option) + 1] = str(max_model_len)
    engine['args'] = [*engine['args'], *spec['args'], *(['--enforce-eager'] if enforce_eager else [])]
    engine['args'] += [*(['--code-revision', code_revision] if code_revision else []), *extra_engine_args]
    engine['args'] += [arg for arg in check_args if arg not in engine['args']]
    if normal_tp2:
        args = engine['args']
        original_tp = args.index('--tensor-parallel-size')
        if args[original_tp:original_tp + 2] != ['--tensor-parallel-size', '1']:
            raise ValueError('AWS_NORMAL_TP2_HANDOFF_MISMATCH')
        del args[original_tp:original_tp + 2]
        if any(arg.split('=', 1)[0] in NORMAL_TP2_ARGS[::2] for arg in args):
            raise ValueError('AWS_NORMAL_TP2_HANDOFF_MISMATCH')
        args.extend(NORMAL_TP2_ARGS)
        for key in ('requests', 'limits'):
            engine['resources'][key][GPU_RESOURCE] = str(NORMAL_TP2['gpu_count'])
        shared_memory, = (volume for volume in pod['spec']['volumes'] if volume['name'] == 'shm')
        shared_memory['emptyDir']['sizeLimit'] = '4Gi'
    unsupported = set(launch_profile.get('unsupported_args', []))
    if stock:  # A release row's own forbidden arguments (code selection, templates, adapters) never render,
        # except the one approved guard chat template selection of the template generation.
        unsupported |= set(launch_profile.get('forbidden_args', [])) - ({'--chat-template'} if spec.get('template') else set())
    if any(arg.split('=', 1)[0] in unsupported for arg in engine['args']):
        raise ValueError('AWS_RELEASE_LAUNCH_ARGUMENT_UNSUPPORTED')
    if stock and spec.get('template') and [arg.split('=', 1)[0] for arg in engine['args']].count('--chat-template') != 1:
        raise ValueError('AWS_RELEASE_LAUNCH_ARGUMENT_UNSUPPORTED')
    if model_host_snapshot is not None:
        model_volume, = (v for v in pod['spec']['volumes'] if v['name'] == 'model')
        model_volume['hostPath']['path'] = model_host_snapshot
    engine['env'] = [*engine['env'], *({'name': k, 'value': v} for k, v in spec['env'].items())]
    if set(release_env) & {e['name'] for e in engine['env']}:
        raise ValueError('AWS_RELEASE_ENGINE_ENV_CONFLICT')
    engine['env'] += [{'name': k, 'value': v} for k, v in sorted(release_env.items())]
    unsupported_env = launch_profile.get('unsupported_env_values', {})
    if any(item.get('value') in unsupported_env.get(item['name'], []) for item in engine['env']):
        raise ValueError('AWS_RELEASE_LAUNCH_ENV_UNSUPPORTED')
    if marker_root is not None:
        engine['env'].append({'name': 'BYUL_CODE_MARKER_ROOT', 'value': marker_root})
    run_root = f'{host_root}/{run_id}'
    if spec['sensor']:
        engine['env'].append({'name': 'PYTHONPATH', 'value': CALLBACKS})
        engine['volumeMounts'] += [{'name': 'guard-callbacks', 'mountPath': CALLBACKS, 'readOnly': True},
            {'name': 'guard-data', 'mountPath': DATA}]
        pod['spec']['volumes'] += [{'name': 'guard-callbacks', 'hostPath': {'path': run_root + '/engine-callbacks', 'type': 'Directory'}},
            {'name': 'guard-data', 'hostPath': {'path': run_root + '/lifecycle-data', 'type': 'Directory'}}]
    if spec.get('template'):
        engine['volumeMounts'].append({'name': 'guard-chat-template', 'mountPath': CHAT_TEMPLATE_PATH, 'readOnly': True})
        pod['spec']['volumes'].append({'name': 'guard-chat-template',
            'hostPath': {'path': run_root + '/guard-text-chat-v1.jinja', 'type': 'File'}})
    if spec.get('profiles'):
        engine['volumeMounts'].append({'name': 'guard-profiles', 'mountPath': PROFILES_DIR})
        pod['spec']['volumes'].append({'name': 'guard-profiles', 'emptyDir': {'sizeLimit': '1Gi'}})
    if spec.get('lab'):
        engine['volumeMounts'] +=[{'name': 'guard-lora', 'mountPath': '/guard-lora'},
            {'name': 'guard-weights', 'mountPath': '/guard-weights'}]
        pod['spec']['volumes'] += [{'name': 'guard-lora', 'emptyDir': {'sizeLimit': '1Gi'}},
            {'name': 'guard-weights', 'emptyDir': {'sizeLimit': '4Gi'}}]
    probe = {'apiVersion': 'v1', 'kind': 'Pod',
        'metadata': {'name': f'engine-test-probe-{run_id}'[:63], 'namespace': NAMESPACE,
            'labels': {'app': 'engine-test-probe', **labels}},
        'spec': {'serviceAccountName': 'probe', 'automountServiceAccountToken': False, 'enableServiceLinks': False,
            'restartPolicy': 'Never',
            'securityContext': {'runAsUser': 2000, 'runAsGroup': 0, 'runAsNonRoot': True, 'seccompProfile': {'type': 'RuntimeDefault'}},
            # 이미 받은 엔진 이미지를 GPU 없이 쓴다. 시험 프로그램에 Python만 있으면 된다.
            'containers': [{'name': 'probe', 'image': engine_image, 'command': ['sleep', 'infinity'],
                'securityContext': {'allowPrivilegeEscalation': False, 'capabilities': {'drop': ['ALL']}},
                'resources': {'requests': {'cpu': '100m', 'memory': '256Mi'}, 'limits': {'cpu': '1', 'memory': '1Gi'}}}]}}
    engine_yaml = yaml.safe_dump_all([deployment, service], sort_keys=False).encode()
    probe_yaml = yaml.safe_dump(probe, sort_keys=False).encode()
    record = {'schema': SCHEMA, 'handoff_zip_sha256': HANDOFF_ZIP_SHA256, 'template_sha256': TEMPLATE_SHA256,
        # Only another engine's release-row render names its engine; a record without it is a vLLM render.
        **({'engine': engine_name} if stock else {}),
        'generation': generation, 'profile': profile, 'run_id': run_id, 'engine_image': engine_image,
        'model_revision': model_revision, 'cache_path': cache, 'enforce_eager': enforce_eager,
        'max_model_len': max_model_len,
        'engine_version': engine_version, 'model_id': model_id,
        'model_host_snapshot': model_host_snapshot or f'/srv/serving/models/{model_revision}',
        'code_revision': code_revision, 'code_marker_root': marker_root,
        'launch': {'command': list(engine['command']), 'argv': list(engine['args']),
            'engine': launch_profile.get('engine'), 'env': release_env,
            'runner': {'0': 'v1', '1': 'v2'}.get(spec['env'].get(V2_MODEL_RUNNER_ENV), 'engine-default'),
            'async_requested': False if '--no-async-scheduling' in engine['args'] else None,
            'prefix_cache': True if '--enable-prefix-caching' in engine['args'] else None},
        'lab_namespace_owner_label_required': bool(spec.get('lab')),
        'host_directories': ({'engine_callbacks': run_root + '/engine-callbacks', 'lifecycle_data': run_root + '/lifecycle-data'}
            if spec['sensor'] else {}),
        **({'chat_template': {'host_file': run_root + '/guard-text-chat-v1.jinja', 'container_path': CHAT_TEMPLATE_PATH,
            'sha256': CHAT_TEMPLATE_SHA256}} if spec.get('template') else {}),
        **({'normal_tp2': dict(NORMAL_TP2)} if normal_tp2 else {}),
        'outputs_sha256': {'engine.yaml': _sha(engine_yaml), 'probe.yaml': _sha(probe_yaml)}}
    return engine_yaml, probe_yaml, record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--handoff-dir', required=True)
    parser.add_argument('--generation', required=True, choices=sorted(GENERATIONS))
    parser.add_argument('--profile', default='dev', choices=sorted(PROFILES))
    parser.add_argument('--run-id', required=True)
    parser.add_argument('--engine-image', required=True, help='인계 images.lock의 첫 줄')
    parser.add_argument('--model-revision', default='7ae557604adf67be50417f59c2c2f167def9a775')
    parser.add_argument('--engine-version', help='코드 선택 세대에서는 필수이며 실제 설치본과 대조한다')
    parser.add_argument('--model-id', help='코드 선택 세대에서는 필수인 모델 저장소 ID')
    parser.add_argument('--model-host-snapshot')
    parser.add_argument('--max-model-len', type=int, default=2048)
    parser.add_argument('--check-id', choices=['REQ-16', 'REQ-17'], help='승인된 두 판본 캐시 비교 기동 조건')
    parser.add_argument('--release-launch', action='store_true', help='정확한 이미지 쌍의 판본 profile 기동 명령 사용')
    parser.add_argument('--normal-tp2', action='store_true', help='검토된 V1 정상 서빙을 Pod당 GPU 두 장으로 렌더링')
    parser.add_argument('--code-revision')
    parser.add_argument('--extra-engine-args-json', default='[]', help='추가 기동 인자의 JSON 배열')
    parser.add_argument('--host-root', default='/srv/byul-a')
    parser.add_argument('--enforce-eager', action='store_true')
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args(argv)
    engine_yaml, probe_yaml, record = render(args.handoff_dir, generation=args.generation, profile=args.profile,
        run_id=args.run_id, engine_image=args.engine_image, model_revision=args.model_revision,
        host_root=args.host_root, enforce_eager=args.enforce_eager, engine_version=args.engine_version,
        model_id=args.model_id, model_host_snapshot=args.model_host_snapshot, code_revision=args.code_revision,
        extra_engine_args=json.loads(args.extra_engine_args_json), max_model_len=args.max_model_len, check_id=args.check_id,
        release_launch=args.release_launch, normal_tp2=args.normal_tp2)
    args.out.mkdir(parents=True)
    (args.out / 'engine.yaml').write_bytes(engine_yaml); (args.out / 'probe.yaml').write_bytes(probe_yaml)
    (args.out / 'render.json').write_text(json.dumps(record, indent=1, sort_keys=True) + '\n', encoding='utf-8')
    print(json.dumps({'out': str(args.out), **record['outputs_sha256']}))


if __name__ == '__main__':
    main()
