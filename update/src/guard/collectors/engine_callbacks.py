"""Prepared assets for the engine callback sensor. Prepares files, starts nothing."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import secrets

from guard.adapters import vllm_engine_callback_sensor as sensor

SCHEMA = 'guard-engine-callback-assets/1'
PACKAGE = 'guard_engine_callbacks'
MODULES = ('vllm_attempt_callback', 'vllm_consumption_callback', 'vllm_consumption_v2_callback', 'vllm_supply_read_callback', 'vllm_health_callback', 'vllm_profiler_callback', 'vllm_profiler_sensor', 'vllm_transition_callback', 'vllm_cache_callback', 'vllm_comm_buffer_callback', 'vllm_distributed_callback', 'vllm_engine_callback_sensor', 'vllm_graph_replay_callback', 'vllm_kernel_bounds_callback',
    'vllm_lifecycle_sensor', 'vllm_rank_failure_sensor', 'vllm_weights_lifetime_callback', 'vllm_worker_generation_contract',
    'vllm_worker_startup_contract', 'vllm_worker_shard_callback', 'vllm_transition_dispatch_callback', 'vllm_execution_link_callback',
    'vllm_auxiliary_read', 'vllm_auxiliary_link_callback', 'vllm_scoped_consumption_callback', 'vllm_baseline_slot_sampling', 'vllm_baseline_graph_callback', 'vllm_baseline_attention_metadata', 'vllm_baseline_profiler_local', 'vllm_rank_ipc_sources', 'observer_runtime', 'vllm_observer_pin_rows',
    'vllm_sampling_limits_callback', 'vllm_v1_kernel_graph_callback')
ASSETS = ('vllm_observer_pin_rows.json', 'vllm_observer_release_rows.json', 'vllm_requal_observer_pins.json')
SITECUSTOMIZE = (f'from {PACKAGE} import vllm_engine_callback_sensor\n'
    'vllm_engine_callback_sensor.install()\n')


def _sources():
    root = Path(sensor.__file__).parent
    values = {f'{PACKAGE}/{name}.py': (root / f'{name}.py').read_bytes() for name in MODULES}
    for asset in ASSETS:
        values[f'{PACKAGE}/assets/{asset}'] = (root / 'assets' / asset).read_bytes()
    values[f'{PACKAGE}/__init__.py'] = b''
    values['sitecustomize.py'] = SITECUSTOMIZE.encode()
    return values


def _source_hashes(sources):
    return {name: hashlib.sha256(raw).hexdigest() for name, raw in sorted(sources.items())}


def prepare_assets(output, *, lab_faults=False, lab_kernel_checks=False, request_attempts=False, generation_transitions=False,
                   health_causal=False, profiler_control=False, runner_consumption=False, supply_roots=None, supply_watch=False,
                   worker_shards=False, transition_dispatches=False, execution_links=False, scoped_runner_consumption=False, execution_link_content_hashes=False, baseline_slot_sampling=False, baseline_piecewise_graph=False, baseline_attention_metadata=False,
                   baseline_profiler_local=False, baseline_profiler_local_image=None, sampling_limits=False,
                   v1_kernel_graph=False, v1_kernel_graph_prompts=None):
    if baseline_profiler_local is True:
        if profiler_control:
            raise ValueError('ENGINE_CALLBACK_PROFILER_LOCAL_EXCLUSIVE')
        if baseline_profiler_local_image not in {sensor.profiler_local.IMAGE, 'docker.io/' + sensor.profiler_local.IMAGE}:
            raise ValueError('ENGINE_CALLBACK_PROFILER_LOCAL_IMAGE_REQUIRED')
    elif baseline_profiler_local_image is not None:
        raise ValueError('ENGINE_CALLBACK_PROFILER_LOCAL_FLAG_REQUIRED')
    if baseline_slot_sampling and (runner_consumption or scoped_runner_consumption or execution_links):
        raise ValueError('ENGINE_CALLBACK_SLOT_SAMPLING_EXCLUSIVE')
    if execution_link_content_hashes and not execution_links:
        raise ValueError('ENGINE_CALLBACK_CONTENT_HASHES_REQUIRE_EXPLICIT_LINK_DEBUG')
    if execution_links and (request_attempts or generation_transitions or runner_consumption or transition_dispatches or scoped_runner_consumption):
        raise ValueError('ENGINE_CALLBACK_EXECUTION_LINKS_REQUIRE_EXCLUSIVE_POINTS')
    if scoped_runner_consumption and runner_consumption:
        raise ValueError('ENGINE_CALLBACK_SCOPED_CONSUMPTION_EXCLUSIVE')
    # 2026-12-04 re-qualification candidates. Sampling limits join the V1 runner consumption rows;
    # the V1 kernel/graph observer owns _prepare_inputs and _model_forward alone and syncs only tagged steps.
    if sampling_limits and not runner_consumption:
        raise ValueError('ENGINE_CALLBACK_SAMPLING_LIMITS_REQUIRE_CONSUMPTION')
    if v1_kernel_graph:
        if lab_kernel_checks or baseline_attention_metadata or transition_dispatches:
            raise ValueError('ENGINE_CALLBACK_V1_KERNEL_GRAPH_EXCLUSIVE')
        # The fixed case prompts (token-ID lists) whose steps may synchronize; only their keyed digests are kept.
        if (type(v1_kernel_graph_prompts) not in (list, tuple) or not 1 <= len(v1_kernel_graph_prompts) <= 256
                or any(type(p) not in (list, tuple) or not p or len(p) > 65536
                       or any(type(v) is not int or not 0 <= v < 2**31 for v in p) for p in v1_kernel_graph_prompts)
                or len({tuple(p) for p in v1_kernel_graph_prompts}) != len(v1_kernel_graph_prompts)):
            raise ValueError('ENGINE_CALLBACK_V1_KERNEL_GRAPH_TAGS_REQUIRED')
    elif v1_kernel_graph_prompts is not None:
        raise ValueError('ENGINE_CALLBACK_V1_KERNEL_GRAPH_FLAG_REQUIRED')
    if supply_roots is not None:
        from guard.adapters.vllm_supply_read_callback import normalize_roots
        supply_roots = normalize_roots(supply_roots)
    if supply_watch and not supply_roots:
        raise ValueError('ENGINE_CALLBACK_SUPPLY_WATCH_REQUIRES_ROOTS')
    if (generation_transitions or health_causal) and not request_attempts:
        # 요청별 세대 소비는 request-attempt 단계 기록과 맞춰야 나온다.
        raise ValueError('ENGINE_CALLBACK_TRANSITIONS_REQUIRE_ATTEMPTS')
    output = Path(output).absolute()
    if output.exists():
        raise ValueError('ENGINE_CALLBACK_OUTPUT_EXISTS')
    (output / PACKAGE).mkdir(parents=True)
    values = _sources(); session = secrets.token_hex(16)
    for name, data in values.items():
        (output / name).parent.mkdir(parents=True, exist_ok=True)
        (output / name).write_bytes(data)
    options = {'lab_faults': lab_faults, 'lab_kernel_checks': lab_kernel_checks,
        # #196 request-attempt 관측(P1). 켜면 매 단계 scheduler를 감싼다.
        'request_attempts': request_attempts is True, 'generation_transitions': generation_transitions is True,
        'health_causal': health_causal is True, 'profiler_control': profiler_control is True,
        'runner_consumption': runner_consumption is True, 'supply_roots': supply_roots,
        'supply_watch': supply_watch is True,
        # SUP-06 worker shard(B 의존 반환 5): 켜면 가중치 파일 배정·적재·worker READY 후보를 감싼다.
        'worker_shards': worker_shards is True, 'transition_dispatches': transition_dispatches is True,
        'execution_links': execution_links is True, 'execution_link_content_hashes': execution_link_content_hashes is True, 'scoped_runner_consumption': scoped_runner_consumption is True,
        'baseline_slot_sampling': baseline_slot_sampling is True, 'baseline_piecewise_graph': baseline_piecewise_graph is True, 'baseline_attention_metadata': baseline_attention_metadata is True,
        'baseline_profiler_local': baseline_profiler_local is True, 'baseline_profiler_local_image': baseline_profiler_local_image}
    # Present only when on, so a default prepared session keeps its earlier settings and manifest keys.
    if sampling_limits:
        options['sampling_limits'] = True
    if v1_kernel_graph:
        options['v1_kernel_graph'] = True
    secret = secrets.token_hex(32)
    if v1_kernel_graph:
        from guard.adapters.vllm_sampling_limits_callback import prompt_digest
        options['v1_kernel_graph_tags'] = sorted(prompt_digest(bytes.fromhex(secret), p) for p in v1_kernel_graph_prompts)
    settings = {'session': session, 'secret': secret, **options}
    (output / 'settings.json').write_text(json.dumps(settings), encoding='utf-8')
    manifest = {'schema': SCHEMA, 'profile': sensor.PROFILE, 'session': session,
        'engine_started': False, **options, 'assets': _source_hashes(values)}
    (output / 'manifest.json').write_text(json.dumps(manifest, sort_keys=True), encoding='utf-8')
    return manifest


def load_prepared(path):
    """Accept only assets built from this product's exact callback sources."""
    root = Path(path)
    root = root if root.is_dir() else root.parent
    manifest = json.loads((root / 'manifest.json').read_text(encoding='utf-8'))
    if (manifest.get('schema') != SCHEMA or manifest.get('profile') != sensor.PROFILE
            or manifest.get('assets') != _source_hashes(_sources())
            or any(hashlib.sha256((root / n).read_bytes()).hexdigest() != d for n, d in manifest['assets'].items())):
        raise ValueError('ENGINE_CALLBACK_PREPARED_INVALID')
    return manifest


def load_secret(path):
    root = Path(path)
    root = root if root.is_dir() else root.parent
    return bytes.fromhex(json.loads((root / 'settings.json').read_text(encoding='utf-8'))['secret'])
