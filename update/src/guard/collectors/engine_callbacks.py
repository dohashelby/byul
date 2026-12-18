"""Prepared assets for the engine callback sensor. Prepares files, starts nothing.

Two profiles (data, selected by the prepared manifest's `profile`):

- the vLLM engine callback sensor (`vllm-engine-callback-metadata/1`): every callback check, its own options;
- the SGLang callback observer (`sglang-engine-callback-metadata/1`, 2026-12-18 user decision): REQ-17 and REQ-18
  only, one release row (`release`), no option. Its manifest names the request carrier the cohort uses (the body
  field that holds the request tag and the per-request restriction spelling of that engine).

The vLLM path (no profile) keeps its files, settings and manifest exactly.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import secrets

from guard.adapters import vllm_engine_callback_sensor as sensor
from guard.adapters import sglang_engine_callback_sensor as sglang_sensor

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
# The SGLang observer and the engine-common wrapper base it imports (its whole import closure, 2026-12-18).
SGLANG_MODULES = ('sglang_engine_callback_sensor', 'vllm_cache_callback', 'vllm_lifecycle_sensor', 'vllm_observer_pin_rows',
                  'vllm_worker_generation_contract', 'vllm_worker_startup_contract')
SGLANG_ASSETS = (sglang_sensor.ROWS_FILE, 'vllm_observer_pin_rows.json', 'vllm_observer_release_rows.json')
SGLANG_SITECUSTOMIZE = (f'from {PACKAGE} import sglang_engine_callback_sensor\n'
                        'sglang_engine_callback_sensor.install()\n')
# The engine-callback catalog feature each profile needs on the environment's release (`engine_profiles`), the
# request carrier source, the checks the profile serves (None: every callback check, the vLLM sensor) and the adapter
# module of its release rows that also turns its raw rows into engine-neutral callback rows (None: the vLLM sensor,
# whose projections read their own raw rows).
PROFILES = {
    sensor.PROFILE: {'modules': MODULES, 'assets': ASSETS, 'sitecustomize': SITECUSTOMIZE,
                     'feature': 'native_lifecycle', 'carrier': False, 'checks': None, 'rows': None},
    sglang_sensor.PROFILE: {'modules': SGLANG_MODULES, 'assets': SGLANG_ASSETS, 'sitecustomize': SGLANG_SITECUSTOMIZE,
                            'feature': 'engine_callback_cohort', 'carrier': True, 'checks': ('REQ-17', 'REQ-18'),
                            'rows': 'sglang_engine_callback_rows'},
}
_PROFILE_MANIFEST_KEYS = frozenset({'schema', 'profile', 'session', 'release', 'engine_started', 'request_carrier', 'assets'})


def _profile(profile=None):
    selected = PROFILES.get(sensor.PROFILE if profile is None else profile)
    if selected is None:
        raise ValueError('ENGINE_CALLBACK_PROFILE_UNSUPPORTED')
    return selected


def _sources(profile=None):
    selected = _profile(profile)
    root = Path(sensor.__file__).parent
    values = {f'{PACKAGE}/{name}.py': (root / f'{name}.py').read_bytes() for name in selected['modules']}
    for asset in selected['assets']:
        values[f'{PACKAGE}/assets/{asset}'] = (root / 'assets' / asset).read_bytes()
    values[f'{PACKAGE}/__init__.py'] = b''
    values['sitecustomize.py'] = selected['sitecustomize'].encode()
    return values


def _source_hashes(sources):
    return {name: hashlib.sha256(raw).hexdigest() for name, raw in sorted(sources.items())}


def prepare_assets(output, *, profile=None, release=None, lab_faults=False, lab_kernel_checks=False, request_attempts=False, generation_transitions=False,
                   health_causal=False, profiler_control=False, runner_consumption=False, supply_roots=None, supply_watch=False,
                   worker_shards=False, transition_dispatches=False, execution_links=False, scoped_runner_consumption=False, execution_link_content_hashes=False, baseline_slot_sampling=False, baseline_piecewise_graph=False, baseline_attention_metadata=False,
                   baseline_profiler_local=False, baseline_profiler_local_image=None, sampling_limits=False,
                   v1_kernel_graph=False, v1_kernel_graph_prompts=None):
    """`profile` None (or the vLLM profile): the vLLM sensor with its options, exactly as before.

    Another profile (SGLang, 2026-12-18) takes exactly one `release` and none of the vLLM options.
    """
    if profile is not None and profile != sensor.PROFILE:
        _profile(profile)
        vllm_options = (lab_faults, lab_kernel_checks, request_attempts, generation_transitions, health_causal,
                        profiler_control, runner_consumption, supply_roots, supply_watch, worker_shards,
                        transition_dispatches, execution_links, scoped_runner_consumption, execution_link_content_hashes,
                        baseline_slot_sampling, baseline_piecewise_graph, baseline_attention_metadata,
                        baseline_profiler_local, baseline_profiler_local_image, sampling_limits, v1_kernel_graph,
                        v1_kernel_graph_prompts)
        if any(value is not False and value is not None for value in vllm_options):
            raise ValueError('ENGINE_CALLBACK_PROFILE_OPTIONS_UNSUPPORTED')
        return _prepare_profile(output, profile, release)
    if release is not None:
        raise ValueError('ENGINE_CALLBACK_RELEASE_UNSUPPORTED')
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


def _rows_module(selected):
    """The adapter module of a profile's release rows, or None (the vLLM sensor has none)."""
    if selected['rows'] is None:
        return None
    import importlib
    return importlib.import_module('guard.adapters.' + selected['rows'])


def _prepare_profile(output, profile, release):
    """One release's callback session of a release-row profile: the package, {session, secret, release}, the manifest."""
    row = _rows_module(_profile(profile)).row(release)
    output = Path(output).absolute()
    if output.exists():
        raise ValueError('ENGINE_CALLBACK_OUTPUT_EXISTS')
    (output / PACKAGE).mkdir(parents=True)
    values = _sources(profile)
    session = secrets.token_hex(16)
    for name, data in values.items():
        (output / name).parent.mkdir(parents=True, exist_ok=True)
        (output / name).write_bytes(data)
    settings = {'session': session, 'secret': secrets.token_hex(32), 'release': release}
    (output / 'settings.json').write_text(json.dumps(settings), encoding='utf-8')
    manifest = {'schema': SCHEMA, 'profile': profile, 'session': session, 'release': release, 'engine_started': False,
                'request_carrier': deepcopy(row['request_carrier']), 'assets': _source_hashes(values)}
    (output / 'manifest.json').write_text(json.dumps(manifest, sort_keys=True), encoding='utf-8')
    return manifest


def _load_profile(root, manifest):
    profile = manifest['profile']
    try:
        row = _rows_module(_profile(profile)).row(manifest.get('release'))
    except ValueError:
        raise ValueError('ENGINE_CALLBACK_PREPARED_INVALID') from None
    session = manifest.get('session')
    if (set(manifest) != _PROFILE_MANIFEST_KEYS or manifest['schema'] != SCHEMA or manifest['engine_started'] is not False
            or type(session) is not str or re.fullmatch('[0-9a-f]{32}', session) is None
            or manifest['request_carrier'] != row['request_carrier']
            or manifest['assets'] != _source_hashes(_sources(profile))
            or any(hashlib.sha256((root / n).read_bytes()).hexdigest() != d for n, d in manifest['assets'].items())):
        raise ValueError('ENGINE_CALLBACK_PREPARED_INVALID')
    # The settings the in-engine sensor reads name the same session and release (its secret stays out of the manifest).
    settings = json.loads((root / 'settings.json').read_text(encoding='utf-8'))
    if (type(settings) is not dict or set(settings) != {'session', 'secret', 'release'}
            or settings['session'] != session or settings['release'] != manifest['release']):
        raise ValueError('ENGINE_CALLBACK_PREPARED_INVALID')
    return manifest


def load_prepared(path):
    """Accept only assets built from this product's exact callback sources (the manifest's profile selects them)."""
    root = Path(path)
    root = root if root.is_dir() else root.parent
    manifest = json.loads((root / 'manifest.json').read_text(encoding='utf-8'))
    if type(manifest) is dict and manifest.get('profile') in PROFILES and manifest.get('profile') != sensor.PROFILE:
        return _load_profile(root, manifest)
    if (manifest.get('schema') != SCHEMA or manifest.get('profile') != sensor.PROFILE
            or manifest.get('assets') != _source_hashes(_sources())
            or any(hashlib.sha256((root / n).read_bytes()).hexdigest() != d for n, d in manifest['assets'].items())):
        raise ValueError('ENGINE_CALLBACK_PREPARED_INVALID')
    return manifest


def load_secret(path):
    root = Path(path)
    root = root if root.is_dir() else root.parent
    return bytes.fromhex(json.loads((root / 'settings.json').read_text(encoding='utf-8'))['secret'])


def _selected(manifest):
    """The profile row of a loaded manifest; the vLLM row for a manifest without another known profile."""
    profile = manifest.get('profile') if type(manifest) is dict else None
    return PROFILES.get(profile) or PROFILES[sensor.PROFILE]


def required_feature(manifest):
    """The engine catalog feature the environment's release needs for this prepared session."""
    return _selected(manifest)['feature']


def served_checks(manifest):
    """The callback checks this prepared session serves, or None (the vLLM sensor serves every callback check)."""
    checks = _selected(manifest)['checks']
    return None if checks is None else tuple(checks)


def request_carrier(manifest):
    """The request carrier of the prepared session (body tag field, per-request restriction), or None (vLLM)."""
    if not _selected(manifest)['carrier']:
        return None
    return deepcopy(manifest['request_carrier'])


def neutral_events(manifest, events):
    """Engine-neutral callback rows of a prepared session whose profile writes engine-specific rows, else None.

    None (the vLLM sensor) keeps the projections on their own raw rows, unchanged.
    """
    rows = _rows_module(_selected(manifest))
    return None if rows is None else rows.neutral_events(events, release=manifest['release'])
