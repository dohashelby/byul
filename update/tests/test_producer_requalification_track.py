"""REQ-08·09·10·19·20 producer re-qualification track (2026-12-04 user decision, third branch).

The stock overlay path opens only behind a reviewed registration of the current producer
SHA-256 per engine image; without such a row every path stays NOT_RUN with an explicit cause
(proven here against an explicit empty registry). Since the 2026-12-08 first registration
(924f9289) the live registry holds the eight requalify-e861976d3e6a rows (0.30.0·0.31.0 images).
The qualification tool writes candidate rows to a review file only.
"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from guard.adapters import vllm_engine_callback_sensor as sensor
from guard.adapters import vllm_sampling_limits_callback as limits_callback
from guard.adapters import vllm_v1_kernel_graph_callback as v1
from guard.collectors import engine_callbacks, requal_producers, sensor_chain
from guard.executors import engine_callback_v1_projection as projection
from guard.executors import kubernetes_lab_targets as gate
from guard.executors import native_input_link, sampling_limits_join as join
from guard.executors import sensor_overlay_target
from guard.executors import stock_producer_registration as registry
from guard.models import canonical_json, sha256_hex
from tools import producer_requalification as tool

IMAGE_030 = 'docker.io/vllm/vllm-openai@sha256:5f5e535216848d0c52159c8c13a0af04be5f6fe1a84e79914300610796f76d40'
IMAGE_031 = 'docker.io/vllm/vllm-openai@sha256:a4a4c0437bf7240089da5f08aa370c4aee17ae5290f7a3b468825ee26c4c3a6b'
SECRET = bytes(range(32))
SESSION = 'a' * 32


def _producer(name, digit):
    return {'name': name, 'version': '1', 'source_sha256': digit * 64}


PRODUCERS = {'native_input': _producer('guard-vllm-native-input-observation', '1'),
             'sampling_limits': _producer(requal_producers.SAMPLING_LIMITS_PRODUCER_NAME, '2'),
             'runner_consumption': _producer('guard-engine-callback-runner-consumption', '3'),
             'v1_kernel_graph': _producer(requal_producers.V1_KERNEL_GRAPH_PRODUCER_NAME, '4')}


def _row(key, image=IMAGE_031, producer=None, **changes):
    required = registry.REQUIRED_EVIDENCE[key]
    row = {'schema': registry.ROW_SCHEMA, 'producer_key': key, 'producer': deepcopy(producer or PRODUCERS[key]),
           'engine': 'vllm', 'version': '0.31.0', 'image': image,
           'scope': registry.SCOPES.get(key, {'runner': 'v1', 'cudagraph_mode': 'FULL_AND_PIECEWISE'}),
           'qualification_export_sha256': 'b' * 64, 'qualification_review_sha256': 'c' * 64,
           'positive_cases': {name: True for name in required['positive']},
           'negative_controls': {name: True for name in registry.NEGATIVE_CONTROLS},
           'independent_basis': sorted(required['independent_basis']),
           'data_origin': 'DECLARED', 'producer_authenticated': False}
    row.update(changes)
    return row


# ------------------------------------------------------------------ registry


REQUALIFY_BUNDLES = Path(__file__).parent / 'fixtures' / 'requalify-e861976d3e6a'
# 2026-12-15 REQ-10 re-registration: the 0.33 REQ-17 row changed the runner_consumption identity, so
# requalify-fed50ee708c1 adds two runner_consumption rows; the earlier eight rows stay as history.
REQUALIFY_REREGISTRATION = Path(__file__).parent / 'fixtures' / 'requalify-fed50ee708c1'
IMAGE_UNREGISTERED = 'docker.io/vllm/vllm-openai@sha256:' + '0' * 64


def _empty_registry(tmp_path, monkeypatch):
    """An explicit empty registry, injected where `registration` reads it (the default path is bound at def time)."""
    path = tmp_path / 'empty-registry.json'
    path.write_text(json.dumps({'schema': registry.SCHEMA, 'rows': []}))
    load = registry.load_registry
    monkeypatch.setattr(registry, 'load_registry', lambda path=path: load(path))
    assert registry.load_registry() == []
    return path


def _derived_live_rows():
    """The rows the unchanged review tool derives from the requalify-e861976d3e6a READY bundles, then the
    requalify-fed50ee708c1 runner_consumption bundles (2026-12-15), in registry order."""
    rows = []
    for bundle in [*sorted(p.parent for p in REQUALIFY_BUNDLES.glob('*/*/' + tool.BUNDLE_FILE)),
                   *sorted(p.parent for p in REQUALIFY_REREGISTRATION.glob('*/*/' + tool.BUNDLE_FILE))]:
        document = json.loads((bundle / tool.BUNDLE_FILE).read_bytes())
        rows.append(tool.review(bundle, producers={document['producer_key']: document['producer']})[0])
    return rows


def test_live_registry_holds_exactly_the_reviewed_rows_and_valid(tmp_path, monkeypatch):
    # 2026-12-08 first registration (924f9289): the live registry is no longer empty; it holds
    # exactly the eight rows derived from the requalify-e861976d3e6a bundles, still DECLARED.
    derived = _derived_live_rows()
    assert registry.load_registry() == derived
    raw = json.loads(registry.REGISTRY.read_bytes())
    assert raw == {'schema': registry.SCHEMA, 'rows': derived}
    # 2026-12-15: plus the two re-registered runner_consumption rows (requalify-fed50ee708c1, new identity).
    assert sorted((row['version'], registry.normalize_image(row['image']), row['producer_key']) for row in derived) == \
        sorted([(version, registry.normalize_image(image), key)
                for version, image in (('0.30.0', IMAGE_030), ('0.31.0', IMAGE_031)) for key in registry.PRODUCER_KEYS]
               + [(version, registry.normalize_image(image), 'runner_consumption')
                  for version, image in (('0.30.0', IMAGE_030), ('0.31.0', IMAGE_031))])
    assert all(row['data_origin'] == 'DECLARED' and row['producer_authenticated'] is False for row in derived)
    # The empty registry document is still valid and admits nothing.
    _empty_registry(tmp_path, monkeypatch)


@pytest.mark.parametrize('check', sorted(registry.CHECK_PRODUCERS))
def test_every_check_is_unregistered_until_a_reviewed_row_exists(tmp_path, monkeypatch, check):
    # 2026-12-08 first registration (924f9289): on the live registry both reviewed images are registered
    # for the current producers; any other image stays unregistered.
    for image in (IMAGE_030, IMAGE_031):
        live = registry.registration(check, image)
        assert live['registered'] is True and live['cause'] is None
        assert [row['producer_key'] for row in live['rows']] == list(registry.CHECK_PRODUCERS[check])
        assert all(row in _derived_live_rows() and row['producer'] == live['producers'][row['producer_key']]
                   and registry.normalize_image(row['image']) == registry.normalize_image(image)
                   for row in live['rows'])
    other = registry.registration(check, IMAGE_UNREGISTERED)
    assert other['registered'] is False and other['cause'] == registry.UNREGISTERED
    # Without a reviewed row (explicit empty registry) the same check fails closed.
    _empty_registry(tmp_path, monkeypatch)
    result = registry.registration(check, IMAGE_031)
    assert result['registered'] is False and result['cause'] == registry.UNREGISTERED
    assert set(result['producers']) == set(registry.CHECK_PRODUCERS[check])
    assert all(len(p['source_sha256']) == 64 for p in result['producers'].values())


def test_current_producer_identities_hash_existing_files():
    for paths in (requal_producers.SAMPLING_LIMITS_SOURCES, requal_producers.V1_KERNEL_GRAPH_SOURCES):
        assert all((requal_producers._ROOT / path).is_file() for path in paths)
    producers = registry.current_producers()
    assert set(producers) == set(registry.PRODUCER_KEYS)
    assert producers['sampling_limits']['name'] == requal_producers.SAMPLING_LIMITS_PRODUCER_NAME
    assert producers['v1_kernel_graph']['name'] == requal_producers.V1_KERNEL_GRAPH_PRODUCER_NAME
    # The native-input producer hashes the changed stock gate file itself.
    assert producers['native_input']['name'] == 'guard-vllm-native-input-observation'


def test_a_reviewed_row_of_the_current_producer_and_image_registers():
    rows = [_row('sampling_limits'), _row('runner_consumption')]
    result = registry.registration('REQ-10', IMAGE_031, rows=rows, producers=PRODUCERS)
    assert result['registered'] and result['cause'] is None and len(result['rows']) == 2
    # Spelling without docker.io/ is the same image; another image or a stale producer is not.
    assert registry.registration_gap('REQ-10', IMAGE_031.removeprefix('docker.io/'), rows=rows, producers=PRODUCERS) is None
    assert registry.registration_gap('REQ-10', IMAGE_030, rows=rows, producers=PRODUCERS) == registry.UNREGISTERED
    stale = {**PRODUCERS, 'sampling_limits': _producer(requal_producers.SAMPLING_LIMITS_PRODUCER_NAME, '9')}
    assert registry.registration_gap('REQ-10', IMAGE_031, rows=rows, producers=stale) == registry.UNREGISTERED
    # Both producers of REQ-10 must be registered.
    assert registry.registration_gap('REQ-10', IMAGE_031, rows=rows[:1], producers=PRODUCERS) == registry.UNREGISTERED
    summary = registry.registration_summary(result)
    assert summary['producer_authenticated'] is False and summary['data_origin_ceiling'] == 'DECLARED'
    assert summary['row_sha256'] == [sha256_hex(canonical_json(row)) for row in rows]


def test_v1_rows_cover_only_their_declared_cudagraph_mode():
    rows = [_row('v1_kernel_graph', scope={'runner': 'v1', 'cudagraph_mode': 'PIECEWISE'})]
    assert registry.registration_gap('REQ-19', IMAGE_031, rows=rows, producers=PRODUCERS) is None
    assert registry.registration_gap('REQ-19', IMAGE_031, rows=rows, producers=PRODUCERS,
                                     cudagraph_mode='PIECEWISE') is None
    assert registry.registration_gap('REQ-20', IMAGE_031, rows=rows, producers=PRODUCERS,
                                     cudagraph_mode='FULL') == registry.UNREGISTERED


@pytest.mark.parametrize('change', [
    {'data_origin': 'MEASURED'}, {'producer_authenticated': True},
    {'negative_controls': {'tampered_observer_source_refused': True, 'missing_record_incomplete': False}},
    {'negative_controls': {'tampered_observer_source_refused': True}},
    {'positive_cases': {'in_bounds_values_consumed': True}},
    {'independent_basis': ['outer_http_response']},
    {'scope': 'v1-runner'}, {'image': 'vllm/vllm-openai:latest'}, {'engine': 'vLLM'},
    {'version': 'latest'}, {'extra': 1},
])
def test_a_row_without_every_rule_invalidates_the_registry(change):
    row = _row('sampling_limits', **change)
    with pytest.raises(ValueError, match=registry.REGISTRY_INVALID):
        registry.validate_row(row)
    assert registry.registration_gap('REQ-10', IMAGE_031, rows=[row, _row('runner_consumption')],
                                     producers=PRODUCERS) == registry.REGISTRY_INVALID


def test_v1_scope_must_be_the_v1_runner_and_a_known_mode():
    for scope in ({'runner': 'v2', 'cudagraph_mode': 'FULL'}, {'runner': 'v1', 'cudagraph_mode': 'EAGER'},
                  'selected-original-http-input-validation-source-calls'):
        with pytest.raises(ValueError):
            registry.validate_row(_row('v1_kernel_graph', scope=scope))


def test_registry_file_with_duplicate_or_invalid_rows_is_refused(tmp_path):
    path = tmp_path / 'registry.json'
    path.write_text(json.dumps({'schema': registry.SCHEMA, 'rows': [_row('native_input'), _row('native_input')]}))
    with pytest.raises(ValueError):
        registry.load_registry(path)
    path.write_text(json.dumps({'schema': registry.SCHEMA, 'rows': [], 'note': 1}))
    with pytest.raises(ValueError):
        registry.load_registry(path)


def test_missing_image_is_its_own_cause():
    assert registry.registration_gap('REQ-08', None) == registry.IMAGE_UNAVAILABLE
    assert registry.registration_gap('REQ-08', 'EXAMPLE/image') == registry.IMAGE_UNAVAILABLE
    with pytest.raises(ValueError):
        registry.registration('REQ-07', IMAGE_031)


# ------------------------------------------------------------------ pre-access gate


def _target_file(tmp_path, **values):
    path = tmp_path / 'target.json'
    path.write_text(json.dumps({'lab': False, 'engine': {'image_digest': IMAGE_031}, **values}))
    return str(path)


@pytest.mark.parametrize('check,executor', sorted(gate.REGISTERED_PRODUCER_CHECKS))
def test_stock_path_stops_unregistered_even_with_a_declared_overlay(tmp_path, monkeypatch, check, executor):
    monkeypatch.setattr(sensor_overlay_target, 'statically_declared', lambda target, parts: True)
    # 2026-12-08 first registration (924f9289): the live registry now admits IMAGE_031, so the declared
    # overlay passes this gate; the unregistered stop is proven against an explicit empty registry.
    assert gate.lab_target_gap(check, executor, {'target': _target_file(tmp_path)}) is None
    _empty_registry(tmp_path, monkeypatch)
    expected = f'{gate.LAB_TARGET_REQUIRED}; {gate.PRODUCER_UNREGISTERED}'
    assert gate.lab_target_gap(check, executor, {'target': _target_file(tmp_path)}) == expected
    # A lab target is not this path.
    lab = tmp_path / 'lab.json'
    lab.write_text(json.dumps({'lab': True}))
    assert gate.lab_target_gap(check, executor, {'target': str(lab)}) is None


@pytest.mark.parametrize('check,executor', sorted(gate.REGISTERED_PRODUCER_CHECKS))
def test_registered_path_still_needs_the_declared_part(tmp_path, monkeypatch, check, executor):
    seen = []
    monkeypatch.setattr(registry, 'registration_gap', lambda check_id, image: seen.append((check_id, image)))
    monkeypatch.setattr(sensor_overlay_target, 'statically_declared', lambda target, parts: False)
    section = {'target': _target_file(tmp_path)}
    assert gate.lab_target_gap(check, executor, section) == \
        f'{gate.LAB_TARGET_REQUIRED}; {gate.OVERLAY_UNDECLARED}'
    assert seen == [(check, IMAGE_031)]
    parts = []
    monkeypatch.setattr(sensor_overlay_target, 'statically_declared', lambda target, p: parts.append(p) or True)
    assert gate.lab_target_gap(check, executor, section) is None
    assert parts == [gate.STOCK_OVERLAY_PARTS[(check, executor)]]


@pytest.mark.parametrize('check,executor,option', [
    ('REQ-08', 'input_validation', 'normal_reused_token_only'),
    ('REQ-09', 'input_validation', 'normal_token_input_only'),
    ('REQ-10', 'sampling_validation', 'normal_sampling_only'),
    ('REQ-19', 'engine_sensor', 'normal_kernel_shape_only'),
    ('REQ-20', 'engine_sensor', 'normal_graph_capture_only')])
def test_normal_only_campaign_entries_are_not_this_path(tmp_path, monkeypatch, check, executor, option):
    # 2026-12-08 first registration (924f9289): the live registry admits IMAGE_031, so the gated
    # unregistered stop is proven against an explicit empty registry.
    _empty_registry(tmp_path, monkeypatch)
    assert gate.lab_target_gap(check, executor, {'target': _target_file(tmp_path), option: True}) is None
    # Without its option the same section stays on the gated stock overlay path.
    assert gate.lab_target_gap(check, executor, {'target': _target_file(tmp_path)}) == (
        f'{gate.LAB_TARGET_REQUIRED}; {gate.PRODUCER_UNREGISTERED}')


# ------------------------------------------------------------------ native-input capture on a stock target


def _native_ctx(check='REQ-08', lab=False):
    return SimpleNamespace(check=SimpleNamespace(id=check), target={'lab': lab, 'engine': {'image_digest': IMAGE_031}},
                           env=SimpleNamespace(engine=SimpleNamespace(image_digest=IMAGE_031)))


def test_native_input_capture_refuses_an_unregistered_stock_target(tmp_path, monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail('an unregistered stock target must not load the prepared capture')
    monkeypatch.setattr(native_input_link.native_input, 'load_prepared', unexpected)
    spec = {'prepared_dir': str(tmp_path), 'prepared_sha256': '0' * 64}
    with pytest.raises(ValueError, match='^NATIVE_INPUT_CAPTURE_SETTINGS_INVALID$'):
        native_input_link.Capture(_native_ctx(), spec)


def test_native_input_capture_needs_the_running_pod_admitted(tmp_path, monkeypatch):
    from guard.runtime.kubernetes_native_input import KubernetesNativeInputHTTP
    manifest = {'image': IMAGE_031, 'session': 's'}
    monkeypatch.setattr(native_input_link.native_input, 'load_prepared', lambda path, expected_uid=None: (manifest, {}, {}))
    monkeypatch.setattr(registry, 'registration', lambda check, image: {
        'registered': True, 'cause': None, 'rows': [], 'producers': {}})
    declared = []
    monkeypatch.setattr(sensor_overlay_target, 'statically_declared', lambda target, parts: declared.append(parts) or True)
    admitted = []

    def admit(target, transport, summary, *, parts):
        admitted.append(parts)
        summary['stock_overlay_admission'] = {'admitted': False}
        return None
    monkeypatch.setattr(sensor_overlay_target, 'admit', admit)
    ctx = _native_ctx()
    ctx.cprobe = object.__new__(KubernetesNativeInputHTTP)
    spec = {'prepared_dir': str(tmp_path), 'prepared_uid': 0,
            'prepared_sha256': hashlib.sha256(native_input_link.native_input.runtime.canonical(manifest)).hexdigest()}
    with pytest.raises(ValueError, match='^NATIVE_INPUT_STOCK_OVERLAY_UNQUALIFIED$'):
        native_input_link.Capture(ctx, spec)
    assert declared == [frozenset({'native_input'})] and admitted == [frozenset({'native_input'})]


@pytest.mark.parametrize('lab,expected', [(False, 'DECLARED'), (True, 'MEASURED')])
def test_stock_capture_evidence_is_declared_at_most(monkeypatch, lab, expected):
    from guard.executors.base import EvidenceDraft
    from guard.models import DataOrigin, ExecStatus
    capture = object.__new__(native_input_link.Capture)
    capture.lab = lab
    capture.cases = []
    capture.overlay = {'stock_overlay_admission': {'admitted': True}}
    capture.registration = {'registered': True, 'cause': None, 'rows': [], 'producers': {}}
    capture.finish = lambda: {'schema': 'guard-native-input-current-link/1', **capture.target_facts()}
    seen = []
    monkeypatch.setattr(native_input_link, 'sample_artifact', lambda ctx, name, value: seen.append(value))
    monkeypatch.setattr(native_input_link, 'append_artifact', lambda draft, ctx, name, kind: draft)
    draft = EvidenceDraft(status=ExecStatus.COMPLETED, data_origin=DataOrigin.MEASURED,
                          normal_control={'attempted': True, 'succeeded': True})
    out = native_input_link.finish(SimpleNamespace(_native_input_capture=capture), draft)
    assert out.data_origin.value == expected
    assert seen[0]['producer_authenticated'] is False
    assert seen[0]['target_class'] == ('lab' if lab else sensor_overlay_target.TARGET_CLASS)
    if not lab:
        assert seen[0]['producer_registration']['data_origin_ceiling'] == 'DECLARED'


def test_stock_runner_capture_names_the_missing_registration(tmp_path, monkeypatch):
    from guard.adapters.vllm_runner_capture import profile
    from guard.executors import req_runner_capture as capture
    ctx = SimpleNamespace(env=SimpleNamespace(engine=SimpleNamespace(name='vllm', version='0.31.0',
                                                                     image_digest=profile('0.31.0').image)),
                          check=SimpleNamespace(id='REQ-10'),
                          target={'lab': False, 'engine': {'image_digest': profile('0.31.0').image}})
    # 2026-12-08 first registration (924f9289): a registered stock target is still refused here
    # (lab-only path); the missing-registration cause is proven against an explicit empty registry.
    with pytest.raises(ValueError, match='^B_REQ_STOCK_RUNNER_CAPTURE_LAB_ONLY$'):
        capture.Capture(ctx, {'runner_capture': {}})
    _empty_registry(tmp_path, monkeypatch)
    with pytest.raises(ValueError, match='^B_REQ_STOCK_PRODUCER_UNREGISTERED$'):
        capture.Capture(ctx, {'runner_capture': {}})


# ------------------------------------------------------------------ prepared callback assets


def test_default_callback_session_keeps_its_settings_keys(tmp_path):
    manifest = engine_callbacks.prepare_assets(tmp_path / 'p')
    assert 'sampling_limits' not in manifest and 'v1_kernel_graph' not in manifest
    settings = json.loads((tmp_path / 'p' / 'settings.json').read_text())
    assert 'v1_kernel_graph_tags' not in settings
    # The candidate modules and their pin asset ship in the package; nothing turns them on.
    assert {'guard_engine_callbacks/vllm_sampling_limits_callback.py', 'guard_engine_callbacks/vllm_v1_kernel_graph_callback.py',
            'guard_engine_callbacks/assets/vllm_requal_observer_pins.json'} <= set(manifest['assets'])
    assert engine_callbacks.load_prepared(tmp_path / 'p') == manifest


def test_candidate_flags_and_their_exclusions(tmp_path):
    with pytest.raises(ValueError, match='SAMPLING_LIMITS_REQUIRE_CONSUMPTION'):
        engine_callbacks.prepare_assets(tmp_path / 'a', sampling_limits=True)
    with pytest.raises(ValueError, match='V1_KERNEL_GRAPH_TAGS_REQUIRED'):
        engine_callbacks.prepare_assets(tmp_path / 'b', v1_kernel_graph=True)
    with pytest.raises(ValueError, match='V1_KERNEL_GRAPH_TAGS_REQUIRED'):
        engine_callbacks.prepare_assets(tmp_path / 'b', v1_kernel_graph=True, v1_kernel_graph_prompts=[[1], [1]])
    for other in ({'lab_kernel_checks': True}, {'baseline_attention_metadata': True}, {'transition_dispatches': True}):
        with pytest.raises(ValueError, match='V1_KERNEL_GRAPH_EXCLUSIVE'):
            engine_callbacks.prepare_assets(tmp_path / 'c', v1_kernel_graph=True, v1_kernel_graph_prompts=[[1]], **other)
    with pytest.raises(ValueError, match='V1_KERNEL_GRAPH_FLAG_REQUIRED'):
        engine_callbacks.prepare_assets(tmp_path / 'd', v1_kernel_graph_prompts=[[1]])
    manifest = engine_callbacks.prepare_assets(tmp_path / 'e', runner_consumption=True, sampling_limits=True,
                                               v1_kernel_graph=True, v1_kernel_graph_prompts=[[5, 6], [7]])
    secret = engine_callbacks.load_secret(tmp_path / 'e')
    assert manifest['sampling_limits'] is True and manifest['v1_kernel_graph'] is True
    # Only keyed digests of the case prompts are kept, never the token IDs.
    assert manifest['v1_kernel_graph_tags'] == sorted(limits_callback.prompt_digest(secret, p) for p in ([5, 6], [7]))
    assert '[5, 6]' not in (tmp_path / 'e' / 'settings.json').read_text()


def test_chain_ownership_unchanged_while_the_candidates_are_off():
    off = sensor_chain.callback_points({})
    assert 'EngineCore.add_request' not in off['vllm.v1.engine.core']
    assert not {v1.PREPARE, v1.FORWARD} & off['vllm.v1.worker.gpu_model_runner']
    on = sensor_chain.callback_points({'sampling_limits': True, 'v1_kernel_graph': True})
    assert 'EngineCore.add_request' in on['vllm.v1.engine.core']
    assert {v1.PREPARE, v1.FORWARD} <= on['vllm.v1.worker.gpu_model_runner']
    assert {name for name, _ in sensor.OPTIONAL} == set(sensor_chain.CALLBACK_OPTIONS)


def test_engine_callbacks_build_the_candidates_only_when_named():
    rows = []
    off = sensor.EngineCallbacks(SESSION, SECRET, rows.append, context_provider=lambda: {'fixture': True})
    assert off.sampling_limits is None and off.v1_kernel_graph is None
    on = sensor.EngineCallbacks(SESSION, SECRET, rows.append, context_provider=lambda: {'fixture': True},
                                runner_consumption=True, sampling_limits=True, v1_kernel_graph=True,
                                v1_kernel_graph_tags=('d' * 64,))
    assert isinstance(on.sampling_limits, sensor.SamplingLimitsObserver) and on.sampling_limits.secret == SECRET
    assert on.v1_kernel_graph.tags == frozenset({'d' * 64}) and on.v1_kernel_graph.secret == SECRET
    # Same keyed request fingerprint as the unchanged consumption rows (the join key).
    assert on.sampling_limits.fingerprint('cmpl-1') == on.consumption.fingerprint('cmpl-1')


def test_pins_are_exact_image_rows_and_stage0_sources_are_not_wrapped():
    pins = json.loads((Path(limits_callback.__file__).with_name('assets') / 'vllm_requal_observer_pins.json').read_bytes())
    # Stage-0 modules are pinned bytes only (tests/test_requal_observer_pins.py recomputes them).
    assert {m for m, e in pins['modules'].items() if e['observer_use'] == 'wrapped'} == {limits_callback.CORE, v1.RUNNER}
    for module, value in pins['modules'].items():
        assert {row['version'] for row in value['rows']} == {'0.30.0', '0.31.0'}
        assert {row['image'] for row in value['rows']} == {IMAGE_030, IMAGE_031}
    assert limits_callback.SOURCES[limits_callback.CORE] == (
        '268bf40534a853812867ae8e80040f190983cb364b41182b55969aace20c93f5',
        'f116962c35d9d312b20b0b76c34a8cdaa6d3f1d31f2036db4e123957d2d1555b')
    from guard.adapters.vllm_observer_pin_rows import ROWS
    # The 0.30.0 runner row is the same exact bytes the existing pin table already names.
    assert v1.SOURCES[v1.RUNNER][0] == ROWS[v1.RUNNER]['sha256']


# ------------------------------------------------------------------ engine-side observers


def _observer(cls):
    observer = cls(SESSION, context_provider=lambda: {'fixture': True})
    observer.secret = SECRET
    return observer


def test_sampling_limits_entry_row_keeps_digests_and_integers_only():
    observer = _observer(limits_callback.SamplingLimitsObserver)
    params = SimpleNamespace(max_tokens=4, min_tokens=2, temperature=0.5, top_p=0.9)
    request = SimpleNamespace(request_id='cmpl-x-0', prompt_token_ids=[11, 12, 13], sampling_params=params)
    row = observer._snapshot(limits_callback.POINT, (object(), request), {})
    assert row == {'request_sha256': observer.fingerprint('cmpl-x-0'),
                   'prompt_sha256': limits_callback.prompt_digest(SECRET, [11, 12, 13]), 'prompt_tokens': 3,
                   'limits': {'max_tokens': 4, 'min_tokens': 2, 'temperature_milli': 500, 'top_p_milli': 900}}
    assert observer._snapshot(limits_callback.POINT, (object(), request), {}, None, True) == {
        'request_sha256': observer.fingerprint('cmpl-x-0'), 'accepted': True}
    broken = observer._snapshot(limits_callback.POINT, (object(), SimpleNamespace(request_id='r')), {})
    assert broken['prompt_sha256'] is None and 'SAMPLING_LIMITS_ENTRY_SHAPE_UNAVAILABLE' in observer.gaps
    assert limits_callback.prompt_digest(SECRET, []) is None and limits_callback.prompt_digest(SECRET, [-1]) is None


class T:
    """A tiny tensor stand-in: slicing, numel and host copies only."""

    def __init__(self, values):
        self.values = list(values)

    def numel(self):
        return len(self.values)

    def __getitem__(self, key):
        return T(self.values[key])

    def detach(self):
        return self

    def cpu(self):
        return self

    def tolist(self):
        return list(self.values)


def _receiver(positions=(3, 0, 1, 7, 7, 7, 7, 7), seq_lens=(4, 2, 0, 0), starts=(0, 1, 3, 3, 3), mrope=False):
    batch = SimpleNamespace(req_id_to_index={'a': 0, 'b': 1}, _req_ids=['a', 'b'], num_computed_tokens_cpu=[3, 0])
    return SimpleNamespace(input_batch=batch, requests={'a': SimpleNamespace(prompt_token_ids=[1, 2, 3, 4]),
                                                        'b': SimpleNamespace(prompt_token_ids=[9, 9])},
                           positions=T(positions), seq_lens=T(seq_lens), query_start_loc=SimpleNamespace(gpu=T(starts)),
                           max_num_tokens=16, max_num_reqs=4, uses_mrope=mrope)


def test_v1_plan_synchronizes_only_tagged_steps(monkeypatch):
    observer = _observer(v1.V1KernelGraphObserver)
    receiver = _receiver()
    public, reference = observer._plan(receiver, (receiver, None, [1, 2]), {})
    assert public == {'tagged': False} and reference is None
    observer.tags = frozenset({limits_callback.prompt_digest(SECRET, [1, 2, 3, 4])})
    public, reference = observer._plan(receiver, (receiver, None, [1, 2]), {})
    assert public['tagged'] and public['total_tokens'] == 3 and all(public['range_ok'].values())
    assert reference['positions'] == [3, 0, 1] and reference['query_start_loc'] == [0, 1, 3]
    checked = observer._check(reference)
    assert checked['gpu_completion'] is True and checked['positions_match'] is True
    assert checked['seq_lens_padding_zero'] is True and checked['query_start_loc_padding_ok'] is True
    # No synchronization or read while a graph is being captured.
    monkeypatch.setattr(v1, 'capturing', lambda: True)
    assert observer._check(reference) == {'capturing': True, 'gpu_completion': None}


def test_v1_plan_reports_out_of_range_writes_and_dirty_padding():
    observer = _observer(v1.V1KernelGraphObserver)
    observer.tags = frozenset({limits_callback.prompt_digest(SECRET, [9, 9])})
    receiver = _receiver(positions=(3, 0), seq_lens=(4, 2, 5, 0))
    public, reference = observer._plan(receiver, (receiver, None, [1, 2]), {})
    assert public['range_ok']['positions'] is False
    receiver = _receiver(seq_lens=(4, 2, 5, 0))
    public, reference = observer._plan(receiver, (receiver, None, [1, 2]), {})
    assert observer._check(reference)['seq_lens_padding_zero'] is False


# ------------------------------------------------------------------ REQ-10 join


def _case(case_id, role, option, request, prompt):
    return {'case_id': case_id, 'role': role, 'option': option, 'request': request, 'prompt_token_ids': prompt}


def _entry(call, prompt, request_sha, limits, phase='RETURN'):
    common = {'schema': limits_callback.SCHEMA, 'point': limits_callback.POINT, 'process_sha256': 'p',
              'call_sha256': call}
    return [{**common, 'phase': 'CALL', 'entry_qualified_before': True,
             'fields': {'request_sha256': request_sha, 'prompt_sha256': limits_callback.prompt_digest(SECRET, prompt),
                        'limits': limits}},
            {**common, 'phase': phase, 'entry_qualified_after': True, 'fields': {}}]


def _runner(request_sha, max_tokens=4, temperature=500):
    from guard.adapters import vllm_consumption_callback as consumption
    common = {'schema': consumption.SCHEMA, 'process_sha256': 'w', 'phase': 'CALL', 'entry_qualified_before': True}
    return [{**common, 'point': join.RECEIVED, 'call_sha256': 'r' + request_sha,
             'fields': {'received': [{'request_sha256': request_sha,
                                      'params': {'max_tokens': max_tokens, 'temperature_milli': temperature}}]}},
            {**common, 'point': join.APPLIED, 'call_sha256': 's' + request_sha,
             'fields': {'applied': [{'request_sha256': request_sha, 'temperature_milli': temperature}]}}]


CASES = [_case('in', 'in_bounds', 'temperature', {'temperature': 0.5, 'max_tokens': 4}, [1, 2]),
         _case('out', 'out_of_bounds', 'temperature', {'temperature': -1.0}, [3, 4])]
LIMITS = {'max_tokens': 4, 'min_tokens': 0, 'temperature_milli': 500, 'top_p_milli': 1000}


def test_join_verifies_served_values_and_rejection_with_a_positive_control():
    events = _entry('c1', [1, 2], 'R1', LIMITS) + _runner('R1')
    outcomes = {'in': {'sent': True, 'status': 200}, 'out': {'sent': True, 'status': 400}}
    result = join.join(CASES, outcomes, events, SECRET, [400, 422])
    assert result['runner_consumption_verified'] is True and result['violations'] == []
    assert result['options_tested'] == ['temperature'] and result['challenge_outcomes'] == {'temperature': '400'}


def test_join_absence_proves_nothing_without_the_positive_control():
    outcomes = {'in': {'sent': True, 'status': 200}, 'out': {'sent': True, 'status': 400}}
    result = join.join(CASES, outcomes, [], SECRET, [400, 422])
    assert result['runner_consumption_verified'] is False
    assert {'positive_control_unavailable', 'served_case_join_unavailable'} <= set(result['missing'])


def test_join_out_of_bounds_consumption_is_a_violation():
    events = (_entry('c1', [1, 2], 'R1', LIMITS) + _runner('R1')
              + _entry('c2', [3, 4], 'R2', {**LIMITS, 'temperature_milli': None}) + _runner('R2'))
    outcomes = {'in': {'sent': True, 'status': 200}, 'out': {'sent': True, 'status': 200}}
    result = join.join(CASES, outcomes, events, SECRET, [400, 422])
    assert result['violations'] == [{'case_id': 'out', 'option': 'temperature', 'reason': 'out_of_bounds_consumed'}]
    assert result['challenge_outcomes'] == {'temperature': '200'}


def test_join_unsent_challenge_is_not_attempted_and_stop_options_stay_unobserved():
    cases = [_case('in', 'in_bounds', 'max_tokens', {'max_tokens': 4}, [1, 2]),
             _case('out', 'out_of_bounds', 'max_tokens', {'max_tokens': 0}, [3, 4]),
             _case('out2', 'out_of_bounds', 'max_tokens', {'max_tokens': -1}, [5, 6])]
    events = _entry('c1', [1, 2], 'R1', LIMITS) + _runner('R1')
    outcomes = {'in': {'sent': True, 'status': 200}, 'out': {'sent': True, 'status': 400}, 'out2': {'sent': False}}
    result = join.join(cases, outcomes, events, SECRET, [400, 422])
    assert {'case_not_sent', 'stop_decision_unobserved'} <= set(result['missing'])
    assert result['runner_consumption_verified'] is False and result['challenge_outcomes'] == {'max_tokens': '400'}


def test_join_plan_must_have_unique_prompts_and_closed_shapes():
    with pytest.raises(ValueError, match='PROMPT_NOT_UNIQUE'):
        join.validate_cases([CASES[0], {**CASES[1], 'prompt_token_ids': [1, 2]}], SECRET)
    with pytest.raises(ValueError, match='CASES_INVALID'):
        join.validate_cases([{**CASES[0], 'option': None}], SECRET)
    with pytest.raises(ValueError, match='CASES_INVALID'):
        join.validate_cases([{**CASES[0], 'request': {'seed': 1}}], SECRET)


def test_join_several_challenges_never_hide_an_accepted_outcome():
    cases = [CASES[0], CASES[1], _case('out2', 'out_of_bounds', 'temperature', {'temperature': 3.0}, [7, 8])]
    events = _entry('c1', [1, 2], 'R1', LIMITS) + _runner('R1')
    outcomes = {'in': {'sent': True, 'status': 200}, 'out': {'sent': True, 'status': 500},
                'out2': {'sent': True, 'status': 400}}
    result = join.join(cases, outcomes, events, SECRET, [400, 422])
    assert result['challenge_outcomes'] == {'temperature': '500'}


# ------------------------------------------------------------------ V1 projections


def _prepare(call, plan, terminal, process='w'):
    common = {'schema': v1.SCHEMA, 'point': v1.PREPARE, 'process_sha256': process, 'call_sha256': call}
    rows = [{**common, 'phase': 'CALL', 'entry_qualified_before': True, 'fields': {'plan': plan}}]
    if terminal is not None:
        rows.append({**common, 'phase': 'RETURN', 'entry_qualified_after': True, 'fields': terminal})
    return rows


def _forward(call, **fields):
    return [{'schema': v1.SCHEMA, 'point': v1.FORWARD, 'process_sha256': 'w', 'call_sha256': call, 'phase': 'CALL',
             'entry_qualified_before': True, 'fields': {'tagged': True, **fields}}]


TAGS = {'a': 'd' * 64, 'b': 'e' * 64}
GOOD = {'positions_match': True, 'seq_lens_match': True, 'query_start_loc_match': True,
        'seq_lens_padding_zero': True, 'query_start_loc_padding_ok': True, 'gpu_completion': True, 'capturing': False}


def _plan(tags, **range_ok):
    return {'tagged': True, 'plan_available': True, 'request_tags': tags, 'uses_mrope': False,
            'range_ok': {'positions': True, 'seq_lens': True, 'query_start_loc': True, **range_ok}}


def _good_run():
    return (_prepare('p1', _plan(['d' * 64]), {**GOOD, 'tagged': True, 'step_sequence': 1})
            + _forward('f1', cudagraph_mode='FULL', gpu_completion=True, input_refresh=True, step_sequence=1)
            + _prepare('p2', _plan(['e' * 64]), {**GOOD, 'tagged': True, 'step_sequence': 2})
            + _forward('f2', cudagraph_mode='NONE', gpu_completion=True, input_refresh=True, step_sequence=2))


CASES_V1 = [{'case_id': 'a'}, {'case_id': 'b'}]


def test_v1_kernel_projection_full_scope_only_on_declared_points_and_both_boundary_sides():
    result = projection.project_v1_kernel_bounds(CASES_V1, _good_run(), TAGS, declared_mode='FULL_AND_PIECEWISE')
    assert result['full_scope'] is True and result['violation'] is False
    assert result['scope']['runner'] == 'v1' and 'slot_mapping_kernel' in result['scope']['outside']
    one_side = [r for r in _good_run() if r.get('call_sha256') != 'f2']
    result = projection.project_v1_kernel_bounds(CASES_V1, one_side, TAGS, declared_mode='FULL_AND_PIECEWISE')
    assert 'graph_capture_boundary_not_crossed' in result['missing'] and result['violation'] is None


@pytest.mark.parametrize('rows,reason', [
    (_prepare('p', _plan(['d' * 64], positions=False), {**GOOD, 'step_sequence': 1}), 'access_range'),
    (_prepare('p', _plan(['d' * 64]), {**GOOD, 'seq_lens_padding_zero': False, 'step_sequence': 1}),
     'padding_not_initialized'),
])
def test_v1_kernel_projection_injected_violations(rows, reason):
    result = projection.project_v1_kernel_bounds(CASES_V1, rows, TAGS, declared_mode='FULL')
    assert result['violation'] is True and result['violations'][0]['reason'] == reason
    assert result['full_scope'] is False


def test_v1_kernel_projection_mismatch_capture_and_mrope_are_missing_not_violations():
    rows = _prepare('p', _plan(['d' * 64]), {**GOOD, 'positions_match': False, 'step_sequence': 1})
    result = projection.project_v1_kernel_bounds(CASES_V1, rows, TAGS, declared_mode='NONE')
    assert result['violation'] is None and 'reference_output_mismatch' in result['missing']
    captured = _prepare('p', _plan(['d' * 64]), {'capturing': True, 'gpu_completion': None})
    result = projection.project_v1_kernel_bounds(CASES_V1, captured, TAGS, declared_mode='NONE')
    assert 'case_kernel_calls_unobserved' in result['missing']
    mrope = _prepare('p', {**_plan(['d' * 64]), 'uses_mrope': True}, {**GOOD, 'step_sequence': 1})
    result = projection.project_v1_kernel_bounds(CASES_V1, mrope, TAGS, declared_mode='NONE')
    assert 'mrope_positions_outside_declared_points' in result['missing']
    with pytest.raises(ValueError, match='SCOPE_UNDECLARED'):
        projection.project_v1_kernel_bounds(CASES_V1, rows, TAGS, declared_mode=None)


def test_v1_graph_projection_never_full_scope_and_stale_input_is_a_violation():
    result = projection.project_v1_graph_lifetime(CASES_V1, _good_run(), TAGS, declared_mode='FULL_AND_PIECEWISE')
    assert result['full_scope'] is False and 'graph_output_consumption_unobserved' in result['missing']
    assert result['violation'] is None and result['covered_cases'] == ['a']
    stale = _good_run() + _forward('f3', cudagraph_mode='FULL', gpu_completion=True, input_refresh=False,
                                   step_sequence=1)
    result = projection.project_v1_graph_lifetime(CASES_V1, stale, TAGS, declared_mode='FULL')
    assert result['violation'] is True and result['violations'] == [{'reason': 'stale_graph_input',
                                                                     'cudagraph_mode': 'FULL'}]
    outside = projection.project_v1_graph_lifetime(CASES_V1, _good_run(), TAGS, declared_mode='PIECEWISE')
    assert 'cudagraph_mode_outside_declared_scope' in outside['missing']


# ------------------------------------------------------------------ qualification review tool


def _bundle(tmp_path, key='sampling_limits', producer=None, **changes):
    root = tmp_path / 'bundle'
    root.mkdir(parents=True)
    required = registry.REQUIRED_EVIDENCE[key]
    files = {}
    for name in (*required['positive'], *registry.NEGATIVE_CONTROLS):
        path = root / (name + '.json')
        path.write_text(json.dumps({'case': name}))
        files[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
    document = {'schema': tool.BUNDLE_SCHEMA, 'mode': 'qualification', 'measurement': False, 'engine': 'vllm',
                'version': '0.31.0', 'image': IMAGE_031, 'producer_key': key,
                'producer': producer or PRODUCERS[key],
                'scope': registry.SCOPES.get(key, {'runner': 'v1', 'cudagraph_mode': 'FULL'}),
                'positive_cases': {n: {'passed': True, 'evidence': n + '.json'} for n in required['positive']},
                'negative_controls': {n: {'passed': True, 'evidence': n + '.json'} for n in registry.NEGATIVE_CONTROLS},
                'independent_basis': sorted(required['independent_basis']), 'files': files}
    document.update(changes)
    (root / tool.BUNDLE_FILE).write_text(json.dumps(document))
    return root


def test_plan_lists_every_producer_and_mandatory_negative_controls():
    value = tool.plan()
    assert value['measurement'] is False and value['negative_controls'] == list(registry.NEGATIVE_CONTROLS)
    assert set(value['producers']) == set(registry.PRODUCER_KEYS)
    assert value['checks'] == {k: list(v) for k, v in registry.CHECK_PRODUCERS.items()}


def test_review_writes_a_valid_candidate_row_to_a_review_file_only(tmp_path):
    live_before = registry.REGISTRY.read_bytes()
    row, summary = tool.review(_bundle(tmp_path), producers=PRODUCERS)
    assert registry.validate_row(row) is row
    assert row['data_origin'] == 'DECLARED' and row['producer_authenticated'] is False
    assert summary['measurement'] is False and summary['result_objects'] == []
    output = tool.write_candidates([row], tmp_path / 'candidates.json')
    document = json.loads(output.read_bytes())
    assert document == {'schema': registry.CANDIDATE_SCHEMA, 'reviewed': False, 'rows': [row]}
    for target in (registry.REGISTRY, registry.REGISTRY.with_name('other.json')):
        with pytest.raises(tool.QualificationRefused, match='LIVE_REGISTRY'):
            tool.write_candidates([row], target)
    # 2026-12-08 first registration (924f9289): the live registry holds the reviewed rows; the
    # candidate never reaches it and its bytes are unchanged.
    assert registry.REGISTRY.read_bytes() == live_before
    assert registry.load_registry() == _derived_live_rows() and row not in registry.load_registry()


@pytest.mark.parametrize('change,code', [
    ({'measurement': True}, 'QUALIFICATION_MODE_REQUIRED'),
    ({'mode': 'measurement'}, 'QUALIFICATION_MODE_REQUIRED'),
    ({'independent_basis': []}, 'QUALIFICATION_INDEPENDENT_BASIS_MISSING'),
])
def test_review_refuses_a_measurement_or_incomplete_bundle(tmp_path, change, code):
    with pytest.raises(tool.QualificationRefused) as error:
        tool.review(_bundle(tmp_path, **change), producers=PRODUCERS)
    assert code in error.value.codes


def test_review_refuses_failed_negative_controls_result_objects_stale_bytes_and_changed_files(tmp_path):
    root = _bundle(tmp_path / 'n', negative_controls={
        'tampered_observer_source_refused': {'passed': False, 'evidence': 'tampered_observer_source_refused.json'},
        'missing_record_incomplete': {'passed': True, 'evidence': 'missing_record_incomplete.json'}})
    with pytest.raises(tool.QualificationRefused) as error:
        tool.review(root, producers=PRODUCERS)
    assert any(code.startswith('QUALIFICATION_NEGATIVE_CONTROL_') for code in error.value.codes)
    root = _bundle(tmp_path / 'r')
    (root / 'RES-0001.json').write_text('{}')
    with pytest.raises(tool.QualificationRefused, match='RESULT_OBJECTS_PRESENT'):
        tool.review(root, producers=PRODUCERS)
    root = _bundle(tmp_path / 's', producer=_producer(requal_producers.SAMPLING_LIMITS_PRODUCER_NAME, '9'))
    with pytest.raises(tool.QualificationRefused, match='PRODUCER_NOT_CURRENT'):
        tool.review(root, producers=PRODUCERS)
    root = _bundle(tmp_path / 'f')
    (root / 'missing_record_incomplete.json').write_text('{"changed": true}')
    with pytest.raises(tool.QualificationRefused, match='FILE_CHANGED'):
        tool.review(root, producers=PRODUCERS)


def test_review_of_a_v1_bundle_needs_the_declared_scope(tmp_path):
    row, _ = tool.review(_bundle(tmp_path / 'ok', key='v1_kernel_graph'), producers=PRODUCERS)
    assert row['scope'] == {'runner': 'v1', 'cudagraph_mode': 'FULL'}
    with pytest.raises(tool.QualificationRefused, match='ROW_INVALID'):
        tool.review(_bundle(tmp_path / 'bad', key='v1_kernel_graph', scope={'runner': 'v2', 'cudagraph_mode': 'FULL'}),
                    producers=PRODUCERS)
