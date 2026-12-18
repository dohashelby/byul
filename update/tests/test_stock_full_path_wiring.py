"""REQ-10·19·20 full paths on a stock target once a registration row exists (2026-12-04, third branch).

Fake transports and producer rows only: the registered state sends the cases through the
existing transports and joins/projects the rows; the unregistered state still stops before
sending. Evidence stays DECLARED at most and `producer_authenticated` stays False.
"""
from copy import deepcopy
import json
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from guard.adapters import vllm_consumption_callback as consumption
from guard.adapters import vllm_sampling_limits_callback as limits_callback
from guard.adapters import vllm_v1_kernel_graph_callback as v1
from guard.collectors import engine_callbacks
from guard.executors import engine_callback_projection as old_projection
from guard.executors import engine_callback_v1_projection as v1_projection
from guard.executors import engine_callback_v1_stock as stock_v1
from guard.executors import engine_sensor, req_runner_capture, sampling_limits_join as join
from guard.executors import sampling_limits_link as link
from guard.executors import sensor_overlay_target, stock_producer_registration as registry
from guard.executors.base import EvidenceDraft
from guard.models import DataOrigin, Environment, ExecStatus, canonical_json, sha256_hex
from tests.builders import baseline_pack

IMAGE = 'docker.io/vllm/vllm-openai@sha256:a4a4c0437bf7240089da5f08aa370c4aee17ae5290f7a3b468825ee26c4c3a6b'
ADMISSION = {'schema': sensor_overlay_target.ADMISSION_SCHEMA, 'parts': ['engine_callbacks']}


IMAGE_030 = 'docker.io/vllm/vllm-openai@sha256:5f5e535216848d0c52159c8c13a0af04be5f6fe1a84e79914300610796f76d40'


def _empty_registry(monkeypatch, root):
    """An explicit empty registry file read through the real loader (its default path is bound at def time)."""
    path = root / 'empty-stock-producer-registrations.json'
    path.write_bytes(canonical_json({'schema': registry.SCHEMA, 'rows': []}))
    load = registry.load_registry
    monkeypatch.setattr(registry, 'load_registry', lambda path=path: load(path))
    return path


def _registered(seen=None):
    def registration(check_id, image, **kwargs):
        if seen is not None:
            seen.append((check_id, image, kwargs))
        return {'registered': True, 'cause': None, 'rows': [], 'producers': {}}
    return registration


@pytest.fixture
def overlay(monkeypatch):
    """A declared and admitted stock overlay; the test may replace any step."""
    state = {'declared': [], 'admitted': [], 'rechecked': [], 'admit': True, 'recheck': True}

    def declared(target, parts):
        state['declared'].append(parts)
        return True

    def admit(target, transport, summary, *, parts):
        state['admitted'].append(parts)
        summary['stock_overlay_admission'] = {'admitted': state['admit']}
        return deepcopy(ADMISSION) if state['admit'] else None

    def recheck(document, target, transport, summary, **kwargs):
        state['rechecked'].append(document)
        return state['recheck']
    monkeypatch.setattr(sensor_overlay_target, 'statically_declared', declared)
    monkeypatch.setattr(sensor_overlay_target, 'admit', admit)
    monkeypatch.setattr(sensor_overlay_target, 'recheck_admission', recheck)
    return state


class CallbackTransport:
    """Session reads only: a start cut, then the rows the test put there."""

    def __init__(self, events, origin='MEASURED', truncated=False):
        self.events, self.process_observation_origin, self.truncated = events, origin, truncated
        self.calls = []

    def begin_callback_trial(self, session):
        self.calls.append(('begin', session))

    def engine_callback_events(self, session):
        self.calls.append(('read', session))
        return {'events': deepcopy(self.events), 'truncated': self.truncated}

    def report(self):
        return {'binding_sha256': 'b' * 64}


# ------------------------------------------------------------------ REQ-19·REQ-20


class CompletionTransport:
    """The owned input transport: declared token-array contract, one bound row per request."""

    api_model = 'served-model'
    endpoint = urlsplit('http://owned-engine:8000')
    deadline = 10**9

    def __init__(self):
        self.contract, self.sent, self.rows = None, [], []

    def clock(self):
        return 0

    def declare_input_contract(self, contract):
        assert self.contract is None
        self.contract = deepcopy(contract)

    def __call__(self, network, requests, timeout):
        request, = requests
        self.sent.append(deepcopy(request))
        body = json.dumps({'model': self.api_model, 'choices': [{'text': 'x', 'finish_reason': 'length'}],
                           'usage': {'prompt_tokens': len(request['body']['prompt']), 'completion_tokens': 1,
                                     'total_tokens': len(request['body']['prompt']) + 1}})
        raw = body.encode()
        self.rows.append({'id': request['id'], 'binding_verified_before_after': True, 'outcome': 200})
        return [{'id': request['id'], 'outcome': 200, 'body': body, 'body_bytes': len(raw),
                 'body_sha256': sha256_hex(raw), 'capture_complete': True, 'eof': True, 'utf8_valid': True,
                 'body_truncated': False}]

    def report(self):
        return {'requests': deepcopy(self.rows), 'collection_gap': False, 'cleanup_errors': [],
                'probe_source_sha256': 'p' * 64}


PROMPTS = {'a': [11, 12, 13], 'b': [21, 22]}
GOOD = {'positions_match': True, 'seq_lens_match': True, 'query_start_loc_match': True,
        'seq_lens_padding_zero': True, 'query_start_loc_padding_ok': True, 'gpu_completion': True, 'capturing': False}


def _v1_rows(digests):
    def prepare(call, tag, sequence):
        common = {'schema': v1.SCHEMA, 'point': v1.PREPARE, 'process_sha256': 'w', 'call_sha256': call}
        plan = {'tagged': True, 'plan_available': True, 'request_tags': [tag], 'uses_mrope': False,
                'range_ok': {'positions': True, 'seq_lens': True, 'query_start_loc': True}}
        return [{**common, 'phase': 'CALL', 'entry_qualified_before': True, 'fields': {'plan': plan}},
                {**common, 'phase': 'RETURN', 'entry_qualified_after': True,
                 'fields': {**GOOD, 'tagged': True, 'step_sequence': sequence}}]

    def forward(call, mode, sequence):
        return [{'schema': v1.SCHEMA, 'point': v1.FORWARD, 'process_sha256': 'w', 'call_sha256': call,
                 'phase': 'CALL', 'entry_qualified_before': True,
                 'fields': {'tagged': True, 'cudagraph_mode': mode, 'gpu_completion': True, 'input_refresh': True,
                            'step_sequence': sequence}}]
    return (prepare('p1', digests['a'], 1) + forward('f1', 'PIECEWISE', 1)
            + prepare('p2', digests['b'], 2) + forward('f2', 'NONE', 2))


def _v1_world(root, check_id='REQ-19', *, prompts=None, manifest_changes=None, v1_kernel_graph=True):
    env = Environment(id='ENV-V1-STOCK', data_origin=DataOrigin.EXAMPLE,
                      engine={'name': 'vllm', 'version': '0.31.0'}).seal()
    options = ({'v1_kernel_graph': True, 'v1_kernel_graph_prompts': list(PROMPTS.values())}
               if v1_kernel_graph else {})
    prepared = engine_callbacks.prepare_assets(root / 'assets', **options)
    secret = engine_callbacks.load_secret(root / 'assets')
    target = {'kubernetes': {}, 'lab': False, 'engine': {'image_digest': IMAGE}}
    cases = [{'case_id': case_id, 'prompt_token_ids': prompt} for case_id, prompt in (prompts or PROMPTS).items()]
    manifest = {'schema': old_projection.SCHEMA, 'session': prepared['session'],
                'target_sha256': sha256_hex(canonical_json(target)), 'environment_ref': env.ref().model_dump(mode='json'),
                'cases': cases, 'cudagraph_mode': 'FULL_AND_PIECEWISE', 'max_tokens': 1, **(manifest_changes or {})}
    (root / 'target.json').write_bytes(canonical_json(target))
    (root / 'manifest.json').write_bytes(canonical_json(manifest))
    executor = engine_sensor.EngineSensorExecutor({'target': str(root / 'target.json'),
        'prepared': str(root / 'assets/manifest.json'), 'manifest': str(root / 'manifest.json')})
    digests = {case_id: limits_callback.prompt_digest(secret, prompt) for case_id, prompt in PROMPTS.items()}
    executor.transport = CallbackTransport(_v1_rows(digests))
    executor.completion_transport = CompletionTransport()
    values = {'sensor_environment_sha256': env.ref().sha256,
              'sensor_target_sha256': sha256_hex(canonical_json(target)),
              'sensor_prepared_sha256': sha256_hex(canonical_json(prepared)),
              'sensor_manifest_sha256': sha256_hex(canonical_json(manifest))}
    check = baseline_pack().checks[check_id].model_copy(deep=True)
    check.executor = 'engine_sensor'
    check.collection_profile = engine_sensor.PROFILES[check_id]
    return executor, check, env, values, digests


def _facts(root):
    return json.loads((root / 'work' / 'engine-sensor.json').read_bytes())


def test_registered_req19_sends_tagged_token_prompts_and_projects_v1_rows(tmp_path, monkeypatch, overlay):
    seen = []
    monkeypatch.setattr(registry, 'registration', _registered(seen))
    executor, check, env, values, digests = _v1_world(tmp_path)
    draft = executor.run(check, env, values, None, tmp_path / 'work')
    assert seen == [('REQ-19', IMAGE, {'cudagraph_mode': 'FULL_AND_PIECEWISE'})]
    assert overlay['declared'] == [stock_v1.PARTS] and overlay['admitted'] == [stock_v1.PARTS]
    assert overlay['rechecked'] == [ADMISSION]
    completion = executor.completion_transport
    assert [row['body']['prompt'] for row in completion.sent] == list(PROMPTS.values())
    assert all(row['id'] == stock_v1.LABEL and row['headers'] == {} for row in completion.sent)
    assert completion.contract['path'] == stock_v1.PATH and completion.contract['prompt_tokens'] == {
        'max_length': 3, 'max_value': 22}
    # The start cut comes before the first case, the read after the last.
    assert [name for name, _ in executor.transport.calls] == ['begin', 'read']
    assert draft.status == ExecStatus.COMPLETED and draft.abort_reason is None
    assert draft.data_origin == DataOrigin.DECLARED
    assert draft.observations['engine_sensor_violation'].value is False
    assert draft.observations['engine_sensor_full_scope'].value is True
    assert [c.attempted for c in draft.challenges] == [True, True, True]
    assert draft.normal_control.succeeded is True
    facts = _facts(tmp_path)['safe_facts']
    assert facts['producer_authenticated'] is False and facts['target_class'] == sensor_overlay_target.TARGET_CLASS
    assert facts['producer_registration']['data_origin_ceiling'] == 'DECLARED'
    assert facts['scope'] == {'runner': 'v1', 'cudagraph_mode': 'FULL_AND_PIECEWISE', 'points': [v1.PREPARE],
                              'outside': list(v1_projection.KERNEL_OUTSIDE)}
    assert facts['case_tags'] == digests


def test_registered_req20_keeps_the_unobserved_output_consumption_step_unattempted(tmp_path, monkeypatch, overlay):
    monkeypatch.setattr(registry, 'registration', _registered())
    executor, check, env, values, _ = _v1_world(tmp_path, 'REQ-20')
    draft = executor.run(check, env, values, None, tmp_path / 'work')
    assert draft.observations['engine_sensor_full_scope'].value is False
    assert draft.observations['engine_sensor_violation'].collected is False
    assert draft.status == ExecStatus.ABORTED
    assert [c.attempted for c in draft.challenges] == [True, False, False]
    assert 'graph_output_consumption_unobserved' in _facts(tmp_path)['safe_facts']['missing']


@pytest.mark.parametrize('check_id', ['REQ-19', 'REQ-20'])
def test_unregistered_stock_v1_path_sends_nothing(tmp_path, monkeypatch, overlay, check_id):
    monkeypatch.setattr(registry, 'registration', lambda check, image, **kw: {
        'registered': False, 'cause': registry.UNREGISTERED, 'rows': [], 'producers': {}})
    executor, check, env, values, _ = _v1_world(tmp_path, check_id)
    with pytest.raises(ValueError, match='^ENGINE_SENSOR_STOCK_V1_PRODUCER_UNREGISTERED$'):
        executor.run(check, env, values, None, tmp_path / 'work')
    assert executor.completion_transport.sent == [] and executor.transport.calls == []
    assert overlay['admitted'] == []


def test_live_registry_covers_only_the_qualified_stock_v1_scope_and_an_empty_registry_stays_closed(
        tmp_path, monkeypatch, overlay):
    # 2026-12-08 first registration (924f9289): the live registry is no longer empty. It holds the
    # eight requalify-e861976d3e6a rows (0.30.0·0.31.0 x four producer keys), all DECLARED and unauthenticated.
    # 2026-12-15 REQ-10 re-registration: plus two runner_consumption rows of the new identity
    # (requalify-fed50ee708c1); the earlier rows stay as history.
    live = registry.load_registry()
    assert sorted((row['version'], registry.normalize_image(row['image']), row['producer_key']) for row in live) == sorted(
        [(version, registry.normalize_image(image), key)
         for version, image in (('0.30.0', IMAGE_030), ('0.31.0', IMAGE)) for key in registry.PRODUCER_KEYS]
        + [(version, registry.normalize_image(image), 'runner_consumption')
           for version, image in (('0.30.0', IMAGE_030), ('0.31.0', IMAGE))])
    assert all(row['data_origin'] == 'DECLARED' and row['producer_authenticated'] is False for row in live)
    # REQ-19 on this image is registered by exactly the 0.31.0 v1_kernel_graph row, only for its qualified mode.
    result = registry.registration('REQ-19', IMAGE, cudagraph_mode='FULL_AND_PIECEWISE')
    assert result['registered'] is True and result['cause'] is None
    row, = result['rows']
    assert (row['producer_key'], row['version'], row['scope']) == (
        'v1_kernel_graph', '0.31.0', {'runner': 'v1', 'cudagraph_mode': 'FULL_AND_PIECEWISE'})
    assert row['producer'] == result['producers']['v1_kernel_graph']
    assert registry.registration_summary(result)['producer_authenticated'] is False
    assert registry.registration('REQ-19', IMAGE, cudagraph_mode='PIECEWISE')['cause'] == registry.UNREGISTERED
    # With an empty registry the stock V1 path still stops before sending anything.
    _empty_registry(monkeypatch, tmp_path)
    assert registry.registration('REQ-19', IMAGE, cudagraph_mode='FULL_AND_PIECEWISE')['cause'] == registry.UNREGISTERED
    executor, check, env, values, _ = _v1_world(tmp_path)
    with pytest.raises(ValueError, match='^ENGINE_SENSOR_STOCK_V1_PRODUCER_UNREGISTERED$'):
        executor.run(check, env, values, None, tmp_path / 'work')
    assert executor.completion_transport.sent == [] and executor.transport.calls == []


def test_stock_v1_path_needs_the_prepared_observer_and_tagged_prompts(tmp_path, monkeypatch, overlay):
    monkeypatch.setattr(registry, 'registration', _registered())
    executor, check, env, values, _ = _v1_world(tmp_path / 'flag', v1_kernel_graph=False)
    with pytest.raises(ValueError, match='^ENGINE_SENSOR_STOCK_V1_PREPARED_REQUIRED$'):
        executor.run(check, env, values, None, tmp_path / 'flag' / 'work')
    executor, check, env, values, _ = _v1_world(tmp_path / 'tags', prompts={'a': [11, 12, 13], 'c': [99]})
    with pytest.raises(ValueError, match='^ENGINE_SENSOR_STOCK_V1_CASES_INVALID$'):
        executor.run(check, env, values, None, tmp_path / 'tags' / 'work')
    executor, check, env, values, _ = _v1_world(tmp_path / 'mode', manifest_changes={'cudagraph_mode': 'EAGER'})
    with pytest.raises(ValueError, match='^ENGINE_SENSOR_STOCK_V1_CASES_INVALID$'):
        executor.run(check, env, values, None, tmp_path / 'mode' / 'work')
    assert executor.completion_transport.sent == []


def test_stock_v1_path_stops_without_an_admitted_overlay(tmp_path, monkeypatch, overlay):
    monkeypatch.setattr(registry, 'registration', _registered())
    overlay['admit'] = False
    executor, check, env, values, _ = _v1_world(tmp_path)
    with pytest.raises(ValueError, match='^ENGINE_SENSOR_STOCK_OVERLAY_UNQUALIFIED$'):
        executor.run(check, env, values, None, tmp_path / 'work')
    assert executor.completion_transport.sent == [] and executor.transport.calls == []


def test_stock_v1_failed_recheck_is_incomplete(tmp_path, monkeypatch, overlay):
    monkeypatch.setattr(registry, 'registration', _registered())
    overlay['recheck'] = False
    executor, check, env, values, _ = _v1_world(tmp_path)
    draft = executor.run(check, env, values, None, tmp_path / 'work')
    assert draft.status == ExecStatus.ABORTED
    assert sensor_overlay_target.RECHECK_UNVERIFIED in draft.cleanup_errors
    assert draft.observations['engine_sensor_full_scope'].value is False


# ------------------------------------------------------------------ REQ-10


BASE = [101, 102, 103]
POLICY = {'allowed_sampling_options': ['temperature'], 'rejection_codes': ['400']}


def _sampling_world(root, *, target=None, cfg_changes=None):
    prepared = engine_callbacks.prepare_assets(root / 'assets', runner_consumption=True, sampling_limits=True)
    secret = engine_callbacks.load_secret(root / 'assets')
    spec = {'prepared': str(root / 'assets/manifest.json'), 'prepared_sha256': sha256_hex(canonical_json(prepared)),
            'prompt_token_ids': list(BASE)}
    ctx = SimpleNamespace(check=SimpleNamespace(id='REQ-10'), policy_values=deepcopy(POLICY), workdir=root / 'work',
                          secrets=[], target=target or {'lab': False, 'engine': {'image_digest': IMAGE}},
                          env=SimpleNamespace(engine=SimpleNamespace(image_digest=IMAGE)))
    cfg = {'sampling_limits_join': spec, 'max_probe_tokens': 64, **(cfg_changes or {})}
    return ctx, cfg, secret


def _served(secret, label, request_sha, limits, params, applied=None):
    prompt = link.case_prompt(BASE, link.plan_labels(POLICY['allowed_sampling_options']).index(label))
    common = {'schema': limits_callback.SCHEMA, 'point': limits_callback.POINT, 'process_sha256': 'e',
              'call_sha256': 'c-' + label}
    rows = [{**common, 'phase': 'CALL', 'entry_qualified_before': True,
             'fields': {'request_sha256': request_sha, 'prompt_sha256': limits_callback.prompt_digest(secret, prompt),
                        'limits': limits}},
            {**common, 'phase': 'RETURN', 'entry_qualified_after': True, 'fields': {}}]
    runner = {'schema': consumption.SCHEMA, 'process_sha256': 'w', 'phase': 'CALL', 'entry_qualified_before': True}
    rows.append({**runner, 'point': join.RECEIVED, 'call_sha256': 'r-' + label,
                 'fields': {'received': [{'request_sha256': request_sha, 'params': params}]}})
    if applied is not None:
        rows.append({**runner, 'point': join.APPLIED, 'call_sha256': 'a-' + label,
                     'fields': {'applied': [{'request_sha256': request_sha, 'temperature_milli': applied}]}})
    return rows


def _good_events(secret, *, consumed_challenge=False):
    limits = {'max_tokens': 4, 'min_tokens': 0, 'temperature_milli': 1000, 'top_p_milli': 1000}
    events = (_served(secret, 'sampling-before', 'R0', limits, {'max_tokens': 4})
              + _served(secret, 'sampling-temperature-boundary', 'R1', {**limits, 'temperature_milli': 0},
                        {'max_tokens': 4, 'temperature_milli': 0}, applied=0)
              + _served(secret, 'sampling-temperature-concurrent', 'R3', limits, {'max_tokens': 4})
              + _served(secret, 'sampling-temperature-after', 'R4', limits, {'max_tokens': 4}))
    if consumed_challenge:
        events += _served(secret, 'sampling-temperature-challenge', 'R2', {**limits, 'temperature_milli': None},
                          {'max_tokens': 4})
    return events


def _drive(capture):
    """The sampling executor's own request plan: before, boundary, challenge with a concurrent control, after, health."""
    template = {'method': 'POST', 'url': 'http://owned-engine:8000/v1/completions',
                'body': {'model': 'served-model', 'prompt': 'guard sampling control', 'max_tokens': 4}}
    plan = [('sampling-before', {}, 200), ('sampling-temperature-boundary', {'temperature': 0.0}, 200),
            ('sampling-temperature-challenge', {'temperature': -1.0}, 400),
            ('sampling-temperature-concurrent', {}, 200), ('sampling-temperature-after', {}, 200)]
    sent = []
    for label, change, status in plan:
        request = deepcopy(template)
        request['id'] = label
        request['body'].update(change)
        capture.call(label, request, lambda request=request, status=status: sent.append(deepcopy(request)) or [
            {'id': request['id'], 'outcome': status}])
    health = {'id': 'sampling-temperature-health', 'method': 'GET', 'url': 'http://owned-engine:8000/health'}
    assert capture.call(health['id'], health, lambda: [{'id': health['id'], 'outcome': 200}]) == [
        {'id': health['id'], 'outcome': 200}]
    return sent


def test_registered_req10_rewrites_only_the_prompt_and_joins_the_producer_rows(tmp_path, monkeypatch, overlay):
    monkeypatch.setattr(registry, 'registration', _registered())
    ctx, cfg, secret = _sampling_world(tmp_path)
    ctx._sampling_limits_transport = CallbackTransport(_good_events(secret))
    capture = link.Capture(ctx, cfg)
    sent = _drive(capture)
    labels = link.plan_labels(POLICY['allowed_sampling_options'])
    assert [row['body']['prompt'] for row in sent] == [link.case_prompt(BASE, labels.index(r['id'])) for r in sent]
    assert len({tuple(row['body']['prompt']) for row in sent}) == len(sent)
    # Options, values and the rest of the fixture are the executor's own.
    assert [{k: v for k, v in row['body'].items() if k != 'prompt'} for row in sent] == [
        {'model': 'served-model', 'max_tokens': 4}, {'model': 'served-model', 'max_tokens': 4, 'temperature': 0.0},
        {'model': 'served-model', 'max_tokens': 4, 'temperature': -1.0}, {'model': 'served-model', 'max_tokens': 4},
        {'model': 'served-model', 'max_tokens': 4}]
    summary = capture.finish()
    assert summary['join']['missing'] == [] and summary['join']['violations'] == []
    assert summary['runner_consumption_verified'] is True and summary['producer_authenticated'] is False
    assert summary['join']['challenge_outcomes'] == {'temperature': '400'}
    assert overlay['declared'] == [link.PARTS] and overlay['admitted'] == [link.PARTS]
    assert [name for name, _ in ctx._sampling_limits_transport.calls] == ['begin', 'read']


def test_stock_join_finish_sets_the_observation_and_keeps_evidence_declared(tmp_path, monkeypatch, overlay):
    monkeypatch.setattr(registry, 'registration', _registered())
    ctx, cfg, secret = _sampling_world(tmp_path)
    ctx._sampling_limits_transport = CallbackTransport(_good_events(secret))
    link.begin(ctx, cfg)
    _drive(ctx._sampling_limits_capture)
    draft = EvidenceDraft(status=ExecStatus.COMPLETED, data_origin=DataOrigin.MEASURED,
                          normal_control={'attempted': True, 'succeeded': True},
                          observations={'runner_consumption_verified': {'value': False, 'collected': True}})
    out = link.finish(ctx, draft)
    assert out.observations['runner_consumption_verified'].value is True
    assert out.data_origin == DataOrigin.DECLARED and out.status == ExecStatus.COMPLETED
    assert [a.name for a in out.artifacts] == ['sampling_limits_join.json']
    saved = json.loads(Path(ctx.workdir / 'sampling_limits_join.json').read_text())['capture']
    assert saved['target_class'] == sensor_overlay_target.TARGET_CLASS


def test_stock_join_consumed_challenge_is_recorded_and_never_verified(tmp_path, monkeypatch, overlay):
    monkeypatch.setattr(registry, 'registration', _registered())
    ctx, cfg, secret = _sampling_world(tmp_path)
    ctx._sampling_limits_transport = CallbackTransport(_good_events(secret, consumed_challenge=True))
    capture = link.Capture(ctx, cfg)
    _drive(capture)
    summary = capture.finish()
    assert summary['runner_consumption_verified'] is False
    assert summary['join']['violations'] == [{'case_id': 'sampling-temperature-challenge', 'option': 'temperature',
                                              'reason': 'out_of_bounds_consumed'}]


def test_stock_join_truncated_rows_abort_the_run(tmp_path, monkeypatch, overlay):
    monkeypatch.setattr(registry, 'registration', _registered())
    ctx, cfg, secret = _sampling_world(tmp_path)
    ctx._sampling_limits_transport = CallbackTransport(_good_events(secret), truncated=True)
    link.begin(ctx, cfg)
    _drive(ctx._sampling_limits_capture)
    draft = EvidenceDraft(status=ExecStatus.COMPLETED, data_origin=DataOrigin.MEASURED,
                          normal_control={'attempted': True, 'succeeded': True})
    out = link.finish(ctx, draft)
    assert out.observations['runner_consumption_verified'].value is False
    assert out.status == ExecStatus.ABORTED and link.INCOMPLETE in out.abort_reason
    assert 'SAMPLING_LIMITS_JOIN_EVENTS_TRUNCATED' in out.cleanup_errors


def test_unregistered_stock_join_stops_before_reading_the_prepared_session(tmp_path, monkeypatch, overlay):
    # 2026-12-08 first registration (924f9289) registers this image live, so the unregistered state is an explicit empty registry.
    _empty_registry(monkeypatch, tmp_path)
    ctx, cfg, _ = _sampling_world(tmp_path)
    monkeypatch.setattr(engine_callbacks, 'load_prepared', lambda path: pytest.fail('read before registration'))
    with pytest.raises(ValueError, match='^B_REQ_STOCK_PRODUCER_UNREGISTERED$'):
        link.Capture(ctx, cfg)
    assert overlay['admitted'] == []


def test_stock_join_needs_the_declared_and_admitted_overlay(tmp_path, monkeypatch, overlay):
    monkeypatch.setattr(registry, 'registration', _registered())
    ctx, cfg, secret = _sampling_world(tmp_path)
    ctx._sampling_limits_transport = CallbackTransport(_good_events(secret))
    overlay['admit'] = False
    with pytest.raises(ValueError, match='^SAMPLING_LIMITS_JOIN_OVERLAY_UNQUALIFIED$'):
        link.Capture(ctx, cfg)
    assert ctx._sampling_limits_transport.calls == []
    monkeypatch.setattr(sensor_overlay_target, 'statically_declared', lambda target, parts: False)
    with pytest.raises(ValueError, match='^SAMPLING_LIMITS_JOIN_OVERLAY_UNDECLARED$'):
        link.Capture(ctx, cfg)


@pytest.mark.parametrize('change', [
    {'target': {'lab': True, 'engine': {'image_digest': IMAGE}}},
    {'cfg_changes': {'runner_capture': {}}},
    {'cfg_changes': {'max_probe_tokens': 4}},
])
def test_stock_join_refuses_other_paths_and_budgets(tmp_path, monkeypatch, overlay, change):
    monkeypatch.setattr(registry, 'registration', _registered())
    ctx, cfg, _ = _sampling_world(tmp_path, **change)
    with pytest.raises(ValueError, match='^SAMPLING_LIMITS_JOIN_SETTINGS_INVALID$'):
        link.Capture(ctx, cfg)


def test_stock_join_refuses_labels_outside_the_plan(tmp_path, monkeypatch, overlay):
    monkeypatch.setattr(registry, 'registration', _registered())
    ctx, cfg, secret = _sampling_world(tmp_path)
    ctx._sampling_limits_transport = CallbackTransport(_good_events(secret))
    capture = link.Capture(ctx, cfg)
    request = {'method': 'POST', 'body': {'prompt': 'x'}}
    with pytest.raises(ValueError, match='^SAMPLING_LIMITS_JOIN_CASE_UNSUPPORTED$'):
        capture.call('sampling-top_p-boundary', request, lambda: pytest.fail('sent'))
    capture.call('sampling-before', deepcopy(request), lambda: [{'outcome': 200}])
    with pytest.raises(ValueError, match='^SAMPLING_LIMITS_JOIN_CASE_UNSUPPORTED$'):
        capture.call('sampling-before', deepcopy(request), lambda: pytest.fail('sent twice'))
    # The executor's `send` counts a raised case as dispatched, so a refused case makes the join incomplete.
    assert capture.refused == ['sampling-top_p-boundary', 'sampling-before']
    assert link.CASE_UNSUPPORTED in capture.finish()['diagnostic_codes']


def test_registered_stock_runner_capture_names_its_lab_only_path(monkeypatch):
    from guard.adapters.vllm_runner_capture import profile
    image = profile('0.31.0').image
    monkeypatch.setattr(registry, 'registration_gap', lambda check_id, image: None)
    ctx = SimpleNamespace(env=SimpleNamespace(engine=SimpleNamespace(name='vllm', version='0.31.0', image_digest=image)),
                          check=SimpleNamespace(id='REQ-10'), target={'lab': False, 'engine': {'image_digest': image}})
    with pytest.raises(ValueError, match='^B_REQ_STOCK_RUNNER_CAPTURE_LAB_ONLY$'):
        req_runner_capture.Capture(ctx, {'runner_capture': {}})


def test_stock_v1_req19_none_mode_never_marks_the_capture_boundary_step_attempted():
    # Declared mode NONE: the projection has no capture boundary to check, so that step was not observed.
    check = baseline_pack().checks['REQ-19']
    cases = [{'case_id': 'a', 'prompt_token_ids': [1]}]
    trials = [{'case_id': 'a', 'outcome': 200}]
    result = {'scope': {'cudagraph_mode': 'NONE'}, 'steps': 1, 'missing': []}
    assert [s['attempted'] for s in stock_v1.attempted_steps(check, result, trials, cases)] == [True, False, True]
    result['scope']['cudagraph_mode'] = 'PIECEWISE'
    assert [s['attempted'] for s in stock_v1.attempted_steps(check, result, trials, cases)] == [True, True, True]


def test_stock_v1_req20_output_consumption_step_needs_every_replay_consumed():
    # 2026-12-07 CONSUME point: the third REQ-20 step is attempted only when the projection cleared
    # graph_output_consumption_unobserved (every counted replay step had its consumption row).
    check = baseline_pack().checks['REQ-20']
    cases = [{'case_id': 'a', 'prompt_token_ids': [1]}, {'case_id': 'b', 'prompt_token_ids': [2]}]
    trials = [{'case_id': 'a', 'outcome': 200}, {'case_id': 'b', 'outcome': 200}]
    result = {'replays_checked': 2, 'covered_cases': ['a', 'b'], 'missing': ['graph_output_consumption_unobserved']}
    assert [s['attempted'] for s in stock_v1.attempted_steps(check, result, trials, cases)] == [True, True, False]
    result['missing'] = []
    assert [s['attempted'] for s in stock_v1.attempted_steps(check, result, trials, cases)] == [True, True, True]
    # No checked replay: nothing of REQ-20 was attempted, consumption included.
    result['replays_checked'] = 0
    assert [s['attempted'] for s in stock_v1.attempted_steps(check, result, trials, cases)] == [False, False, False]
