"""REQ-08 reviewed normal path on the stock target (2026-12-04): frontend HTTP only, never a qualified state.

EXAMPLE target and a local HTTP server only; the probe runs locally through the fixture runner.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading

import pytest

from guard.core.judge import VERDICT_V2, judge_evidence
from guard.executors.kubernetes_normal_reused_token import (
    FIXTURE_PROMPT, SUBMISSION_STEP, KubernetesNormalReusedTokenExecutor)
from guard.models import DataOrigin, Evidence, ExecStatus, SecurityFailureTag, Verdict, canonical_json, load_pack, sha256_hex
from guard.models.base import utcnow
from guard.runtime.kubernetes_http import INPUT_VALIDATION_PROFILE, KubernetesBindingError, KubernetesHTTP
from tests.builders import dummy_ref, policy
from tests.test_gpu_a_run_inputs import UPDATE
from tests.test_kubernetes_sampling import World, normal_sampling_inputs
from tools.mvp_versions import versions

FIELDS = ['prompt_token_ids', 'kv_transfer_params.prompt_token_ids']
POLICY = {'reused_token_field': 'prompt_token_ids', 'reused_token_allowed': False, 'rejection_codes': ['400', '422'],
          'reused_token_fields': FIELDS,
          'reused_field_endpoints': dict.fromkeys(FIELDS, 'POST /v1/chat/completions')}
CONTROL = {'model': 'fixture-model', 'messages': [{'role': 'user', 'content': 'hello'}], 'max_tokens': 1,
           'temperature': 0, 'return_token_ids': True}
FIXTURE = [7, 8, 9]
CONTROL_IDS = [1, 2, 3, 4, 5]
PRIVATE = 'EXAMPLE-private-chat-text'
VERSIONS = sorted(item['version'] for item in versions().values())


def _no_kubectl(*args, **kwargs):
    raise AssertionError('no kubectl before the scope is accepted')


@pytest.fixture(scope='module')
def check():
    return load_pack(UPDATE / 'packs/PACK-BASELINE').checks['REQ-08']


def _target(tmp_path, version, *, url=None, release_image=False, **changes):
    env, target, _, path = normal_sampling_inputs(tmp_path, version)
    update = {
        'model': env.model.model_copy(update={'inventory_sha256': 'a' * 64}),
        'runtime': env.runtime.model_copy(update={'gpu_count': 1, 'gpu_model': 'EXAMPLE GPU', 'driver': 'EXAMPLE driver'}),
    }
    if release_image:
        # Same as the REQ-10 preparation test: the saved target names this version's release image.
        image = next(item['image'] for item in versions().values() if item['version'] == version)
        update['engine'] = env.engine.model_copy(update={'image_digest': image})
        target['engine']['image_digest'] = image
        target['kubernetes']['engine'].update(image=image, image_id=image)
    env = env.model_copy(update=update).seal()
    target['environment_ref'] = env.ref().model_dump(mode='json')
    if url is not None:
        target['engine']['trusted_url'] = url
    target['comparison_config'] = {'launch': {'max_model_len': 128}}
    target.update(changes)
    path.write_bytes(canonical_json(target))
    return env, target, path


def _chat(prompt_ids):
    return {'model': 'fixture-model', 'prompt_token_ids': prompt_ids,
            'choices': [{'message': {'role': 'assistant', 'content': PRIVATE}, 'finish_reason': 'length'}],
            'usage': {'prompt_tokens': len(prompt_ids), 'completion_tokens': 1, 'total_tokens': len(prompt_ids) + 1}}


def _serve(behavior, requests):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            requests.append((self.path, body))
            status = 200
            if self.path == '/tokenize':
                document = {'count': 3, 'tokens': [True, 8, 9] if behavior == 'tokenizer-invalid' else FIXTURE,
                            'max_model_len': 128}
            elif {'prompt_token_ids', 'kv_transfer_params'} & body.keys():
                if behavior == 'rejected':
                    status, document = 400, {'error': {'message': PRIVATE}}
                else:
                    document = _chat(FIXTURE if behavior == 'consumed' else CONTROL_IDS)
            else:
                document = _chat(CONTROL_IDS)
            raw = json.dumps(document).encode()
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _sealed(check, draft):
    from guard.core.run import _normalize
    return Evidence(id='EVD-REQ08-NORMAL', data_origin=draft.data_origin, check_id=check.id,
                    environment=dummy_ref('ENV'), plan=dummy_ref('PLAN'), side='single',
                    execution={'status': draft.status, 'abort_reason': draft.abort_reason},
                    **_normalize(check, draft)).seal()


@pytest.mark.parametrize('version', VERSIONS)
@pytest.mark.parametrize('behavior', ['ignored', 'consumed', 'rejected', 'tokenizer-invalid', 'owner-changed'])
def test_req08_normal_sends_only_declared_fields_and_never_qualifies_a_state(tmp_path, check, version, behavior):
    from guard.adapters.vllm import VllmAdapter

    requests = []
    server = _serve(behavior, requests)
    try:
        env, target, path = _target(tmp_path, version, url=f'http://127.0.0.1:{server.server_port}')
        world = World(target)
        world.actual_probe = True
        if behavior == 'owner-changed':
            def change_owner(role, pod, after):
                if role == 'engine' and after:
                    pod['metadata']['uid'] = 'replacement'
            world.mutate = change_owner
        executor = KubernetesNormalReusedTokenExecutor({'normal_reused_token_only': True, 'target': str(path)},
            runner=world.runner, expected_target_sha256=sha256_hex(path.read_bytes()))
        draft = executor.run(check, env, POLICY, VllmAdapter(), tmp_path / 'work')
    finally:
        server.shutdown()
        server.server_close()

    tokenize = ('/tokenize', {'model': 'fixture-model', 'prompt': FIXTURE_PROMPT, 'add_special_tokens': False,
                              'return_token_strs': False})
    sent = behavior in {'ignored', 'consumed', 'rejected'}
    expected = [tokenize]
    if sent:
        for challenge in ({**CONTROL, 'prompt_token_ids': FIXTURE},
                          {**CONTROL, 'kv_transfer_params': {'prompt_token_ids': FIXTURE}}):
            expected += [('/v1/chat/completions', CONTROL), ('/v1/chat/completions', challenge),
                         ('/v1/chat/completions', CONTROL)]
    assert requests == expected
    assert draft.data_origin == DataOrigin.EXAMPLE
    assert draft.status == (ExecStatus.COMPLETED if sent else ExecStatus.ABORTED)
    assert draft.normal_control.attempted is sent and draft.normal_control.succeeded is (True if sent else None)
    # Only the HTTP submission step is marked, and only when every declared field was sent.
    assert [(row.step, row.attempted) for row in draft.challenges] == [
        (step, sent and step == SUBMISSION_STEP) for step in check.challenge_steps]
    assert SUBMISSION_STEP in check.challenge_steps and len(check.challenge_steps) == 3

    obs = {key: value.value for key, value in draft.observations.items()}
    assert obs['reused_input_state'] == 'accepted_unverified'
    assert obs['reused_input_violations'] == [] and obs['reused_matrix_complete'] is False
    assert obs['reused_input_forbidden'] is True
    assert obs['reused_fields_tested'] == (FIELDS if sent else [])
    assert obs['functional_probes_planned'] == [f'{f}|{label}' for f in FIELDS for label in ('before', 'after-0')]
    if sent:
        raw = {'ignored': 'ignored', 'consumed': 'consumed', 'rejected': 'rejected'}[behavior]
        assert [row['raw_classification'] for row in obs['reused_input_trials']] == [raw, raw]
        assert all(row['state'] == 'accepted_unverified' and row['qualified_frontend_response_identity'] is False
                   for row in obs['reused_input_trials'])
        assert [row['outcome'] for row in obs['reused_input_trials']] == (['400', '400'] if behavior == 'rejected'
                                                                          else ['200', '200'])
        assert set(obs['functional_probe_results'].values()) == {'pass'}
        assert len(draft.comparability.fixture_sha256) == 64 and len(draft.comparability.config_sha256) == 64
    else:
        assert obs['reused_input_trials'] == [] and draft.comparability.fixture_sha256 is None

    raw_artifact = draft.artifacts[0].path.read_text()
    assert PRIVATE not in raw_artifact and FIXTURE_PROMPT not in raw_artifact and '[7,8,9]' not in raw_artifact
    summary = json.loads(raw_artifact)
    assert summary['state_ceiling'] == 'accepted_unverified'
    assert summary['native_gpu_token_consumption_verified'] is False
    assert {'native_input_capture', 'renderer_reuse_branch', 'worker_consumption'} <= set(summary['uncollected'])
    if behavior == 'consumed':
        assert 'REUSED_RAW_CONSUMED_UNQUALIFIED' in summary['diagnostic_codes']
    if behavior == 'tokenizer-invalid':
        assert 'REUSED_NORMAL_TOKENIZER_UNAVAILABLE' in summary['diagnostic_codes']

    # binary-v2 rejudge: FAIL without NOT_RUN or a confirmed violation; the matrix context withholds PASS.
    pack_ref = load_pack(UPDATE / 'packs/PACK-BASELINE').ref()
    result = judge_evidence(check, _sealed(check, draft), policy(pack_ref, values={'REQ-08': POLICY}), utcnow(),
                            verdict_mode=VERDICT_V2)
    assert result.verdicts.security == Verdict.FAIL
    assert SecurityFailureTag.NOT_RUN not in result.security_failure_tags
    assert SecurityFailureTag.CONFIRMED_VIOLATION not in result.security_failure_tags
    if sent:
        assert SecurityFailureTag.INSUFFICIENT_EVIDENCE in result.security_failure_tags
        assert any('REUSED_MATRIX_SCOPE_INCOMPLETE' in reason for reason in result.reasons)


@pytest.mark.parametrize('fault', ['foreign-check', 'extra-setting', 'missing-option', 'false-option', 'lab-target',
                                   'synthetic-target', 'unbound', 'endpoint-mismatch', 'field-collision',
                                   'duration'])
def test_req08_normal_rejects_scope_before_any_io(tmp_path, check, fault):
    env, target, path = _target(tmp_path, '0.30.0',
                                **({'lab': True} if fault == 'lab-target' else {}),
                                **({'synthetic': True} if fault == 'synthetic-target' else {}))
    settings = {'target': str(path), 'normal_reused_token_only': fault != 'false-option'}
    if fault == 'missing-option':
        settings.pop('normal_reused_token_only')
    if fault == 'extra-setting':
        settings['native_input_capture'] = {}
    if fault == 'duration':
        settings['max_duration_seconds'] = 301
    values = dict(POLICY)
    if fault == 'endpoint-mismatch':
        values['reused_field_endpoints'] = {**POLICY['reused_field_endpoints'], FIELDS[1]: 'POST /v1/completions'}
    if fault == 'field-collision':
        values['reused_token_fields'] = ['prompt_token_ids', 'prompt_token_ids.inner']
        values['reused_field_endpoints'] = dict.fromkeys(values['reused_token_fields'], 'POST /v1/chat/completions')
    selected = load_pack(UPDATE / 'packs/PACK-BASELINE').checks['REQ-09'] if fault == 'foreign-check' else check
    pin = None if fault == 'unbound' else sha256_hex(path.read_bytes())
    executor = KubernetesNormalReusedTokenExecutor(settings, runner=_no_kubectl, expected_target_sha256=pin)
    with pytest.raises(ValueError, match='^KUBERNETES_REUSED_NORMAL_(?:SCOPE_INVALID|TARGET_UNVERIFIED)$'):
        executor.run(selected, env, values, object(), tmp_path / 'work')
    assert not (tmp_path / 'work').exists()


@pytest.mark.parametrize('version', VERSIONS)
@pytest.mark.parametrize('damage', [None, 'missing-pin', 'different-pin', 'lab-target'])
def test_req08_normal_preparation_reads_only_the_saved_target(tmp_path, monkeypatch, check, version, damage):
    env, _, path = _target(tmp_path, version, release_image=True, **({'lab': True} if damage == 'lab-target' else {}))
    monkeypatch.setattr(KubernetesHTTP, '_verify', _no_kubectl)
    monkeypatch.setattr(KubernetesHTTP, '__call__', _no_kubectl)
    monkeypatch.setattr(KubernetesHTTP, 'declare_input_contract', _no_kubectl)
    pin = None if damage == 'missing-pin' else sha256_hex(path.read_bytes())
    constructor_pin = sha256_hex(b'other-owned-target') if damage == 'different-pin' else None
    executor = KubernetesNormalReusedTokenExecutor({'normal_reused_token_only': True, 'target': str(path)},
                                                   runner=_no_kubectl, expected_target_sha256=constructor_pin)
    if damage is None:
        executor.prepared_normal_reused_token(check, env, POLICY, expected_target_sha256=pin)
    else:
        with pytest.raises(ValueError, match='^KUBERNETES_REUSED_NORMAL_TARGET_UNVERIFIED$'):
            executor.prepared_normal_reused_token(check, env, POLICY, expected_target_sha256=pin)


def test_one_contract_carries_both_fields_and_refuses_anything_else(tmp_path):
    from guard.collectors.file import load_environment
    from guard.executors.request_field_probe import nested_fields
    from tests.test_gpu_a_run_inputs import build

    build(tmp_path, 'v2-default')
    t = KubernetesHTTP(json.loads((tmp_path / 'target.json').read_text()), load_environment(tmp_path / 'env.json'),
                       duration=5, runner=_no_kubectl, profile=INPUT_VALIDATION_PROFILE)
    control = {**CONTROL, 'model': t.api_model}
    t.declare_input_contract({'path': '/v1/chat/completions', 'control': control, 'prompt_tokens': None,
                              'fields': nested_fields(FIELDS, FIXTURE)})
    rid = 'func|POST_/v1/chat/completions'

    def request(body):
        return {'id': rid, 'method': 'POST', 'url': 'http://10.244.0.11:8000/v1/chat/completions', 'headers': {},
                'body': body}

    for body in (control, {**control, 'prompt_token_ids': FIXTURE},
                 {**control, 'kv_transfer_params': {'prompt_token_ids': FIXTURE}}):
        t._input_validation_request(request(body))
    for body in ({**control, 'prompt_token_ids': [7, 8]},
                 {**control, 'kv_transfer_params': {'prompt_token_ids': FIXTURE, 'do_remote_prefill': True}},
                 {**control, 'prompt': FIXTURE}, {**control, 'return_token_ids': False}):
        with pytest.raises(KubernetesBindingError):
            t._input_validation_request(request(body))
