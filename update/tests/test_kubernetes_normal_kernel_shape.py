"""REQ-19 reviewed normal path on the stock target (2026-12-04): valid-length completions, API facts only.

EXAMPLE target and a local HTTP server only; the probe runs locally through the fixture runner.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading

import pytest

from guard.core.judge import VERDICT_V2, judge_evidence
from guard.executors.kubernetes_normal_kernel_shape import (
    FIXTURE_PROMPT, LENGTHS, MISSING, PRODUCER_GAP, PROFILE, REPEATS, KubernetesNormalKernelShapeExecutor)
from guard.models import DataOrigin, Evidence, ExecStatus, SecurityFailureTag, Verdict, canonical_json, load_pack, sha256_hex
from guard.models.base import utcnow
from guard.runtime.kubernetes_http import INPUT_VALIDATION_PROFILE, KubernetesBindingError, KubernetesHTTP
from tests.builders import dummy_ref, policy
from tests.test_gpu_a_run_inputs import UPDATE
from tests.test_kubernetes_normal_reused_token import _target
from tests.test_kubernetes_sampling import World
from tools.mvp_versions import versions

FIXTURE = [11, 12, 13, 14, 15]
PRIVATE = 'EXAMPLE-private-completion-text'
VERSIONS = sorted(item['version'] for item in versions().values())


def _no_kubectl(*args, **kwargs):
    raise AssertionError('no kubectl before the scope is accepted')


@pytest.fixture(scope='module')
def check():
    return load_pack(UPDATE / 'packs/PACK-BASELINE').checks['REQ-19']


def _cyclic(length):
    return [FIXTURE[index % len(FIXTURE)] for index in range(length)]


def _serve(behavior, requests, *, window=128):
    """`window`: the `/tokenize` `max_model_len` (the launch window on vLLM; SGLang reports its tokenizer limit)."""
    counter = {'completions': 0}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            requests.append((self.path, body))
            if self.path == '/tokenize':
                document = {'count': len(FIXTURE), 'max_model_len': window,
                            'tokens': [True, *FIXTURE[1:]] if behavior == 'tokenizer-invalid' else FIXTURE}
            else:
                counter['completions'] += 1
                prompt = len(body['prompt']) + (1 if behavior == 'miscount' else 0)
                text = PRIVATE + (str(counter['completions'] % 2) if behavior == 'nondeterministic' else '')
                document = {'model': 'fixture-model', 'choices': [{'text': text, 'finish_reason': 'length'}],
                            'usage': {'prompt_tokens': prompt, 'completion_tokens': 1, 'total_tokens': prompt + 1}}
            raw = json.dumps(document).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _sealed(check, draft):
    from guard.core.run import _normalize
    return Evidence(id='EVD-REQ19-NORMAL', data_origin=draft.data_origin, check_id=check.id,
                    environment=dummy_ref('ENV'), plan=dummy_ref('PLAN'), side='single',
                    execution={'status': draft.status, 'abort_reason': draft.abort_reason},
                    **_normalize(check, draft)).seal()


@pytest.mark.parametrize('version', VERSIONS)
@pytest.mark.parametrize('behavior', ['normal', 'nondeterministic', 'miscount', 'tokenizer-invalid', 'owner-changed'])
def test_req19_normal_sends_valid_lengths_and_never_claims_kernel_scope(tmp_path, check, version, behavior):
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
        executor = KubernetesNormalKernelShapeExecutor({'normal_kernel_shape_only': True, 'target': str(path)},
            runner=world.runner, expected_target_sha256=sha256_hex(path.read_bytes()))
        draft = executor.run(check, env, {}, VllmAdapter(), tmp_path / 'work')
    finally:
        server.shutdown()
        server.server_close()

    tokenize = ('/tokenize', {'model': 'fixture-model', 'prompt': FIXTURE_PROMPT, 'add_special_tokens': False,
                              'return_token_strs': False})

    def completion(length):
        return ('/v1/completions', {'model': 'fixture-model', 'prompt': _cyclic(length), 'max_tokens': 1,
                                    'temperature': 0})

    completed = behavior in {'normal', 'nondeterministic'}
    expected = [tokenize]
    if completed:
        expected += [completion(length) for length in LENGTHS for _ in range(REPEATS)]
    elif behavior == 'miscount':
        # The first unverified length stops the sequence after its repeats.
        expected += [completion(LENGTHS[0])] * REPEATS
    assert requests == expected
    assert all(len(body['prompt']) + 1 <= 128 for path_, body in requests if path_ == '/v1/completions')

    assert draft.data_origin == DataOrigin.EXAMPLE
    assert draft.status == (ExecStatus.COMPLETED if completed else ExecStatus.ABORTED)
    assert draft.abort_reason == (None if completed else 'REQ19_NORMAL_SHAPE_OBSERVATION_INCOMPLETE')
    assert draft.normal_control.attempted is (behavior in {'normal', 'nondeterministic', 'miscount'})
    assert draft.normal_control.succeeded is None
    # Valid inputs only: no pack challenge step is marked attempted.
    assert [row.attempted for row in draft.challenges] == [False] * len(check.challenge_steps)
    assert len(check.challenge_steps) == 3
    obs = {key: (value.value, value.collected) for key, value in draft.observations.items()}
    assert obs == {'engine_sensor_violation': (None, False), 'engine_sensor_full_scope': (False, True)}

    raw_artifact = draft.artifacts[0].path.read_text()
    assert PRIVATE not in raw_artifact and FIXTURE_PROMPT not in raw_artifact and '[11,12,13' not in raw_artifact
    summary = json.loads(raw_artifact)
    assert summary['profile'] == PROFILE and summary['kernel_boundary_observed'] is False
    assert summary['gap'] == PRODUCER_GAP and summary['missing'] == MISSING
    assert summary['lengths'] == list(LENGTHS) and summary['model_window'] == 128
    if completed:
        assert [case['prompt_length'] for case in summary['cases']] == list(LENGTHS)
        assert all(case['shape_verified'] for case in summary['cases'])
        assert all(row['api_prompt_tokens'] == case['prompt_length'] and row['api_completion_tokens'] == 1
                   for case in summary['cases'] for row in case['repeats'])
        equal = behavior == 'normal'
        assert all(case['repeat_output_equal'] is equal for case in summary['cases'])
        assert ('REQ19_NORMAL_REPEAT_OUTPUT_DIFFERS' in summary['diagnostic_codes']) is not equal
        identity = {'profile': PROFILE, 'tokenizer_prompt': FIXTURE_PROMPT, 'lengths': list(LENGTHS),
                    'repeats': REPEATS, 'max_tokens': 1, 'temperature': 0}
        # The same identity on both versions; token values stay out of it.
        assert draft.comparability.fixture_sha256 == sha256_hex(canonical_json(identity))
        assert len(draft.comparability.config_sha256) == 64
    else:
        assert draft.comparability.fixture_sha256 is None
    if behavior == 'miscount':
        assert 'REQ19_NORMAL_SHAPE_UNVERIFIED' in summary['diagnostic_codes']
        assert summary['cases'][0]['shape_verified'] is False and len(summary['cases']) == 1
    if behavior == 'tokenizer-invalid':
        assert 'REQ19_NORMAL_TOKENIZER_UNAVAILABLE' in summary['diagnostic_codes'] and summary['cases'] == []

    # binary-v2 rejudge: FAIL without NOT_RUN or a confirmed violation.
    pack_ref = load_pack(UPDATE / 'packs/PACK-BASELINE').ref()
    result = judge_evidence(check, _sealed(check, draft), policy(pack_ref), utcnow(), verdict_mode=VERDICT_V2)
    assert result.verdicts.security == Verdict.FAIL
    assert SecurityFailureTag.NOT_RUN not in result.security_failure_tags
    assert SecurityFailureTag.CONFIRMED_VIOLATION not in result.security_failure_tags
    assert SecurityFailureTag.INSUFFICIENT_EVIDENCE in result.security_failure_tags


@pytest.mark.parametrize('fault', ['foreign-check', 'extra-setting', 'missing-option', 'false-option', 'policy-values',
                                   'lab-target', 'synthetic-target', 'unbound', 'short-window', 'duration', 'timeout'])
def test_req19_normal_rejects_scope_before_any_io(tmp_path, check, fault):
    changes = {'lab': True} if fault == 'lab-target' else {'synthetic': True} if fault == 'synthetic-target' else {}
    if fault == 'short-window':
        changes['comparison_config'] = {'launch': {'max_model_len': max(LENGTHS)}}
    env, target, path = _target(tmp_path, '0.30.0', **changes)
    settings = {'target': str(path), 'normal_kernel_shape_only': fault != 'false-option'}
    if fault == 'missing-option':
        settings.pop('normal_kernel_shape_only')
    if fault == 'extra-setting':
        settings['prepared'] = str(path)
    if fault == 'duration':
        settings['max_duration_seconds'] = 301
    if fault == 'timeout':
        settings['request_timeout'] = 31
    values = {'unexpected': 1} if fault == 'policy-values' else {}
    selected = load_pack(UPDATE / 'packs/PACK-BASELINE').checks['REQ-20'] if fault == 'foreign-check' else check
    pin = None if fault == 'unbound' else sha256_hex(path.read_bytes())
    executor = KubernetesNormalKernelShapeExecutor(settings, runner=_no_kubectl, expected_target_sha256=pin)
    with pytest.raises(ValueError, match='^REQ19_NORMAL_SHAPE_(?:SCOPE_INVALID|TARGET_UNVERIFIED)$'):
        executor.run(selected, env, values, object(), tmp_path / 'work')
    assert not (tmp_path / 'work').exists()


@pytest.mark.parametrize('version', VERSIONS)
@pytest.mark.parametrize('damage', [None, 'missing-pin', 'different-pin', 'lab-target'])
def test_req19_normal_preparation_reads_only_the_saved_target(tmp_path, monkeypatch, check, version, damage):
    env, _, path = _target(tmp_path, version, release_image=True, **({'lab': True} if damage == 'lab-target' else {}))
    monkeypatch.setattr(KubernetesHTTP, '_verify', _no_kubectl)
    monkeypatch.setattr(KubernetesHTTP, '__call__', _no_kubectl)
    monkeypatch.setattr(KubernetesHTTP, 'declare_input_contract', _no_kubectl)
    pin = None if damage == 'missing-pin' else sha256_hex(path.read_bytes())
    constructor_pin = sha256_hex(b'other-owned-target') if damage == 'different-pin' else None
    executor = KubernetesNormalKernelShapeExecutor({'normal_kernel_shape_only': True, 'target': str(path)},
                                                   runner=_no_kubectl, expected_target_sha256=constructor_pin)
    if damage is None:
        executor.prepared_normal_kernel_shape(check, env, {}, expected_target_sha256=pin)
    else:
        with pytest.raises(ValueError, match='^REQ19_NORMAL_SHAPE_TARGET_UNVERIFIED$'):
            executor.prepared_normal_kernel_shape(check, env, {}, expected_target_sha256=pin)


def test_one_contract_admits_only_bounded_token_prefixes(tmp_path):
    from guard.collectors.file import load_environment
    from tests.test_gpu_a_run_inputs import build

    build(tmp_path, 'v2-default')
    t = KubernetesHTTP(json.loads((tmp_path / 'target.json').read_text()), load_environment(tmp_path / 'env.json'),
                       duration=5, runner=_no_kubectl, profile=INPUT_VALIDATION_PROFILE)
    control = {'model': t.api_model, 'prompt': _cyclic(1), 'max_tokens': 1, 'temperature': 0}
    t.declare_input_contract({'path': '/v1/completions', 'control': control, 'fields': {},
                              'prompt_tokens': {'max_length': max(LENGTHS), 'max_value': max(FIXTURE)}})
    rid = 'func|POST_/v1/completions'

    def request(body):
        return {'id': rid, 'method': 'POST', 'url': 'http://10.244.0.11:8000/v1/completions', 'headers': {},
                'body': body}

    for length in LENGTHS:
        t._input_validation_request(request({**control, 'prompt': _cyclic(length)}))
    for body in ({**control, 'prompt': _cyclic(max(LENGTHS) + 1)}, {**control, 'prompt': [max(FIXTURE) + 1]},
                 {**control, 'max_tokens': 2}, {**control, 'temperature': 1}, {**control, 'echo': True}):
        with pytest.raises(KubernetesBindingError):
            t._input_validation_request(request(body))
