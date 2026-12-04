"""vLLM 0.32.0·0.33.0 HTTP·로그 판본 데이터: 외부 관측 지원표, REQ-13 검증 오류, native INFO 로그 계약."""
import hashlib
from pathlib import Path

import pytest

from guard.adapters import engine_profiles
from guard.adapters import kubernetes_response_error as response_error
from guard.adapters.engine_provider import get_provider
from guard.adapters.vllm import NATIVE_LOG_RELEASES, VllmAdapter, fixed_native_log_profile
from guard.executors import log_integrity
from guard.executors.log_integrity_contract import DEFAULT_REQUEST_LOGGER_LINE
from guard.executors.registry import resolve_executor

FIXTURES = Path(__file__).parent / 'fixtures'
VERSIONS = ('0.32.0', '0.33.0')
EXTERNAL = ('boundary_egress', 'forwarded_identity', 'log_integrity', 'record_access', 'required_event_record',
            'response_content', 'route_record', 'stored_responses', 'template_validation', 'unix_ipc')


@pytest.mark.parametrize('version', VERSIONS)
def test_external_and_validation_error_features_open_without_engine_pins(version):
    for executor in EXTERNAL:
        assert resolve_executor(executor, 'kubernetes', engine='vllm', version=version) is not None, executor
        support = engine_profiles.resolve('vllm', version, engine_profiles.executor_feature(executor))
        assert support.profile == 'vllm-external-observation/1' and not support.runtime_qualified
    for feature in ('response_error', 'validation_error'):
        assert engine_profiles.resolve('vllm', version, feature).profile == 'vllm-validation-error-http/1'
    assert version in response_error.SUPPORTED_ENGINE_VERSIONS
    assert '0.99.0' not in response_error.SUPPORTED_ENGINE_VERSIONS


def _lines(version, path):
    return (FIXTURES / f'vllm-{version}' / (path + '.txt')).read_text(encoding='utf-8').splitlines()


@pytest.mark.parametrize('version', VERSIONS)
def test_native_log_contract_is_the_reviewed_installed_sources(version):
    release = NATIVE_LOG_RELEASES[version]
    adapter = VllmAdapter()
    contract = adapter.native_log_contract(release['images'][0], version)
    assert contract == adapter.native_log_contract(release['images'][1], version)
    assert adapter.native_log_contract(release['images'][0], '0.31.0') is None
    other = NATIVE_LOG_RELEASES[next(v for v in VERSIONS if v != version)]['images'][0]
    if other not in release['images']:
        assert adapter.native_log_contract(other, version) is None
    base = fixed_native_log_profile('request-info-v1')
    assert {k: v for k, v in contract.items() if k not in {'logger_sha256', 'formatter_sha256', 'sources',
                                                            'request_logger_line'}} == {
        k: v for k, v in base.items() if k not in {'logger_sha256', 'formatter_sha256', 'sources'}}
    assert (contract['logger_sha256'], contract['formatter_sha256']) in log_integrity._LOG_SOURCE_PINS
    for source in contract['sources']:
        raw = (FIXTURES / f'vllm-{version}' / (source['path'] + '.txt')).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == source['sha256']
    logger = _lines(version, 'vllm/logger.py')
    start = int(contract['sources'][0]['lines'].split('-')[0])
    assert logger[start - 1] == '_FORMAT = (' and '[%(fileinfo)s:%(lineno)d] %(message)s' in logger[start + 2]
    request = _lines(version, 'vllm/entrypoints/serve/utils/request_logger.py')
    line = contract['request_logger_line']
    assert request[line - 1].strip() == 'logger.info(' and request[line].strip().startswith('"Received request %s')
    assert (line == DEFAULT_REQUEST_LOGGER_LINE) is (version == '0.32.0')


@pytest.mark.parametrize('version', VERSIONS)
def test_saved_log_replay_uses_the_same_release_contract(version):
    provider = get_provider('vllm')
    release = NATIVE_LOG_RELEASES[version]
    replay = provider.native_log_replay_profile(release['images'][1], version)
    assert replay['contract'] == VllmAdapter().native_log_contract(release['images'][0], version)
    assert replay['request_logger_line'] == release['request_logger_line']
    with pytest.raises(ValueError):
        provider.native_log_replay_profile(release['images'][0], '0.31.0')


@pytest.mark.parametrize('version', VERSIONS)
def test_runner_capture_profile_keeps_the_reviewed_request_id_rules(version):
    from guard.adapters.vllm_release_profiles import release_profile
    from guard.adapters.vllm_runner_capture import profile
    selected, reference = profile(version), profile('0.31.0')
    assert selected.image in release_profile(version)['images']
    assert selected.source_commit == {'0.32.0': '5df63a7203cdb9328d824a27b682e77c7b9928be',
                                      '0.33.0': '4ba787ec9959e566d3b587a796dff07673324da5'}[version]
    assert set(selected.sources) == set(reference.sources)
    for key in ('response_rules', 'response_id_pattern', 'required_environment', 'callback_root',
                'source_root_key', 'private_response_identity'):
        assert getattr(selected, key) == getattr(reference, key), key
    raw = (FIXTURES / f'vllm-{version}' / 'vllm/v1/engine/input_processor.py.txt').read_bytes()
    assert hashlib.sha256(raw).hexdigest() == selected.sources['v1/engine/input_processor.py']
    assert selected.request_id('REQ-10', 'cmpl-' + 'a' * 16) == 'cmpl-' + 'a' * 16 + '-0'
    assert engine_profiles.supports('vllm', version, 'runner_capture')


@pytest.mark.parametrize('version', VERSIONS)
def test_gpu_input_rejection_proofs_use_the_release_review(version):
    from guard.adapters.vllm_release_profiles import release_profile
    adapter = VllmAdapter()
    for image in release_profile(version)['images']:
        body = {'model': 'EXAMPLE', 'prompt': [999999], 'max_tokens': 1}
        token = adapter.input_rejection_proof(engine_version=version, engine_image_digest=image, case='token_id',
            method='POST', path='/v1/completions', request_body=body, response_status=400,
            response_body={'error': {'message': 'Token id 999999 is out of vocabulary', 'type': 'BadRequestError',
                                     'param': None, 'code': 400}})
        assert token['state'] == 'verified' and token['sources']
        body = {'model': 'EXAMPLE', 'prompt': [0] * 5, 'max_tokens': 1}
        message = ("This model's maximum context length is 4 tokens. However, your prompt contains at least 5 input "
                   "tokens, which exceeds this limit even without any output tokens. Please reduce the length of the "
                   "input prompt. (parameter=input_tokens, value=5)")
        length = adapter.input_rejection_proof(engine_version=version, engine_image_digest=image, case='length',
            method='POST', path='/v1/completions', request_body=body, response_status=400,
            response_body={'error': {'message': message, 'type': 'BadRequestError', 'param': 'input_tokens', 'code': 400}})
        assert length['state'] == 'verified'
    other = adapter.input_rejection_proof(engine_version=version, engine_image_digest=release_profile('0.31.0')['images'][0],
        case='token_id', method='POST', path='/v1/completions', request_body={'model': 'E', 'prompt': [9], 'max_tokens': 1},
        response_status=400, response_body={'error': {'message': 'Token id 9 is out of vocabulary',
                                                      'type': 'BadRequestError', 'param': None, 'code': 400}})
    assert other['state'] == 'unverified'
    assert engine_profiles.supports('vllm', version, 'request_input_checks')
