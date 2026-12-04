"""Frontend object -> tokenizer path; no token equality/code policy claim."""
import asyncio
from copy import deepcopy
import types

import pytest

from guard.adapters.sglang_input_field_control import _frontend_tokenizer_paths
from guard.adapters.sglang_input_path_recording import parse_recording
from guard.adapters import sglang_input_path_sensor as sensor
from tests.test_sglang_input_path import fixture, request, input_obj, recording


def calls(tmp_path, monkeypatch, version, slot):
    _, _, prepared, _, helper, _, writer, modules = fixture(tmp_path, monkeypatch, version, slot)
    original = input_obj(modules)
    async def app(scope, receive, send):
        convert = modules[sensor.CHAT].OpenAIServingChat()._convert_to_internal_request
        obj, _ = await asyncio.get_running_loop().run_in_executor(None, convert, original, types.SimpleNamespace(scope=scope))
        return await modules[sensor.TOKENIZER].TokenizerManager()._tokenize_one_request(obj)
    asyncio.run(request(helper, slot, app))
    _, summary = parse_recording(recording(prepared, writer.events, writer.context), prepared)
    return [{**c, 'candidate_process_context': summary['context']} for c in summary['calls']
        if c['source_pair_verified'] and c['asgi_active_through_call']]


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('slot', ['req08', 'sup08'])
def test_full_frontend_object_chain_uses_existing_observation_points(tmp_path, monkeypatch, version, slot):
    path, = _frontend_tokenizer_paths(calls(tmp_path, monkeypatch, version, slot))
    assert path['frontend_object_hmac_sha256'] and path['tokenized_object_hmac_sha256']
    assert path['validated_input_length'] == path['tokenized_input_length'] == 2
    assert path['token_values_equal_verified'] is path['actual_worker_consumption_verified'] is path['final_code_identity_verified'] is False
    assert type(path['frontend_literal_code_field_presence']['code_revision']) is bool


@pytest.mark.parametrize('fault', ['duplicate-conversion', 'another-process', 'another-invocation', 'another-input-object',
    'another-tokenized-object', 'another-owner', 'late-conversion', 'create-before-validation', 'missing-create'])
def test_ambiguous_or_disconnected_objects_do_not_form_a_frontend_chain(tmp_path, monkeypatch, fault):
    selected = calls(tmp_path, monkeypatch, '0.5.23', 'sup08')
    conversion = next(c for c in selected if c['source_module'] == sensor.CHAT)
    validation = next(c for c in selected if c['point'].endswith('_validate_one_request'))
    create = next(c for c in selected if c['point'].endswith('_create_tokenized_object'))
    if fault == 'duplicate-conversion': selected.append(deepcopy(conversion))
    if fault == 'another-process': conversion['candidate_process_context'] = {**conversion['candidate_process_context'], 'pid': 99999}
    if fault == 'another-invocation': conversion['asgi_invocation_hmac_sha256'] = '0'*64
    if fault == 'another-input-object': conversion['state']['object_hmac_sha256'] = '0'*64
    if fault == 'another-tokenized-object': create['state']['object_hmac_sha256'] = '0'*64
    if fault == 'another-owner': validation['owner_hmac_sha256'] = '0'*64
    if fault == 'late-conversion': conversion['finished_ns'] = 2**62
    if fault == 'create-before-validation': create['started_ns'] = 0
    if fault == 'missing-create': selected.remove(create)
    assert not _frontend_tokenizer_paths(selected)
