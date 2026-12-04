"""Normal owned fixture -> real response Writer -> unchanged strict parser.

Serving objects are CPU examples, with source verification explicitly false.
No engine, source substitution, constructed START, transport or native authority.
"""
import asyncio
import json
import os
from pathlib import Path
import stat
import sys
import types

import pytest

from guard.adapters import sglang_response_sensor as sensor
from guard.adapters.sglang_response_preparation import candidate_session, release
from guard.adapters.sglang_response_recording import parse_recording
from tests.test_sglang_reuse_c_stored_lifetime import fixture, response
from tools.sglang_reuse_c_stored_lifetime import OwnedNormalResponseFixture


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('observe', [False, True])
def test_normal_fixture_name_enters_only_explicit_observer_scope(tmp_path, monkeypatch, version, observe):
    assert sys.platform == 'linux' and sys.version_info[:2] == (3, 12)
    _, env, scope, _ = fixture(version)
    assets, private, prepared = candidate_session(version)
    # Bind the normal lifetime to this observer's session. It is still a claim.
    scope['session'] = prepared['session']
    obj = OwnedNormalResponseFixture(env=env, scope=scope, api_model=env.model.id,
                                    native_observation=observe)
    binding = {k: scope[k] for k in ('session', 'target_sha256', 'owner_principal_sha256')}
    create = obj.create_request()
    rid = create['body']['request_id']
    assert rid.startswith((sensor.PREFIX if observe else 'resp_byul_owner_') + scope['session'] + '_')
    assert rid.startswith(sensor.PREFIX) is observe
    assert create['body']['store'] is True and create['body']['background'] is False
    assert create['body']['max_output_tokens'] == 8

    base = types.ModuleType('_guard_reuse_c_normal_response_binding')
    source = Path(sensor.__file__).with_name('vllm_lifecycle_sensor.py')
    base.__file__ = str(source)
    exec(compile(source.read_bytes(), str(source), 'exec', dont_inherit=True, optimize=0), vars(base))
    sensor.configure(base, release(version), private[sensor.KEY_FILE])
    sink = tmp_path / 'private-sink'; sink.mkdir(mode=0o700)
    assert stat.S_IMODE(sink.stat().st_mode) == 0o700
    config = json.loads(assets['responses-settings.json'])
    config.update(output_dir=str(sink), control_path=str(sink/'SEALED'))
    observer = base.Observer(config, prepared['assets']['responses-settings.json']['sha256'])

    protocol = types.ModuleType(sensor.PROTOCOL)
    serving = types.ModuleType(sensor.SERVING)

    class ResponsesRequest:
        def __init__(self):
            self.__dict__.update(create['body'])

    class ResponsesResponse:
        def __init__(self):
            self.id = rid; self.status = 'completed'
            self.output = 'EXAMPLE-private-content-do-not-record'

    class OpenAIServingResponses:
        def __init__(self):
            self.enable_response_store = True
            self.response_store = {}; self.msg_store = {}; self.background_tasks = {}

        async def create_responses(self, request, raw_request=None):
            result = ResponsesResponse()
            self.response_store[request.request_id] = result
            self.msg_store[request.request_id] = []
            return result

        async def retrieve_responses(self, response_id):
            return self.response_store[response_id]

    protocol.ResponsesRequest = ResponsesRequest; protocol.ResponsesResponse = ResponsesResponse
    serving.OpenAIServingResponses = OpenAIServingResponses
    monkeypatch.setitem(sys.modules, sensor.PROTOCOL, protocol)
    monkeypatch.setitem(sys.modules, sensor.SERVING, serving)
    for name in ('create_responses', 'retrieve_responses'):
        setattr(OpenAIServingResponses, name,
                observer.wrap(sensor.SERVING, 'OpenAIServingResponses.'+name,
                              getattr(OpenAIServingResponses, name)))

    async def scenario():
        owner = OpenAIServingResponses()
        created = await owner.create_responses(ResponsesRequest())
        raw = response(create, env.model.id)
        obj.accept_create(raw, status=200, **binding)
        get = obj.get_request()
        assert get['path'] == '/v1/responses/' + rid
        assert await owner.retrieve_responses(get['path'].removeprefix('/v1/responses/')) is created
        proof = obj.accept_get(raw, status=200, **binding)
        assert proof['fixture_state'] == 'DONE' and len(proof['history']) == 4
        assert not proof['object_authorization_verified'] and not proof['whole_scope_complete']

    try:
        # Do not mark the example serving classes as fixed installed sources.
        observer.emit('MODULE', {'module': sensor.SERVING, 'verified': False})
        observer.emit('MODULE', {'module': sensor.PROTOCOL, 'verified': False})
        asyncio.run(scenario())
        observer.writer.close('SEALED')
    finally:
        observer.close()
    path, = sink.glob('pid-*.jsonl')
    assert path.stat().st_uid == os.geteuid() and stat.S_IMODE(path.stat().st_mode) == 0o600
    raw = path.read_bytes()
    rows, summary = parse_recording(raw, prepared)
    assert summary['recording_closed'] and summary['recording_end'] == 'SEALED'
    calls = summary['calls']
    assert len(calls) == (2 if observe else 0)
    if observe:
        assert [p['point'] for p in calls] == ['OpenAIServingResponses.create_responses',
                                             'OpenAIServingResponses.retrieve_responses']
        _, key, _ = sensor.decode_key(private[sensor.KEY_FILE])
        expected = sensor.fingerprint(key, 'stored-response-id', rid.encode())
        assert all(p['response_id_hmac_sha256'] == expected for p in calls)
        assert len({p['serving_owner_hmac_sha256'] for p in calls}) == 1
        assert all(p['returned_stored_object'] and not p['source_pair_verified'] for p in calls)
        assert 'response_call_source_unverified' in summary['gaps']
        assert 'response_call_pair_unavailable' not in summary['gaps']
    else:
        assert not any(r['event'] == 'SG_RESPONSE' for r in rows)
        assert 'response_call_pair_unavailable' in summary['gaps']
    assert summary['source_profile_modules'] == []
    assert all(summary[k] is False for k in ('producer_authenticated', 'runtime_qualified',
        'object_owner_verified', 'worker_effect_verified', 'output_delivery_verified', 'whole_scope_complete'))
    assert all(p[k] is False for p in calls for k in ('producer_authenticated', 'object_owner_verified',
        'worker_effect_verified', 'output_delivery_verified', 'whole_scope_complete'))
    assert rid.encode() not in raw and b'EXAMPLE-private-content-do-not-record' not in raw
    assert json.loads(private[sensor.KEY_FILE])['key_hex'].encode() not in raw


@pytest.mark.parametrize('value', [None, 1, 'resp_byul_req06_'])
def test_observation_option_is_a_boolean_not_a_caller_supplied_prefix(value):
    _, env, scope, _ = fixture()
    with pytest.raises(ValueError, match='C_OWNER_FIXTURE_NATIVE_OPTION_INVALID'):
        OwnedNormalResponseFixture(env=env, scope=scope, api_model=env.model.id,
                                   native_observation=value)


def test_observed_lifetimes_use_fresh_object_names():
    _, env, scope, _ = fixture()
    first = OwnedNormalResponseFixture(env=env, scope=scope, api_model=env.model.id, native_observation=True)
    second = OwnedNormalResponseFixture(env=env, scope=scope, api_model=env.model.id, native_observation=True)
    a, b = first.create_request(), second.create_request()
    assert a['body']['request_id'].startswith(sensor.PREFIX + scope['session'] + '_')
    assert b['body']['request_id'].startswith(sensor.PREFIX + scope['session'] + '_')
    assert a['body']['request_id'] != b['body']['request_id']
