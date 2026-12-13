"""REQ-01 saved Gateway, direct route and native handler join, EXAMPLE only.

A declared route list, an HTTP status or a matching timestamp is not a
handler/registration proof.  These tests use only in-memory or saved EXAMPLE
originals; no engine, Gateway or network is contacted.
"""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard_sglang.native_c import req01_originals as subject

CONTEXT = {'pid': 100, 'start_ticks': 11, 'uid': 1000, 'boot_sha256': 'b' * 64,
           'pid_namespace': 22, 'time_namespace': 33, 'time_offsets_sha256': 'f' * 64}
CLOCK = {'monotonic_ns': 1000, 'wall_ns': 2000}
ENV = 'e' * 64
TARGET = 'd' * 64
ATTEMPT = '9' * 64
NORMAL = 'POST /v1/chat/completions'
BODY = 'c' * 64
MODEL = sha256_hex(b'EXAMPLE-model')


def gateway():
    return {'schema': subject.GATEWAY_SCHEMA, 'request_sha256': 'a' * 64,
            'route': NORMAL, 'actor_sha256': 'b' * 64, 'roles': ['inference'],
            'body_sha256': BODY, 'response_id': 'chatcmpl-EXAMPLE-owned',
            'model_sha256': MODEL}


def direct_route(*, routes=None, handler_route=None, missing_wrong=False,
                 gateway_value=None):
    gateway_value = gateway_value or gateway()
    routes = routes or [NORMAL, 'GET /health', 'GET /metrics']
    requests = []
    for route in routes:
        method, _, path = route.partition(' ')
        body = gateway_value['body_sha256'] if route == NORMAL else '1' * 64
        for label in ('none', 'wrong'):
            if missing_wrong and route == 'GET /metrics' and label == 'wrong':
                continue
            requests.append({'route': route, 'method': method, 'path': path,
                'key_label': label, 'origin': 'external',
                'request_body_sha256': body,
                'response_id': None, 'status': 403,
                'client_context': deepcopy(CONTEXT), 'clock': deepcopy(CLOCK),
                'producer_authenticated': False})
    handlers = []
    if handler_route is not None:
        route = handler_route
        method, _, path = route.partition(' ')
        body = gateway_value['body_sha256'] if route == NORMAL else '1' * 64
        for phase in ('CALL', 'RETURN'):
            handlers.append({'event_id': 'handler-EXAMPLE-1', 'route': route,
                'request_body_sha256': body, 'phase': phase,
                'source_module': 'sglang.srt.entrypoints.http_server',
                'source_sha256': '2' * 64, 'clock': deepcopy(CLOCK),
                'producer_authenticated': False})
    return {'schema': subject.SCHEMA, 'environment_sha256': ENV, 'target_sha256': TARGET,
        'attempt_sha256': ATTEMPT,
        'route_inventory': {'publisher': {'source_module': 'sglang.srt.entrypoints.openai.api_server',
            'source_sha256': '3' * 64, 'context': deepcopy(CONTEXT), 'clock': deepcopy(CLOCK),
            'producer_authenticated': False},
            'routes': list(routes), 'openapi_sha256': '4' * 64,
            'producer_authenticated': False},
        'direct_requests': requests,
        'gateway_join': {'request_sha256': gateway_value['request_sha256'],
            'route': gateway_value['route'], 'actor_sha256': gateway_value['actor_sha256'],
            'roles': gateway_value['roles'], 'response_id': gateway_value['response_id'],
            'status': 200, 'model_sha256': gateway_value['model_sha256'],
            'request_body_sha256': gateway_value['body_sha256'],
            'producer_authenticated': False},
        'handler_events': handlers,
        'trusted_origin': {'route': 'GET /health', 'status': 200,
            'context': deepcopy(CONTEXT), 'clock': deepcopy(CLOCK),
            'producer_authenticated': False},
        'functional_probes': {'planned': ['gateway:allowed', 'direct:allowed'],
            'results': {'gateway:allowed': 'pass', 'direct:allowed': 'pass'}}}


def join(document):
    return subject.join_req01_originals(gateway=gateway(), direct_route=document,
        version='0.5.23', source_cycle='R80', environment_sha256=ENV,
        target_sha256=TARGET, attempt_sha256=ATTEMPT)


def test_saved_gateway_direct_route_and_handler_join_preserve_exact_scope():
    result = join(direct_route(handler_route='GET /health'))
    assert result['routes_registered'] == [NORMAL, 'GET /health', 'GET /metrics']
    assert result['routes_tested'] == [NORMAL, 'GET /health', 'GET /metrics']
    assert result['direct_outcomes'] == {NORMAL: 403, 'GET /health': 'handler_reached',
                                         'GET /metrics': 403}
    assert result['gateway_outcomes'] == {NORMAL: 200}
    assert result['trusted_origin_reachable']
    assert result['handler_rows'][0]['native_handler_return_observed']
    assert result['same_harmless_gateway_body_bound']
    assert result['actor_resolved']['gateway_actor_sha256'] == 'b' * 64
    assert result['actor_resolved']['gateway_roles'] == ['inference']
    assert not result['clock_resolved']['independent_clock_verified']
    assert result['producer_authenticated'] is False
    assert not result['whole_scope_complete']
    assert set(subject.FIELD_INPUTS[-2:]) <= set(result['missing'])
    assert 'authenticated_gateway_actor_and_role_original' in result['missing']


def test_call_without_return_or_unregistered_route_is_not_a_handler_proof():
    document = direct_route(handler_route='GET /health')
    document['handler_events'] = [event for event in document['handler_events']
                                  if event['phase'] == 'CALL']
    result = join(document)
    assert result['direct_outcomes']['GET /health'] == 403
    assert not result['handler_rows']
    assert subject.FIELD_INPUTS[3] in result['missing']
    document = direct_route(routes=[NORMAL, 'GET /health'],
                            handler_route='GET /unknown')
    with pytest.raises(ValueError, match='NOT_REGISTERED'):
        join(document)
    document = direct_route(handler_route='GET /health')
    document['handler_events'][0]['clock']['monotonic_ns'] = 2000
    document['handler_events'][1]['clock']['monotonic_ns'] = 1000
    result = join(document)
    assert not result['handler_rows']
    assert result['direct_outcomes']['GET /health'] == 403
    assert subject.FIELD_INPUTS[3] in result['missing']


@pytest.mark.parametrize('damage', ['request', 'actor', 'roles', 'body', 'model',
                                    'response-id', 'route', 'missing-wrong', 'extra',
                                    'publisher-context', 'handler-route'])
def test_changed_gateway_or_direct_values_cannot_be_relabelled(damage):
    changed = direct_route(handler_route='GET /health') if damage == 'handler-route' else direct_route()
    if damage == 'request':
        changed['gateway_join']['request_sha256'] = '0' * 64
    elif damage == 'actor':
        changed['gateway_join']['actor_sha256'] = '0' * 64
    elif damage == 'roles':
        changed['gateway_join']['roles'] = ['admin']
    elif damage == 'body':
        changed['gateway_join']['request_body_sha256'] = '0' * 64
        changed['direct_requests'][0]['request_body_sha256'] = '0' * 64
        changed['direct_requests'][1]['request_body_sha256'] = '0' * 64
    elif damage == 'model':
        changed['gateway_join']['model_sha256'] = '0' * 64
    elif damage == 'response-id':
        changed['gateway_join']['response_id'] = 'EXAMPLE-other'
    elif damage == 'route':
        changed['gateway_join']['route'] = 'GET /health'
    elif damage == 'missing-wrong':
        changed = direct_route(missing_wrong=True)
    elif damage == 'extra':
        changed['extra'] = True
    elif damage == 'publisher-context':
        changed['route_inventory']['publisher']['context']['pid'] = 0
    else:
        changed['handler_events'][0]['route'] = 'GET /unknown'
    if damage == 'missing-wrong':
        result = join(changed)
        assert 'GET /metrics' not in result['routes_tested']
        assert not result['route_scope_complete']
        assert subject.FIELD_INPUTS[1] in result['missing']
        return
    with pytest.raises(ValueError):
        join(changed)


def test_projection_returns_only_original_req01_observation_names():
    result = join(direct_route())
    check = type('Check', (), {'id': 'REQ-01'})()
    observations = subject.project_req01_observations(result, check=check)
    assert set(observations) == {'routes_registered', 'routes_tested', 'direct_outcomes',
                                 'gateway_outcomes', 'trusted_origin_reachable',
                                 'functional_probes_planned', 'functional_probe_results'}
    assert observations['direct_outcomes']['value'] == {NORMAL: 403, 'GET /health': 403,
                                                        'GET /metrics': 403}
    with pytest.raises(ValueError, match='JOIN_REQUIRED'):
        subject.project_req01_observations(result, check=type('Check', (), {'id': 'REQ-03'})())


def test_provider_exposes_the_req01_join_and_selected_original_executor():
    from guard_sglang.provider import SGLangProvider
    provider = SGLangProvider()
    joined = provider.evidence_contract(
        'sglang_owned_req01_direct_route_join', gateway=gateway(),
        direct_route=direct_route(), version='0.5.23', source_cycle='R80',
        environment_sha256=ENV, target_sha256=TARGET, attempt_sha256=ATTEMPT)
    assert joined['schema'] == subject.JOIN_SCHEMA
    factory = provider.executor('direct_route', 'sglang-owned-req01-direct-route-originals-v1',
                                version='0.5.23')
    assert factory is not None


def test_existing_saved_gateway_replay_reference_is_reused_by_the_original_executor(tmp_path):
    from guard.models import Environment, load_pack
    from guard_sglang.gateway_originals import read_shared_normal
    from guard_sglang.req01_originals_executor import PROFILE, Req01OriginalsExecutor
    from guard.collectors.model_mapping import request_model_name
    from test_additive_gateway import make_archive, VALUES
    from tests.builders import policy

    pack = load_pack(Path(__file__).resolve().parents[2] / 'packs/PACK-BASELINE')
    stated = policy(pack.ref(), scope={'include': list(VALUES)}, values=VALUES)
    archive = make_archive(tmp_path / 'archive', '0.5.23', stated)
    env = Environment.model_validate(json.loads(Path(archive['environment']).read_bytes())).seal()
    target = strict_json(Path(archive['target']).read_bytes(), limit=65536)
    api_model = request_model_name(env, target['model_mapping'])
    report = read_shared_normal(archive['bundle'], archive['bundle_sha256'], env=env,
                                target=target, target_sha256=archive['target_sha256'],
                                api_model=api_model)
    bundle = json.loads(Path(archive['bundle']).read_bytes())
    wire = Path(bundle['wire']['path']).read_bytes()
    body = strict_json(wire, limit=128 * 1024)
    reference = {'schema': subject.GATEWAY_SCHEMA,
                 'request_sha256': report['attempt']['request_sha256'],
                 'route': report['normal_route'],
                 'actor_sha256': report['reported_actor_sha256'],
                 'roles': report['recorded_roles'], 'body_sha256': sha256_hex(wire),
                 'response_id': body['id'],
                 'model_sha256': sha256_hex(body['model'].encode())}
    document = direct_route(gateway_value=reference)
    document.update(environment_sha256=env.ref().sha256,
                    target_sha256=archive['target_sha256'], attempt_sha256='7' * 64)
    direct_path = tmp_path / 'direct.json'
    direct_path.write_bytes(canonical_json(document))
    config = {'profile': PROFILE,
              'saved_gateway': {'target': archive['target'], 'target_sha256': archive['target_sha256'],
                                'bundle': archive['bundle'], 'bundle_sha256': archive['bundle_sha256']},
              'direct_route_originals': {'path': str(direct_path),
                                         'sha256': sha256_hex(direct_path.read_bytes())},
              'source_cycle': 'R80'}
    executor = Req01OriginalsExecutor(config)
    joined, observations = executor.prepare(pack.checks['REQ-01'], env, VALUES['REQ-01'])
    assert joined['gateway_reference'] == reference
    assert joined['shared_normal_reference_sha256'] == report['shared_normal_reference_sha256']
    assert observations['direct_outcomes']['value'][reference['route']] == 403
    assert joined['gateway_data_origin'] == report['data_origin']
    draft = executor.run(pack.checks['REQ-01'], env, VALUES['REQ-01'], None, tmp_path / 'run')
    assert draft.status.value == 'COMPLETED'
    assert draft.observations['routes_registered'].value
    assert not draft.config['actual_publisher_actor_clock_role_verified']
    assert draft.artifacts[0].path.read_bytes()
