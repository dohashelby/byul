"""Check saved health and identity records for the environment S Gateway."""

from http.client import HTTPConnection, HTTPException
import os
import re

from guard.executors.content_common import control_state, leaves
from guard.models import DataOrigin, Environment, canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_binding import PIN, UID, verify_owned_pod
from guard.runtime.kubernetes_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
from tools.gpu_a_run_inputs import _binding
from tools.sglang_campaign import read_spec
from tools.sglang_env_s_workloads import _locks
from tools.sglang_env_s_targets import _read, _write_documents


NAMESPACE = 'serving-lab'
APP = 'serving-gateway'
ENGINE = 'serving-engine'
ENGINE_URL = f'http://{ENGINE}.{NAMESPACE}.svc.cluster.local:8000'
GATEWAY_PORT = 8080
DIGEST = re.compile('[0-9a-f]{64}')
REF = re.compile('[A-Za-z0-9][A-Za-z0-9_.:/-]{0,199}')
KEY_ENV = re.compile('[A-Z_][A-Z0-9_]{0,127}')
STATUS_READS = {'gateway': ('/api/status', 'gateway-status.json'),
                'collectors': ('/api/collectors', 'collector-status.json')}
RESPONSE_CAPTURE_SCHEMA = 'guard-sglang-env-s-strict-gateway-response-capture/1'
RESPONSE_BODY_FILE = 'gateway-response-body.json'
RESPONSE_CAPTURE_FILE = 'gateway-response-capture.json'
RESPONSE_LIMIT = 128 * 1024
CHAT_PATH = '/v1/chat/completions'
REQUEST_ID = re.compile(r'[A-Za-z0-9_.:-]{1,128}')


def _expectations(value):
    fields = {'schema', 'environment', 'gateway_image', 'gateway_config_digest', 'bundle_id', 'bundle_sha256',
              'target_id', 'role_key_env'}
    if type(value) is not dict or value.keys() != fields or value['schema'] != 'guard-sglang-env-s-gateway-expectations/1':
        raise ValueError('SGLANG_ENV_S_GATEWAY_EXPECTATIONS_INVALID')
    refs = ('environment', 'bundle_id', 'target_id')
    roles = value['role_key_env']
    if (any(type(value[key]) is not str or not REF.fullmatch(value[key]) for key in refs)
            or type(value['gateway_image']) is not str or not PIN.fullmatch(value['gateway_image'])
            or type(value['bundle_sha256']) is not str or not DIGEST.fullmatch(value['bundle_sha256'])
            or type(value['gateway_config_digest']) is not str
            or not re.fullmatch(r'sha256:[0-9a-f]{64}', value['gateway_config_digest'])
            or type(roles) is not dict or roles.keys() != {'viewer', 'inference'}
            or any(type(key) is not str or not KEY_ENV.fullmatch(key) for key in roles.values())
            or roles['viewer'] == roles['inference']):
        raise ValueError('SGLANG_ENV_S_GATEWAY_EXPECTATIONS_INVALID')
    return value


def _gateway_identity(namespace, pod, run_id, expected):
    if namespace.get('kind') != 'Namespace' or namespace['metadata']['name'] != NAMESPACE or pod.get('kind') != 'Pod':
        raise ValueError('SGLANG_ENV_S_GATEWAY_IDENTITY_INVALID')
    binding = _binding(pod, namespace, 'gateway', APP)
    owner = pod['metadata']['labels'].get('guard.run')
    verify_owned_pod(pod, namespace['metadata'], binding, owner)
    allowed_images = {expected['gateway_image'].split('@')[-1], expected['gateway_config_digest']}
    if (binding['namespace'] != NAMESPACE or owner not in {None, run_id}
            or binding['image'] != expected['gateway_image'] or binding['image_id'].split('@')[-1] not in allowed_images
            or pod['spec'].get('serviceAccountName') != 'gateway'
            or pod['spec'].get('automountServiceAccountToken') is not False):
        raise ValueError('SGLANG_ENV_S_GATEWAY_IDENTITY_INVALID')
    return binding


def _service_route(service, endpoints, engine, run_id):
    meta, spec = service['metadata'], service['spec']
    selector = spec.get('selector')
    uid = meta.get('uid')
    if (service.get('kind') != 'Service' or meta.get('name') != ENGINE or meta.get('namespace') != NAMESPACE
            or type(uid) is not str or not UID.fullmatch(uid) or meta.get('deletionTimestamp')
            or spec.get('type', 'ClusterIP') != 'ClusterIP' or spec.get('publishNotReadyAddresses', False) is not False
            or selector not in ({'app': ENGINE}, {'app': ENGINE, 'guard.run': run_id})
            or len(spec['ports']) != 1):
        raise ValueError('SGLANG_ENV_S_GATEWAY_SERVICE_INVALID')
    port, = spec['ports']
    if port.get('port') != 8000 or port.get('protocol', 'TCP') != 'TCP':
        raise ValueError('SGLANG_ENV_S_GATEWAY_SERVICE_INVALID')
    if endpoints.get('kind') not in {'List', 'EndpointSliceList'}:
        raise ValueError('SGLANG_ENV_S_GATEWAY_SERVICE_INVALID')
    routes = []
    for item in endpoints['items']:
        metadata = item['metadata']
        if (item.get('kind') != 'EndpointSlice' or metadata.get('namespace') != NAMESPACE
                or metadata.get('labels', {}).get('kubernetes.io/service-name') != ENGINE
                or metadata.get('deletionTimestamp') or item.get('addressType') != 'IPv4'
                or not any(ref.get('kind') == 'Service' and ref.get('name') == ENGINE and ref.get('uid') == uid
                           for ref in metadata.get('ownerReferences', []))
                or len(item['ports']) != 1):
            raise ValueError('SGLANG_ENV_S_GATEWAY_SERVICE_INVALID')
        route_port, = item['ports']
        if (route_port.get('port') != 8000 or route_port.get('protocol', 'TCP') != 'TCP'
                or route_port.get('name', '') != port.get('name', '')):
            raise ValueError('SGLANG_ENV_S_GATEWAY_SERVICE_INVALID')
        routes.extend(item['endpoints'])
    if len(routes) != 1:
        raise ValueError('SGLANG_ENV_S_GATEWAY_ENDPOINT_MISMATCH')
    route, = routes
    reference = route.get('targetRef', {})
    conditions = route.get('conditions', {})
    if (reference.get('kind') != 'Pod' or reference.get('namespace') != NAMESPACE
            or reference.get('uid') != engine['pod_uid'] or reference.get('name') != engine['pod']
            or route['addresses'] != [engine['pod_ip']]
            or conditions.get('ready') is not True or conditions.get('terminating', False) is not False):
        raise ValueError('SGLANG_ENV_S_GATEWAY_ENDPOINT_MISMATCH')
    return uid


def _engine_image_matches(actual, env, engine):
    if actual == engine['image']:
        return True
    images, _ = _locks(read_spec())
    return any(
        env.engine.version == row['version']
        and env.engine.image_digest == engine['image'] == row['pinned_image']
        and actual == row['config_digest']
        for row in images.values()
    )


def _status(value, env, engine, expected):
    policy, target, auth, backend, bundle = (value[key] for key in ('policy', 'target', 'auth', 'backend', 'policy_bundle'))
    role_routes = auth['route_roles']
    viewer_roles = role_routes.get('GET /api/*')
    inference_roles = role_routes.get('POST /v1/chat/completions')
    target_instance = target['instance']
    if (value.get('status') != 'ok' or value.get('environment') != expected['environment']
            or value.get('backend_kind') != env.engine.name or value.get('gateway') != {'host': '127.0.0.1', 'port': GATEWAY_PORT}
            or policy.get('profile') != 'default' or policy.get('test_only') is not False
            or type(policy.get('passthrough_count')) is not int or policy['passthrough_count'] != 0
            or policy.get('valid') is not True or policy.get('gateway_active') is not True
            or policy['approval'].get('state') != 'verified' or policy.get('target_id') != expected['target_id']
            or bundle.get('bundle_id') != expected['bundle_id'] or bundle.get('sha256') != expected['bundle_sha256']
            or auth.get('state') != 'ok' or auth.get('method') != 'bearer_sha256'
            or type(viewer_roles) is not list or 'viewer' not in viewer_roles
            or type(inference_roles) is not list or 'inference' not in inference_roles
            or backend.get('healthy') is not True or backend.get('base_url') != ENGINE_URL
            or backend.get('health_path') != '/ready'
            or target.get('registration') != 'ok' or target.get('target_id') != expected['target_id']
            or 'gateway_hold' not in target or target['gateway_hold'] is not None
            or target['verification'].get('state') != 'ok' or target_instance.get('state') != 'ok'
            or any(target_instance['current'].get(key) != engine[key]
                   for key in ('pod', 'pod_uid', 'container', 'container_id', 'restart_count', 'node'))
            or not _engine_image_matches(target_instance['current'].get('image'), env, engine)):
        raise ValueError('SGLANG_ENV_S_GATEWAY_STATUS_MISMATCH')


def capture_status(*, expectations, port, out, kind='gateway'):
    """Read a fixed status endpoint from an operator's local port-forward."""
    route, filename = STATUS_READS[kind]
    expected = _expectations(strict_json(_read(expectations, 65536), limit=65536))
    token = os.environ.get(expected['role_key_env']['viewer'])
    if token is None or not re.fullmatch(r'[\x21-\x7e]{16,512}', token) or not 1024 <= port <= 65535:
        raise ValueError('SGLANG_ENV_S_GATEWAY_STATUS_CONNECTION_INPUTS_INVALID')
    limit = 2 * 1024 * 1024
    client = HTTPConnection('127.0.0.1', port, timeout=5)
    try:
        client.request('GET', route, headers={'Authorization': 'Bearer ' + token, 'Accept': 'application/json'})
        response = client.getresponse()
        if response.status != 200:
            raise ValueError('SGLANG_ENV_S_GATEWAY_STATUS_HTTP_REJECTED')
        raw = response.read(limit + 1)
    except (OSError, HTTPException):
        raise ValueError('SGLANG_ENV_S_GATEWAY_STATUS_CONNECTION_FAILED') from None
    finally:
        client.close()
    document = strict_json(raw, limit=limit)
    if type(document) is not dict or canonical_json(token)[1:-1] in canonical_json(document):
        raise ValueError('SGLANG_ENV_S_GATEWAY_STATUS_DOCUMENT_INVALID')
    _write_documents(out, {filename: raw})
    return sha256_hex(raw)


def response_projection(raw, model):
    value = strict_json(raw, limit=RESPONSE_LIMIT)
    if (type(value) is not dict or control_state({'outcome': 200, 'body': raw.decode('utf-8')}, model, CHAT_PATH) != 'pass'
            or len(value['choices']) != 1 or value['usage']['completion_tokens'] != 1):
        raise ValueError('SGLANG_ENV_S_GATEWAY_RESPONSE_SHAPE_INVALID')
    try:
        projection = {'response_body_sha256': sha256_hex(raw), 'response_bytes': len(raw),
                      'model_sha256': sha256_hex(model.encode('utf-8')),
                      'top_level_fields': sorted(value), 'leaf_fields': sorted(leaves(value))}
    except RecursionError:
        raise ValueError('SGLANG_ENV_S_GATEWAY_RESPONSE_SHAPE_INVALID') from None
    return projection


def capture_response(*, gateway, environment, target, port, out):
    """Capture one ordinary chat response through the selected local Gateway tunnel."""
    from guard.executors.kubernetes_gateway_route_control import validate_normal_response

    gateway_raw = _read(gateway, 65536)
    prepared = strict_json(gateway_raw, limit=65536)
    env = Environment.model_validate_json(_read(environment, 65536))
    declaration = strict_json(_read(target, 65536), limit=65536)
    transport = KubernetesHTTP(declaration, env, duration=1, profile=REQUEST_BINDING_PROFILE)
    if (type(prepared) is not dict or env.engine.name != 'sglang' or env.data_origin is not DataOrigin.DECLARED or not env.hash_ok()
            or prepared.get('schema') != 'guard-sglang-env-s-gateway-preparation/1'
            or prepared.get('data_origin') != DataOrigin.DECLARED.value
            or prepared.get('saved_records_consistent') is not True or prepared.get('policy_profile') != 'default'
            or prepared.get('environment_ref') != env.ref().model_dump(mode='json')
            or prepared.get('target_sha256') != transport.target_sha256
            or prepared.get('run_id') != transport.binding['run_id']
            or type(port) is not int or not 1024 <= port <= 65535):
        raise ValueError('SGLANG_ENV_S_GATEWAY_RESPONSE_SCOPE_INVALID')
    roles = prepared.get('role_key_env')
    name = roles.get('inference') if type(roles) is dict else None
    token = os.environ.get(name) if type(name) is str and KEY_ENV.fullmatch(name) else None
    if token is None or not re.fullmatch(r'[\x21-\x7e]{16,512}', token):
        raise ValueError('SGLANG_ENV_S_GATEWAY_RESPONSE_CALLER_INVALID')
    model = transport.api_model
    body = canonical_json({'model': model, 'messages': [{'role': 'user', 'content': 'hello'}],
                           'max_tokens': 1, 'stream': False})
    client = HTTPConnection('127.0.0.1', port, timeout=10)
    try:
        client.request('POST', CHAT_PATH, body=body, headers={'Authorization': 'Bearer ' + token,
                                                              'Content-Type': 'application/json'})
        response = client.getresponse()
        request_ids = [value for name, value in response.getheaders() if name.lower() == 'x-request-id']
        if response.status != 200 or len(request_ids) != 1 or REQUEST_ID.fullmatch(request_ids[0]) is None:
            raise ValueError('SGLANG_ENV_S_GATEWAY_RESPONSE_HTTP_UNVERIFIED')
        raw = response.read(RESPONSE_LIMIT + 1)
    except (OSError, HTTPException):
        raise ValueError('SGLANG_ENV_S_GATEWAY_RESPONSE_CONNECTION_FAILED') from None
    finally:
        client.close()
    value = strict_json(raw, limit=RESPONSE_LIMIT)
    if token.encode() in raw or canonical_json(token)[1:-1] in canonical_json(value):
        raise ValueError('SGLANG_ENV_S_GATEWAY_RESPONSE_DOCUMENT_INVALID')
    projection = validate_normal_response({'request_sha256': sha256_hex(request_ids[0].encode('ascii')),
                                           'status': 200, **response_projection(raw, model)}, model=model)
    receipt = {'schema': RESPONSE_CAPTURE_SCHEMA, 'gateway_preparation_sha256': sha256_hex(gateway_raw),
               'target_sha256': transport.target_sha256, 'model': model, **projection}
    _write_documents(out, {RESPONSE_BODY_FILE: raw, RESPONSE_CAPTURE_FILE: canonical_json(receipt)})
    return receipt


def prepare(*, paths, out):
    """Keep a bounded projection and hashes of the original operator captures."""
    originals = {key: _read(path, 2 * 1024 * 1024) for key, path in paths.items()}
    docs = {key: strict_json(raw, limit=2 * 1024 * 1024) for key, raw in originals.items()}
    env = Environment.model_validate(docs['environment'])
    if not env.hash_ok() or env.data_origin not in {DataOrigin.EXAMPLE, DataOrigin.DECLARED}:
        raise ValueError('SGLANG_ENV_S_GATEWAY_ENVIRONMENT_INVALID')
    target = docs['target']
    transport = KubernetesHTTP(target, env, duration=1, profile=REQUEST_BINDING_PROFILE)
    binding = transport.binding
    engine = binding['engine']
    expected = _expectations(docs['expectations'])
    namespace = docs['namespace']
    if (engine['namespace'] != NAMESPACE or engine['namespace_uid'] != namespace['metadata'].get('uid')
            or (target.get('synthetic') is True) != (env.data_origin is DataOrigin.EXAMPLE)):
        raise ValueError('SGLANG_ENV_S_GATEWAY_ENVIRONMENT_INVALID')
    before = _gateway_identity(namespace, docs['gateway-before'], binding['run_id'], expected)
    after = _gateway_identity(namespace, docs['gateway-after'], binding['run_id'], expected)
    if before != after:
        raise ValueError('SGLANG_ENV_S_GATEWAY_GENERATION_CHANGED')
    service_uid = _service_route(docs['service'], docs['endpoint-slices'], engine, binding['run_id'])
    _status(docs['status'], env, engine, expected)
    receipt = {'schema': 'guard-sglang-env-s-gateway-preparation/1', 'data_origin': env.data_origin.value,
               'environment_ref': env.ref().model_dump(mode='json'), 'target_sha256': transport.target_sha256,
               'context': binding['context'], 'run_id': binding['run_id'], 'gateway': before,
               'gateway_access': {'transport': 'kubectl-port-forward', 'remote_port': GATEWAY_PORT, 'bind_host': '127.0.0.1'},
               'engine': engine, 'engine_service_uid': service_uid, 'policy_profile': 'default',
               'bundle_id': expected['bundle_id'], 'bundle_sha256': expected['bundle_sha256'],
               'runtime_target_id': expected['target_id'], 'role_key_env': expected['role_key_env'],
               'saved_records_consistent': True, 'live_cluster_contacted': False, 'inference_observed': False,
               'credentials_verified': False, 'gpu_execution': False,
               'inputs_sha256': {key: sha256_hex(raw) for key, raw in originals.items()}}
    _write_documents(out, {'gateway-preparation.json': canonical_json(receipt)})
    return receipt
