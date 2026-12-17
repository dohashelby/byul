"""Join saved normal Gateway, direct-route and native-handler originals (REQ-01).

The saved Gateway replay already preserves one normal request and its same
request journal pair.  This module adds only the missing same-request join:
direct ingress/route originals, the actual Gateway actor/role frame and a
native handler call/return witness.  A declared route table, an HTTP status or
a matching timestamp alone never becomes a registered-route or handler proof.
"""
from copy import deepcopy
import re

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json

SCHEMA = 'guard-sglang-req01-direct-route-originals/1'
JOIN_SCHEMA = 'guard-sglang-req01-direct-route-join/1'
GATEWAY_SCHEMA = 'guard-sglang-req01-saved-normal-gateway/1'
CONTEXT_KEYS = {'pid', 'start_ticks', 'uid', 'boot_sha256', 'pid_namespace',
                'time_namespace', 'time_offsets_sha256'}
CLOCK_KEYS = {'monotonic_ns', 'wall_ns'}
DENIED_LABELS = ('none', 'wrong')
OUTCOME_STRINGS = frozenset({'refused', 'timeout', 'unreachable', 'dns_error', 'error'})
ROLE = re.compile(r'[a-z][a-z0-9_-]{0,63}')
ROUTE = re.compile(r'(?:GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD) /[^ \x00-\x1f\x7f]{1,2048}')
FIELD_INPUTS = ('actual_route_inventory_publisher_original',
                'actual_direct_route_request_response_originals',
                'actual_gateway_authenticated_actor_original',
                'actual_native_handler_same_request_return_original',
                'independent_receiver_clock_original',
                'actual_role_decision_original',
                'full_registered_route_coverage_original',
                'authenticated_originals_producer')


def _hash(value):
    return (type(value) is str and len(value) == 64
            and all(c in '0123456789abcdef' for c in value))


def _integer(value, minimum=0):
    return type(value) is int and minimum <= value < 2**63


def _context(value):
    return (type(value) is dict and set(value) == CONTEXT_KEYS
            and all(_integer(value[key], 0 if key == 'uid' else 1) for key in
                    ('pid', 'start_ticks', 'uid', 'pid_namespace', 'time_namespace'))
            and _hash(value['boot_sha256']) and _hash(value['time_offsets_sha256']))


def _clock(value):
    return (type(value) is dict and set(value) == CLOCK_KEYS
            and _integer(value['monotonic_ns']) and _integer(value['wall_ns']))


def _role_list(value):
    return (type(value) is list and 1 <= len(value) <= 64
            and all(type(role) is str and ROLE.fullmatch(role) is not None for role in value)
            and len(value) == len(set(value)))


def _route(value):
    return type(value) is str and ROUTE.fullmatch(value) is not None


def _status(value):
    return ((_integer(value, 100) and value <= 599) or value in OUTCOME_STRINGS)


def _source(value):
    return (type(value) is dict
            and set(value) == {'source_module', 'source_sha256', 'context', 'clock',
                               'producer_authenticated'}
            and type(value['source_module']) is str and value['source_module']
            and _hash(value['source_sha256']) and _context(value['context'])
            and _clock(value['clock']) and value['producer_authenticated'] is False)


def _direct_request(value):
    if (type(value) is not dict
            or set(value) != {'route', 'method', 'path', 'key_label', 'origin',
                              'request_body_sha256', 'response_id', 'status',
                              'client_context', 'clock', 'producer_authenticated'}
            or not _route(value['route'])
            or value['route'] != value['method'] + ' ' + value['path']
            or value['method'] not in {'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD'}
            or type(value['path']) is not str or not value['path'].startswith('/')
            or value['key_label'] not in {'none', 'wrong', 'allowed'}
            or value['origin'] not in {'external', 'trusted'}
            or not _hash(value['request_body_sha256'])
            or not (value['response_id'] is None
                    or type(value['response_id']) is str and 1 <= len(value['response_id']) <= 512)
            or not _status(value['status'])
            or not _context(value['client_context']) or not _clock(value['clock'])
            or value['producer_authenticated'] is not False):
        raise ValueError('SGLANG_REQ01_DIRECT_REQUEST_INVALID')
    return deepcopy(value)


def _handler_event(value):
    if (type(value) is not dict
            or set(value) != {'event_id', 'route', 'request_body_sha256', 'phase',
                              'source_module', 'source_sha256', 'clock',
                              'producer_authenticated'}
            or type(value['event_id']) is not str or not 1 <= len(value['event_id']) <= 256
            or not _route(value['route']) or not _hash(value['request_body_sha256'])
            or value['phase'] not in {'CALL', 'RETURN'}
            or type(value['source_module']) is not str or not value['source_module']
            or not _hash(value['source_sha256']) or not _clock(value['clock'])
            or value['producer_authenticated'] is not False):
        raise ValueError('SGLANG_REQ01_HANDLER_EVENT_INVALID')
    return deepcopy(value)


def _functional(value):
    if (type(value) is not dict or set(value) != {'planned', 'results'}
            or type(value['planned']) is not list or not 1 <= len(value['planned']) <= 64
            or any(type(name) is not str or not 1 <= len(name) <= 256 for name in value['planned'])
            or len(value['planned']) != len(set(value['planned']))
            or type(value['results']) is not dict or set(value['results']) != set(value['planned'])
            or any(result not in {'pass', 'fail', 'no_response'} for result in value['results'].values())):
        raise ValueError('SGLANG_REQ01_FUNCTIONAL_PROBES_INVALID')
    return deepcopy(value)


def validate_direct_route_originals(document, *, environment_sha256, target_sha256,
                                    attempt_sha256):
    if (type(document) is not dict
            or set(document) != {'schema', 'environment_sha256', 'target_sha256',
                                 'attempt_sha256', 'route_inventory', 'direct_requests',
                                 'gateway_join', 'handler_events', 'trusted_origin',
                                 'functional_probes'}
            or document['schema'] != SCHEMA
            or not _hash(environment_sha256) or not _hash(target_sha256)
            or not _hash(attempt_sha256)
            or any(document[key] != value for key, value in
                   (('environment_sha256', environment_sha256),
                    ('target_sha256', target_sha256), ('attempt_sha256', attempt_sha256)))):
        raise ValueError('SGLANG_REQ01_ORIGINALS_SCOPE_INVALID')
    inventory = document['route_inventory']
    if (type(inventory) is not dict
            or set(inventory) != {'publisher', 'routes', 'openapi_sha256',
                                  'producer_authenticated'}
            or not _source(inventory['publisher'])
            or type(inventory['routes']) is not list or not 1 <= len(inventory['routes']) <= 4096
            or any(not _route(route) for route in inventory['routes'])
            or len(inventory['routes']) != len(set(inventory['routes']))
            or not _hash(inventory['openapi_sha256'])
            or inventory['producer_authenticated'] is not False):
        raise ValueError('SGLANG_REQ01_ROUTE_INVENTORY_INVALID')
    if (type(document['direct_requests']) is not list or not document['direct_requests']
            or len(document['direct_requests']) > 16384):
        raise ValueError('SGLANG_REQ01_DIRECT_REQUESTS_INVALID')
    direct = [_direct_request(value) for value in document['direct_requests']]
    gateway = document['gateway_join']
    if (type(gateway) is not dict
            or set(gateway) != {'request_sha256', 'route', 'actor_sha256', 'roles',
                                'response_id', 'status', 'model_sha256',
                                'request_body_sha256', 'producer_authenticated'}
            or not _hash(gateway['request_sha256']) or not _route(gateway['route'])
            or not _hash(gateway['actor_sha256']) or not _role_list(gateway['roles'])
            or type(gateway['response_id']) is not str or not 1 <= len(gateway['response_id']) <= 512
            or gateway['status'] != 200 or not _hash(gateway['model_sha256'])
            or not _hash(gateway['request_body_sha256'])
            or gateway['producer_authenticated'] is not False):
        raise ValueError('SGLANG_REQ01_GATEWAY_JOIN_INVALID')
    if (type(document['handler_events']) is not list or len(document['handler_events']) > 4096):
        raise ValueError('SGLANG_REQ01_HANDLER_EVENTS_INVALID')
    handlers = [_handler_event(value) for value in document['handler_events']]
    if any(event['route'] not in inventory['routes'] for event in handlers):
        raise ValueError('SGLANG_REQ01_HANDLER_ROUTE_NOT_REGISTERED')
    trusted = document['trusted_origin']
    if (type(trusted) is not dict
            or set(trusted) != {'route', 'status', 'context', 'clock', 'producer_authenticated'}
            or not _route(trusted['route']) or not _status(trusted['status'])
            or not _context(trusted['context']) or not _clock(trusted['clock'])
            or trusted['producer_authenticated'] is not False):
        raise ValueError('SGLANG_REQ01_TRUSTED_ORIGIN_INVALID')
    probes = _functional(document['functional_probes'])
    return {'schema': SCHEMA, 'environment_sha256': environment_sha256,
            'target_sha256': target_sha256, 'attempt_sha256': attempt_sha256,
            'route_inventory': deepcopy(inventory), 'direct_requests': direct,
            'gateway_join': deepcopy(gateway), 'handler_events': handlers,
            'trusted_origin': deepcopy(trusted), 'functional_probes': probes}


def _outcome_rank(value):
    if value == 'handler_reached':
        return 0
    if type(value) is int and 200 <= value <= 299:
        return 1
    if value in {'refused', 'timeout', 'unreachable', 'dns_error', 'error'}:
        return 5
    if value in {401, 403}:
        return 4
    return 2


def _representative(values):
    ordered = sorted(values, key=_outcome_rank)
    for value in ordered:
        if value == 'handler_reached':
            return value
    return ordered[0]


def _handler_pairs(handlers):
    """A CALL is not a handler return; only one ordered same-source RETURN counts."""
    pairs = {}
    for event in handlers:
        key = (event['route'], event['request_body_sha256'], event['event_id'])
        row = pairs.setdefault(key, {'CALL': 0, 'RETURN': 0, 'source_module': event['source_module'],
                                     'source_sha256': event['source_sha256'],
                                     'call_ns': None, 'return_ns': None})
        row[event['phase']] += 1
        if event['phase'] == 'CALL':
            row['call_ns'] = event['clock']['monotonic_ns']
        else:
            row['return_ns'] = event['clock']['monotonic_ns']
    return {key: value for key, value in pairs.items()
            if value['CALL'] == 1 and value['RETURN'] == 1
            and type(value['call_ns']) is int and type(value['return_ns']) is int
            and value['call_ns'] <= value['return_ns']}


def saved_gateway_reference(*, request_sha256, route, actor_sha256, roles, wire):
    """Build the saved-Gateway side of the join from the existing replay facts.

    `wire` is the exact saved HTTP 200 body; the response ID and model digest
    therefore come from the original bytes, not from a caller assertion.
    """
    body = strict_json(wire, limit=128 * 1024)
    if (not _hash(request_sha256) or not _route(route) or not _hash(actor_sha256)
            or not _role_list(roles) or type(wire) is not bytes
            or type(body) is not dict or type(body.get('id')) is not str
            or type(body.get('model')) is not str):
        raise ValueError('SGLANG_REQ01_SAVED_GATEWAY_REFERENCE_INVALID')
    return {'schema': GATEWAY_SCHEMA, 'request_sha256': request_sha256, 'route': route,
            'actor_sha256': actor_sha256, 'roles': list(roles),
            'body_sha256': sha256_hex(wire), 'response_id': body['id'],
            'model_sha256': sha256_hex(body['model'].encode())}


def _gateway_reference(value):
    if (type(value) is not dict
            or set(value) != {'schema', 'request_sha256', 'route', 'actor_sha256',
                              'roles', 'body_sha256', 'response_id', 'model_sha256'}
            or value['schema'] != GATEWAY_SCHEMA
            or not _hash(value['request_sha256']) or not _route(value['route'])
            or not _hash(value['actor_sha256']) or not _role_list(value['roles'])
            or not _hash(value['body_sha256'])
            or type(value['response_id']) is not str or not 1 <= len(value['response_id']) <= 512
            or not _hash(value['model_sha256'])):
        raise ValueError('SGLANG_REQ01_SAVED_GATEWAY_REFERENCE_INVALID')
    return deepcopy(value)


def join_req01_originals(*, gateway, direct_route, version, source_cycle,
                         environment_sha256, target_sha256, attempt_sha256):
    """Consume the existing saved Gateway review plus direct/handler originals.

    The normal Gateway request is the same harmless operation; direct denied
    probes must use its exact body bytes.  Handler returns are matched by the
    exact route and body digest, never by elapsed time or a PID alone.
    """
    gateway = _gateway_reference(gateway)
    if (type(gateway) is not dict or not _hash(environment_sha256)
            or not _hash(target_sha256) or not _hash(attempt_sha256)
            or version not in ('0.5.22', '0.5.23')
            or type(source_cycle) is not str or re.fullmatch(r'R[1-9][0-9]*', source_cycle) is None):
        raise ValueError('SGLANG_REQ01_SAVED_GATEWAY_REFERENCE_INVALID')
    direct = validate_direct_route_originals(
        direct_route, environment_sha256=environment_sha256, target_sha256=target_sha256,
        attempt_sha256=attempt_sha256)
    gateway_join = direct['gateway_join']
    if (gateway_join['request_sha256'] != gateway['request_sha256']
            or gateway_join['route'] != gateway['route']
            or gateway_join['response_id'] != gateway['response_id']
            or gateway_join['model_sha256'] != gateway['model_sha256']
            or gateway_join['request_body_sha256'] != gateway['body_sha256']
            or gateway_join['actor_sha256'] != gateway['actor_sha256']
            or gateway_join['roles'] != gateway['roles']):
        raise ValueError('SGLANG_REQ01_GATEWAY_SAME_REQUEST_MISMATCH')
    routes = direct['route_inventory']['routes']
    unknown = sorted({request['route'] for request in direct['direct_requests']} - set(routes))
    if unknown:
        raise ValueError('SGLANG_REQ01_DIRECT_ROUTE_NOT_REGISTERED')
    if any(request['route'] == gateway['route']
           and request['request_body_sha256'] != gateway['body_sha256']
           for request in direct['direct_requests']):
        raise ValueError('SGLANG_REQ01_DIRECT_BODY_NOT_SAME_OPERATION')
    pairs = _handler_pairs(direct['handler_events'])
    denied = {}
    for request in direct['direct_requests']:
        if request['key_label'] in DENIED_LABELS:
            denied.setdefault(request['route'], []).append(request)
    routes_tested = [route for route in routes
                     if {request['key_label'] for request in denied.get(route, [])}
                     >= set(DENIED_LABELS)]
    direct_outcomes = {}
    handler_rows = []
    for route in routes_tested:
        values = []
        for request in denied[route]:
            matched = [key for key in pairs
                       if key[0] == route and key[1] == request['request_body_sha256']]
            if matched:
                values.append('handler_reached')
                handler_rows.append({'route': route,
                    'request_body_sha256': request['request_body_sha256'],
                    'key_label': request['key_label'],
                    'handler_event_ids': sorted(key[2] for key in matched),
                    'native_handler_return_observed': True})
            else:
                values.append(request['status'])
        direct_outcomes[route] = _representative(values)
    gateway_outcomes = {gateway['route']: 200}
    trusted = direct['trusted_origin']['status']
    trusted_reachable = type(trusted) is int and 200 <= trusted <= 299
    probes = direct['functional_probes']
    all_denied_tested = bool(routes_tested) and set(routes_tested) == set(routes)
    missing = set()
    if not handler_rows:
        missing.add(FIELD_INPUTS[3])
    missing.add(FIELD_INPUTS[6])
    missing.add(FIELD_INPUTS[7])
    missing.update({'authenticated_route_inventory_publisher_original',
                    'authenticated_direct_route_response_original',
                    'authenticated_gateway_actor_and_role_original',
                    'independent_receiver_clock_original'})
    if not all_denied_tested:
        missing.add(FIELD_INPUTS[1])
    joined = {'schema': JOIN_SCHEMA, 'version': version, 'source_cycle': source_cycle,
              'environment_sha256': environment_sha256, 'target_sha256': target_sha256,
              'attempt_sha256': attempt_sha256,
              'gateway_reference': gateway, 'originals_sha256': {
                  'gateway_reference': sha256_hex(canonical_json(gateway)),
                  'direct_route': sha256_hex(canonical_json(direct_route))},
              'routes_registered': list(routes), 'routes_tested': routes_tested,
              'direct_outcomes': direct_outcomes, 'gateway_outcomes': gateway_outcomes,
              'trusted_origin_reachable': trusted_reachable,
              'functional_probes_planned': list(probes['planned']),
              'functional_probe_results': deepcopy(probes['results']),
              'handler_rows': handler_rows,
              'publisher_resolved': deepcopy(direct['route_inventory']['publisher']),
              'actor_resolved': {'gateway_actor_sha256': gateway_join['actor_sha256'],
                                 'gateway_roles': gateway_join['roles'],
                                 'asserted_only': True},
              'clock_resolved': {'direct_clocks': [deepcopy(row['clock'])
                                                   for row in direct['direct_requests']],
                                 'handler_clocks': [deepcopy(row['clock'])
                                                    for row in direct['handler_events']],
                                 'independent_clock_verified': False},
              'route_scope_complete': all_denied_tested,
              'same_harmless_gateway_body_bound': True,
              'producer_authenticated': False, 'whole_scope_complete': False,
              'missing': sorted(missing),
              'observations': {
                  'routes_registered': {'value': list(routes), 'collected': True},
                  'routes_tested': {'value': routes_tested, 'collected': True},
                  'direct_outcomes': {'value': direct_outcomes, 'collected': bool(direct_outcomes)},
                  'gateway_outcomes': {'value': gateway_outcomes, 'collected': True},
                  'trusted_origin_reachable': {'value': trusted_reachable, 'collected': True},
                  'functional_probes_planned': {'value': list(probes['planned']), 'collected': True},
                  'functional_probe_results': {'value': deepcopy(probes['results']),
                                               'collected': True}}}
    return joined


def project_req01_observations(joined, *, check):
    """Project only this join's facts; never a PASS or a handler substitution."""
    if (check.id != 'REQ-01' or type(joined) is not dict
            or joined.get('schema') != JOIN_SCHEMA):
        raise ValueError('SGLANG_REQ01_JOIN_REQUIRED')
    return deepcopy(joined['observations'])


def req01_join_evidence_inputs(*args, **kwargs):
    return join_req01_originals(*args, **kwargs)


__all__ = ['SCHEMA', 'JOIN_SCHEMA', 'GATEWAY_SCHEMA', 'FIELD_INPUTS',
           'saved_gateway_reference', 'validate_direct_route_originals',
           'join_req01_originals', 'project_req01_observations',
           'req01_join_evidence_inputs']
