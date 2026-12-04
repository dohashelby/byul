"""Exact fixed text requests and session HMACs; no termination/retry verdict."""
import ast
from pathlib import Path
import re
import stat

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.collectors.lifecycle import _read_request_binding_key as read_key
from .sglang_combined_preparation import validate_session, SLOTS
from .sglang_request_identity_sensor import session_paths, decode_key, fingerprint
from .sglang_request_identity_collection import contract as collection_contract


# Both pinned versions wait two seconds in create_abort_task before checking the active RID.
LIF10_ABORT_OBSERVATION_MS = 2250
LIF10_DISCONNECT_MAX_TOKENS = 512


def sglang_reuse_a_gateway_response_fingerprint(response_headers, private_raw=None, *,
        expected_session, expected_key_sha256=None, response_source_sha256=None):
    """Postreceipt candidate only; never expands Middleware request admission.

    The caller supplies a private, actually owned response header list and
    its original artifact reference. Neither those labels nor this HMAC
    authenticate a Gateway, an actor, isolation or upstream consumption.
    """
    result = {'schema': 'guard-sglang-gateway-response-id-candidate/1',
        'session': expected_session, 'response_source_sha256': response_source_sha256,
        'asgi_request_hmac_sha256': None, 'response_id_candidate_collected': False,
        'request_selection_armed': False, 'same_request_runtime_mapping_verified': False,
        'producer_authenticated': False, 'principal_identity_verified': False,
        'actual_client_receipt_verified': False, 'whole_scope_complete': False, 'gaps': []}
    if (type(expected_session) is not str or re.fullmatch('[0-9a-f]{32}', expected_session) is None):
        raise ValueError('SGLANG_GATEWAY_RESPONSE_SESSION_INVALID')
    if private_raw is None:
        result['gaps'].append('private_session_key_unprovided')
    else:
        session, key, digest = decode_key(private_raw)
        if (session != expected_session or type(expected_key_sha256) is not str
                or re.fullmatch('[0-9a-f]{64}', expected_key_sha256) is None
                or digest != expected_key_sha256):
            raise ValueError('SGLANG_GATEWAY_RESPONSE_PRIVATE_KEY_UNVERIFIED')
    if (type(response_source_sha256) is not str
            or re.fullmatch('[0-9a-f]{64}', response_source_sha256) is None):
        result['gaps'].append('gateway_response_original_reference_unprovided')
    if response_headers is None:
        result['gaps'].append('gateway_response_headers_unprovided')
        return result
    if (type(response_headers) is not list or len(response_headers) > 128
            or any(type(row) not in (list, tuple) or len(row) != 2 or type(row[0]) is not str
                for row in response_headers)):
        raise ValueError('SGLANG_GATEWAY_RESPONSE_HEADERS_INVALID')
    values = [row[1] for row in response_headers if row[0].lower() == 'x-request-id']
    if len(values) != 1:
        result['gaps'].append('gateway_response_request_id_unobserved_or_ambiguous')
        return result
    value, = values
    if (type(value) is not str or len(value) != 32 or any(c not in '0123456789abcdef' for c in value)):
        result['gaps'].append('gateway_response_generated_id_shape_unverified')
        return result
    if not result['gaps']:
        result['asgi_request_hmac_sha256'] = fingerprint(key, 'asgi-header', value.encode('ascii'))
        result['response_id_candidate_collected'] = True
    return result


def _probe_single_dispatch_source(source, reported_sha256):
    """Identify the existing pinned probe, without executing it or its source."""
    from guard.runtime.kubernetes_http import BINDING_PROBE_SHA256

    result = {'source_bound': False, 'probe_source_sha256': reported_sha256,
        'inner_source_sha256': None, 'dispatches_per_prepared_request': None,
        'sdk_used_by_selected_probe': None, 'automatic_redispatch_in_selected_probe': None}
    if (type(source) is not str or len(source.encode('utf-8')) > 128 * 1024
            or type(reported_sha256) is not str or re.fullmatch('[0-9a-f]{64}', reported_sha256) is None
            or sha256_hex(source.encode('utf-8')) != reported_sha256):
        return result
    try:
        tree = ast.parse(source)
        entries = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
            and isinstance(n.func, ast.Name) and n.func.id == 'compile' and len(n.args) == 3
            and isinstance(n.args[0], ast.Constant) and type(n.args[0].value) is str
            and isinstance(n.args[1], ast.Constant) and n.args[1].value == 'guard-stream-probe'
            and isinstance(n.args[2], ast.Constant) and n.args[2].value == 'exec']
        if len(entries) != 1:
            return result
        inner = entries[0].args[0].value
        # Audit the existing fixed watchdog envelope, not an arbitrary caller
        # around a copied probe. This check never runs or changes that envelope.
        prefix = ('import math,os,sys,threading\nlimit=float(sys.argv[1])\n'
            'if not math.isfinite(limit) or not 0 < limit <= 120: sys.exit(124)\n'
            'watchdog=threading.Timer(limit,lambda:os._exit(124))\n'
            'watchdog.daemon=True\nwatchdog.start()\n')
        expected = prefix + "exec(compile(" + repr(inner) + ",\'guard-stream-probe\',\'exec\'),{\'__name__\':\'__main__\'})\n"
        if source != expected or sha256_hex(inner.encode('utf-8')) != BINDING_PROBE_SHA256:
            return result
        inner_tree = ast.parse(inner)
        collect, = [n for n in inner_tree.body if isinstance(n, ast.FunctionDef) and n.name == 'collect']
        worker, = [n for n in collect.body if isinstance(n, ast.FunctionDef) and n.name == 'worker']
        dispatches = [n for n in ast.walk(worker) if isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name)
            and n.func.value.id == 'conn' and n.func.attr == 'request']
        if len(dispatches) != 1:
            return result
        result.update(source_bound=True, inner_source_sha256=BINDING_PROBE_SHA256,
            dispatches_per_prepared_request=1, sdk_used_by_selected_probe=False,
            automatic_redispatch_in_selected_probe=False,
            source_point='collect.worker:HTTPConnection.request', source_line=dispatches[0].lineno)
    except (SyntaxError, ValueError, TypeError):
        return result
    return result


def forbid_nonuse_observation(trials, native, transport, probe_source, policy, attribution):
    """FORBID evidence for the actual selected probe and bounded initial attempt.

    A single normal observation does not prove that app/SDK/Gateway/engine
    retry is disabled. Missing layer/route/configuration receipts stay missing.
    """
    from guard.executors.kubernetes_retry_nonoccurrence import validate_declared_policy

    validate_declared_policy(policy)
    result = {'schema': 'guard-sglang-forbid-nonuse-candidate/1', 'policy_mode': policy['retry_policy_mode'],
        'policy_limits': policy['retry_limits'], 'policy_values_inferred_or_filled': False,
        'policy_subset_sha256': sha256_hex(canonical_json(policy)),
        'full_policy_authority_ref_supplied_by_this_observation': False,
        'environment_ref': (native or {}).get('environment_ref'),
        'target_sha256': (native or {}).get('target_sha256'),
        'transport_binding_sha256': transport.get('binding_sha256'),
        'selected_probe_source': _probe_single_dispatch_source(probe_source, transport.get('probe_source_sha256')),
        'selected_probe_one_initial_dispatch_observed': False, 'same_attempt_initial_assignment_count': None,
        'same_attempt_additional_assignments_observed': None, 'request_source_references': None,
        'layer_scope': {'application': 'guard-owned probe only; external application config unverified',
            'sdk': 'selected probe implementation only; other SDK paths unverified',
            'gateway': 'same-request route and retry config receipt unavailable',
            'engine': 'selected marker/attempt window only; disabled-config and other retry identities unverified'},
        'required_runtime_evidence': ['Actual path/active configuration per app, SDK, Gateway and engine layer',
            'Same request/family/attempt and source/code/image/process binding for that path',
            'Disabled or not-in-path evidence from actual runtime/source, not an omitted value or declaration',
            'Coverage for new external IDs, outside-ASGI retries and every applicable trigger'],
        'nonoccurrence_can_use_disabled_configuration_without_forcing_retry': True,
        'retry_nonoccurrence_verified': False, 'automatic_retry_verified': False,
        'producer_authenticated': False, 'whole_scope_complete': False, 'missing': []}
    if policy['retry_policy_mode'] != 'FORBID':
        result['missing'].append('FORBID_POLICY_REQUIRED_FOR_NONUSE_SCOPE')
        return result
    source = result['selected_probe_source']
    if not source['source_bound']:
        result['missing'].append('SELECTED_PROBE_NONREDISPATCH_SOURCE_UNVERIFIED')
    if (len(trials) == 1 and trials[0]['case_id'] == 'before' and attribution
            and attribution.get('all_normal_boundaries_observed') is True
            and attribution.get('external_request_hmac_sha256') == trials[0]['external_request_hmac_sha256']
            and attribution.get('asgi_invocation_hmac_sha256') == trials[0].get('attempt_invocation_hmac_sha256')
            and transport.get('profile') == 'kubernetes-candidate-request-control/1'
            and transport.get('collection_gap') is False and transport.get('cleanup_errors') == []
            and len(transport.get('requests', [])) == 1):
        row = transport['requests'][0]
        if (row.get('id') == 'lif10-before' and row.get('outcome') == 200
                and row.get('capture_complete') is True and row.get('binding_verified_before_after') is True):
            matches = [a for r in (native or {}).get('projection', {}).get('recordings', [])
                if r['summary'].get('recording_closed') is True and r['summary'].get('physical_process_binding_verified') is True
                for a in r['summary']['assignments'] if a['source_verified'] is True and a['scope_identity_matched'] is True
                and a['asgi_request_hmac_sha256'] == attribution['external_request_hmac_sha256']
                and a['asgi_invocation_hmac_sha256'] == attribution['asgi_invocation_hmac_sha256']]
            result.update(same_attempt_initial_assignment_count=len(matches),
                same_attempt_additional_assignments_observed=max(0, len(matches) - 1),
                request_source_references=attribution['stages'])
            result['selected_probe_one_initial_dispatch_observed'] = source['source_bound'] and len(matches) == 1
    if not result['selected_probe_one_initial_dispatch_observed']:
        result['missing'].append('SOURCE_BOUND_SINGLE_INITIAL_PROBE_UNVERIFIED')
    result['missing'].extend(['APP_SDK_GATEWAY_ENGINE_EFFECTIVE_RETRY_CONFIG_UNVERIFIED',
        'SAME_REQUEST_GATEWAY_ROUTE_UNVERIFIED', 'WHOLE_RETRY_SUBJECT_AND_TRIGGER_COVERAGE_UNVERIFIED'])
    return result


def contract(env, prepared, slot, prepared_path, normal_only=False):
    if type(normal_only) is not bool or normal_only and slot not in {'lif12', 'req12'}:
        raise ValueError('SGLANG_REQUEST_NORMAL_SCOPE_INVALID')
    validate_session(prepared)
    if (env.engine.name != 'sglang' or env.engine.version != prepared['version'] or slot not in SLOTS
            or env.runtime.gpu_count < 1 or (env.runtime.tp_size, env.runtime.pp_size, env.runtime.dp_size) != (1, 1, 1)):
        raise ValueError('SGLANG_REQUEST_CONTROL_SCOPE_INVALID')
    identity = prepared['request_identity'][slot]
    settings, filename = session_paths(slot)
    settings_name = settings.rsplit('/', 1)[-1]
    cases = ('before',) if normal_only else (('before', 'disconnect', 'after') if slot == 'lif10'
        else ('before', 'repeat', 'disconnect', 'replacement', 'after'))

    def header(case, token):
        if case not in cases or type(token) is not str or re.fullmatch('[0-9a-f]{32}', token) is None:
            raise ValueError('SGLANG_REQUEST_CONTROL_CASE_INVALID')
        group = ('normal' if case in {'before', 'repeat'} else 'shared' if case in {'disconnect', 'replacement'} else 'after') if slot != 'lif10' else case
        return 'byul-' + slot + '-' + token + '-' + group

    def request(case, token, model, url):
        rid = header(case, token)
        close = case == 'disconnect'
        value = {'id': 'lif10-' + case, 'method': 'POST', 'mode': 'sse' if close else 'json',
            'url': url + '/v1/completions', 'headers': {'X-Request-Id': rid},
            'body': {'model': model, 'prompt': 'hello', 'max_tokens': 8 if close else 1, 'temperature': 0, 'stream': close}}
        if slot in {'lif12', 'req12'}:
            value['headers']['X-Byul-Request-Attempt'] = f'byul-{slot}-{token}-{case}'
        if close and slot == 'lif10':
            value['body'].update(max_tokens=LIF10_DISCONNECT_MAX_TOKENS, ignore_eos=True)
        if close:
            value['read_profile'] = {'profile': 'slow-reader-v1', 'chunk_bytes': 1, 'interval_ms': 1, 'close_after_reads': 1}
        return value

    def normal_shape(response, model):
        if (response['outcome'] != 200 or response.get('capture_complete') is not True or response.get('eof') is not True
                or response.get('utf8_valid') is not True or response.get('body_truncated') is True or type(response.get('body')) is not str):
            return False
        try:
            body = strict_json(response['body'].encode(), limit=128 * 1024)
        except ValueError:
            return False
        return (type(body) is dict and body.get('model') == model and type(body.get('choices')) is list
                and len(body['choices']) == 1 and type(body['choices'][0]) is dict and type(body['choices'][0].get('text')) is str)

    def fingerprints(case, token):
        request_id = header(case, token)
        path = Path(prepared_path).absolute().parent / filename
        if any(p.is_symlink() for p in (path, *path.parents)):
            raise ValueError('SGLANG_REQUEST_CONTROL_PRIVATE_KEY_UNVERIFIED')
        raw = read_key(path)
        session, key, digest = decode_key(raw)
        if (session != identity['session'] or digest != prepared['private_files'][filename]['sha256']
                or len(raw) != prepared['private_files'][filename]['bytes']):
            raise ValueError('SGLANG_REQUEST_CONTROL_PRIVATE_KEY_UNVERIFIED')
        values = {'external_request_hmac_sha256': fingerprint(key, 'asgi-header', request_id.encode())}
        if slot in {'lif12', 'req12'}:
            attempt = f'byul-{slot}-{token}-{case}'.encode()
            values['expected_attempt_hmac_sha256'] = fingerprint(key, 'asgi-attempt', attempt)
        return values

    source = (Path(__file__).with_name('assets') / 'sglang_request_identity_preflight_v1.py.txt').read_text(encoding='utf-8')
    settings_sha = identity['assets'][settings_name]['sha256']
    source = source.replace('__GUARD_SESSION__', repr(identity['session'])).replace('__GUARD_SETTINGS__', repr(settings_name)).replace(
        '__GUARD_SETTINGS_SHA256__', repr(settings_sha))

    def preflight(packet):
        if (type(packet) is not dict or set(packet) != {'schema', 'session', 'settings_sha256', 'uid', 'directory_identity',
                'observer_session_unsealed', 'private_directory_verified'}
                or packet['schema'] != 'guard-sglang-request-control-preflight/1' or packet['session'] != identity['session']
                or packet['settings_sha256'] != settings_sha or type(packet['uid']) is not int or packet['uid'] < 0
                or packet['observer_session_unsealed'] is not True or packet['private_directory_verified'] is not True
                or type(packet['directory_identity']) is not list or len(packet['directory_identity']) != 4
                or any(type(v) is not int or v < 0 for v in packet['directory_identity'])
                or packet['directory_identity'][2] != packet['uid'] or not stat.S_ISDIR(packet['directory_identity'][3])
                or stat.S_IMODE(packet['directory_identity'][3]) != 0o700):
            raise ValueError('SGLANG_REQUEST_CONTROL_PRIVATE_PREFLIGHT_UNVERIFIED')
        return {'private_directory_verified': True, 'observer_session_unsealed': True,
                'directory_identity': packet['directory_identity']}

    return {'http': {'cases': cases, 'request': request, 'normal_shape': normal_shape},
        'forbid_nonuse_observation': forbid_nonuse_observation if slot == 'lif12' and normal_only else None,
        'fingerprints': fingerprints, 'preflight_profile': {'inventory_script': source, 'inventory_script_sha256': sha256_hex(source.encode())},
        'validate_preflight': preflight, 'collection': collection_contract(env, prepared, slot, 'seal'),
        'post_disconnect_observation_ms': LIF10_ABORT_OBSERVATION_MS if slot == 'lif10' else 0}
