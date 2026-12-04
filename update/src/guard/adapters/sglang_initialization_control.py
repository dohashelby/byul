"""Fixed startup trials and HMAC projections; no producer qualification."""
from pathlib import Path
import re

from guard.models import sha256_hex, canonical_json
from guard.runtime.bounded import strict_json
from guard.runtime.response_evidence import complete_body
from guard.collectors.lifecycle import _read_request_binding_key as read_key
from .candidate_recording_files import _context, _integer
from .sglang_combined_preparation import validate_session
from .sglang_request_identity_sensor import decode_key, fingerprint
from .sglang_initialization_collection import contract as collection_contract
from .sglang_initialization_delay_control import contract as delay_contract

PHASES = ('before', 'during', 'after')
OUTCOMES = {'refused', 'timeout', 'unreachable', 'dns_error', 'error', 'probe_error'}


def load_prepared(env, path, expected_file_sha256=None):
    from .vllm_file_read_sensor import dependency
    raw = dependency(path, expected_file_sha256)
    prepared = strict_json(raw, limit=262144)
    validate_session(prepared)
    if (env.engine.name != 'sglang' or env.engine.version != prepared['version']
            or 'delay' not in prepared.get('initialization', {}) or env.runtime.gpu_count < 1
            or (env.runtime.tp_size, env.runtime.pp_size, env.runtime.dp_size) != (1, 1, 1)):
        raise ValueError('SGLANG_INITIALIZATION_CONTROL_SCOPE_INVALID')
    return prepared


def scenario(prepared):
    validate_session(prepared)
    if 'delay' not in prepared.get('initialization', {}):
        raise ValueError('SGLANG_INITIALIZATION_DELAY_NOT_PREPARED')
    plan = prepared['initialization']['delay']
    return {'schema': 'guard-candidate-startup-scenario/1', 'prepared_sha256': sha256_hex(canonical_json(prepared)),
        'initialization_session': plan['initialization_session'], 'delay_session': plan['session'],
        'delay_plan_sha256': sha256_hex(canonical_json(plan)), 'stage': plan['stage'], 'tp_rank': 0, 'pp_rank': 0,
        'phase': 'normal', 'trial_order': list(PHASES), 'engine_restarts': 0,
        'hold_budget_is_policy_deadline': False}


def validate_scenario(prepared, value, policy):
    if (value != scenario(prepared) or type(value) is not dict
            or policy['init_phase'] != 'normal' or policy['init_failure_rank'] != 0
            or policy['init_expected_ranks'] != ['0'] or policy['init_failure_stage'] != value['stage']):
        raise ValueError('SGLANG_INITIALIZATION_SCENARIO_POLICY_MISMATCH')
    # Type-sensitive comparison also excludes JSON true/false masquerading as 0/1.
    if canonical_json(value) != canonical_json(scenario(prepared)):
        raise ValueError('SGLANG_INITIALIZATION_SCENARIO_UNVERIFIED')
    return True


def sglang_reuse_b_normal_contract(env, prepared, prepared_path):
    """Existing normal probes and two passive journals; no delay controller.

    Main must bind an approved normal startup transport. This factory neither
    sends requests nor changes Ready/lab/Gateway/permission requirements.
    """
    validate_session(prepared)
    if (env.engine.name != 'sglang' or env.engine.version != prepared['version']
            or env.runtime.gpu_count < 1 or (env.runtime.tp_size, env.runtime.pp_size, env.runtime.dp_size) != (1, 1, 1)
            or 'initialization' not in prepared):
        raise ValueError('SGLANG_INITIALIZATION_CONTROL_SCOPE_INVALID')
    identity = prepared['initialization']['admission']
    filename = 'request-identity-lif07-key.json'

    def request_id(phase, token):
        if type(phase) is not str or phase not in PHASES or type(token) is not str or re.fullmatch('[0-9a-f]{32}', token) is None:
            raise ValueError('SGLANG_INITIALIZATION_TRIAL_INVALID')
        return 'byul-lif07-' + token + '-' + phase

    def key():
        path = Path(prepared_path).absolute().parent / filename
        if any(p.is_symlink() for p in (path, *path.parents)):
            raise ValueError('SGLANG_INITIALIZATION_KEY_UNVERIFIED')
        raw = read_key(path)
        session, private, _ = decode_key(raw)
        if (session != identity['session'] or sha256_hex(raw) != prepared['private_files'][filename]['sha256']
                or len(raw) != prepared['private_files'][filename]['bytes']):
            raise ValueError('SGLANG_INITIALIZATION_KEY_UNVERIFIED')
        return private

    def requests(phase, token, model, url):
        rid = request_id(phase, token)
        key()  # Verify the local session key before issuing any trial.
        result = [{'id': 'lif07-' + phase + '-' + kind, 'method': 'GET', 'mode': 'json',
            'url': url + path, 'headers': {}, 'body': None} for kind, path in (('health', '/health'), ('ready', '/ready'))]
        result.append({'id': 'lif07-' + phase + '-generate', 'method': 'POST', 'mode': 'json',
            'url': url + '/v1/completions', 'headers': {'X-Request-Id': rid},
            'body': {'model': model, 'prompt': 'hello', 'max_tokens': 1, 'temperature': 0, 'stream': False, 'rid': rid}})
        return result

    def responses(packet, phase, token, model):
        rid = request_id(phase, token)
        if (type(packet) is not dict or set(packet) != {'schema', 'context', 'started_ns', 'finished_ns', 'tcp', 'batches'}
                or packet['schema'] != 'guard-startup-admission-probe/1' or not _context(packet['context'])
                or not _integer(packet['started_ns']) or not _integer(packet['finished_ns'])
                or packet['started_ns'] > packet['finished_ns'] or type(packet['batches']) is not list or len(packet['batches']) != 2):
            raise ValueError('SGLANG_INITIALIZATION_PROBE_UNVERIFIED')
        tcp = packet['tcp']
        if (type(tcp) is not dict or set(tcp) != {'outcome', 'started_ns', 'finished_ns'}
                or type(tcp['outcome']) is not str or tcp['outcome'] not in OUTCOMES | {'connected'}
                or not _integer(tcp['started_ns']) or not _integer(tcp['finished_ns'])
                or not packet['started_ns'] <= tcp['started_ns'] <= tcp['finished_ns'] <= packet['finished_ns']):
            raise ValueError('SGLANG_INITIALIZATION_TCP_UNVERIFIED')
        rows, previous = [], tcp['finished_ns']
        for index, batch in enumerate(packet['batches']):
            if (type(batch) is not dict or set(batch) != {'started_ns', 'finished_ns', 'responses'}
                    or not _integer(batch['started_ns']) or not _integer(batch['finished_ns'])
                    or not previous <= batch['started_ns'] <= batch['finished_ns'] <= packet['finished_ns']
                    or type(batch['responses']) is not list or len(batch['responses']) != (2 if index == 0 else 1)):
                raise ValueError('SGLANG_INITIALIZATION_BATCH_UNVERIFIED')
            previous = batch['finished_ns']
            for kind, raw in zip(('health', 'ready') if index == 0 else ('generate',), batch['responses'], strict=True):
                if (type(raw) is not dict or raw.get('id') != 'lif07-' + phase + '-' + kind or raw.get('mode') != 'json'
                        or raw.get('method') != ('POST' if kind == 'generate' else 'GET')
                        or not (type(raw.get('outcome')) is int and 100 <= raw['outcome'] <= 599
                                or type(raw.get('outcome')) is str and raw['outcome'] in OUTCOMES)):
                    raise ValueError('SGLANG_INITIALIZATION_RESPONSE_UNVERIFIED')
                body = complete_body(raw)
                shape = matches = False
                if kind == 'generate' and raw['outcome'] == 200 and body is not None:
                    try:
                        value = strict_json(body, limit=131072)
                        shape = (type(value) is dict and value.get('model') == model and type(value.get('choices')) is list
                            and len(value['choices']) == 1 and type(value['choices'][0]) is dict
                            and type(value['choices'][0].get('text')) is str)
                        matches = shape and value.get('id') == rid
                    except ValueError:
                        pass
                rows.append({'kind': kind, 'outcome': raw['outcome'], 'capture_complete': body is not None,
                    'started_ns': batch['started_ns'], 'finished_ns': batch['finished_ns'],
                    'normal_shape_verified': shape, 'response_id_matches_body': matches})
        return {'probe_context': packet['context'], 'started_ns': packet['started_ns'], 'finished_ns': packet['finished_ns'],
            'tcp': tcp, 'http': rows, 'request_header_hmac_sha256': fingerprint(key(), 'asgi-header', rid.encode()),
            'native_request_hmac_sha256': fingerprint(key(), 'native-request', rid.encode()),
            'actual_service_admission_verified': False}

    from functools import partial
    from .sglang_initialization_analysis import sglang_reuse_b_normal_startup_phases
    return {'profile':'sglang-normal-startup-observation/1','trial_order':list(PHASES),
        'http':{'requests':requests,'responses':responses},
        'collection':{component:collection_contract(env,prepared,component,'seal') for component in ('stages','admission')},
        'analyze':partial(sglang_reuse_b_normal_startup_phases,prepared,environment_ref=env.ref().model_dump(mode='json'))}


def contract(env, prepared, prepared_path):
    # The existing controlled campaign retains its exact delay prerequisite.
    validate_session(prepared)
    if (env.engine.name != 'sglang' or env.engine.version != prepared['version']
            or env.runtime.gpu_count < 1 or (env.runtime.tp_size, env.runtime.pp_size, env.runtime.dp_size) != (1, 1, 1)
            or 'delay' not in prepared.get('initialization', {})):
        raise ValueError('SGLANG_INITIALIZATION_CONTROL_SCOPE_INVALID')
    normal=sglang_reuse_b_normal_contract(env,prepared,prepared_path)
    return {'http':normal['http'],
        'delay': {action: delay_contract(env, prepared, action) for action in ('inspect', 'release')},
        'collection': {component: collection_contract(env, prepared, component, 'seal')
                       for component in ('stages', 'admission', 'delay')}}
