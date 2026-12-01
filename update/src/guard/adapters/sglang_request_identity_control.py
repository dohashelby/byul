"""Exact fixed text requests and session HMACs; no termination/retry verdict."""
from pathlib import Path
import re
import stat

from guard.models import sha256_hex
from guard.runtime.bounded import strict_json
from guard.collectors.lifecycle import _read_request_binding_key as read_key
from .sglang_combined_preparation import validate_session, SLOTS
from .sglang_request_identity_sensor import session_paths, decode_key, fingerprint
from .sglang_request_identity_collection import contract as collection_contract


def contract(env, prepared, slot, prepared_path):
    validate_session(prepared)
    if (env.engine.name != 'sglang' or env.engine.version != prepared['version'] or slot not in SLOTS
            or env.runtime.gpu_count < 1 or (env.runtime.tp_size, env.runtime.pp_size, env.runtime.dp_size) != (1, 1, 1)):
        raise ValueError('SGLANG_REQUEST_CONTROL_SCOPE_INVALID')
    identity = prepared['request_identity'][slot]
    settings, filename = session_paths(slot)
    settings_name = settings.rsplit('/', 1)[-1]
    cases = ('before', 'disconnect', 'after') if slot == 'lif10' else ('before', 'repeat', 'disconnect', 'replacement', 'after')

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

    def header_fingerprint(case, token):
        path = Path(prepared_path).absolute().parent / filename
        if any(p.is_symlink() for p in (path, *path.parents)):
            raise ValueError('SGLANG_REQUEST_CONTROL_PRIVATE_KEY_UNVERIFIED')
        raw = read_key(path)
        session, key, digest = decode_key(raw)
        if (session != identity['session'] or digest != prepared['private_files'][filename]['sha256']
                or len(raw) != prepared['private_files'][filename]['bytes']):
            raise ValueError('SGLANG_REQUEST_CONTROL_PRIVATE_KEY_UNVERIFIED')
        return fingerprint(key, 'asgi-header', header(case, token).encode())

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
        'fingerprint': header_fingerprint, 'preflight_profile': {'inventory_script': source, 'inventory_script_sha256': sha256_hex(source.encode())},
        'validate_preflight': preflight, 'collection': collection_contract(env, prepared, slot, 'seal')}
