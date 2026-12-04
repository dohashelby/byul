"""Fixed rid body challenges and private HMAC/projection closures."""
from pathlib import Path
import re
import stat

from guard.collectors.lifecycle import _read_request_binding_key as read_key
from guard.models import sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_combined_preparation import validate_session
from .sglang_log_integrity_collection import contract as collection_contract
from .sglang_log_integrity_projection import project_capture
from .sglang_log_integrity_sensor import PREFIX, KEY_FILE, fingerprint
from .sglang_request_identity_sensor import decode_key

SUFFIXES = {'before': '_before', 'multiline': '_multiline\nGUARD_LINE_TWO', 'cr': '_cr\rGUARD_CR',
    'crlf': '_crlf\r\nGUARD_CRLF',
    'reserved': '_reserved|principal=guard-probe|status=probe|level=ERROR|source=guard-probe',
    'html': '_html<script>guard_probe</script><tr data-event-index="fake">guard</tr>', 'after': '_after'}


def contract(env, prepared, prepared_path, normal_only=False):
    validate_session(prepared)
    if (env.engine.name != 'sglang' or env.engine.version != prepared['version']
            or 'log_integrity' not in prepared or env.runtime.gpu_count < 1
            or (env.runtime.tp_size, env.runtime.pp_size, env.runtime.dp_size) != (1, 1, 1)):
        raise ValueError('SGLANG_LOG_CONTROL_SCOPE_INVALID')
    selected = prepared['log_integrity']
    collection = collection_contract(env, prepared, 'seal')
    original_launch = collection['verify_launch']

    def launch(target, container):
        original_launch(target, container)
        argv = container['args']
        settings = {}
        selected_flags = {'--log-requests', '--log-requests-format', '--log-requests-level', '--log-requests-target'}
        for index, arg in enumerate(argv):
            flag, equals, value = arg.partition('=')
            normalized = flag.replace('_', '-')
            if normalized not in selected_flags: continue
            if normalized in settings: raise ValueError('SGLANG_LOG_SETTINGS_UNVERIFIED')
            if normalized == '--log-requests':
                if arg != '--log-requests': raise ValueError('SGLANG_LOG_SETTINGS_UNVERIFIED')
                settings[normalized] = True
            else:
                if not equals:
                    if index + 1 >= len(argv) or argv[index + 1].startswith('--'):
                        raise ValueError('SGLANG_LOG_SETTINGS_UNVERIFIED')
                    value = argv[index + 1]
                settings[normalized] = value
                if normalized == '--log-requests-target' and not equals and index + 2 < len(argv) and not argv[index + 2].startswith('--'):
                    raise ValueError('SGLANG_LOG_SETTINGS_UNVERIFIED')
        header_logging = [row for row in container.get('env', [])
                          if row.get('name') == 'SGLANG_LOG_REQUEST_HEADERS']
        named_request_id_only = normal_only is True and header_logging == [
            {'name': 'SGLANG_LOG_REQUEST_HEADERS', 'value': 'x-request-id'}]
        if (settings.get('--log-requests') is not True or settings.get('--log-requests-format') != 'json'
                or settings.get('--log-requests-level') != '0'
                or settings.get('--log-requests-target', 'stdout') != 'stdout'
                or (header_logging and not named_request_id_only)):
            raise ValueError('SGLANG_LOG_SETTINGS_UNVERIFIED')
    collection['verify_launch'] = launch

    def rid(case, token):
        if type(case) is not str or case not in SUFFIXES or type(token) is not str or re.fullmatch('[0-9a-f]{32}', token) is None:
            raise ValueError('SGLANG_LOG_CONTROL_CASE_INVALID')
        return PREFIX + token + SUFFIXES[case]

    def key():
        path = Path(prepared_path).absolute().parent / KEY_FILE
        if any(p.is_symlink() for p in (path, *path.parents)):
            raise ValueError('SGLANG_LOG_CONTROL_KEY_UNVERIFIED')
        raw = read_key(path)
        session, private, digest = decode_key(raw)
        if (session != selected['session'] or digest != prepared['private_files'][KEY_FILE]['sha256']
                or len(raw) != prepared['private_files'][KEY_FILE]['bytes']):
            raise ValueError('SGLANG_LOG_CONTROL_KEY_UNVERIFIED')
        return private

    def request(case, token, model, url):
        return {'id': 'obs09-' + case, 'method': 'POST', 'mode': 'json', 'url': url + '/v1/completions',
            'headers': {}, 'body': {'model': model, 'prompt': 'guard log control', 'max_tokens': 1,
                                  'temperature': 0, 'rid': rid(case, token)}}

    def response(raw, model, case, token):
        shape, matched = False, False
        if (raw['outcome'] == 200 and raw.get('capture_complete') is True and raw.get('eof') is True
                and raw.get('utf8_valid') is True and raw.get('body_truncated') is not True
                and type(raw.get('body')) is str):
            try:
                value = strict_json(raw['body'].encode(), limit=131072)
                shape = (type(value) is dict and value.get('model') == model
                    and type(value.get('choices')) is list and len(value['choices']) == 1
                    and type(value['choices'][0]) is dict and type(value['choices'][0].get('text')) is str)
                matched = shape and value.get('id') == rid(case, token)
            except (ValueError, TypeError):
                pass
        return {'normal_shape_verified': shape, 'response_id_matches_body': matched}

    source = (Path(__file__).with_name('assets') / 'sglang_request_identity_preflight_v1.py.txt').read_text(encoding='utf-8')
    settings_sha = selected['assets']['log-integrity-settings.json']['sha256']
    source = source.replace('__GUARD_SESSION__', repr(selected['session'])).replace(
        '__GUARD_SETTINGS__', repr('log-integrity-settings.json')).replace('__GUARD_SETTINGS_SHA256__', repr(settings_sha))

    def preflight(packet):
        if (type(packet) is not dict or set(packet) != {'schema', 'session', 'settings_sha256', 'uid', 'directory_identity',
                'observer_session_unsealed', 'private_directory_verified'}
                or packet['schema'] != 'guard-sglang-request-control-preflight/1' or packet['session'] != selected['session']
                or packet['settings_sha256'] != settings_sha or type(packet['uid']) is not int or packet['uid'] < 0
                or packet['observer_session_unsealed'] is not True or packet['private_directory_verified'] is not True
                or type(packet['directory_identity']) is not list or len(packet['directory_identity']) != 4
                or any(type(v) is not int or v < 0 for v in packet['directory_identity'])
                or packet['directory_identity'][2] != packet['uid'] or not stat.S_ISDIR(packet['directory_identity'][3])
                or stat.S_IMODE(packet['directory_identity'][3]) != 0o700):
            raise ValueError('SGLANG_LOG_CONTROL_PREFLIGHT_UNVERIFIED')
        # Verify the local private key as part of preflight, before any HTTP.
        key()
        return {'private_directory_verified': True, 'observer_session_unsealed': True,
                'directory_identity': packet['directory_identity']}

    return {'http': {'cases': tuple(SUFFIXES), 'request': request, 'response': response},
        'fingerprint': lambda case, token: fingerprint(key(), rid(case, token)),
        'project_capture': lambda raw, window: project_capture(raw, window, key()),
        'preflight_profile': {'inventory_script': source, 'inventory_script_sha256': sha256_hex(source.encode())},
        'validate_preflight': preflight, 'collection': collection}
