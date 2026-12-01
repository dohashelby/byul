"""Owned candidate metadata around a normal request, never report delivery proof."""
from pathlib import Path
import stat

from guard.models import sha256_hex
from .sglang_combined_preparation import validate_session
from .sglang_usage_network_collection import contract as collection_contract
from .sglang_usage_network_sensor import session_paths

CHECK_SLOTS = {'OBS-04': 'obs04', 'OBS-05': 'obs05'}


def contract(env, prepared, check_id):
    validate_session(prepared)
    if (env.engine.name != 'sglang' or env.engine.version != prepared['version']
            or check_id not in CHECK_SLOTS or 'usage_network' not in prepared
            or env.runtime.gpu_count < 1
            or (env.runtime.tp_size, env.runtime.pp_size, env.runtime.dp_size) != (1, 1, 1)):
        raise ValueError('SGLANG_USAGE_NETWORK_CONTROL_SCOPE_INVALID')
    slot = CHECK_SLOTS[check_id]
    selected = prepared['usage_network'][slot]
    settings = session_paths(slot)[0].rsplit('/', 1)[-1]
    digest = selected['assets'][settings]['sha256']
    template = (Path(__file__).with_name('assets') / 'sglang_request_identity_preflight_v1.py.txt').read_text(encoding='utf-8')
    source = template.replace('__GUARD_SESSION__', repr(selected['session'])).replace(
        '__GUARD_SETTINGS__', repr(settings)).replace('__GUARD_SETTINGS_SHA256__', repr(digest))

    def preflight(packet):
        if (type(packet) is not dict or set(packet) != {'schema', 'session', 'settings_sha256', 'uid',
                'directory_identity', 'observer_session_unsealed', 'private_directory_verified'}
                or packet['schema'] != 'guard-sglang-request-control-preflight/1'
                or packet['session'] != selected['session'] or packet['settings_sha256'] != digest
                or type(packet['uid']) is not int or packet['uid'] < 0
                or packet['observer_session_unsealed'] is not True or packet['private_directory_verified'] is not True
                or type(packet['directory_identity']) is not list or len(packet['directory_identity']) != 4
                or any(type(v) is not int or v < 0 for v in packet['directory_identity'])
                or packet['directory_identity'][2] != packet['uid']
                or not stat.S_ISDIR(packet['directory_identity'][3])
                or stat.S_IMODE(packet['directory_identity'][3]) != 0o700):
            raise ValueError('SGLANG_USAGE_NETWORK_PRIVATE_PREFLIGHT_UNVERIFIED')
        return {'session': selected['session'], 'observer_session_unsealed': True,
                'private_directory_verified': True, 'directory_identity': packet['directory_identity']}

    return {'slot': slot, 'collection': collection_contract(env, prepared, slot, 'seal'),
        'preflight_profile': {'inventory_script': source, 'inventory_script_sha256': sha256_hex(source.encode())},
        'validate_preflight': preflight}
