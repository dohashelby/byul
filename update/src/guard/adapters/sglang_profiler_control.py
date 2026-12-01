"""Source-reviewed bounded control requests; GPU/backend truth remains separate."""
from pathlib import Path
import stat

from guard.models import sha256_hex
from .sglang_profiler_preparation import validate_session
from .sglang_profiler_collection import contract as collection_contract


def contract(env, prepared):
    bundle = prepared
    if type(prepared) is dict and prepared.get('schema') in {
            'guard-sglang-combined-candidate-session/1', 'guard-sglang-combined-candidate-session/2',
            'guard-sglang-combined-candidate-session/3', 'guard-sglang-combined-candidate-session/4',
            'guard-sglang-combined-candidate-session/5', 'guard-sglang-combined-candidate-session/6', 'guard-sglang-combined-candidate-session/7',
            'guard-sglang-combined-candidate-session/8','guard-sglang-combined-candidate-session/9','guard-sglang-combined-candidate-session/10','guard-sglang-combined-candidate-session/11','guard-sglang-combined-candidate-session/12'}:
        from .sglang_combined_preparation import validate_session as validate_combined
        validate_combined(prepared)
        prepared = prepared['profiler']
    else:
        validate_session(prepared)
    if (env.engine.name != 'sglang' or env.engine.version != prepared['version'] or env.runtime.gpu_count < 1
            or (env.runtime.tp_size, env.runtime.pp_size, env.runtime.dp_size) != (1, 1, 1)):
        raise ValueError('SGLANG_PROFILER_CONTROL_ENVIRONMENT_UNSUPPORTED')
    session = prepared['session']

    def start_body(slot):
        if slot not in {'start', 'next-start'}:
            raise ValueError('SGLANG_PROFILER_CONTROL_SLOT_UNSUPPORTED')
        return {'output_dir': '/guard-profiler-traces/' + session,
                'profile_id': 'guard-' + session + ('-first' if slot == 'start' else '-next'),
                'activities': ['GPU'], 'with_stack': False, 'record_shapes': False, 'merge_profiles': False}

    def response(slot, raw):
        expected = (b'Start profiling.\n' if slot in {'start', 'next-start'}
                    else b'Stop profiling. This will take some time.\n')
        return type(raw) is bytes and raw == expected

    template = (Path(__file__).parent / 'assets/sglang_profiler_control_preflight_v1.py.txt').read_text(encoding='utf-8')
    source = template.replace('__GUARD_SESSION__', repr(session)).replace('__GUARD_SETTINGS_SHA256__',
        repr(prepared['assets']['profiler-settings.json']['sha256']))

    def preflight(packet):
        if (type(packet) is not dict or set(packet) != {'schema', 'session', 'settings_sha256', 'uid',
                'trace_root_identity', 'trace_session_absent', 'observer_session_unsealed', 'private_directories_verified'}
                or packet['schema'] != 'guard-sglang-profiler-control-preflight/1' or packet['session'] != session
                or packet['settings_sha256'] != prepared['assets']['profiler-settings.json']['sha256']
                or type(packet['uid']) is not int or packet['uid'] < 0
                or any(packet[key] is not True for key in ('trace_session_absent', 'observer_session_unsealed', 'private_directories_verified'))
                or type(packet['trace_root_identity']) is not list or len(packet['trace_root_identity']) != 4
                or any(type(v) is not int or v < 0 for v in packet['trace_root_identity'])
                or packet['trace_root_identity'][2] != packet['uid'] or not stat.S_ISDIR(packet['trace_root_identity'][3])
                or stat.S_IMODE(packet['trace_root_identity'][3]) != 0o700):
            raise ValueError('SGLANG_PROFILER_PRIVATE_PREFLIGHT_UNVERIFIED')
        return {'private_directories_verified': True, 'trace_root_identity': packet['trace_root_identity'],
                'trace_session_absent': True, 'observer_session_unsealed': True}

    return {'http': {'start_body': start_body, 'control_response': response},
        'preflight_profile': {'inventory_script': source, 'inventory_script_sha256': sha256_hex(source.encode())},
        'validate_preflight': preflight, 'collection': collection_contract(env, bundle, 'seal')}
