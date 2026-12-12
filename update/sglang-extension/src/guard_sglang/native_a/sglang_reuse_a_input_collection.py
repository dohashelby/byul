"""Existing bounded reader ABI, private input source/parser, no transport."""
from copy import deepcopy
from functools import partial
from pathlib import Path
from guard.models import sha256_hex
from .sglang_reuse_a_identity_collection import parse_files, READER_TEMPLATE_SHA256
from .sglang_reuse_a_input_preparation import validate_session
from .sglang_reuse_a_input_sources import release
from .sglang_reuse_a_input_recording import parse_recording
from .sglang_reuse_a_input_path_sensor import session_paths

SCHEMA = 'guard-sglang-owned-a-input-recording-capture/1'


def project_input_capture(packet, *, prepared, action):
    validate_session(prepared)
    settings = Path(session_paths(prepared['slot'])[0]).name
    records = parse_files(packet, session=prepared['session'],
        settings_sha256=prepared['assets'][settings]['sha256'], action=action, capture_schema=SCHEMA,
        recording_parser=partial(parse_recording, prepared=prepared))
    return {'schema': 'guard-sglang-owned-a-input-capture-projection/1',
        'slot': prepared['slot'], 'session': prepared['session'], 'recordings': records,
        'all_current_process_contexts_verified': all(r['summary']['physical_process_binding_verified'] for r in records),
        'gaps': sorted({g for r in records for g in r['summary']['gaps']} | {
            'input_policy_trial_target_and_installed_source_unverified',
            'actual_token_values_and_final_code_revision_unverified', 'native_producer_unregistered'}),
        'producer_authenticated': False, 'actual_worker_consumption_verified': False,
        'runtime_qualified': False, 'gpu_execution': False, 'whole_check_complete': False}


def input_capture_contract(prepared, *, reader_template, action='seal'):
    validate_session(prepared)
    if type(action) is not str or action not in {'read', 'seal'}:
        raise ValueError('SGLANG_INPUT_CAPTURE_ACTION_INVALID')
    if type(reader_template) is not bytes or sha256_hex(reader_template) != READER_TEMPLATE_SHA256:
        raise ValueError('SGLANG_INPUT_CAPTURE_READER_UNVERIFIED')
    settings = Path(session_paths(prepared['slot'])[0]).name
    source = reader_template.decode()
    for token, value in {'__GUARD_SESSION__': prepared['session'],
            '__GUARD_SETTINGS_SHA256__': prepared['assets'][settings]['sha256'],
            '__GUARD_ACTION__': action, '__GUARD_SETTINGS_NAME__': settings,
            '__GUARD_CAPTURE_SCHEMA__': SCHEMA}.items():
        if source.count(token) != 1:
            raise ValueError('SGLANG_INPUT_CAPTURE_READER_UNVERIFIED')
        source = source.replace(token, repr(value))
    return {'component': prepared['slot'], 'reader_source': source,
        'reader_source_sha256': sha256_hex(source.encode()), 'template_sha256': READER_TEMPLATE_SHA256,
        'required_installed_sources': release(prepared['version'])['sources'],
        'required_assets': deepcopy(prepared['assets']), 'required_private_files': deepcopy(prepared['private_files']),
        'project': partial(project_input_capture, prepared=deepcopy(prepared), action=action),
        'current_target_and_assets_verified': False, 'producer_authenticated': False}
