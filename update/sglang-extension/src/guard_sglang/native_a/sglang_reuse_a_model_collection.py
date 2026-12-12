"""Current private REQ-05 reader, without inventing actor or artifact authority."""
from copy import deepcopy
from functools import partial
from guard.models import sha256_hex
from .sglang_reuse_a_identity_collection import parse_files, READER_TEMPLATE_SHA256
from .sglang_reuse_a_model_grant_originals import receiving_path_pins, validate_grant_binding
from .sglang_reuse_a_model_preparation import validate_session
from .sglang_reuse_a_model_recording import parse_recording
from .sglang_reuse_a_model_sources import release

SCHEMA = 'guard-sglang-owned-a-model-recording-capture/1'


def project_model_capture(packet, *, prepared, action, grant_binding=None):
    validate_session(prepared)
    records = parse_files(packet, session=prepared['session'],
        settings_sha256=prepared['assets']['model-selection-settings.json']['sha256'], action=action,
        capture_schema=SCHEMA, recording_parser=partial(parse_recording, prepared=prepared))
    binding = None if grant_binding is None else validate_grant_binding(grant_binding)
    if binding is not None and binding['version'] != prepared['version']:
        raise ValueError('SGLANG_MODEL_GRANT_BINDING_VERSION_UNMATCHED')
    pins = receiving_path_pins(prepared['version'])
    observed_modules = {call['source_module'] for record in records for call in record['summary']['calls']}
    gaps = {g for r in records for g in r['summary']['gaps']} | {
        'current_gateway_principal_and_alias_binding_unverified',
        'approved_final_model_revision_and_actual_weight_reader_unverified',
        'source_target_policy_trial_admission_and_device_consumption_unverified'}
    if observed_modules - set(pins):
        gaps.add('unmapped_receiving_path_source_original_required')
    if binding is None:
        gaps.add('approved_grant_and_receiving_path_originals_required')
    else:
        gaps.update(binding['gaps'])
    return {'schema': 'guard-sglang-owned-a-model-capture-projection/1', 'session': prepared['session'],
        'recordings': records,
        'all_current_process_contexts_verified': all(r['summary']['physical_process_binding_verified'] for r in records),
        'grant_binding': binding,
        'grant_binding_sha256': None if binding is None else binding['binding_sha256'],
        'grant_exact_target_verified': bool(binding and binding['exact_target_verified']),
        'grant_fixed_model_revision_alias_mapping_verified': bool(binding
            and binding['fixed_model_revision_alias_mapping_verified']),
        'grant_approved_gateway_principal_verified': bool(binding
            and binding['approved_gateway_principal_verified']),
        'grant_receiving_paths_verified': bool(binding and binding['receiving_paths_verified']),
        'gaps': sorted(gaps),
        'principal_identity_verified': False, 'final_model_identity_verified': False,
        'producer_authenticated': False, 'runtime_qualified': False,
        'gpu_execution': False, 'whole_check_complete': False}


def model_capture_contract(prepared, *, reader_template, action='seal'):
    validate_session(prepared)
    if type(action) is not str or action not in {'read', 'seal'}:
        raise ValueError('SGLANG_MODEL_CAPTURE_ACTION_INVALID')
    if type(reader_template) is not bytes or sha256_hex(reader_template) != READER_TEMPLATE_SHA256:
        raise ValueError('SGLANG_MODEL_CAPTURE_READER_UNVERIFIED')
    source = reader_template.decode()
    for token, value in {'__GUARD_SESSION__': prepared['session'],
            '__GUARD_SETTINGS_SHA256__': prepared['assets']['model-selection-settings.json']['sha256'],
            '__GUARD_ACTION__': action, '__GUARD_SETTINGS_NAME__': 'model-selection-settings.json',
            '__GUARD_CAPTURE_SCHEMA__': SCHEMA}.items():
        if source.count(token) != 1:
            raise ValueError('SGLANG_MODEL_CAPTURE_READER_UNVERIFIED')
        source = source.replace(token, repr(value))
    return {'component': 'req05', 'reader_source': source, 'reader_source_sha256': sha256_hex(source.encode()),
        'template_sha256': READER_TEMPLATE_SHA256, 'required_installed_sources': release(prepared['version'])['sources'],
        'required_assets': deepcopy(prepared['assets']), 'required_private_files': deepcopy(prepared['private_files']),
        'project': partial(project_model_capture, prepared=deepcopy(prepared), action=action),
        'current_target_and_assets_verified': False, 'producer_authenticated': False}
