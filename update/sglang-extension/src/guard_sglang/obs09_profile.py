"""Typed OBS-09 reference collector/display profile and request-ID policy.

The package can compare the selected policy with its own reference profile.
It cannot grant an enterprise approval, authenticate a collector or display
producer, or make a caller-supplied request ID a trusted identity.
"""
SCHEMA = 'guard-sglang-obs09-profile-policy/1'
COLLECTOR_PROFILE = 'guard-vllm-native-info-v1'
DISPLAY_PROFILE = 'guard-sglang-log-integrity-display/1'
TRUSTED_FIELDS = ('process', 'level', 'source')
REQUEST_ID_TRUST = 'untrusted_correlation'
REQUEST_ID_FIELD = 'body.request_id'
REQUIRED_INPUTS = (
    'enterprise_approved_collector_profile_original',
    'enterprise_approved_display_profile_original',
    'trusted_field_and_request_id_policy_approval_original',
    'actual_display_result_original_for_the_same_request',
)
_FIELDS = {'collector_profile', 'required_trusted_fields', 'client_request_id_trust'}


def profile_policy(values):
    """Project the declared policy; absence is an explicit gap, not a default."""
    if values is None:
        return {'schema': SCHEMA, 'policy_supplied': False, 'collector_profile': None,
            'display_profile': DISPLAY_PROFILE, 'reference_collector_profile': COLLECTOR_PROFILE,
            'trusted_fields_available': list(TRUSTED_FIELDS), 'trusted_fields_requested': [],
            'unavailable_required_trusted_fields': [], 'client_request_id_trust': None,
            'request_id_field': REQUEST_ID_FIELD, 'collector_profile_approved': False,
            'request_id_policy_accepted': False, 'approved_reference_profile': False,
            'request_id_trusted_as_identity': False, 'message_trust': 'untrusted_opaque',
            'enterprise_profile_authority_verified': False,
            'required_inputs': list(REQUIRED_INPUTS), 'gaps': ['obs09_policy_values_missing']}
    if (type(values) is not dict or set(values) != _FIELDS
            or type(values['collector_profile']) is not str
            or type(values['required_trusted_fields']) is not list
            or not 0 < len(values['required_trusted_fields']) <= 64
            or any(type(field) is not str or not field or len(field) > 64
                   for field in values['required_trusted_fields'])
            or len(set(values['required_trusted_fields'])) != len(values['required_trusted_fields'])
            or type(values['client_request_id_trust']) is not str):
        raise ValueError('OBS09_PROFILE_POLICY_INVALID')
    requested = list(values['required_trusted_fields'])
    missing = [field for field in requested if field not in TRUSTED_FIELDS]
    collector = values['collector_profile'] == COLLECTOR_PROFILE
    trust = values['client_request_id_trust'] == REQUEST_ID_TRUST
    gaps = []
    if not collector:
        gaps.append('collector_profile_outside_reference_profile')
    if not trust:
        gaps.append('request_id_trust_outside_untrusted_correlation')
    if missing:
        gaps.append('required_trusted_fields_unavailable')
    return {'schema': SCHEMA, 'policy_supplied': True, 'collector_profile': values['collector_profile'],
        'display_profile': DISPLAY_PROFILE, 'reference_collector_profile': COLLECTOR_PROFILE,
        'trusted_fields_available': list(TRUSTED_FIELDS), 'trusted_fields_requested': requested,
        'unavailable_required_trusted_fields': missing,
        'client_request_id_trust': values['client_request_id_trust'], 'request_id_field': REQUEST_ID_FIELD,
        'collector_profile_approved': collector, 'request_id_policy_accepted': trust,
        'approved_reference_profile': collector and trust and not missing,
        'request_id_trusted_as_identity': False, 'message_trust': 'untrusted_opaque',
        'enterprise_profile_authority_verified': False,
        'required_inputs': list(REQUIRED_INPUTS), 'gaps': gaps}
