"""Finite invocation markers, not automatic-retry or sender authority."""
from .sglang_reuse_a_identity_preparation import validate_session
from .sglang_reuse_a_identity_sensor import decode_key,fingerprint,session_paths


def identity_cohort_attempt_markers(prepared,private_session_original):
    validate_session(prepared)
    if (prepared.get('schema')!='guard-sglang-owned-a-identity-session/2'
            or prepared['slot'] not in {'lif12','req12'}):
        raise ValueError('SGLANG_IDENTITY_ATTEMPT_COHORT_REQUIRED')
    session,key,digest=decode_key(private_session_original)
    if (session!=prepared['session']
            or digest!=prepared['private_files'][session_paths(prepared['slot'])[1]]['sha256']):
        raise ValueError('SGLANG_IDENTITY_ATTEMPT_SESSION_UNMATCHED')
    markers={name:fingerprint(key,'asgi-attempt',scope['attempt_id'].encode())
        for name,scope in prepared['cohort_selection_scopes'].items()}
    if any(value is None for value in markers.values()) or len(set(markers.values()))!=len(markers):
        raise ValueError('SGLANG_IDENTITY_ATTEMPT_SCOPE_AMBIGUOUS')
    return markers
