"""Bind an operator's nonsecret PLT-12 inventory; never create treatment evidence."""
from copy import deepcopy
from pathlib import Path

from guard.executors import credential_copy_contract as contract
from guard.executors.kubernetes_credential_copy import load_inventory
from guard.models import canonical_json, sha256_hex
from guard.runtime.kubernetes_http import KubernetesHTTP, REQUEST_BINDING_PROFILE


def bind_inventory(path, *, file_sha256, approved_policy, env, target, session,
                   source_sha256, validity_start, validity_end):
    """Return explicit bindings only when every inventory treatment is already approved.

    The caller supplies the actual trial inventory and approval. This function does
    not infer missing decisions, collect credential contents or promote claims.
    """
    if (type(approved_policy) is not dict
            or set(approved_policy) != {'copy_treatments', 'copy_max_record_delay_ms'}
            or not approved_policy['copy_treatments']):
        raise ValueError('COPY_APPROVED_INVENTORY_POLICY_REQUIRED')
    contract.validate_declared_policy(approved_policy)
    policy_sha = sha256_hex(canonical_json(approved_policy))
    inventory = load_inventory(path, file_sha256, policy_sha)
    if contract.treatments(inventory) != approved_policy['copy_treatments']:
        raise ValueError('COPY_INVENTORY_TREATMENTS_NOT_APPROVED')
    KubernetesHTTP(target, env, duration=1, profile=REQUEST_BINDING_PROFILE)
    if target.get('lab') is not False:
        raise ValueError('COPY_ACTUAL_TRIAL_TARGET_REQUIRED')
    values = {**deepcopy(approved_policy), 'copy_environment_sha256': env.ref().sha256,
              'copy_target_sha256': sha256_hex(canonical_json(target)), 'copy_inventory_sha256': file_sha256,
              'copy_policy_sha256': policy_sha, 'copy_record_source_sha256': source_sha256,
              'copy_record_session': session, 'copy_validity_start': validity_start, 'copy_validity_end': validity_end}
    contract.normalize_policy(values)
    return {'copy_inventory': str(Path(path).absolute())}, values


def review_records(inventory, values, snapshots, *, environment_ref):
    """Keep per-copy lifecycle declarations and remaining proof requirements visible."""
    contract.validate_inventory(inventory, expected_policy_sha256=values['copy_policy_sha256'])
    contract.normalize_policy(values)
    if (contract.treatments(inventory) != values.get('copy_treatments')
            or type(snapshots) is not list or not 1 <= len(snapshots) <= 4):
        raise ValueError('COPY_LIFECYCLE_REVIEW_INPUT_INVALID')
    for packet in snapshots:
        contract.validate_record(packet, environment_ref=environment_ref,
            target_sha256=values['copy_target_sha256'], session=values['copy_record_session'],
            source_sha256=values['copy_record_source_sha256'], inventory_sha256=values['copy_inventory_sha256'],
            policy_sha256=values['copy_policy_sha256'])
    projection = contract.project(inventory, [{'collected': True, 'packet': packet} for packet in snapshots], values)
    rows = []
    for copy in inventory['copies']:
        events = [event for event in projection['events'] if event['copy_id'] == copy['copy_id']
                  and event['copy_generation'] == copy['generation']
                  and event['location_id'] == copy['location_id'] and event['recipient_id'] == copy['recipient_id']
                  and event['event_id_ambiguous'] is False]
        rows.append({'copy_id': copy['copy_id'], 'generation': copy['generation'],
            'present_claimed': any(e['type'] == 'COPY_INVENTORY_CLAIM' and e['outcome'] == 'present' for e in events),
            'treatment_claimed': any(e['type'] == 'TREATMENT_CLAIM' for e in events),
            'reuse_denial_claimed': any(e['type'] == 'REUSE_CLAIM' and e['outcome'] == 'denied' for e in events),
            'proof_required': ['actual_copy_membership', 'actual_treatment', 'same_copy_reuse_enforcement']})
    return {'copies': rows, 'projection': projection, 'actual_copy_membership_verified': False,
            'actual_treatment_verified': False, 'reuse_enforcer_verified': False, 'whole_scope_complete': False}


from guard.adapters.sglang_audit_auth_copy_originals import review_lifecycle_originals
