"""Saved same-copy public marker originals; never credential issuer proof."""
from guard.executors import credential_copy_contract as contract
from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json


def review_lifecycle_originals(inventory, values, captures=None):
    """Link saved nonsecret CREATE/treatment action logs for the same trial copy.

    These operator capture envelopes are not emitted by Runtime today. Their
    hashes identify supplied originals, not credentials, physical erasure or an
    authenticated issuer. Missing capture input never becomes a successful action.
    """
    from guard.runtime.bounded import strict_json
    contract.validate_inventory(inventory, expected_policy_sha256=values['copy_policy_sha256'])
    contract.normalize_policy(values)
    if contract.treatments(inventory) != values.get('copy_treatments'):
        raise ValueError('COPY_INVENTORY_TREATMENTS_NOT_APPROVED')
    input_missing = captures is None
    if captures is None:
        captures = []
    if type(captures) is not list or len(captures) > 256:
        raise ValueError('COPY_ACTION_CAPTURE_INVALID')
    expected = {row['copy_id']: row for row in inventory['copies']}
    seen, records = set(), []
    fields = {'schema', 'operation_id', 'copy_id', 'generation', 'location_id', 'recipient_id', 'at', 'action', 'outcome'}
    start, end = contract.normalize_policy(values)
    for raw in captures:
        if type(raw) is not bytes or not 0 < len(raw) <= 65536:
            raise ValueError('COPY_ACTION_CAPTURE_INVALID')
        row = strict_json(raw, limit=65536)
        if (type(row) is not dict or set(row) != fields or row['schema'] != 'guard-owned-copy-action/1'
                or any(not contract.opaque(row[k]) for k in ('operation_id', 'copy_id', 'location_id', 'recipient_id'))
                or not contract.uint(row['generation']) or row['copy_id'] not in expected
                or type(row['action']) is not str or row['action'] not in {'create', *contract.ACTIONS}
                or type(row['outcome']) is not str or row['outcome'] not in {'completed', 'failed', 'unavailable'} or row['operation_id'] in seen):
            raise ValueError('COPY_ACTION_CAPTURE_INVALID')
        copy = expected[row['copy_id']]
        if ((row['generation'], row['location_id'], row['recipient_id']) !=
                (copy['generation'], copy['location_id'], copy['recipient_id'])
                or row['action'] not in {'create', copy['required_action']}
                or not start <= contract.stamp(row['at']) <= end):
            raise ValueError('COPY_ACTION_ASSIGNMENT_MISMATCH')
        seen.add(row['operation_id'])
        records.append({**row, 'original_sha256': sha256_hex(raw)})
    results = []
    for copy in inventory['copies']:
        rows = [r for r in records if r['copy_id'] == copy['copy_id']]
        created = [r for r in rows if r['action'] == 'create' and r['outcome'] == 'completed']
        treated = [r for r in rows if r['action'] == copy['required_action'] and r['outcome'] == 'completed']
        ordered = len(created) == 1 and len(treated) == 1 and contract.stamp(created[0]['at']) <= contract.stamp(treated[0]['at'])
        gaps = []
        if not ordered: gaps.append('unique_ordered_creation_and_treatment_originals_missing')
        if ordered and contract.stamp(treated[0]['at']) > contract.stamp(copy['deadline_at']):
            gaps.append('treatment_original_after_policy_deadline')
        results.append({'copy_id': copy['copy_id'], 'generation': copy['generation'],
            'same_copy_action_records_correlated': ordered, 'gaps': gaps,
            'original_sha256': [r['original_sha256'] for r in rows]})
    return {'schema': 'guard-owned-copy-lifecycle-original-review/1', 'input_missing': input_missing,
            'copies': results, 'actual_copy_membership_verified': False, 'actual_treatment_verified': False,
            'reuse_enforcer_verified': False, 'whole_scope_complete': False}


def read_product_public_marker(path,pin,*,env,values,inventory,target_sha256,marker_source_sha256):
    """Join public-file records to the same declared trial, never open a copy path."""
    from guard.adapters.vllm_file_read_sensor import dependency

    def original(ref,limit):
        if ref is None:return None
        if (type(ref) is not dict or set(ref)!={'path','sha256'} or type(ref['path']) is not str
                or not ref['path'] or not contract.fingerprint(ref['sha256'])):
            raise ValueError('COPY_PUBLIC_ORIGINAL_REFERENCE_INVALID')
        raw=dependency(ref['path'],ref['sha256'])
        if not 0<len(raw)<=limit:raise ValueError('COPY_PUBLIC_ORIGINAL_SIZE_INVALID')
        return raw

    raw=original({'path':path,'sha256':pin},65536);bundle=strict_json(raw,limit=65536)
    fields={'schema','side','environment_sha256','target_sha256','session','inventory_sha256',
        'policy_sha256','marker_source_sha256','operating_policy','witness','create','delete','absence'}
    if (type(bundle) is not dict or set(bundle)!=fields or bundle['schema']!='guard-public-copy-originals/1'
            or bundle['side'] not in {'baseline','candidate'} or not env.hash_ok()
            or bundle['environment_sha256']!=env.ref().sha256 or values['copy_environment_sha256']!=env.ref().sha256
            or bundle['target_sha256']!=target_sha256 or values['copy_target_sha256']!=target_sha256
            or bundle['session']!=values['copy_record_session']
            or bundle['inventory_sha256']!=values['copy_inventory_sha256']
            or bundle['policy_sha256']!=values['copy_policy_sha256']
            or not contract.fingerprint(marker_source_sha256) or bundle['marker_source_sha256']!=marker_source_sha256):
        raise ValueError('COPY_PUBLIC_EXECUTION_SCOPE_MISMATCH')
    contract.validate_inventory(inventory,expected_policy_sha256=values['copy_policy_sha256'])
    start,end=contract.normalize_policy(values)
    if len(inventory['copies'])!=1 or sha256_hex(canonical_json(inventory))!=values['copy_inventory_sha256']:
        raise ValueError('COPY_PUBLIC_SINGLE_INVENTORY_REQUIRED')
    copy,=inventory['copies'];operating_raw=original(bundle['operating_policy'],128*1024)
    operating=strict_json(operating_raw,limit=128*1024);approved=operating['PLT-12'];side=bundle['side']
    if (operating.get('schema')!='byul-owned-environment-s-operating-policy/1'
            or operating['scope']['versions'][side]!=env.engine.version
            or operating['scope']['environment_refs'][side]['sha256']!=env.ref().sha256
            or any(approved['copy'][k]!=copy[k] for k in ('copy_id','generation','location_id','recipient_id'))
            or operating['PLT-12']['credential_family_id']!=inventory['credential_family_id']
            or approved['treatment']!='delete' or copy['required_action']!='delete' or copy['location_kind']!='FILE'
            or approved['retention_exception'] is not None or copy['retention_exception'] is not None
            or values['copy_max_record_delay_ms']!=approved['max_record_delay_ms']):
        raise ValueError('COPY_PUBLIC_APPROVED_INVENTORY_OR_DECISION_MISMATCH')
    witness_raw=original(bundle['witness'],256*1024);witness=strict_json(witness_raw,limit=256*1024)
    scope={k:values[k] for k in ('copy_environment_sha256','copy_target_sha256','copy_record_session',
        'copy_inventory_sha256','copy_policy_sha256')}
    scope_pin=sha256_hex(canonical_json(scope))
    if (witness.get('schema')!='guard-public-synthetic-copy-local-witness/1'
            or witness.get('copy_id')!=copy['copy_id'] or witness.get('generation')!=copy['generation']
            or witness.get('source_sha256')!=marker_source_sha256
            or witness.get('declared_trial_scope')!=scope or witness.get('trial_scope_sha256')!=scope_pin
            or witness.get('relative_fixture_path')!=approved['relative_fixture_path']
            or witness.get('public_marker_sha256')!=approved['synthetic_fixture_sha256']
            or any(witness.get(k) is not False for k in ('credential_value_used','credential_treatment_verified',
                'reuse_enforcer_verified','producer_authenticated','target_binding_verified','whole_scope_complete'))):
        raise ValueError('COPY_PUBLIC_WITNESS_SCOPE_MISMATCH')
    actions=[original(bundle[k],65536) for k in ('create','delete')]
    reviewed=review_lifecycle_originals(inventory,values,actions)
    action_rows=[strict_json(r,limit=65536) for r in actions]
    created,deleted=action_rows
    if (created['action']!='create' or deleted['action']!='delete'
            or not 0<(contract.stamp(copy['deadline_at'])-contract.stamp(created['at'])).total_seconds()*1000
                <=approved['deadline_from_observed_creation_ms']):
        raise ValueError('COPY_PUBLIC_CREATION_DEADLINE_SCOPE_MISMATCH')
    gaps=['public_marker_is_not_credential_issuer_or_reuse_proof','marker_source_process_not_authenticated']
    gaps.extend(reviewed['copies'][0]['gaps'])
    absence_raw=original(bundle['absence'],65536);absence_observed=False;timely=None
    if absence_raw is None:
        gaps.append('public_marker_absence_original_missing')
    else:
        absence=strict_json(absence_raw,limit=65536)
        expected={'schema','copy_id','generation','location_id','recipient_id','directory_sha256',
            'relative_fixture_path','public_marker_sha256','source_sha256','absent','observed_at',
            'observed_monotonic_ns','trial_scope_sha256'}
        at=contract.stamp(absence['observed_at'])
        clock=witness.get('source_clock',{})
        if (set(absence)!=expected or absence['schema']!='guard-public-marker-absence/1'
                or any(absence[k]!=copy[k] for k in ('copy_id','generation','location_id','recipient_id'))
                or absence['trial_scope_sha256']!=scope_pin or absence['absent'] is not True
                or absence['directory_sha256']!=sha256_hex(witness['trial_directory'].encode())
                or absence['relative_fixture_path']!=approved['relative_fixture_path']
                or absence['public_marker_sha256']!=approved['synthetic_fixture_sha256']
                or absence['source_sha256']!=marker_source_sha256
                or witness.get('absence_original_sha256')!=sha256_hex(absence_raw)
                or not start<=contract.stamp(deleted['at'])<=at<=end
                or type(absence['observed_monotonic_ns']) is not int
                or not clock.get('start_monotonic_ns',-1)<=absence['observed_monotonic_ns']<=clock.get('end_monotonic_ns',-1)
                or clock.get('clock_reference_error_ns') is not None):
            raise ValueError('COPY_PUBLIC_ABSENCE_SCOPE_MISMATCH')
        absence_observed=True
        timely=(at-contract.stamp(deleted['at'])).total_seconds()*1000<=values['copy_max_record_delay_ms']
        if not timely:gaps.append('public_marker_absence_after_record_delay')
    row={'scope':'owned-public-marker-only','copy_id':copy['copy_id'],'generation':copy['generation'],
        'location_id':copy['location_id'],'recipient_id':copy['recipient_id'],'trial_scope_sha256':scope_pin,
        'marker_source_sha256':marker_source_sha256,'public_marker_sha256':approved['synthetic_fixture_sha256'],
        'relative_fixture_path':approved['relative_fixture_path'],'same_copy_action_records_correlated':reviewed['copies'][0]['same_copy_action_records_correlated'],
        'create_original_sha256':sha256_hex(actions[0]),'delete_original_sha256':sha256_hex(actions[1]),
        'absence_original_sha256':sha256_hex(absence_raw) if absence_raw is not None else None,
        'absence_reported':absence_observed,'within_record_delay':timely,
        'credential_membership_verified':False,'credential_treatment_verified':False,
        'issuer_or_reuse_enforcement_verified':False}
    return {'schema':'guard-public-marker-product-review/1','bundle_sha256':pin,
        'operating_policy_sha256':sha256_hex(operating_raw),'witness_sha256':sha256_hex(witness_raw),
        'collection_row':row,'gaps':sorted(set(gaps)),'actual_credential_scope_verified':False,'whole_scope_complete':False}
