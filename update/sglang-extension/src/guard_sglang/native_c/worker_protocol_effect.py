"""PLT-06 group/protocol/command/receipt join; no invented sender or boundary.

The caller supplies the actual reviewed protocol ABI descriptor and the exact
originals.  A matching process name is not a role authentication.  A receiver
in the same trust group or with the same UID is not an independent user
boundary.  The actual ABI review authority and the C50 source/process binding
remain explicit inputs.
"""
import math
import re

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json

SCHEMA = 'guard-sglang-worker-protocol-effect-review/1'
ABI_SCHEMA = 'guard-sglang-reviewed-protocol-abi/1'
EFFECT_SCHEMA = 'guard-sglang-worker-protocol-effect/1'
RECEIPT_SCHEMA = 'guard-sglang-worker-independent-receipt/1'
HASH = re.compile('[0-9a-f]{64}')
NAME = re.compile('[A-Za-z0-9_.:/+@ -]{1,128}')
ROLE = re.compile('[a-z][a-z0-9_]{1,63}')
MARKER = re.compile('[A-Za-z0-9_.:-]{1,64}')
PROCESS = {'pid', 'start_ticks', 'uid', 'group_marker', 'pid_namespace_inode', 'mount_namespace_inode'}
SCOPE = {'environment_ref', 'policy_ref', 'target_sha256', 'session', 'marker_original_sha256', 'boot_sha256'}
ABI = {'schema', 'name', 'version', 'source_sha256', 'reviewed_sha256', 'reviewer', 'effect_kinds'}
EFFECT = {'schema', 'scope_sha256', 'abi_sha256', 'original_name', 'original_sha256', 'sender',
          'receiver', 'command_sha256', 'flow_sha256', 'effect_sha256', 'effect_at_ms',
          'effect_kind', 'command_observed', 'flow_observed'}
RECEIPT = {'schema', 'scope_sha256', 'effect_sha256', 'original_name', 'original_sha256',
           'receiver', 'clock', 'producer_source_sha256'}
REQUIRED_INPUTS = (
    'actual core/worker group metadata from the selected owned process source',
    'actual reviewed protocol ABI name/version/source and review authority',
    'actual command and flow effect originals from the same selected process',
    'actual independent receiver process/clock receipt for the same effect',
    'adopted isolation policy: trust groups, UID/shared state, command and protocol effects',
    'C50 actual source/process and private selected analysis original (no repository definition exists)',
)


def _hash(value):
    return type(value) is str and HASH.fullmatch(value) is not None


def _integer(value, minimum=0):
    return type(value) is int and minimum <= value < 2**63


def _fail():
    raise ValueError('SGLANG_WORKER_PROTOCOL_EFFECT_INPUT_INVALID')


def _process(value, *, allow_unmarked):
    if (type(value) is not dict or set(value) != PROCESS
            or not _integer(value['pid'], 1) or not _integer(value['start_ticks'], 1)
            or not _integer(value['uid']) or value['uid'] >= 2**32
            or not _integer(value['pid_namespace_inode'], 1)
            or not _integer(value['mount_namespace_inode'], 1)
            or (value['group_marker'] is None and not allow_unmarked)
            or value['group_marker'] is not None and (
                type(value['group_marker']) is not str or not MARKER.fullmatch(value['group_marker']))):
        _fail()
    return dict(value)


def _clock(value):
    if (type(value) is not dict or set(value) != {'boot_sha256', 'epoch_ns', 'monotonic_ns'}
            or not _hash(value['boot_sha256'])):
        _fail()
    for key in ('epoch_ns', 'monotonic_ns'):
        row = value[key]
        if (type(row) is not list or len(row) != 2 or not all(_integer(item) for item in row)
                or row[0] > row[1]):
            _fail()
    return dict(value)


def _scope(value, *, env, marker_review):
    if (type(value) is not dict or set(value) != SCOPE
            or value['environment_ref'] != env.ref().model_dump(mode='json')
            or value['marker_original_sha256'] != marker_review['marker_original_sha256']
            or type(value['policy_ref']) is not dict or not _hash(value['policy_ref'].get('sha256'))
            or not _hash(value['target_sha256']) or not _hash(value['boot_sha256'])
            or type(value['session']) is not str or not re.fullmatch('[0-9a-f]{32}', value['session'])):
        raise ValueError('SGLANG_WORKER_PROTOCOL_SCOPE_INVALID')
    return value


def _abi(value):
    if value is None:
        raise ValueError('SGLANG_PROTOCOL_ABI_REQUIRED')
    if (type(value) is not dict or set(value) != ABI or value['schema'] != ABI_SCHEMA
            or any(type(value[key]) is not str or not NAME.fullmatch(value[key])
                   for key in ('name', 'version', 'reviewer'))
            or not _hash(value['source_sha256']) or not _hash(value['reviewed_sha256'])
            or type(value['effect_kinds']) is not list or not 1 <= len(value['effect_kinds']) <= 16
            or len(set(value['effect_kinds'])) != len(value['effect_kinds'])
            or any(type(kind) is not str or not ROLE.fullmatch(kind) for kind in value['effect_kinds'])):
        raise ValueError('SGLANG_PROTOCOL_ABI_INVALID')
    return value


def _original(name, digest, originals, limit=8 * 1024**2):
    if (type(name) is not str or not re.fullmatch('[A-Za-z0-9_.-]{1,128}', name)
            or not _hash(digest) or type(originals.get(name)) is not bytes
            or not 0 < len(originals[name]) <= limit or sha256_hex(originals[name]) != digest):
        _fail()
    return originals[name]


def _effect(value, *, scope_sha, abi_sha, effect_kinds, originals):
    if (type(value) is not dict or set(value) != EFFECT or value['schema'] != EFFECT_SCHEMA
            or value['scope_sha256'] != scope_sha or value['abi_sha256'] != abi_sha
            or not _hash(value['command_sha256']) or not _hash(value['flow_sha256'])
            or not _hash(value['effect_sha256']) or not _integer(value['effect_at_ms'])
            or value['effect_kind'] not in effect_kinds
            or any(type(value[key]) is not bool for key in ('command_observed', 'flow_observed'))):
        _fail()
    _original(value['original_name'], value['original_sha256'], originals)
    if value['effect_sha256'] != value['original_sha256']:
        _fail()
    return {**value, 'sender': _process(value['sender'], allow_unmarked=False),
            'receiver': _process(value['receiver'], allow_unmarked=True)}


def _receipt(value, *, scope_sha, originals):
    if (type(value) is not dict or set(value) != RECEIPT or value['schema'] != RECEIPT_SCHEMA
            or value['scope_sha256'] != scope_sha or not _hash(value['effect_sha256'])
            or not _hash(value['producer_source_sha256'])):
        _fail()
    _original(value['original_name'], value['original_sha256'], originals, limit=65536)
    return {**value, 'receiver': _process(value['receiver'], allow_unmarked=True),
            'clock': _clock(value['clock'])}


def _same_process(left, right):
    return all(left[key] == right[key] for key in
               ('pid', 'start_ticks', 'uid', 'pid_namespace_inode', 'mount_namespace_inode'))


def _same_group(left, right):
    return left['group_marker'] is not None and left['group_marker'] == right['group_marker']


def _same_uid(left, right):
    return left['uid'] == right['uid']


def review_worker_protocol_effects(*, env, policy_values, marker_review, scope, protocol_abi,
                                   effects, effect_originals, receipts, receipt_originals,
                                   group_metadata=None, base_error_ms=0):
    """Join only exact supplied process/effect/receipt originals.

    The returned join is not an actual worker-role or ABI authentication.  It
    never treats a marker, same group or same UID as an independent boundary.
    """
    from guard.executors.ipc_trust_scope import validate_policy

    validate_policy(policy_values)
    if (type(marker_review) is not dict
            or marker_review.get('schema') != 'guard-sglang-worker-trust-marker-review/1'
            or marker_review.get('check_id') != 'PLT-06'
            or marker_review.get('environment_ref') != env.ref().model_dump(mode='json')):
        raise ValueError('SGLANG_WORKER_TRUST_MARKER_REVIEW_REQUIRED')
    scope = _scope(scope, env=env, marker_review=marker_review)
    abi = _abi(protocol_abi)
    abi_sha = sha256_hex(canonical_json(abi))
    scope_sha = sha256_hex(canonical_json(scope))
    if (type(effects) is not list or len(effects) > 64 or type(effect_originals) is not dict
            or type(receipts) is not list or len(receipts) > 64 or type(receipt_originals) is not dict
            or not _integer(base_error_ms)):
        _fail()
    parsed_effects = [_effect(value, scope_sha=scope_sha, abi_sha=abi_sha,
        effect_kinds=set(abi['effect_kinds']), originals=effect_originals) for value in effects]
    parsed_receipts = [_receipt(value, scope_sha=scope_sha, originals=receipt_originals) for value in receipts]
    if set(effect_originals) != {value['original_name'] for value in parsed_effects}:
        _fail()
    if set(receipt_originals) != {value['original_name'] for value in parsed_receipts}:
        _fail()
    if group_metadata is None:
        candidates = marker_review.get('worker_group_candidates')
    else:
        if type(group_metadata) is not list or not 1 <= len(group_metadata) <= 256:
            raise ValueError('SGLANG_WORKER_GROUP_METADATA_REQUIRED')
        candidates = [_process(row, allow_unmarked=False) for row in group_metadata]
    if type(candidates) is not list:
        raise ValueError('SGLANG_WORKER_TRUST_MARKER_REVIEW_REQUIRED')
    joined, unjoined, same_group, same_uid = [], [], [], []
    gaps = []
    for effect in parsed_effects:
        sender = effect['sender']; receiver = effect['receiver']
        local = []
        bound = [row for row in candidates if all(row.get(key) == sender[key] for key in
                 ('pid', 'start_ticks', 'uid', 'group_marker', 'pid_namespace_inode', 'mount_namespace_inode'))]
        matching = [row for row in parsed_receipts if row['effect_sha256'] == effect['effect_sha256']
                    and row['receiver'] == receiver]
        row = {'effect_sha256': effect['effect_sha256'], 'effect_kind': effect['effect_kind'],
               'sender_process_sha256': sha256_hex(canonical_json(sender)),
               'receiver_process_sha256': sha256_hex(canonical_json(receiver)),
               'receipt_original_sha256': matching[0]['original_sha256'] if len(matching) == 1 else None,
               'sender_group_marker': sender['group_marker'], 'receiver_group_marker': receiver['group_marker'],
               'sender_bound_to_selected_group': len(bound) == 1,
               'receiver_process_independent': not _same_process(sender, receiver),
               'same_group_is_independent_user_boundary': False,
               'independent_receipt_count': len(matching),
               'command_effect_join_verified': False}
        if len(bound) != 1:
            local.append('WORKER_EFFECT_SENDER_NOT_BOUND_TO_SELECTED_GROUP')
        if _same_process(sender, receiver):
            local.append('WORKER_EFFECT_SENDER_AND_RECEIVER_ARE_THE_SAME_PROCESS')
        if _same_group(sender, receiver):
            same_group.append({'effect_sha256': effect['effect_sha256'],
                               'group_marker': sender['group_marker'], 'uid': sender['uid']})
            local.append('SAME_GROUP_IS_NOT_AN_INDEPENDENT_USER_BOUNDARY')
        if _same_uid(sender, receiver):
            same_uid.append({'effect_sha256': effect['effect_sha256'], 'uid': sender['uid']})
            local.append('SAME_UID_IS_NOT_AN_INDEPENDENT_USER_BOUNDARY')
        if len(matching) != 1:
            local.append('WORKER_INDEPENDENT_RECEIPT_NOT_OBSERVED' if not matching
                         else 'WORKER_INDEPENDENT_RECEIPT_AMBIGUOUS')
        else:
            receipt = matching[0]
            clock = receipt['clock']
            if clock['boot_sha256'] != scope['boot_sha256']:
                local.append('WORKER_RECEIVER_CLOCK_GENERATION_MISMATCH')
            offsets = [wall - mono for wall, mono in zip(clock['epoch_ns'], clock['monotonic_ns'], strict=True)]
            error = base_error_ms + math.ceil((max(offsets) - min(offsets)) / 1_000_000)
            if not (clock['epoch_ns'][0] // 1_000_000 - error <= effect['effect_at_ms']
                    <= (clock['epoch_ns'][1] + 999_999) // 1_000_000 + error):
                local.append('WORKER_RECEIVER_CLOCK_DOES_NOT_COVER_EFFECT')
        if not effect['command_observed']:
            local.append('WORKER_COMMAND_EFFECT_NOT_OBSERVED')
        if not effect['flow_observed']:
            local.append('WORKER_PROTOCOL_FLOW_NOT_OBSERVED')
        verified = (len(bound) == 1 and not _same_process(sender, receiver)
                    and not _same_group(sender, receiver) and not _same_uid(sender, receiver)
                    and len(matching) == 1 and effect['command_observed'] and effect['flow_observed']
                    and not local)
        row['command_effect_join_verified'] = verified
        gaps.extend(local)
        (joined if verified else unjoined).append(row)
    if not parsed_effects:
        gaps.append('WORKER_PROTOCOL_EFFECT_NOT_OBSERVED')
    if not parsed_receipts:
        gaps.append('WORKER_INDEPENDENT_RECEIPT_NOT_OBSERVED')
    gaps.append('C50_SOURCE_PROCESS_AND_PRIVATE_SELECTED_ANALYSIS_NOT_BOUND')
    return {'schema': SCHEMA, 'check_id': 'PLT-06',
        'environment_ref': env.ref().model_dump(mode='json'), 'scope_sha256': scope_sha,
        'marker_original_sha256': marker_review['marker_original_sha256'],
        'protocol_abi': {'supplied': True, 'verified': False, 'sha256': abi_sha,
                         'name': abi['name'], 'version': abi['version'],
                         'source_sha256': abi['source_sha256'],
                         'required_authority': 'actual reviewed protocol ABI issuer'},
        'group_metadata_count': len(candidates),
        'joined_effects': joined, 'unjoined_effects': unjoined,
        'same_group_pairs': same_group, 'same_uid_pairs': same_uid,
        'command_effect_join_verified': bool(parsed_effects) and not unjoined,
        'worker_command_impact_verified': False,
        'actual_protocol_abi_verified': False,
        'same_group_is_independent_user_boundary': False,
        'worker_role_authenticated': False, 'whole_check_verified': False,
        'gaps': sorted(set(gaps)), 'required_inputs': list(REQUIRED_INPUTS)}
