"""PLT-06 joins only exact group/effect/receipt originals; no invented boundary."""
from copy import deepcopy
import pytest

from guard.models import canonical_json, sha256_hex
from guard_sglang.native_c.worker_protocol_effect import (
    ABI_SCHEMA, EFFECT_SCHEMA, RECEIPT_SCHEMA, review_worker_protocol_effects,
)
from guard_sglang.native_c.worker_trust_markers import (
    SCHEMA as MARKER_SCHEMA, review_worker_trust_markers,
)
from test_native_c_worker_permission_binding import context, env_for, record, roster

VALUES = {'worker_isolation_requirement': 'shared-trust-group', 'worker_trust_group_markers': ['worker']}


def marker_review():
    env = env_for()
    ctx = context()
    marker = {'schema': MARKER_SCHEMA, 'session': 'd' * 32, 'boot_sha256': ctx['boot_sha256'],
        'processes': [{'rank': 0, 'pid': ctx['pid'], 'start_ticks': ctx['start_ticks'], 'comm': 'worker0'}]}
    raw = canonical_json(marker)
    return env, review_worker_trust_markers(env=env, policy_values=VALUES, records=[record()],
        roster=roster([ctx]), marker_raw=raw, marker_sha256=sha256_hex(raw))


def process(*, pid=1000, start_ticks=2000, uid=1000, group_marker='worker', mount=11):
    return {'pid': pid, 'start_ticks': start_ticks, 'uid': uid, 'group_marker': group_marker,
            'pid_namespace_inode': 10, 'mount_namespace_inode': mount}


def inputs(*, receiver=None):
    env, review = marker_review()
    ctx = context()
    scope = {'environment_ref': env.ref().model_dump(mode='json'),
        'policy_ref': {'sha256': '1' * 64}, 'target_sha256': '2' * 64, 'session': 'd' * 32,
        'marker_original_sha256': review['marker_original_sha256'], 'boot_sha256': ctx['boot_sha256']}
    abi = {'schema': ABI_SCHEMA, 'name': 'example-protocol', 'version': '1',
        'source_sha256': '3' * 64, 'reviewed_sha256': '4' * 64, 'reviewer': 'example',
        'effect_kinds': ['ipc_command']}
    effect_raw = b'EXAMPLE-command-effect-original'
    effect_sha = sha256_hex(effect_raw)
    effect = {'schema': EFFECT_SCHEMA, 'scope_sha256': sha256_hex(canonical_json(scope)),
        'abi_sha256': sha256_hex(canonical_json(abi)), 'original_name': 'effect.bin',
        'original_sha256': effect_sha, 'sender': process(), 'receiver': receiver or process(
            pid=2000, start_ticks=3000, uid=2000, group_marker=None, mount=12),
        'command_sha256': '5' * 64, 'flow_sha256': '6' * 64, 'effect_sha256': effect_sha,
        'effect_at_ms': 1000, 'effect_kind': 'ipc_command',
        'command_observed': True, 'flow_observed': True}
    receipt_raw = b'EXAMPLE-independent-receiver-receipt'
    receipt = {'schema': RECEIPT_SCHEMA, 'scope_sha256': sha256_hex(canonical_json(scope)),
        'effect_sha256': effect_sha, 'original_name': 'receipt.bin',
        'original_sha256': sha256_hex(receipt_raw), 'receiver': effect['receiver'],
        'clock': {'boot_sha256': ctx['boot_sha256'], 'epoch_ns': [999_000_000, 1_001_000_000],
            'monotonic_ns': [999_000_000, 1_001_000_000]}, 'producer_source_sha256': '7' * 64}
    return dict(env=env, policy_values=VALUES, marker_review=review, scope=scope,
        protocol_abi=abi, effects=[effect], effect_originals={'effect.bin': effect_raw},
        receipts=[receipt], receipt_originals={'receipt.bin': receipt_raw})


def test_exact_effect_and_independent_receipt_join_without_abi_or_worker_authority():
    args = inputs()
    reviewed = review_worker_protocol_effects(**args)
    assert reviewed['command_effect_join_verified'] is True
    assert reviewed['worker_command_impact_verified'] is False
    assert reviewed['actual_protocol_abi_verified'] is False
    assert reviewed['same_group_is_independent_user_boundary'] is False
    assert reviewed['worker_role_authenticated'] is False and reviewed['whole_check_verified'] is False
    assert reviewed['protocol_abi']['supplied'] is True and reviewed['protocol_abi']['verified'] is False
    assert reviewed['same_group_pairs'] == [] and reviewed['same_uid_pairs'] == []
    assert 'C50_SOURCE_PROCESS_AND_PRIVATE_SELECTED_ANALYSIS_NOT_BOUND' in reviewed['gaps']


def test_core_group_metadata_can_supply_the_exact_sender_process():
    args = inputs()
    core = process(pid=5000, start_ticks=6000, uid=1000, group_marker='core', mount=13)
    args['effects'][0]['sender'] = core
    args['group_metadata'] = [core]
    reviewed = review_worker_protocol_effects(**args)
    assert reviewed['command_effect_join_verified'] is True
    assert reviewed['group_metadata_count'] == 1


def test_same_group_or_same_uid_is_never_an_independent_user_boundary():
    same_group = inputs(receiver=process(pid=2000, start_ticks=3000, uid=2000, group_marker='worker', mount=12))
    reviewed = review_worker_protocol_effects(**same_group)
    assert reviewed['command_effect_join_verified'] is False
    assert reviewed['same_group_pairs'] and 'SAME_GROUP_IS_NOT_AN_INDEPENDENT_USER_BOUNDARY' in reviewed['gaps']
    same_uid = inputs(receiver=process(pid=2000, start_ticks=3000, uid=1000, group_marker=None, mount=12))
    reviewed = review_worker_protocol_effects(**same_uid)
    assert reviewed['command_effect_join_verified'] is False
    assert reviewed['same_uid_pairs'] and 'SAME_UID_IS_NOT_AN_INDEPENDENT_USER_BOUNDARY' in reviewed['gaps']


def test_same_process_receiver_is_rejected():
    args = inputs(receiver=process())
    reviewed = review_worker_protocol_effects(**args)
    assert reviewed['command_effect_join_verified'] is False
    assert 'WORKER_EFFECT_SENDER_AND_RECEIVER_ARE_THE_SAME_PROCESS' in reviewed['gaps']


def test_actual_protocol_abi_must_be_supplied_and_missing_effect_stays_a_gap():
    args = inputs()
    args['protocol_abi'] = None
    with pytest.raises(ValueError, match='PROTOCOL_ABI_REQUIRED'):
        review_worker_protocol_effects(**args)
    empty = inputs()
    empty['effects'] = []
    empty['effect_originals'] = {}
    reviewed = review_worker_protocol_effects(**empty)
    assert reviewed['command_effect_join_verified'] is False
    assert 'WORKER_PROTOCOL_EFFECT_NOT_OBSERVED' in reviewed['gaps']


def test_wrong_receipt_or_sender_group_is_not_promoted():
    args = inputs()
    args['receipts'][0]['effect_sha256'] = '0' * 64
    reviewed = review_worker_protocol_effects(**args)
    assert reviewed['command_effect_join_verified'] is False
    assert 'WORKER_INDEPENDENT_RECEIPT_NOT_OBSERVED' in reviewed['gaps']
    args = inputs()
    args['effects'][0]['sender']['group_marker'] = 'other'
    reviewed = review_worker_protocol_effects(**args)
    assert reviewed['command_effect_join_verified'] is False
    assert 'WORKER_EFFECT_SENDER_NOT_BOUND_TO_SELECTED_GROUP' in reviewed['gaps']
