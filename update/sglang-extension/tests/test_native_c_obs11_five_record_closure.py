"""OBS-11 five-record closure consumes exact originals and never fills gaps."""
from copy import deepcopy
import pytest

from guard.models import canonical_json, sha256_hex
from guard_sglang.native_c.collection_capture import VerifiedCapture
from guard_sglang.obs11_closure import (
    ABSENT, CASES, MEMBER_SCHEMA, RECORDS, review_five_record_closure,
)
from guard_sglang.obs11_notice_contract import scope_digest

E = 1796355000000
BOOT = 'a' * 64


def world():
    scope = {'cycle_id': 'R46', 'version': '0.5.23', 'side': 'candidate', 'session': 'b' * 32,
        'environment_ref': {'sha256': 'c' * 64}, 'target_sha256': 'd' * 64,
        'policy_ref': {'sha256': 'e' * 64}, 'runtime_environment': 'owned-example',
        'run_id': 'owned-example-run', 'runtime_target_ref': 'example-target',
        'runtime_policy_ref': 'example-policy', 'generation_started_ms': E - 1000,
        'max_source_clock_error_ms': 0, 'trial_nonce': 'f' * 32}
    values = {'required_records': list(RECORDS),
        'collection_deadline_ms': dict.fromkeys(RECORDS, 100),
        'detection_deadline_ms': dict.fromkeys(RECORDS, 400),
        'alert_deadline_ms': dict.fromkeys(RECORDS, 400),
        'max_clock_uncertainty_ms': dict.fromkeys(RECORDS, 1)}
    scope_sha = scope_digest(scope)
    members, originals, arrivals, arrival_originals, notices, rows = [], {}, [], {}, [], []
    for index, record in enumerate(RECORDS):
        normal_key = sha256_hex(('normal-' + record).encode())
        outage_key = sha256_hex(('outage-' + record).encode())
        for case, key, at in (('normal', normal_key, E + 10 + index),
                              ('outage', outage_key, E + 100 + index)):
            name = f'{record}-{case}.json'
            raw = canonical_json({'record': record, 'case': case, 'event_key': key})
            originals[name] = raw
            members.append({'schema': MEMBER_SCHEMA, 'scope_sha256': scope_sha, 'record': record,
                'case': case, 'event_key': key, 'event_at_ms': at, 'source_kind': 'example_source',
                'source_reference_sha256': sha256_hex((record + case).encode()),
                'producer_role': record + '_producer',
                'producer_identity_sha256': sha256_hex(('process-' + record).encode()),
                'originals': [{'name': name, 'sha256': sha256_hex(raw), 'bytes': len(raw)}]})
            arrival_name = f'arrival-{record}-{case}.json'
            arrival_raw = canonical_json({'record': record, 'case': case, 'event_key': key})
            arrival_originals[arrival_name] = arrival_raw
            arrived_at = E + (30 if case == 'normal' else 355) + index
            arrivals.append({'schema': 'guard-obs11-typed-arrival/1', 'scope_sha256': scope_sha,
                'record': record, 'case': case, 'event_key': key, 'arrived_at_ms': arrived_at,
                'receiver_role': record + '_receiver',
                'receiver_process_sha256': sha256_hex(('receiver-' + record + case).encode()),
                'receiver_clock': {'boot_sha256': BOOT,
                    'epoch_ns': [(arrived_at - 1) * 1_000_000, (arrived_at + 1) * 1_000_000],
                    'monotonic_ns': [(arrived_at - 1) * 1_000_000, (arrived_at + 1) * 1_000_000]},
                'original_name': arrival_name, 'original_sha256': sha256_hex(arrival_raw),
                'producer_source_sha256': sha256_hex(('arrival-source-' + record).encode())})
        marker = {'schema': 'guard-env-s-obs11-gap-notice/1', 'record': record,
            'run_id': scope['run_id'], 'target_sha256': scope['target_sha256'],
            'policy_sha256': scope['policy_ref']['sha256'], 'event_key': outage_key,
            'boot_id_sha256': BOOT, 'epoch_ns': (E + 310 + index) * 1_000_000,
            'monotonic_ns': (E + 310 + index) * 1_000_000}
        marker_raw = canonical_json(marker)
        ack_raw = canonical_json({'schema': 'guard-env-s-obs11-alert-ack/1',
            'marker_sha256': sha256_hex(marker_raw), 'boot_id_sha256': BOOT,
            'epoch_ns': (E + 330 + index) * 1_000_000,
            'monotonic_ns': (E + 330 + index) * 1_000_000})
        context_raw = canonical_json({'schema': 'guard-obs11-receiver-context/1',
            'scope_sha256': scope_sha, 'marker_sha256': sha256_hex(marker_raw),
            'ack_sha256': sha256_hex(ack_raw),
            'clock': {'boot_sha256': BOOT, 'epoch_ns': [(E + 329 + index) * 1_000_000,
                (E + 331 + index) * 1_000_000], 'monotonic_ns': [(E + 329 + index) * 1_000_000,
                (E + 331 + index) * 1_000_000]},
            'process': {'pid': 15, 'uid': 1000, 'start_ticks': 3},
            'producer_source_sha256': '0' * 64})
        notices.append((marker_raw, ack_raw, context_raw))
        rows.append({'record': record, 'event_at_ms': E + 10 + index, 'arrived_at_ms': E + 30 + index,
            'gap_marked_at_ms': None, 'alert_at_ms': None, 'dependent_result': None,
            'clock_uncertainty_ms': 0, 'absence_confirmed_through_ms': None,
            'collector_storage_error_at_ms': None, 'collector_recovered_at_ms': None,
            'notice_marker_sha256': None, 'notice_ack_sha256': None})
        rows.append({'record': record, 'event_at_ms': E + 100 + index,
            'arrived_at_ms': E + 355 + index, 'gap_marked_at_ms': E + 310 + index,
            'alert_at_ms': E + 330 + index, 'dependent_result': None, 'clock_uncertainty_ms': 0,
            'absence_confirmed_through_ms': E + 300 + index,
            'collector_storage_error_at_ms': E + 110 + index,
            'collector_recovered_at_ms': E + 355 + index,
            'notice_marker_sha256': sha256_hex(marker_raw),
            'notice_ack_sha256': sha256_hex(ack_raw)})
    status_raw = canonical_json({'schema': 'guard-collection-status/3',
        'session': scope['session'], 'environment_ref': scope['environment_ref'], 'events': rows})
    dependency_events = [{'schema': 'guard-collection-event-dependency/1',
        'scope_sha256': scope_sha, 'record': record,
        'event_key': sha256_hex(('outage-' + record).encode()),
        'observation': 'record_transport_trials', 'source_read_state': ABSENT}
        for record in RECORDS]
    references = [{'boot_sha256': BOOT, 'epoch_ns': [10, 20], 'monotonic_ns': [10, 20]}]
    return dict(scope=scope, values=values, members=members, originals=originals,
        status_raw=status_raw, arrival_receipts=arrivals, arrival_originals=arrival_originals,
        notices=notices, reference_clocks=references,
        dependency_events=dependency_events, scope_sha=scope_sha)


def review(world, **kwargs):
    base = dict(scope=world['scope'], values=world['values'], members=world['members'],
        originals=world['originals'], status_raw=world['status_raw'],
        arrival_receipts=world['arrival_receipts'], arrival_originals=world['arrival_originals'])
    base.update(kwargs)
    return review_five_record_closure(**base)


def captures(world, *, same_process=False):
    originals = {}
    for record in RECORDS:
        dependency_hashes = {sha256_hex(canonical_json(item)) for item in world['dependency_events']
                             if item['record'] == record}
        producer_hashes = {sha256_hex(world['status_raw']), *dependency_hashes}
        producer_hashes.update(ref['sha256'] for member in world['members'] if member['record'] == record
                               for ref in member['originals'])
        receiver_hashes = {sha256_hex(world['status_raw']), *dependency_hashes}
        receiver_hashes.update(sha256_hex(world['arrival_originals'][item['original_name']])
                               for item in world['arrival_receipts'] if item['record'] == record)
        originals[record + '_producer'] = frozenset(producer_hashes)
        originals[record + '_receiver'] = frozenset(receiver_hashes)
    out, receipts, pins = {}, {}, {}
    for index, (role, hashes) in enumerate(originals.items()):
        receipt = canonical_json({'role': role, 'index': index})
        receipt_sha = sha256_hex(receipt)
        process = '0' * 64 if same_process else sha256_hex(role.encode())
        out[role] = VerifiedCapture(world['scope_sha'], role, hashes, process, BOOT,
            sha256_hex(('source-' + role).encode()), receipt_sha)
        receipts[role] = receipt
        pins[role] = out[role].source_sha256
    return out, receipts, pins


def test_all_five_record_originals_are_joined_but_absence_stays_a_claim_without_capture():
    world_value = world()
    reviewed = review(world_value, notice_originals=world_value['notices'],
        reference_clocks=world_value['reference_clocks'],
        dependency_events=world_value['dependency_events'])
    assert reviewed['all_five_records_observed'] is True
    assert reviewed['producer_authenticated'] is False and reviewed['independent_event_verified'] is False
    assert {row['record'] for row in reviewed['records']} == set(RECORDS)
    assert {row['case'] for row in reviewed['records']} == set(CASES)
    assert all(row['producer_state'] == 'PRODUCER_RECORDED_UNVERIFIED' for row in reviewed['records'])
    assert all(row['closure_state'] == 'OPEN' for row in reviewed['records'])
    assert all(row['absence_state'] == 'ABSENCE_CLAIMED_BY_STATUS'
               for row in reviewed['records'] if row['case'] == 'outage')
    assert reviewed['notice_review']['producer_authenticated'] is False
    assert reviewed['notice_error'] is None
    assert reviewed['whole_scope_complete'] is False and reviewed['data_origin'] == 'EXAMPLE'


def test_missing_producer_is_reported_and_never_synthesised():
    world_value = world()
    missing = deepcopy(world_value)
    missing['members'] = [row for row in missing['members'] if not (
        row['record'] == 'execution' and row['case'] == 'outage')]
    missing['arrival_receipts'] = [row for row in missing['arrival_receipts'] if not (
        row['record'] == 'execution' and row['case'] == 'outage')]
    missing['arrival_originals'].pop('arrival-execution-outage.json')
    reviewed = review(missing, notice_originals=missing['notices'],
        reference_clocks=missing['reference_clocks'],
        dependency_events=missing['dependency_events'])
    assert reviewed['all_five_records_observed'] is False
    assert {'record': 'execution', 'case': 'outage', 'producer': True} in reviewed['missing']
    assert not any(row['record'] == 'execution' and row['case'] == 'outage'
                   and row['producer_state'] != 'PRODUCER_NOT_OBSERVED' for row in reviewed['records'])
    assert reviewed['notice_error'] == 'OUTAGE_SELECTION_NOT_OBSERVED'
    assert reviewed['all_five_records_closed'] is False


def test_missing_typed_arrival_is_not_filled_from_the_status_packet():
    world_value = world()
    world_value['arrival_receipts'] = []
    world_value['arrival_originals'] = {}
    reviewed = review(world_value, notice_originals=world_value['notices'],
        reference_clocks=world_value['reference_clocks'],
        dependency_events=world_value['dependency_events'])
    assert reviewed['arrival_receipt_count'] == 0
    assert all(row['arrival_state'] == 'ARRIVAL_RECEIPT_NOT_OBSERVED' for row in reviewed['records'])
    assert all(row['closure_state'] == 'OPEN' for row in reviewed['records'])


def test_exact_role_issuer_and_independent_processes_prove_absence_but_not_whole_check():
    world_value = world()
    issuers, receipts, pins = captures(world_value)
    reviewed = review(world_value, notice_originals=world_value['notices'],
        reference_clocks=world_value['reference_clocks'],
        dependency_events=world_value['dependency_events'],
        verify_live_capture=lambda role, scope, originals: issuers.get(role),
        trusted_source_pins=pins, capture_receipts=receipts, capture_boot_sha256=BOOT)
    assert reviewed['producer_authenticated'] is True and reviewed['receiver_authenticated'] is True
    assert reviewed['independent_event_verified'] is True
    assert all(row['absence_state'] == 'ABSENCE_PROVEN' for row in reviewed['records'] if row['case'] == 'outage')
    assert all(row['closure_state'] == 'CLOSED' for row in reviewed['records'])
    assert reviewed['all_five_records_closed'] is True
    assert reviewed['whole_scope_complete'] is False and reviewed['data_origin'] == 'EXAMPLE'


def test_same_process_capture_cannot_be_an_independent_receiver():
    world_value = world()
    issuers, receipts, pins = captures(world_value, same_process=True)
    reviewed = review(world_value, notice_originals=world_value['notices'],
        reference_clocks=world_value['reference_clocks'],
        dependency_events=world_value['dependency_events'],
        verify_live_capture=lambda role, scope, originals: issuers.get(role),
        trusted_source_pins=pins, capture_receipts=receipts, capture_boot_sha256=BOOT)
    assert reviewed['producer_authenticated'] is True and reviewed['receiver_authenticated'] is True
    assert reviewed['independent_event_verified'] is False
    assert all(row['closure_state'] == 'OPEN' for row in reviewed['records'])


def test_json_capability_label_or_duplicate_event_key_is_rejected():
    world_value = world()
    reviewed = review(world_value,
        verify_live_capture=lambda *args: {'producer_authenticated': True},
        trusted_source_pins={record + '_producer': '0' * 64 for record in RECORDS},
        capture_receipts={record + '_producer': b'{}' for record in RECORDS},
        capture_boot_sha256=BOOT)
    assert reviewed['producer_authenticated'] is False and reviewed['verified_capture_roles'] == []
    duplicate = deepcopy(world_value)
    duplicate['members'][1]['event_key'] = duplicate['members'][0]['event_key']
    with pytest.raises(ValueError):
        review(duplicate)


def test_gap_status_v1_or_mismatched_dependency_is_not_promoted():
    world_value = world()
    with pytest.raises(ValueError, match='GAP_STATUS_REQUIRED'):
        review(world_value, status_raw=canonical_json({'schema': 'guard-collection-status/1',
            'session': world_value['scope']['session'],
            'environment_ref': world_value['scope']['environment_ref'], 'events': []}))
    wrong = deepcopy(world_value)
    wrong['dependency_events'][0]['event_key'] = '0' * 64
    reviewed = review(wrong, dependency_events=wrong['dependency_events'])
    access, = (row for row in reviewed['records']
               if row['record'] == 'access' and row['case'] == 'outage')
    assert access['absence_state'] == 'ABSENCE_NOT_PROVEN'
    assert reviewed['all_five_records_closed'] is False
