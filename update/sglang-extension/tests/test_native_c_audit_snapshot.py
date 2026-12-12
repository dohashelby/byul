"""Structural EXAMPLE native witness, real Guard graph; no live issuer claim."""
from copy import deepcopy
import base64
import stat
import pytest
from guard.models import Evidence, canonical_json, sha256_hex, load_pack
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from guard.store.packs import put_pack
from tests.builders import environment, policy, T0, ROOT
from guard_sglang.native_c.trial_scope import MODEL_ID, MODEL_REVISION
from guard_sglang.native_c.sglang_audit_auth_preparation import candidate_session, release
from guard_sglang.native_c.sglang_audit_auth_sensor import PROFILE, SCHEMA, AUTH, paths
from guard_sglang.native_c.sglang_audit_auth_recording import parse_recording
from guard_sglang.native_c.sglang_response_recording import canonical
from guard_sglang.native_c.native_audit_snapshot import (collect_native_audit_snapshot,
    attach_native_audit_witness, review_native_audit_report, review_native_audit_packet,
    native_audit_reader, PACKET, SCHEMA as CAPTURE_SCHEMA)


def originals(version, state='complete'):
    _, _, prepared = candidate_session(version, 'obs01')
    context = {'pid': 1234, 'start_ticks': 11, 'uid': 1000, 'pid_namespace': 22, 'time_namespace': 33,
        'boot_sha256': 'b' * 64, 'time_offsets_sha256': 'c' * 64}
    settings, keyfile, _ = paths('obs01')
    header = {'schema': SCHEMA, 'profile': PROFILE, 'commit': prepared['source_commit_claim'],
        'session': prepared['session'], 'settings_sha256': prepared['assets'][settings]['sha256'],
        'sensor_sha256': prepared['assets']['guard_audit_auth_sensor.py']['sha256'], 'context': context,
        'producer_authenticated': False, 'key_sha256': prepared['private_files'][keyfile]['sha256'],
        'catalog_sha256': '8582cdf46f7e6c3152262a058d2e085e505565da0fa2b6cd6d4f4d9ea759000d', 'audit_slot': 'obs01'}
    events = [('START', header)]
    for name, metadata in release(version)['sources'].items():
        module = name.removesuffix('.py').replace('/', '.')
        events.append(('MODULE', {'module': module, 'verified': False} if state == 'source_gap' else
            {'module': module, 'verified': True, 'source_sha256': metadata['sha256'], 'code_sha256': 'd' * 64}))
    asgi = {'asgi_request_hmac_sha256': 'a' * 64, 'asgi_invocation_hmac_sha256': 'e' * 64,
        'more_body': None, 'output_delivery_verified': False}
    events.append(('SG_IDENTITY_ASGI', {**asgi, 'phase': 'APP_ENTER'}))
    auth = {'point': 'auth.decide_request_auth', 'source_module': AUTH, 'operation': 1,
        'asgi_request_hmac_sha256': 'a' * 64, 'asgi_invocation_hmac_sha256': 'e' * 64,
        'audit_slot': 'obs01', 'source_verified': True, 'principal_identity_verified': False,
        'audit_record_delivery_verified': False, 'copy_treatment_verified': False,
        'producer_authenticated': False, 'whole_scope_complete': False}
    if state != 'no_calls':
        events.extend([('SG_AUDIT_AUTH', {**auth, 'phase': 'CALL', 'auth_allowed': None}),
            ('SG_AUDIT_AUTH', {**auth, 'phase': 'RETURN', 'auth_allowed': True})])
    if state == 'unknown_field': events[-1][1]['authorization'] = 'EXAMPLE-private-not-retained'
    events.extend([('SG_IDENTITY_ASGI', {**asgi, 'phase': 'APP_RETURN'}), ('END', {'reason': 'SEALED'})])
    raw = b''; previous = '0' * 64
    for seq, (event, payload) in enumerate(events):
        line = canonical({'seq': seq, 'event': event, 'payload': payload, 'monotonic_ns': 100 + seq,
            'previous_sha256': previous}); previous = sha256_hex(line); raw += line
    packet = {'schema': CAPTURE_SCHEMA, 'session': prepared['session'],
        'settings_sha256': prepared['assets'][settings]['sha256'], 'action': 'seal', 'sealed_marker_verified': True,
        'directory_identity': [1, 2, 1000, stat.S_IFDIR | 0o700, 0, 1, 1],
        'reader_context': {**context, 'pid': 1235}, 'started_ns': 90, 'finished_ns': 1000,
        'files': [{'name': 'pid-1234-11.jsonl', 'sha256': sha256_hex(raw), 'bytes': len(raw),
            'identity': [1, 3, 1000, stat.S_IFREG | 0o600, len(raw), 1, 1],
            'wire_b64': base64.b64encode(raw).decode(), 'context_before': context,
            'context_after': {**context, 'start_ticks': 12} if state == 'process_gap' else context,
            'same_executable_before': True, 'same_executable_after': True}], 'producer_authenticated': False}
    if state == 'wrong_key': prepared['private_files'][keyfile]['sha256'] = '0' * 64
    return prepared, canonical_json(packet), raw


def graph(tmp_path, version, state):
    env = environment(engine={'name': 'sglang', 'version': version}, model={'id': MODEL_ID, 'revision': MODEL_REVISION},
        runtime={'gpu_count': 1, 'gpu_model': 'L4', 'tp_size': 1, 'pp_size': 1, 'dp_size': 1})
    pack = load_pack(ROOT / 'packs/PACK-BASELINE')
    assert pack.ref().sha256 == 'f0b5e643361e6a0ba21fa09ecdd0f385c9b430a342882e480d4b69c1a23e97dd'
    pol = policy(pack.ref(), scope={'include': ['OBS-01']}, values={'OBS-01': {
        'observation_required_events': ['ACCESS_ALLOWED', 'ACCESS_DENIED'],
        'observation_required_fields': ['actor_sha256', 'target_sha256', 'policy_sha256'], 'observation_max_delay_ms': 2000}})
    plan = select(pack, [env], pol); prepared, packet, _ = originals(version, state)
    required = ()
    if state == 'with_original':
        from guard_sglang.native_c.required_events import ORIGINAL_SCHEMA, required_event_set
        event_key = required_event_set(pol.values['OBS-01'])['events'][0]['event_key']
        witness_process = sha256_hex(canonical_json({'pid': 1234, 'uid': 1000, 'start_ticks': 11}))
        required = ({'schema': ORIGINAL_SCHEMA, 'event': 'ACCESS_ALLOWED', 'event_key': event_key,
            'record_id': 'a' * 32, 'occurred_at_ms': 1000, 'recorded_at_ms': 1010,
            'environment_sha256': env.ref().sha256, 'target_sha256': 'f' * 64,
            'policy_sha256': pol.ref().sha256,
            'publisher': {'process_sha256': witness_process, 'source_sha256': 'c' * 64,
                          'authority_sha256': 'd' * 64, 'verified': True},
            'actor': {'principal_sha256': 'e' * 64, 'issuance_sha256': '1' * 64, 'verified': True},
            'receiver_clock': {'boot_sha256': '2' * 64, 'epoch_ns': [1000, 1000],
                               'monotonic_ns': [100, 100], 'capability_sha256': '3' * 64, 'verified': True},
            'fields': {'actor_sha256': 'e' * 64, 'target_sha256': 'f' * 64,
                       'policy_sha256': pol.ref().sha256},
            'collection': {'collector_sha256': '4' * 64, 'delay_ms': 10}},)
    args = dict(check=pack.checks['OBS-01'], env=env, policy=pol, plan=plan, attempt_id='EXAMPLE-native-audit-snapshot',
        target_sha256='f' * 64, prepared=prepared, packet_raw=packet, workdir=tmp_path / 'capture',
        required_event_originals=required)
    if state == 'companion':
        from guard.executors.base import EvidenceDraft
        from guard.models import DataOrigin, ExecStatus
        observations = {o.key: {'value': None, 'collected': False} for o in pack.checks['OBS-01'].required_observations}
        observations['required_event_records_collected'] = {'value': True, 'collected': True}
        draft = EvidenceDraft(status=ExecStatus.COMPLETED, data_origin=DataOrigin.EXAMPLE,
            observations=deepcopy(observations), normal_control={'attempted': False, 'succeeded': None}, challenges=[])
        before = deepcopy((draft.status, draft.data_origin, draft.observations, draft.normal_control, draft.challenges))
        assert attach_native_audit_witness(draft, **args) is draft
        assert (draft.status, draft.data_origin, draft.observations, draft.normal_control, draft.challenges) == before
        with pytest.raises(ValueError, match='COMPANION_NOT_UNIQUE'): attach_native_audit_witness(draft, **args)
    else:
        draft = collect_native_audit_snapshot(**args)
    if state == 'claimed_auth': draft.observations['required_event_producer_authenticated'] = {'value': True, 'collected': True}
    store = Store(tmp_path / 'store'); put_pack(store, pack.path)
    for obj in (env, pol, plan): store.put(obj)
    artifacts = []
    for a in draft.artifacts:
        if state == 'missing_packet' and a.name == PACKET: continue
        b = store.put_artifact(a.path.read_bytes()); artifacts.append({'name': a.name, 'path': b.path, 'sha256': b.sha256,
            'bytes': b.bytes, 'collected_at': T0, 'collector': a.collector})
    evd = Evidence(id='EVD-EXAMPLE-native-audit', created_at=T0, data_origin='EXAMPLE', plan=plan.ref(), check_id='OBS-01',
        environment=env.ref(), side='single', execution={'status': draft.status, 'attempt_id': args['attempt_id']},
        normal_control=draft.normal_control, challenges=draft.challenges, observations=draft.observations, artifacts=artifacts).seal(); store.put(evd)
    result, = judge_plan(store, pack, plan, as_of=T0, attempt_id=args['attempt_id'])
    report = build_report(store, pack, plan, as_of=T0, attempt_id=args['attempt_id']); store.put(report)
    return store, evd, result, report, env, args


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('state', ['complete', 'source_gap', 'process_gap', 'no_calls', 'missing_packet', 'claimed_auth',
    'companion', 'with_original'])
def test_original_native_auth_witness_is_preserved_without_fabricating_required_event_records(tmp_path, version, state):
    store, evd, result, report, env, args = graph(tmp_path, version, state)
    assert result.verdicts.security.value != 'PASS'
    if state in {'missing_packet', 'claimed_auth'}:
        with pytest.raises(ValueError): review_native_audit_report(store, report.ref(), evd.ref())
    else:
        review = review_native_audit_report(store, report.ref(), evd.ref())
        assert review['original_security_verdict'] == result.verdicts.security.value
        assert review['review']['source_bound_auth_call_metadata_collected'] is (
            state in {'complete', 'companion', 'with_original'})
        coverage = {row['event']: row['state'] for row in review['required_event_record_coverage']}
        if state == 'with_original':
            assert coverage == {'ACCESS_ALLOWED': 'MATCH', 'ACCESS_DENIED': 'MISSING'}
            assert review['required_event_join']['publisher']['verified_claim_count'] == 1
            assert review['required_event_join']['publisher_process_matches_existing_witness'] is True
            assert review['required_event_join']['existing_auth_witness_joined'] is True
            assert review['required_event_join']['producer_authenticated'] is False
        else:
            assert coverage == {'ACCESS_ALLOWED': 'MISSING', 'ACCESS_DENIED': 'MISSING'}
            assert [row['reason'] for row in review['review']['required_event_projection']['missing']] == [
                'required_event_original_unavailable'] * 2
        assert not review['producer_authenticated'] and not review['whole_check_verified']
        assert not review['required_event_join']['producer_authenticated']
        assert 'actual_required_event_records_unavailable' in review['review']['gaps']
    assert 'from guard' not in native_audit_reader(args['prepared'])


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('state', ['wrong_key', 'unknown_field'])
def test_closed_native_parser_rejects_key_or_sensitive_extra_field_before_retention(tmp_path, version, state):
    prepared, _, raw = originals(version, state)
    with pytest.raises(ValueError): parse_recording(raw, prepared)
