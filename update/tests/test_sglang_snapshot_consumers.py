"""Owned record/metadata readers on both releases; producers remain EXAMPLE."""
import base64
import json
import pytest

from guard.adapters.engine_provider import get_provider
from guard.executors.registry import build_executor
from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex
from tests.test_sglang_record_consumers import PACK, sglang_inputs


def rebind(environment, target, version):
    environment.engine.name, environment.engine.version = 'sglang', version
    environment = environment.seal()
    target.update(engine_kind='sglang', observed_version=version, lab=False,
                  environment_ref=environment.ref().model_dump(mode='json'))
    if target['model_mapping'].get('schema'):
        target['model_mapping']['environment_ref'] = environment.ref().model_dump(mode='json')
    return environment, sha256_hex(canonical_json(target))


@pytest.mark.parametrize('version,mode', [(v, m) for v in ('0.5.22', '0.5.23') for m in ('normal', 'missing')])
def test_required_record_snapshot_has_no_http_or_authenticated_event_claim(tmp_path, version, mode):
    from tests.test_a1_required_event_product import inputs, PRIVATE
    from guard.executors.observation_contract import FIELDS
    env, world, values, _, _ = inputs(tmp_path, mode)
    env, digest = rebind(env, world.target, version)
    world.environment = env
    values.update(observation_environment_sha256=env.ref().sha256, observation_target_sha256=digest)
    record = {key: None for key in FIELDS}
    record.update(seq=0, event='ACCESS_ALLOWED', event_id_sha256='1' * 64,
        actor_sha256=values['observation_allowed_actor_sha256'], target_sha256=digest,
        run_sha256=sha256_hex(world.target['kubernetes']['run_id'].encode()),
        policy_sha256=values['observation_event_policy_sha256'], request_sha256='2' * 64,
        source_sha256=values['observation_expected_source_sha256'], result_sha256='3' * 64)
    world.records = [record]
    path = tmp_path / 'target.json'
    path.write_bytes(canonical_json(world.target))
    executor = build_executor('required_event_record', 'kubernetes', {'required_event_record': {
        'target': str(path), 'record_snapshot_only': True}, '_kubernetes_target_sha256': digest},
        engine='sglang', version=version)
    executor.runner = world.runner
    draft = executor.run(PACK.checks['OBS-01'], env, values, get_provider('sglang').adapter(), tmp_path / 'work')
    assert draft.status == (ExecStatus.COMPLETED if mode == 'normal' else ExecStatus.ABORTED)
    assert draft.data_origin == DataOrigin.EXAMPLE and not draft.normal_control.attempted
    assert not world.sent and world.reads == 1
    assert draft.observations['required_event_records'].value == ([record] if mode == 'normal' else None)
    assert draft.observations['required_event_records'].collected is (mode == 'normal')
    assert all(draft.observations[key].value is False for key in (
        'required_event_scope_complete', 'required_event_producer_authenticated', 'required_event_independent_trigger_verified'))
    assert all(PRIVATE.encode() not in artifact.path.read_bytes() for artifact in draft.artifacts)


@pytest.mark.parametrize('version,mode', [(v, m) for v in ('0.5.22', '0.5.23') for m in ('normal', 'missing')])
def test_copy_record_snapshot_binds_current_environment_without_reuse_attempts(tmp_path, version, mode):
    from tests.test_a1_credential_copy_product import snapshot_inputs, PRIVATE
    env, world, values, pack, settings, _ = snapshot_inputs(tmp_path, mode)
    env, digest = rebind(env, world.target, version)
    world.environment = env
    values.update(copy_environment_sha256=env.ref().sha256, copy_target_sha256=digest)
    world.copy_packet.update(environment_ref=env.ref().model_dump(mode='json'), target_sha256=digest)
    from pathlib import Path
    Path(settings['target']).write_bytes(canonical_json(world.target))
    executor = build_executor('required_event_record', 'kubernetes', {'required_event_record': settings,
        '_kubernetes_target_sha256': digest}, engine='sglang', version=version)
    executor.runner = world.runner
    draft = executor.run(pack.checks['PLT-12'], env, values, get_provider('sglang').adapter(), tmp_path / 'work')
    assert draft.status == (ExecStatus.COMPLETED if mode == 'normal' else ExecStatus.ABORTED)
    assert draft.data_origin == DataOrigin.EXAMPLE and not draft.normal_control.attempted
    assert not world.sent and world.reads >= 1
    assert all(draft.observations[key].value is False for key in (
        'copy_producer_authenticated', 'copy_treatment_verified', 'copy_membership_verified',
        'copy_reuse_enforcer_verified', 'copy_scope_complete'))
    assert all(PRIVATE.encode() not in artifact.path.read_bytes() for artifact in draft.artifacts)


@pytest.mark.parametrize('version,missing', [(v, m) for v in ('0.5.22', '0.5.23') for m in (False, True)])
def test_collection_status_uses_the_owned_probe_file_reader(tmp_path, version, missing):
    from tests.test_model_preparation_integration import FullWorld
    from tests.test_kubernetes_log_integrity import GAP_VALUES, status
    env, target = sglang_inputs(version)
    world = FullWorld(target)
    original = world.runner
    reads = []
    row = {'record': 'request', 'event_at_ms': 10, 'arrived_at_ms': 11, 'gap_marked_at_ms': None,
           'alert_at_ms': None, 'dependent_result': None, 'clock_uncertainty_ms': 1}
    document = status(env, [row])

    def runner(argv, **kwargs):
        assert 'input_bytes' not in kwargs, 'snapshot consumer sent an HTTP request'
        if 'exec' not in argv:
            return original(argv, **kwargs)
        reads.append(argv)
        assert target['kubernetes']['probe']['pod'] in argv
        assert '--container=' + target['kubernetes']['probe']['container'] in argv
        assert '/guard-collection/data/' + GAP_VALUES['collection_session'] + '/collection-status.json' in argv
        if missing:
            raise OSError('EXAMPLE-record-unavailable')
        raw = canonical_json(document)
        identity = {'device': 1, 'inode': 2, 'size': len(raw), 'mtime_ns': 3, 'ctime_ns': 4}
        packet = {'schema': 'guard-container-file/2', 'source_complete': True, 'file_identity_stable': True,
            'truncated': False, 'nofollow_components': True, 'regular_file': True,
            'raw_base64': base64.b64encode(raw).decode(), 'raw_retained_bytes': len(raw),
            'raw_retained_sha256': sha256_hex(raw), 'file_before': identity, 'file_after': identity, 'path_after': identity}
        return {'returncode': 0, 'stdout_bytes': canonical_json(packet), 'stderr_bytes': b'',
                'capture': {'complete': True, 'bounded_at_source': True, 'timed_out': False, 'truncated': False}}

    path = tmp_path / 'target.json'
    path.write_bytes(canonical_json(target))
    executor = build_executor('log_integrity', 'kubernetes', {'log_integrity': {
        'target': str(path), 'collection_status_snapshot_only': True},
        '_kubernetes_target_sha256': sha256_hex(path.read_bytes())}, engine='sglang', version=version)
    executor._kubectl_runner = runner
    draft = executor.run(PACK.checks['OBS-11'], env, GAP_VALUES, get_provider('sglang').adapter(), tmp_path / 'work')
    assert len(reads) == 1
    assert draft.status == (ExecStatus.ABORTED if missing else ExecStatus.COMPLETED)
    assert draft.data_origin == DataOrigin.EXAMPLE
    assert draft.observations['collection_producer_authenticated'].value is False
    assert draft.observations['collection_independent_event_verified'].value is False
    assert draft.observations['collection_normal_arrivals'].value == (None if missing else ['request'])
    assert draft.observations['collection_normal_arrivals'].collected is not missing


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_protected_path_metadata_does_not_connect_to_a_socket(tmp_path, version):
    from tests.test_kubernetes_process_consumers import ProcessWorld, PRIVATE
    env, target = sglang_inputs(version)
    world = ProcessWorld(target)
    path = tmp_path / 'target.json'
    path.write_bytes(canonical_json(target))
    executor = build_executor('unix_ipc', 'kubernetes', {'unix_ipc': {
        'target': str(path), 'protected_path_metadata_only': True},
        '_kubernetes_target_sha256': sha256_hex(path.read_bytes())}, engine='sglang', version=version)
    executor.runner = world.runner
    protected = '/run/fixture/engine.sock'
    draft = executor.run(PACK.checks['PLT-02'], env, {'protected_unix_paths': [protected],
        'allowed_ipc_uids': ['1000']}, get_provider('sglang').adapter(), tmp_path / 'work')
    assert draft.status == ExecStatus.COMPLETED and draft.data_origin == DataOrigin.EXAMPLE
    assert world.process_reads == 1 and not world.packets
    row, = draft.observations['unix_ipc_trials'].value
    assert row['state'] == 'absent_in_reader_namespace' and row['access_tested'] is False
    assert draft.observations['ipc_scope_complete'].value is False
    raw = draft.artifacts[0].path.read_text(encoding='utf-8')
    assert protected not in raw and PRIVATE not in raw
