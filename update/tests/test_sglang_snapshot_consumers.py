"""Owned record/metadata readers on both releases; producers remain EXAMPLE."""
import base64
import json
from pathlib import Path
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


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('check_id,slot', [('OBS-01', 'obs01'), ('PLT-12', 'plt12')])
@pytest.mark.parametrize('capture', ['collected', 'empty', 'missing', 'changed'])
def test_record_snapshots_attach_only_their_bound_auth_witness(tmp_path, monkeypatch, version, check_id, slot, capture):
    from guard.adapters.sglang_combined_preparation import candidate_session
    from guard.core.reviewed_normal_dispatch import eligible, required_input_gap
    from guard.executors import kubernetes_audit_auth_witness as witness

    if check_id == 'OBS-01':
        from guard.executors.observation_contract import FIELDS
        from tests.test_a1_required_event_product import inputs

        env, world, values, _, _ = inputs(tmp_path, 'normal')
        env, digest = rebind(env, world.target, version)
        values.update(observation_environment_sha256=env.ref().sha256, observation_target_sha256=digest)
        record = dict.fromkeys(FIELDS)
        record.update(seq=0, event='ACCESS_ALLOWED', event_id_sha256='1' * 64,
            actor_sha256=values['observation_allowed_actor_sha256'], target_sha256=digest,
            run_sha256=sha256_hex(world.target['kubernetes']['run_id'].encode()),
            policy_sha256=values['observation_event_policy_sha256'], request_sha256='2' * 64,
            source_sha256=values['observation_expected_source_sha256'], result_sha256='3' * 64)
        world.records = [record]
        settings = {'record_snapshot_only': True, 'target': str(tmp_path / 'target.json')}
        check = PACK.checks[check_id]
        fields = ('required_event_producer_authenticated', 'required_event_independent_trigger_verified')
    else:
        from tests.test_a1_credential_copy_product import snapshot_inputs

        env, world, values, pack, settings, _ = snapshot_inputs(tmp_path, 'normal')
        env, digest = rebind(env, world.target, version)
        values.update(copy_environment_sha256=env.ref().sha256, copy_target_sha256=digest)
        world.copy_packet.update(environment_ref=env.ref().model_dump(mode='json'), target_sha256=digest)
        check = pack.checks[check_id]
        fields = ('copy_producer_authenticated', 'copy_treatment_verified')
    world.environment = env
    target_path = Path(settings['target'])
    target_path.write_bytes(canonical_json(world.target))
    _, _, prepared = candidate_session(version, include_audit_auth=True)
    prepared_path = tmp_path / 'prepared.json'
    prepared_raw = canonical_json(prepared)
    prepared_path.write_bytes(prepared_raw)
    settings['prepared'] = str(prepared_path)
    executor = build_executor('required_event_record', 'kubernetes', {'required_event_record': settings,
        '_kubernetes_target_sha256': digest}, engine='sglang', version=version)
    executor.runner = world.runner
    pin = sha256_hex(prepared_raw)
    assert eligible(check, settings, executor, env=env)
    assert required_input_gap(check, env, values, executor, digest, prepared_sha256='0' * 64) == (
        'SGLANG_AUDIT_AUTH_WITNESS_PREPARED_UNVERIFIED')
    assert required_input_gap(check, env, values, executor, digest, prepared_sha256=pin) is None
    seen = []
    expected_session = prepared['audit_auth'][slot]['session']

    def collect(transport, strategy, *, target, target_sha256, kind):
        assert target == world.target and target_sha256 == digest and kind == 'audit-auth'
        assert expected_session in strategy['reader_source']
        assert 'seal' in strategy['reader_source']
        assert prepared['audit_auth'][{'obs01': 'plt12', 'plt12': 'obs01'}[slot]]['session'] not in strategy['reader_source']
        seen.append(slot)
        if capture == 'missing':
            raise ValueError('EXAMPLE-witness-unavailable')
        if capture == 'changed':
            prepared_path.write_bytes(prepared_raw + b'\n')
        return {'projection': {'slot': slot, 'session': expected_session, 'auth_call_metadata_collected': capture != 'empty'},
            'target_sha256': digest, 'environment_ref': env.ref().model_dump(mode='json'), 'data_origin': 'EXAMPLE'}

    monkeypatch.setattr(witness, 'collect', collect)
    draft = executor.run(check, env, values, get_provider('sglang').adapter(), tmp_path / 'work', expected_prepared_sha256=pin)
    assert seen == [slot] and not world.sent
    assert draft.status is ExecStatus.COMPLETED and not draft.normal_control.attempted
    assert draft.data_origin is DataOrigin.EXAMPLE and all(draft.observations[key].value is False for key in fields)
    assert {artifact.name for artifact in draft.artifacts} == {'probe_log.jsonl', 'audit-auth-witness.json'}
    result = json.loads(next(a.path for a in draft.artifacts if a.name == 'audit-auth-witness.json').read_bytes())
    assert result['slot'] == slot and result['session'] == expected_session and result['prepared_file_sha256'] == pin
    assert not result['audit_record_delivery_verified'] and not result['copy_treatment_verified']
    if capture == 'collected':
        assert result['diagnostic'] is None and result['native']['data_origin'] == 'EXAMPLE'
    elif capture == 'empty':
        assert result['native']['data_origin'] == 'EXAMPLE'
        assert result['diagnostic'] == 'SGLANG_AUDIT_AUTH_WITNESS_CALL_UNAVAILABLE'
    else:
        assert result['native'] is None and result['diagnostic'] == 'SGLANG_AUDIT_AUTH_WITNESS_UNAVAILABLE'


def test_reviewed_campaign_pins_each_auth_witness_and_rejects_shared_or_unpaired_placement(tmp_path):
    from guard.adapters.sglang_combined_preparation import candidate_session
    from guard.configuration import bounded_metadata_scopes, for_side
    from guard.core.execution_recipe import configuration_sha256
    from tests.test_sglang_stage1 import _paired_inputs

    pack, _, environments, _, config = _paired_inputs(tmp_path)
    wanted = {'OBS-01', 'PLT-12'}
    pins = {}
    for index, (side, env) in enumerate(zip(('baseline', 'candidate'), environments, strict=True), 1):
        _, _, receipt = candidate_session(env.engine.version, include_audit_auth=True)
        path = tmp_path / f'{side}-prepared.json'
        raw = canonical_json(receipt)
        path.write_bytes(raw)
        pins[str(path)] = sha256_hex(raw)
        config['sides'][side]['check_config'] = {cid: {'prepared': str(path)} for cid in wanted}
        config['sides'][side]['run_binding'] = {'OBS-11': {'record_session': f'{index:032x}'}}

    def scopes():
        selected = set(config['update']['allowed_checks'])
        return bounded_metadata_scopes([for_side(config, side) for side in config['sides']], pack, selected)

    assert all(wanted <= scope.keys() for scope in scopes())
    captured = {}
    recipe = configuration_sha256(config, environments, reviewed_record_file_hashes=captured)
    assert captured == pins
    candidate = tmp_path / 'candidate-prepared.json'
    candidate.write_bytes(candidate.read_bytes() + b'\n')
    assert configuration_sha256(config, environments) != recipe
    config['sides']['candidate']['check_config'].pop('PLT-12')
    with pytest.raises(ValueError, match='SGLANG_AUDIT_AUTH_WITNESS_SCOPE_INVALID'):
        scopes()
    config['sides']['candidate']['required_event_record']['prepared'] = str(candidate)
    with pytest.raises(ValueError, match='SGLANG_AUDIT_AUTH_WITNESS_SCOPE_INVALID'):
        scopes()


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
