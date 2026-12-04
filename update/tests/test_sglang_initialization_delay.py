"""Synthetic control/clock/ownership contracts; no engine or GPU execution."""
from copy import deepcopy
import json
import os
from pathlib import Path
import types

import pytest

from guard.adapters import sglang_initialization_actuator as actor
from guard.adapters import sglang_initialization_control as control
from guard.adapters.sglang_combined_preparation import candidate_session, validate_session
from guard.adapters.sglang_initialization_delay_control import contract as delay_contract
from guard.adapters.sglang_initialization_delay_recording import parse_recording
from guard.models import canonical_json, sha256_hex
from tests.test_sglang_combined_bootstrap import fixture, loaded
from tests.test_sglang_initialization_actuator import Clock, Files, OPTIONS
from tests.test_sglang_initialization_recording import wire
from tests.test_sglang_initialization_sensor import SCHEDULER, MODEL, MODEL_MODULE
from tests.test_sglang_graph_capture import inputs

CONTEXT = {'pid': 42, 'start_ticks': 3, 'uid': 1000, 'boot_sha256': 'e' * 64,
           'pid_namespace': 4, 'time_namespace': 5, 'time_offsets_sha256': 'f' * 64}


def prepared(version='0.5.23'):
    return candidate_session(version, include_initialization=True, include_log_integrity=True, initialization_delay=OPTIONS)


def hold(receipt):
    plan = receipt['initialization']['delay']
    return {'schema': 'guard-sglang-initialization-hold/1', 'session': plan['session'],
        'initialization_session': plan['initialization_session'], 'plan_sha256': sha256_hex(actor.canonical(plan)),
        'point': plan['point'], 'tp_rank': 0, 'pp_rank': 0, 'max_hold_ms': plan['max_hold_ms'],
        'context': deepcopy(CONTEXT), 'entered_ns': 102}


def events(receipt):
    selected, plan = receipt['initialization'], receipt['initialization']['delay']
    digest = sha256_hex(actor.canonical(plan))
    return [('START', {'schema': actor.SCHEMA, 'profile': actor.PROFILE, 'commit': plan['source_commit'],
        'session': plan['session'], 'settings_sha256': selected['assets']['initialization-delay-settings.json']['sha256'],
        'sensor_sha256': selected['assets']['guard_initialization_actuator.py']['sha256'],
        'context': deepcopy(CONTEXT), 'producer_authenticated': False, 'plan_sha256': digest}),
        ('MODULE', {'module': actor.SCHEDULER, 'verified': True, 'source_sha256': plan['source_sha256'], 'code_sha256': 'b' * 64}),
        ('SG_INIT_DELAY', {'phase': 'ENTER', 'plan_sha256': digest, 'source_verified': True,
            'point': plan['point'], 'entered_ns': 102}),
        ('SG_INIT_DELAY', {'phase': 'RELEASE', 'plan_sha256': digest, 'source_verified': True,
            'point': plan['point'], 'hold_sha256': sha256_hex(actor.canonical(hold(receipt))),
            'started_ns': 102, 'released_ns': 103, 'reason': 'controller_release'}), ('END', {'reason': 'SEALED'})]


def control_packet(receipt, action='inspect'):
    value = hold(receipt)
    return {'schema': 'guard-sglang-initialization-delay-control/1', 'action': action, 'session': value['session'],
        'plan_sha256': value['plan_sha256'], 'hold': value, 'hold_sha256': sha256_hex(actor.canonical(value)),
        'release_created': action == 'release', 'release_already_present': False,
        'reader_context': {**CONTEXT, 'pid': 9999}, 'started_ns': 200, 'finished_ns': 300,
        'process_bound_before_after': True, 'producer_authenticated': False}


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_delay_bundle_and_source_bound_record_never_prove_service_admission(tmp_path, version):
    assets, private, receipt = prepared(version)
    assert validate_session(json.loads(json.dumps(receipt))) == assets
    assert receipt['schema'] == 'guard-sglang-combined-candidate-session/4'
    assert len(assets) == 23 and len(private) == 5
    rows, summary = parse_recording(wire(events(receipt)), receipt['initialization'])
    assert len(rows) == 5 and summary['gaps'] == [] and summary['release']['source_verified'] is True
    assert summary['physical_process_binding_verified'] is False and summary['whole_check_complete'] is False
    env = inputs(tmp_path, version)[0]
    for action in ('inspect', 'release'):
        strategy = delay_contract(env, receipt, action)
        compile(strategy['reader_source'], 'EXAMPLE-owned-delay-control', 'exec')
        assert len(strategy['reader_source'].encode()) < 32768
        result = strategy['project'](control_packet(receipt, action))
        assert result['hold_proves_current_wait'] is False and result['runtime_qualified'] is False


@pytest.mark.parametrize('damage', ['plan', 'source', 'context', 'clock', 'duplicate-entry', 'orphan-release',
    'return-before-entry', 'unknown-event', 'foreign-point', 'extra-raw-data'])
def test_delay_parser_rejects_foreign_and_unpaired_metadata(damage):
    receipt = prepared()[2]
    values = events(receipt)
    if damage == 'plan': values[0][1]['plan_sha256'] = '0' * 64
    elif damage == 'source': values[1][1]['source_sha256'] = '0' * 64
    elif damage == 'context': values[0][1]['context']['uid'] = True
    elif damage == 'clock': values[2][1]['entered_ns'] = 10000
    elif damage == 'duplicate-entry': values.insert(3, deepcopy(values[2]))
    elif damage == 'orphan-release': values.pop(2)
    elif damage == 'return-before-entry': values[3][1]['released_ns'] = 101
    elif damage == 'unknown-event': values[2] = ('FAKE_READY', {})
    elif damage == 'foreign-point': values[2][1]['point'] = 'Scheduler.arbitrary'
    else: values[2][1]['prompt'] = 'EXAMPLE-private-prompt'
    with pytest.raises(ValueError): parse_recording(wire(values), receipt['initialization'])


@pytest.mark.parametrize('reason', ['budget_expired', 'observer_unavailable', 'observer_sealed'])
def test_expiry_and_missing_observer_remain_unverified(reason):
    receipt = prepared()[2]
    values = events(receipt)
    values[3][1]['reason'] = reason
    summary = parse_recording(wire(values), receipt['initialization'])[1]
    assert 'controlled_delay_release_unverified' in summary['gaps']
    assert summary['actual_service_admission_verified'] is False


@pytest.mark.parametrize('action', ['inspect', 'release'])
def test_control_deadline_uses_end_of_inspection_and_start_of_release(tmp_path, action):
    receipt = prepared()[2]
    strategy = delay_contract(inputs(tmp_path, '0.5.23')[0], receipt, action)
    packet = control_packet(receipt, action)
    deadline = packet['hold']['entered_ns'] + packet['hold']['max_hold_ms'] * 1_000_000
    packet.update(started_ns=deadline - 1, finished_ns=deadline)
    projected = strategy['project'](packet)
    assert projected['configured_hold_deadline_elapsed'] is (action == 'inspect')
    assert projected['hold_proves_current_wait'] is False
    packet.update(started_ns=deadline, finished_ns=deadline + 1)
    assert strategy['project'](packet)['configured_hold_deadline_elapsed'] is True


@pytest.mark.parametrize('damage', [None, 'ordinary-reader', 'foreign-name', 'unowned-mode', 'release-without-hold'])
def test_delay_reader_accepts_only_stable_owned_control_files_without_exporting_them(tmp_path, damage):
    if not hasattr(os, 'geteuid'):
        pytest.skip('the owned recording reader runs on Linux')
    from guard.adapters.sglang_initialization_collection import contract as collection
    receipt = prepared()[2]
    component = 'stages' if damage == 'ordinary-reader' else 'delay'
    strategy = collection(inputs(tmp_path, '0.5.23')[0], receipt, component, 'read')
    settings_name = 'initialization-settings.json' if component == 'stages' else 'initialization-delay-settings.json'
    settings = validate_session(receipt)[settings_name]
    session = json.loads(settings)['session']
    directory = tmp_path / 'data' / session
    directory.mkdir(mode=0o700, parents=True)
    (tmp_path / settings_name).write_bytes(settings)
    (directory / 'SEALED').touch(mode=0o600)
    owner = {**CONTEXT, 'pid': os.getpid() + 1, 'uid': os.geteuid()}
    data = events(receipt)
    data[0][1]['context'] = owner
    journal = directory / ('pid-' + str(owner['pid']) + '-' + str(owner['start_ticks']) + '.jsonl')
    journal.write_bytes(wire(data))
    journal.chmod(0o600)
    if damage != 'release-without-hold':
        name = directory / ('foreign.json' if damage == 'foreign-name' else 'HOLD.json')
        name.write_bytes(b'EXAMPLE-private-hold')
        name.chmod(0o644 if damage == 'unowned-mode' else 0o600)
    release = directory / 'RELEASE.json'
    release.write_bytes(b'EXAMPLE-private-release')
    release.chmod(0o600)
    source = strategy['reader_source'].replace("ROOT = Path('/guard-lifecycle')", 'ROOT = Path(' + repr(str(tmp_path)) + ')')
    namespace = {'__name__': 'EXAMPLE_delay_reader'}
    exec(compile(source, 'EXAMPLE-delay-reader', 'exec'), namespace)
    namespace['context'] = lambda pid: {**owner, 'pid': pid}
    namespace['executable'] = lambda pid: True
    if damage is not None:
        with pytest.raises(ValueError):
            namespace['run']()
    else:
        packet = namespace['run']()
        assert [row['name'] for row in packet['files']] == [journal.name]
        projected = strategy['project'](json.loads(json.dumps(packet)))
        assert projected['all_current_process_contexts_verified'] is True
        assert 'EXAMPLE-private' not in repr(projected)
        assert projected['recordings'][0]['summary']['release']['reason'] == 'controller_release'


@pytest.mark.parametrize('damage', ['plan', 'hash', 'same-pid', 'clock', 'uid', 'no-bound', 'bool-rank', 'foreign-key', 'both-releases'])
def test_delay_control_cannot_release_an_unbound_hold(tmp_path, damage):
    receipt = prepared()[2]
    strategy = delay_contract(inputs(tmp_path, '0.5.23')[0], receipt, 'release')
    packet = control_packet(receipt, 'release')
    if damage == 'plan': packet['plan_sha256'] = '0' * 64
    elif damage == 'hash': packet['hold_sha256'] = '0' * 64
    elif damage == 'same-pid': packet['reader_context']['pid'] = packet['hold']['context']['pid']
    elif damage == 'clock': packet['reader_context']['time_offsets_sha256'] = '0' * 64
    elif damage == 'uid': packet['reader_context']['uid'] += 1
    elif damage == 'no-bound': packet['process_bound_before_after'] = False
    elif damage == 'bool-rank': packet['hold']['tp_rank'] = False
    elif damage == 'foreign-key': packet['hold']['unexpected'] = 'EXAMPLE-private'
    else: packet['release_already_present'] = True
    with pytest.raises(ValueError): strategy['project'](packet)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('stage', ['model-load', 'worker-ready'])
def test_shared_observer_call_encloses_separate_actuator_wait_and_native_return(monkeypatch, tmp_path, version, stage):
    module, assets, private, receipt, bases, writers, _ = fixture(monkeypatch, version,
        include_initialization=True, initialization_delay={**OPTIONS, 'stage': stage})
    module.install()
    actor_module = module._DELAY_SENSOR
    assert module._FINDER.bases.index(actor_module._BASE) < module._FINDER.bases.index(module._INIT_SENSOR._BASE)
    clock, original_wait = Clock(), actor_module.wait_for_release
    files = Files(clock)
    writer = writers['delay']
    writer.fd, writer.context = 1, {**CONTEXT, 'pid': os.getpid()}
    actor_module.Directory = lambda base: files
    monkeypatch.setattr(actor_module.time, 'monotonic_ns', clock.read)
    actor_module.wait_for_release = lambda directory, hold, **kw: original_wait(
        directory, hold, clock=clock.read, sleep=clock.sleep, **kw)
    order = []
    for name in ('init', 'delay'):
        sink, original = writers[name], writers[name].write
        def write(event, payload, name=name, original=original):
            if event in {'SG_INIT_CALL', 'SG_INIT_DELAY'}: order.append((name, event, payload.copy()))
            return original(event, payload)
        sink.write = write
    model = loaded(monkeypatch, module, tmp_path, MODEL_MODULE, MODEL, bases)
    scheduler = loaded(monkeypatch, module, tmp_path, actor.SCHEDULER, SCHEDULER, bases)
    scheduler.ModelRunner, scheduler.PRIVATE = model.ModelRunner, object()
    result, info = scheduler.run_scheduler_process(None, None, 0, 0, 0, None)
    assert result.model_worker is result.tp_worker and info['status'] == 'ready'
    selected = [row for row in order if row[2].get('point') == receipt['initialization']['delay']['point']]
    assert [(n, p['phase']) for n, e, p in selected] == [('init', 'CALL'), ('delay', 'ENTER'), ('delay', 'RELEASE'), ('init', 'RETURN')]
    assert files.claims == 1 and files.closed and clock.now == 40000000
    assert len(bases) == 7 and len(private) == 4
    assert 'EXAMPLE-private' not in repr(order)


def probe_packet(phase, token, model):
    def response(kind):
        body = canonical_json({'id': 'byul-lif07-' + token + '-' + phase, 'model': model,
            'choices': [{'text': 'EXAMPLE-private-output'}]}) if kind == 'generate' else b''
        return {'id': 'lif07-' + phase + '-' + kind, 'method': 'POST' if kind == 'generate' else 'GET', 'mode': 'json',
            'outcome': 200, 'body': body.decode(), 'body_bytes': len(body), 'body_sha256': sha256_hex(body),
            'capture_complete': True, 'eof': True, 'utf8_valid': True, 'body_truncated': False}
    return {'schema': 'guard-startup-admission-probe/1', 'context': {**CONTEXT, 'pid_namespace': 987},
        'started_ns': 200, 'finished_ns': 500, 'tcp': {'outcome': 'connected', 'started_ns': 201, 'finished_ns': 210},
        'batches': [{'started_ns': 211, 'finished_ns': 300, 'responses': [response('health'), response('ready')]},
                    {'started_ns': 301, 'finished_ns': 499, 'responses': [response('generate')]}]}


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_startup_probe_keeps_health_readiness_generation_and_tcp_separate(tmp_path, monkeypatch, version):
    assets, private, receipt = prepared(version)
    env, target = inputs(tmp_path, version)[:2]
    monkeypatch.setattr(control, 'read_key', lambda path: private[path.name])
    strategy = control.contract(env, receipt, tmp_path / 'candidate-session.json')
    token, model = 'd' * 32, 'EXAMPLE-model'
    requests = strategy['http']['requests']('during', token, model, target['engine']['trusted_url'])
    assert [r['url'].rsplit('/', 1)[-1] for r in requests] == ['health', 'ready', 'completions']
    raw = probe_packet('during', token, model)
    safe = strategy['http']['responses'](raw, 'during', token, model)
    assert safe['tcp']['outcome'] == 'connected'
    assert [r['kind'] for r in safe['http']] == ['health', 'ready', 'generate']
    assert safe['http'][-1]['response_id_matches_body'] and not safe['actual_service_admission_verified']
    assert 'EXAMPLE-private-output' not in repr(safe) and token not in repr(safe)
    raw['batches'][1]['responses'][0]['outcome'] = 'timeout'
    safe = strategy['http']['responses'](raw, 'during', token, model)
    assert safe['tcp']['outcome'] == 'connected' and safe['http'][-1]['normal_shape_verified'] is False
    assert not safe['actual_service_admission_verified']


@pytest.mark.parametrize('damage', ['clock', 'tcp-bool', 'overlap', 'body-count', 'false-key', 'wrong-id'])
def test_probe_malformed_clock_or_response_is_rejected_or_kept_incomplete(tmp_path, monkeypatch, damage):
    _, private, receipt = prepared()
    env = inputs(tmp_path, '0.5.23')[0]
    monkeypatch.setattr(control, 'read_key', lambda path: private[path.name] if damage != 'false-key' else b'{}')
    strategy = control.contract(env, receipt, tmp_path / 'candidate-session.json')['http']
    token = 'd' * 32
    raw = probe_packet('during', token, 'EXAMPLE-model')
    if damage == 'clock': raw['context']['time_namespace'] = True
    elif damage == 'tcp-bool': raw['tcp']['outcome'] = True
    elif damage == 'overlap': raw['batches'][1]['started_ns'] = 299
    elif damage == 'body-count': raw['batches'][1]['responses'][0]['body_bytes'] += 1
    elif damage == 'wrong-id': raw['batches'][0]['responses'][0]['id'] = 'foreign'
    if damage == 'body-count':
        safe = strategy['responses'](raw, 'during', token, 'EXAMPLE-model')
        assert safe['http'][-1]['capture_complete'] is False and not safe['http'][-1]['normal_shape_verified']
    else:
        with pytest.raises(ValueError): strategy['responses'](raw, 'during', token, 'EXAMPLE-model')


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_v4_owned_delay_capture_and_unbound_cli_keep_gaps_and_original_wire(tmp_path, version):
    import base64
    from guard.adapters.engine_provider import get_provider
    from guard.adapters.sglang_initialization_collection import contract, COMPONENTS
    from guard.collectors.owned_profiler import collect
    from guard.runtime.engine_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
    from tests.test_sglang_log_integrity_collection import setup
    from tools.sglang_campaign import main
    assets, private, receipt = prepared(version)
    env, target, _, _, _, fallback, calls = setup(tmp_path, version, action='seal', prepared=receipt)
    strategy = contract(env, receipt, 'delay', 'seal')
    selected, raw = receipt['initialization'], wire(events(receipt))
    settings, schema, _ = COMPONENTS['delay']
    document = {'schema': schema, 'session': selected['delay']['session'],
        'settings_sha256': selected['assets'][settings]['sha256'], 'action': 'seal', 'sealed_marker_verified': True,
        'directory_identity': [1, 2, CONTEXT['uid'], 0o40700, 4096, 1, 1],
        'reader_context': {**CONTEXT, 'pid': 9999}, 'started_ns': 1000, 'finished_ns': 2000,
        'files': [{'name': 'pid-42-3.jsonl', 'sha256': sha256_hex(raw), 'bytes': len(raw),
            'identity': [1, 3, CONTEXT['uid'], 0o100600, len(raw), 2, 2],
            'wire_b64': base64.b64encode(raw).decode(), 'context_before': CONTEXT, 'context_after': CONTEXT,
            'same_executable_before': True, 'same_executable_after': True}], 'producer_authenticated': False}
    def runner(argv, **kwargs):
        if 'exec' in argv and argv[-1] == strategy['reader_source']:
            return {'returncode': 0, 'stdout_bytes': canonical_json(document), 'stderr_bytes': b'EXAMPLE-private', 'capture': {'complete': True}}
        return fallback(argv, **kwargs)
    result = collect(KubernetesHTTP(target, env, duration=60, runner=runner, profile=REQUEST_BINDING_PROFILE),
        strategy, target=target, target_sha256=sha256_hex(canonical_json(target)), kind='initialization')
    summary = result['projection']['recordings'][0]['summary']
    assert summary['physical_process_binding_verified'] is True and summary['actual_service_admission_verified'] is False
    assert result['data_origin'] == 'EXAMPLE' and result['gpu_execution'] is False
    assert 'wire_b64' not in repr(result) and 'EXAMPLE-private' not in repr(result)
    paths = {name: tmp_path / filename for name, filename in (
        ('prepared', 'delay-session.json'), ('wire', 'delay-recording.jsonl'), ('out', 'delay-unbound.json'))}
    paths['prepared'].write_bytes(canonical_json(receipt))
    paths['wire'].write_bytes(raw)
    main(['initialization-recording', '--component', 'delay', '--prepared', str(paths['prepared']),
          '--recording', str(paths['wire']), '--out', str(paths['out'])])
    unbound = json.loads(paths['out'].read_text(encoding='utf-8'))
    assert unbound['is_product_evidence_or_report'] is False and unbound['data_origin'] == 'DECLARED'
    assert unbound['summary']['physical_process_binding_verified'] is False
    for name, args in (('profiler_candidate_collection', ('seal',)), ('candidate_profiler_control', ()),
                       ('log_integrity_candidate_collection', ('seal',)), ('request_identity_candidate_collection', ('lif10', 'seal'))):
        # Existing consumers must validate all current v4 assets, not silently
        # fall back to a standalone/older combined receipt.
        current = get_provider('sglang').evidence_contract(name, env, receipt, *args)
        if name == 'candidate_profiler_control': current = current['collection']
        assert current['asset_profile']['inventory_script'] == strategy['asset_profile']['inventory_script']
