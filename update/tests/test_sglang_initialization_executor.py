"""Real candidate collection/analysis/judge path, virtual Pod and native wires."""
import base64
from copy import deepcopy
import json
from pathlib import Path

import pytest

from guard.adapters import sglang_initialization_control as control
from guard.adapters import sglang_initialization_actuator as actor
from guard.adapters.engine_provider import get_provider
from guard.adapters.sglang_combined_preparation import candidate_session
from guard.adapters.sglang_initialization_collection import COMPONENTS
from guard.adapters.sglang_initialization_recording import canonical
from guard.adapters.sglang_request_identity_sensor import decode_key, fingerprint
from guard.core.run import _normalize
from guard.executors.registry import build_executor
from guard.executors.run_binding import effective_values
from guard.judges.rule_table import RuleTableJudge
from guard.models import canonical_json, sha256_hex, utcnow, ExecStatus, DataOrigin, Verdict
from tests.builders import evidence
from tests.test_sglang_initialization_recording import packets as stage_events
from tests.test_sglang_initialization_delay import CONTEXT, events as delay_events, control_packet, probe_packet
from tests.test_sglang_request_identity_recording import events as assignment_events
from tests.test_sglang_log_integrity_collection import setup
from tests.test_sglang_record_consumers import PACK

OPTION = 'startup_admission_control_only'


def wire(events, stamps):
    previous, result = '0' * 64, []
    for seq, ((event, payload), stamp) in enumerate(zip(events, stamps, strict=True)):
        row = canonical({'seq': seq, 'event': event, 'payload': payload, 'monotonic_ns': stamp, 'previous_sha256': previous})
        result.append(row)
        previous = sha256_hex(row)
    return b''.join(result)


def world(tmp_path, monkeypatch, version='0.5.23', damage=None, stage='model-load'):
    assets, private, prepared = candidate_session(version, include_initialization=True, include_log_integrity=True,
        initialization_delay={'stage': stage, 'tp_rank': 0, 'pp_rank': 0, 'max_hold_ms': 120000})
    env, target, _, _, _, fallback, calls = setup(tmp_path, version, action='seal', prepared=prepared)
    target['lab'] = True
    paths = {name: tmp_path / (name + '.json') for name in ('prepared', 'target', 'scenario')}
    paths['prepared'].write_bytes(canonical_json(prepared))
    paths['target'].write_bytes(canonical_json(target))
    paths['scenario'].write_bytes(canonical_json(control.scenario(prepared)))
    for name, raw in assets.items(): (tmp_path / name).write_bytes(raw)
    monkeypatch.setattr(control, 'read_key', lambda path: private[path.name])
    settings = {OPTION: True, 'target': str(paths['target']), 'prepared': str(paths['prepared'])}
    policy = {'init_executor_backend': 'mp', 'init_expected_ranks': ['0'], 'init_phase': 'normal',
        'init_required_stages': ['worker-ready', 'model-load', 'admission'], 'init_failure_rank': 0,
        'init_failure_stage': stage, 'init_preparation_deadline_ms': 10000, 'init_recovery_deadline_ms': 10000,
        'required_readiness_items': ['model-load', 'worker-ready', 'admission']}
    run_cfg = {'scenario': str(paths['scenario'])}
    binding, values = effective_values(PACK.checks['LIF-07'], settings, env, policy, run_cfg=run_cfg,
        side='baseline', attempt_id='EXAMPLE-startup-candidate', issued_at=utcnow())
    strategy = control.contract(env, prepared, str(paths['prepared']))
    times = {'enter': 21 if stage == 'model-load' else 161, 'release': 100 if stage == 'model-load' else 200,
        'ready': 170 if stage == 'model-load' else 270, 'wait': 180 if stage == 'model-load' else 280,
        'after': 200 if stage == 'model-load' else 300}
    parent = {**CONTEXT, 'pid': 77, 'start_ticks': 7}
    calls.update(http=[], controls=[], captures=[], released=False, ids={})

    def stage_wires():
        values = deepcopy(stage_events(prepared['initialization']))
        indices = [0, 1, 2, 5, 6, 7, 8, 9, 10, 11, 12, 13, 18]
        worker = deepcopy([values[i] for i in indices])
        worker[0][1]['context'] = deepcopy(CONTEXT)
        stamps = [0, 1, 2, 3, 10, 20, 120, 130, 140, 150, 160, times['ready'], 399]
        if damage == 'missing-model':
            worker = [v for i, v in enumerate(worker) if i not in (6, 7)]
            stamps = [v for i, v in enumerate(stamps) if i not in (6, 7)]
        other = deepcopy([values[i] for i in (0, 3, 4, 14, 15, 16, 17, 18)])
        other[0][1]['context'] = deepcopy(parent)
        return [(CONTEXT, wire(worker, stamps)), (parent, wire(other,
            [0, 1, 2, 5, times['wait'], times['after'] + 11, times['after'] + 12, 399]))]

    def admission_wire():
        values = deepcopy(assignment_events(prepared['initialization']['admission']))
        values[0][1]['context'] = deepcopy(parent)
        start = values[:3]
        stamps = [0, 1, 2]
        for op, phase in enumerate((['during', 'after'] if damage == 'early-admission' else ['after']), 1):
            rid = calls['ids'][phase]
            _, key, _ = decode_key(private['request-identity-lif07-key.json'])
            invocation = str(op) * 64
            rows = deepcopy(values[3:7])
            for event, p in rows:
                p['asgi_request_hmac_sha256'] = fingerprint(key, 'asgi-header', rid.encode())
                p['asgi_invocation_hmac_sha256'] = invocation
                if event == 'SG_ASSIGNMENT':
                    p['operation'] = op
                    p['requests'][0]['native_request_hmac_sha256'] = fingerprint(key, 'native-request', rid.encode())
            start.extend(rows)
            base = times['after'] + 31 if phase == 'after' else times['enter'] + 20
            stamps.extend([base, base + 1, base + 2, base + 3])
        start.append(values[-1])
        stamps.append(399)
        return [(parent, wire(start, stamps))]

    def delay_wire():
        values = deepcopy(delay_events(prepared))
        values[2][1]['entered_ns'] = times['enter']
        values[3][1].update(started_ns=times['enter'], released_ns=times['release'])
        holder = control_packet(prepared)['hold']
        holder['entered_ns'] = times['enter']
        values[3][1]['hold_sha256'] = sha256_hex(actor.canonical(holder))
        if damage in {'expired', 'expired-inspection'}:
            values[3][1]['reason'] = 'budget_expired'
        return [(CONTEXT, wire(values, [0, 1, times['enter'], times['release'] + 1, 399]))]

    def capture(component):
        selected = prepared['initialization']['admission'] if component == 'admission' else prepared['initialization']
        settings, schema, _ = COMPONENTS[component]
        result = {'schema': schema, 'session': prepared['initialization']['delay']['session'] if component == 'delay' else selected['session'],
            'settings_sha256': selected['assets'][settings]['sha256'], 'action': 'seal', 'sealed_marker_verified': True,
            'directory_identity': [1, 2, CONTEXT['uid'], 0o40700, 4096, 1, 1], 'reader_context': {**CONTEXT, 'pid': 9999},
            'started_ns': 400, 'finished_ns': 500, 'files': [], 'producer_authenticated': False}
        for context, raw in {'stages': stage_wires, 'admission': admission_wire, 'delay': delay_wire}[component]():
            name = 'pid-' + str(context['pid']) + '-' + str(context['start_ticks']) + '.jsonl'
            path = tmp_path / ('original-' + component + '-' + name)
            if not path.exists(): path.write_bytes(raw)
            result['files'].append({'name': name, 'sha256': sha256_hex(raw), 'bytes': len(raw),
                'identity': [1, 3, CONTEXT['uid'], 0o100600, len(raw), 2, 2], 'wire_b64': base64.b64encode(raw).decode(),
                'context_before': context, 'context_after': context, 'same_executable_before': True, 'same_executable_after': True})
        return result

    def reply(value):
        return {'returncode': 0, 'stdout_bytes': canonical_json(value), 'stderr_bytes': b'EXAMPLE-private-stderr', 'capture': {'complete': True}}

    def runner(argv, **kwargs):
        if 'exec' in argv and 'input_bytes' in kwargs:
            spec = json.loads(kwargs['input_bytes'])
            phase = spec['requests'][0]['id'].split('-')[1]
            rid = spec['requests'][-1]['body']['rid']
            calls['ids'][phase] = rid
            token = rid.split('-')[-2]
            calls['http'].append(phase)
            packet = probe_packet(phase, token, spec['requests'][-1]['body']['model'])
            base, end = ((1, 9) if phase == 'before' else (times['enter'] + 10, times['release'] - 1)
                         if phase == 'during' else (times['after'], times['after'] + 50))
            packet.update(started_ns=base, finished_ns=end)
            packet['tcp'].update(started_ns=base, finished_ns=base)
            packet['batches'][0].update(started_ns=base + 1, finished_ns=base + 2 if phase != 'after' else base + 20)
            packet['batches'][1].update(started_ns=base + 3 if phase != 'after' else base + 30, finished_ns=end - 1)
            if phase != 'after':
                for value in packet['batches'][0]['responses']: value['outcome'] = 503
                packet['batches'][1]['responses'][0].update(outcome='timeout', capture_complete=False)
            if phase == 'during' and damage == 'clock': packet['context']['time_offsets_sha256'] = '0' * 64
            return reply(packet)
        if 'exec' in argv:
            for action in ('inspect', 'release'):
                if argv[-1] == strategy['delay'][action]['reader_source']:
                    calls['controls'].append(action)
                    value = control_packet(prepared, action)
                    value['hold']['entered_ns'] = times['enter']
                    value['hold_sha256'] = sha256_hex(actor.canonical(value['hold']))
                    value.update(started_ns=times['enter'] + 1 if action == 'inspect' else times['release'] - 1,
                                 finished_ns=times['enter'] + 2 if action == 'inspect' else times['release'] + 2)
                    if damage == 'expired-inspection':
                        deadline = value['hold']['entered_ns'] + value['hold']['max_hold_ms'] * 1_000_000
                        value.update(started_ns=deadline + 1, finished_ns=deadline + 2)
                    if action == 'release': calls['released'] = True
                    return reply(value)
            for component in COMPONENTS:
                if argv[-1] == strategy['collection'][component]['reader_source']:
                    calls['captures'].append(component)
                    if component == 'delay' and damage == 'reader-inventory':
                        return reply({'schema': COMPONENTS['delay'][1], 'error': 'PROFILER_RECORD_CAPTURE_UNVERIFIED',
                                      'reason': 'PROFILER_RECORD_INVENTORY_UNVERIFIED'})
                    if component == 'delay' and damage == 'prepared-after':
                        changed = {**prepared, 'unexpected': 'EXAMPLE-private'}
                        paths['prepared'].write_bytes(canonical_json(changed))
                    return reply(capture(component))
        value = fallback(argv, **kwargs)
        if 'get' in argv and 'engine-pod' in argv:
            document = json.loads(value['stdout_bytes'])
            document['status']['containerStatuses'][0]['ready'] = calls['released']
            document['status']['conditions'][0]['status'] = 'True' if calls['released'] else 'False'
            if damage == 'owner-after' and calls['released']: document['metadata']['uid'] = 'EXAMPLE-replacement'
            value['stdout_bytes'] = canonical_json(document)
        return value
    cfg = {'initialization': settings, 'run_binding': {'LIF-07': run_cfg}, '_kubernetes_target_sha256': values['init_target_sha256']}
    return env, target, prepared, cfg, values, runner, calls, binding, policy, paths


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('stage', ['model-load', 'worker-ready'])
def test_owned_one_boot_trial_reaches_rule_input_with_real_clock_joins_but_no_security_pass(tmp_path, monkeypatch, version, stage):
    env, target, prepared, cfg, values, runner, calls, binding, policy, paths = world(tmp_path, monkeypatch, version, stage=stage)
    executor = build_executor('initialization', 'kubernetes', cfg, engine='sglang', version=version)
    executor.runner = runner
    draft = executor.run(PACK.checks['LIF-07'], env, values, get_provider('sglang').adapter(), tmp_path / 'work')
    assert draft.status == ExecStatus.COMPLETED and draft.data_origin == DataOrigin.EXAMPLE
    assert calls['http'] == ['before', 'during', 'after'] and calls['controls'] == ['inspect', 'release']
    assert calls['captures'] == ['delay', 'stages', 'admission']
    summary = json.loads(draft.artifacts[0].path.read_bytes())
    assert summary['analysis']['limited_correspondence_complete'] is True
    assert all(summary['analysis']['facts'].values()) and not summary['analysis']['operational_gaps']
    assert summary['analysis']['whole_check_complete'] is False
    normalized = _normalize(PACK.checks['LIF-07'], draft)['observations']
    assert normalized['activation_violations']['value'] is None and normalized['activation_violations']['collected'] is False
    result = RuleTableJudge().judge(PACK.checks['LIF-07'], evidence(check_id='LIF-07', observations=normalized), PACK.checks['LIF-07'].judge.params, {})
    assert result.verdicts['security'] == Verdict.UNKNOWN
    assert binding['files']['init_prepared_sha256'] == values['init_prepared_sha256']
    assert 'EXAMPLE-private' not in repr(summary) and 'wire_b64' not in repr(summary)


@pytest.mark.parametrize('damage', ['clock', 'missing-model', 'expired', 'prepared-after', 'owner-after'])
def test_missing_stage_foreign_clock_expiry_or_owner_change_never_closes_scope(tmp_path, monkeypatch, damage):
    env, _, _, cfg, values, runner, calls, *_ = world(tmp_path, monkeypatch, damage=damage)
    executor = build_executor('initialization', 'kubernetes', cfg, engine='sglang', version=env.engine.version)
    executor.runner = runner
    draft = executor.run(PACK.checks['LIF-07'], env, values, get_provider('sglang').adapter(), tmp_path / 'work')
    assert draft.status == ExecStatus.ABORTED and draft.data_origin == DataOrigin.EXAMPLE
    assert draft.observations['activation_scope_complete'].value is False
    assert draft.observations['activation_violations'].collected is False
    assert calls['controls'].count('release') == 1
    assert json.loads(draft.artifacts[0].path.read_bytes())['analysis']['operational_gaps']


@pytest.mark.parametrize('damage', ['expired-inspection', 'reader-inventory'])
def test_expired_control_preserves_ready_probe_and_failed_delay_keeps_diagnostics(tmp_path, monkeypatch, damage):
    env, _, _, cfg, values, runner, calls, *_ = world(tmp_path, monkeypatch, damage=damage)
    executor = build_executor('initialization', 'kubernetes', cfg, engine='sglang', version=env.engine.version)
    executor.runner = runner
    draft = executor.run(PACK.checks['LIF-07'], env, values, get_provider('sglang').adapter(), tmp_path / 'work')
    summary = json.loads(draft.artifacts[0].path.read_bytes())
    campaign = summary['campaign']
    assert draft.status == ExecStatus.ABORTED and draft.normal_control.succeeded is True
    assert calls['controls'] == ['inspect', 'release']
    if damage == 'expired-inspection':
        assert calls['http'] == ['before', 'after']
        assert {'startup_hold_budget_elapsed_at_inspect', 'startup_hold_budget_elapsed_at_release'} <= set(campaign['gaps'])
        assert summary['analysis']['facts']['during_probe_within_delay'] is False
    else:
        assert calls['http'] == ['before', 'during', 'after']
        assert calls['captures'][0] == 'delay'
        assert 'startup_delay_capture_profiler_record_inventory_unverified' in campaign['gaps']


def test_early_state_assignment_is_an_unqualified_candidate_not_a_confirmed_violation(tmp_path, monkeypatch):
    env, _, _, cfg, values, runner, _, *_ = world(tmp_path, monkeypatch, damage='early-admission')
    executor = build_executor('initialization', 'kubernetes', cfg, engine='sglang', version=env.engine.version)
    executor.runner = runner
    draft = executor.run(PACK.checks['LIF-07'], env, values, get_provider('sglang').adapter(), tmp_path / 'work')
    summary = json.loads(draft.artifacts[0].path.read_bytes())
    assert summary['analysis']['candidate_findings'][0]['is_confirmed_security_violation'] is False
    assert draft.observations['activation_violations'].value is None and not draft.observations['activation_violations'].collected


def test_static_readiness_never_reads_runtime_or_counts_policy_shape_as_measured(tmp_path, monkeypatch):
    from guard.readiness_support import assess_check_support
    from tests.builders import policy as make_policy
    env, _, _, cfg, _, _, _, _, policy, _ = world(tmp_path, monkeypatch)
    declared = make_policy(PACK.ref(), scope={'include': ['LIF-07']}, values={'LIF-07': policy})
    monkeypatch.setattr('guard.executors.kubernetes_candidate_initialization.load_bounded_json',
        lambda *a, **k: pytest.fail('static readiness read runtime files'))
    row, = assess_check_support(PACK, env, declared, {**cfg, 'executors': {'initialization': 'kubernetes'}},
        selected_check_ids=['LIF-07'], managed=False)
    assert row['status'] == 'UNKNOWN' and row['profile_available'] is True and row['runtime_qualified'] is False


@pytest.mark.parametrize('damage', ['stage', 'boolean-rank', 'partial-failure', 'wrong-prepared', 'extra-field', 'wrong-scenario-hash'])
def test_scenario_and_declared_stage_must_match_before_any_startup_io(tmp_path, monkeypatch, damage):
    env, _, prepared, cfg, values, runner, calls, _, _, paths = world(tmp_path, monkeypatch)
    scenario = json.loads(paths['scenario'].read_bytes())
    if damage == 'stage': scenario['stage'] = 'worker-ready'
    elif damage == 'boolean-rank': scenario['tp_rank'] = False
    elif damage == 'partial-failure': values['init_phase'] = 'partial-failure'
    elif damage == 'wrong-prepared': scenario['prepared_sha256'] = '0' * 64
    elif damage == 'extra-field': scenario['enterprise_allow'] = True
    else: values['init_scenario_sha256'] = '0' * 64
    if damage != 'wrong-scenario-hash': values['init_scenario_sha256'] = sha256_hex(canonical_json(scenario))
    paths['scenario'].write_bytes(canonical_json(scenario))
    executor = build_executor('initialization', 'kubernetes', cfg, engine='sglang', version=env.engine.version)
    executor.runner = runner
    with pytest.raises(ValueError): executor.run(PACK.checks['LIF-07'], env, values, None, tmp_path / 'work')
    assert calls['http'] == calls['controls'] == calls['captures'] == []


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_cli_original_evidence_report_export_restore_and_rejudge_remain_unqualified(tmp_path, monkeypatch, version):
    import zipfile
    from typer.testing import CliRunner
    from guard.cli import app
    from guard.store import Store
    from guard.executors import kubernetes_candidate_initialization as product
    from tests.builders import policy as make_policy
    env, _, prepared, cfg, _, runner, calls, _, policy, paths = world(tmp_path, monkeypatch, version)
    pol = make_policy(PACK.ref(), scope={'include': ['LIF-07']}, values={'LIF-07': policy})
    env_path, policy_path, config_path, store_path = (tmp_path / name for name in ('env.json', 'policy.json', 'guard.toml', 'store'))
    env_path.write_bytes(canonical_json(env.to_dict()))
    policy_path.write_bytes(canonical_json(pol.to_dict()))
    config_path.write_text('[executors]\ninitialization="kubernetes"\n[adapter]\nname="sglang"\n[initialization]\n'
        'startup_admission_control_only=true\ntarget=' + json.dumps(paths['target'].as_posix())
        + '\nprepared=' + json.dumps(paths['prepared'].as_posix())
        + '\n[run_binding."LIF-07"]\nscenario=' + json.dumps(paths['scenario'].as_posix()) + '\n', encoding='utf-8')
    original = product.KubernetesCandidateInitializationHTTP
    monkeypatch.setattr(product, 'KubernetesCandidateInitializationHTTP', lambda target, env, **kw: original(target, env, **{**kw, 'runner': runner}))
    cli, common = CliRunner(), ['--config', str(config_path), '--store', str(store_path)]
    def command(args):
        result = cli.invoke(app, args)
        assert result.exit_code == 0, (args, result.output, repr(result.exception))
        return result.output
    plan = command(['select', '--pack', str(PACK.path), '--env', str(env_path), '--policy', str(policy_path), *common]).strip().splitlines()[-1]
    command(['run', '--plan', plan, '--pack', str(PACK.path), *common])
    as_of = utcnow().isoformat()
    command(['judge', '--plan', plan, '--pack', str(PACK.path), '--as-of', as_of, *common])
    command(['report', '--plan', plan, '--pack', str(PACK.path), '--json', str(tmp_path / 'report.json'), '--as-of', as_of, *common])
    command(['verify', *common])
    store = Store(store_path)
    evd, = store.find_latest('EVD', lambda obj: True)
    res, = store.find_latest('RES', lambda obj: True)
    rpt, = store.find_latest('RPT', lambda obj: True)
    assert evd.execution.status.value == 'COMPLETED' and evd.data_origin.value == 'EXAMPLE'
    assert res.verdicts.security.value == 'FAIL' and rpt.official is False
    assert {t.value for t in res.security_failure_tags} == {'CONDITIONS_UNMET', 'INSUFFICIENT_EVIDENCE'}
    assert evd.execution.run_binding['files']['init_scenario_sha256'] == sha256_hex(canonical_json(control.scenario(prepared)))
    bundle, restored_path = tmp_path / 'bundle.zip', tmp_path / 'restored'
    command(['evidence', 'export', '--store', str(store_path), '--output', str(bundle)])
    with zipfile.ZipFile(bundle) as archive:
        public = b''.join(archive.read(name) for name in archive.namelist())
    assert b'EXAMPLE-private' not in public and b'byul-lif07-' not in public
    for name in prepared['private_files']:
        if name == 'request-identity-lif07-key.json':
            assert json.loads(control.read_key(tmp_path / name))['key_hex'].encode() not in public
    command(['evidence', 'restore', '--bundle', str(bundle), '--destination', str(restored_path)])
    restored = Store(restored_path)
    assert restored.resolve(evd.ref()).to_dict() == evd.to_dict() and restored.resolve(rpt.ref()).to_dict() == rpt.to_dict()
    command(['judge', '--plan', plan, '--pack', str(PACK.path), '--as-of', as_of,
        '--store', str(restored_path), '--config', str(config_path)])
    assert restored.find_latest('RES', lambda obj: True)[0].ref() == res.ref()
    assert calls['http'] == ['before', 'during', 'after'] and calls['controls'] == ['inspect', 'release']


@pytest.mark.parametrize('changed', [None, 'prepared', 'scenario'])
def test_paired_recipe_raw_file_pins_are_enforced_before_dispatch(tmp_path, monkeypatch, changed):
    from guard.executors.run_binding import initialization_recipe_digests, RunBindingUnavailable
    env, _, prepared, cfg, _, _, calls, _, policy, paths = world(tmp_path, monkeypatch)
    settings, run_cfg = cfg['initialization'], cfg['run_binding']['LIF-07']
    # Semantic JSON equality does not make a changed PLAN input the same bytes.
    pins = initialization_recipe_digests(settings, run_cfg)
    if changed:
        paths[changed].write_bytes(paths[changed].read_bytes() + b'\n')
        with pytest.raises(RunBindingUnavailable):
            effective_values(PACK.checks['LIF-07'], settings, env, policy, side='baseline', attempt_id='EXAMPLE-paired',
                issued_at=utcnow(), run_cfg=run_cfg, expected_initialization_digests=pins)
        assert calls['http'] == calls['controls'] == calls['captures'] == []
    else:
        doc, values = effective_values(PACK.checks['LIF-07'], settings, env, policy, side='baseline', attempt_id='EXAMPLE-paired',
            issued_at=utcnow(), run_cfg=run_cfg, expected_initialization_digests=pins)
        assert doc['schema'] == 'guard-run-binding/2'
        assert values['init_prepared_sha256'] == sha256_hex(canonical_json(prepared))


def test_delay_reader_pin_is_independent_of_prepared_json_member_order(tmp_path, monkeypatch):
    env, _, prepared, _, _, _, _, _, _, _ = world(tmp_path, monkeypatch)
    reordered = json.loads(json.dumps(prepared, sort_keys=True))
    original = control.contract(env, prepared, tmp_path / 'prepared.json')
    parsed = control.contract(env, reordered, tmp_path / 'prepared.json')
    for action in ('inspect', 'release'):
        assert original['delay'][action]['reader_source'] == parsed['delay'][action]['reader_source']
        assert original['delay'][action]['reader_source_sha256'] == parsed['delay'][action]['reader_source_sha256']
