"""Fixed client trials through real bounded probe/record/judge paths; EXAMPLE."""
import base64
from copy import deepcopy
import json
from pathlib import Path

import pytest

from guard.adapters.engine_provider import get_provider
from guard.adapters.sglang_combined_preparation import candidate_session
from guard.adapters import sglang_request_identity_control as control
from guard.adapters.sglang_request_identity_sensor import session_paths, decode_key, fingerprint
from guard.configuration import RETRY_NONOCCURRENCE_OPTION
from guard.core.run import _normalize
from guard.executors.registry import build_executor
from guard.executors.run_binding import effective_values
from guard.judges.rule_table import RuleTableJudge
from guard.models import ExecStatus, DataOrigin, Verdict, canonical_json, sha256_hex, utcnow
from guard.runtime.kubernetes_http import KubernetesBindingError
from tests.builders import evidence
from tests.test_sglang_record_consumers import PACK
from tests.test_sglang_request_identity_collection import setup, packet
from tests.test_sglang_request_identity_recording import events, wire

PRIVATE = 'EXAMPLE-private-output-or-error'


def world(tmp_path, monkeypatch, version, check_id, damage=None, *, include_request_flow=False, include_scheduler_flow=False):
    slot = check_id.lower().replace('-', '')
    assets, private, prepared = candidate_session(version, include_request_flow=include_request_flow, include_scheduler_flow=include_scheduler_flow)
    env, target, _, _, _, fallback, calls = setup(tmp_path, version, slot, 'seal',
        damage=damage if damage in {'source-before', 'source-after', 'key-before', 'key-after', 'owner-after'} else None,
        prepared=prepared)
    prepared_path, target_path = tmp_path / 'candidate-session.json', tmp_path / 'target-control.json'
    prepared_path.write_bytes(canonical_json(prepared))
    target_path.write_bytes(canonical_json(target))
    for name, raw in assets.items(): (tmp_path / name).write_bytes(raw)
    monkeypatch.setattr(control, 'read_key', lambda path: private[path.name])
    cfg = {'request_identity_control_only': True, 'target': str(target_path), 'prepared': str(prepared_path)}
    policies = {'LIF-10': {'termination_max_delay_ms': 10,
                          'termination_required_scopes': ['scheduler_state', 'worker_batch', 'gpu_transfers']},
                'REQ-12': {}, 'LIF-12': {'retry_policy_mode': 'FORBID',
                    'retry_limits': {k: None for k in ('max_attempts', 'max_overlap_ms', 'max_remaining_ms', 'remaining_anchor',
                                                      'max_return_ms', 'return_anchor', 'max_cost')},
                    'retry_max_record_delay_ms': 1000}}
    if check_id == 'LIF-12': cfg[RETRY_NONOCCURRENCE_OPTION] = True
    binding, values = effective_values(PACK.checks[check_id], cfg, env, policies[check_id],
        side='baseline', attempt_id='EXAMPLE-candidate-request', issued_at=utcnow())
    strategy = control.contract(env, prepared, slot, str(prepared_path))
    identity = prepared['request_identity'][slot]
    selected = events(identity)
    observed = deepcopy(selected[:3])
    _, key, _ = decode_key(private[session_paths(slot)[1]])
    calls.update(http=[], private=0, control_records=0)

    def runner(argv, **kwargs):
        script = argv[-1]
        if 'exec' in argv and 'input_bytes' in kwargs:
            request, = json.loads(kwargs['input_bytes'])['requests']
            assert calls['source'] and calls['assets'] and calls['private']
            case = request['id'].removeprefix('lif10-')
            calls['http'].append(case)
            external = fingerprint(key, 'asgi-header', request['headers']['X-Request-Id'].encode())
            invocation = fingerprint(key, 'asgi-invocation', str(len(calls['http'])).encode())
            native = fingerprint(key, 'native-request', ('EXAMPLE-native-' + str(len(calls['http']))).encode())
            entry = {**selected[3][1], 'asgi_request_hmac_sha256': external, 'asgi_invocation_hmac_sha256': invocation}
            enter = dict(entry)
            attempt = request['headers'].get('X-Byul-Request-Attempt')
            if attempt is not None:
                enter['asgi_attempt_hmac_sha256'] = fingerprint(key, 'asgi-attempt', attempt.encode())
            assignment = {**selected[4][1], 'operation': len(calls['http']),
                'asgi_request_hmac_sha256': external, 'asgi_invocation_hmac_sha256': invocation,
                'requests': [{'native_request_hmac_sha256': native, 'state_present': False}]}
            observed.extend([('SG_IDENTITY_ASGI', enter), ('SG_ASSIGNMENT', assignment),
                ('SG_ASSIGNMENT', {**assignment, 'phase': 'RETURN', 'requests': [{'native_request_hmac_sha256': native, 'state_present': True}]}),
                ('SG_IDENTITY_ASGI', {**entry, 'phase': 'APP_RETURN'})])
            if include_request_flow:
                additions = flow_events(assignment, case == 'disconnect', 1000 + len(calls['http']) * 10)
                for _, flow in additions:
                    if damage == 'flow-owner': flow['native_owner_hmac_sha256'] = '0' * 64
                    if damage == 'flow-source': flow['source_verified'] = False
                    if damage == 'flow-invocation': flow['asgi_invocation_hmac_sha256'] = '0' * 64
                observed[-1:-1] = additions
            close = case == 'disconnect'
            if close and check_id == 'LIF-10':
                assert request['body']['max_tokens'] == 512 and request['body']['ignore_eos'] is True
            else:
                assert request['body']['max_tokens'] == (8 if close else 1)
                assert 'ignore_eos' not in request['body']
            text = 'd' if close else json.dumps({'model': 'fixture-model', 'choices': [{'text': PRIVATE}]})
            row = {'id': request['id'], 'method': 'POST', 'mode': request['mode'], 'outcome': 200,
                'body': text, 'body_sha256': sha256_hex(text.encode()), 'body_bytes': len(text.encode()),
                'capture_complete': not close, 'eof': not close, 'utf8_valid': True, 'body_truncated': False}
            if close:
                row.update(content_type='text/event-stream', client_closed=True, stop_reason='client_close', terminal_seen=False,
                    read_count=1, read_pause_count=0, read_observations=[{'seq': 0, 'started_ms': 1, 'finished_ms': 2, 'bytes': 1}],
                    client_close_ms=3, relative_clock='time.monotonic_ns')
                if damage == 'client-close': row['client_closed'] = False

                if damage == 'close-clock':
                    context = {'pid': 20, 'start_ticks': 55, 'uid': 2000, 'boot_sha256': 'a' * 64,
                               'pid_namespace': 103, 'time_namespace': 104, 'time_offsets_sha256': 'b' * 64}
                    row.update(connection_id='c' * 24, close_clock={
                        'context_before': context, 'context_after': context,
                        'close_started_monotonic_ns': 1_000, 'close_finished_monotonic_ns': 2_000,
                    })
            if damage == 'normal' and case == 'before': row['outcome'] = 500
            return {'returncode': 0, 'stdout_bytes': canonical_json([row]), 'stderr_bytes': PRIVATE.encode(), 'capture': {'complete': True}}
        if 'exec' in argv and script == strategy['preflight_profile']['inventory_script']:
            calls['private'] += 1
            document = {'schema': 'guard-sglang-request-control-preflight/1', 'session': identity['session'],
                'settings_sha256': identity['assets'][session_paths(slot)[0].rsplit('/', 1)[-1]]['sha256'],
                'uid': 1000, 'directory_identity': [1, 2, 1000, 0o40700],
                'observer_session_unsealed': damage != 'already-sealed', 'private_directory_verified': True}
            return {'returncode': 0, 'stdout_bytes': canonical_json(document), 'stderr_bytes': b'', 'capture': {'complete': True}}
        if 'exec' in argv and script == strategy['collection']['reader_source']:
            calls['control_records'] += 1
            document = packet(prepared, slot, 'seal')
            raw = wire(observed + [('END', {'reason': 'SEALED'})])
            document['files'][0].update(wire_b64=base64.b64encode(raw).decode(), bytes=len(raw), sha256=sha256_hex(raw))
            document['files'][0]['identity'][4] = len(raw)
            if include_scheduler_flow:
                from guard.adapters.sglang_scheduler_flow_sources import release as scheduler_release
                from tests.test_sglang_scheduler_flow import scheduler_events
                header=deepcopy(selected[0][1]);header['context']['pid']+=100;header['context']['start_ticks']+=100
                records=[('START',header)]
                for name,metadata in scheduler_release(version)['sources'].items():
                    records.append(('MODULE',{'module':name.removesuffix('.py').replace('/','.'),'verified':True,
                        'source_sha256':metadata['sha256'],'code_sha256':'d'*64}))
                if check_id == 'LIF-10':
                    from guard.adapters.sglang_scheduler_flow_sensor import IO
                    from guard.adapters.sglang_serving_sources import source_profile
                    metadata = source_profile(version)['sources'][IO.replace('.', '/') + '.py']
                    records.append(('MODULE', {'module': IO, 'verified': True,
                        'source_sha256': metadata['sha256'], 'code_sha256': 'd'*64}))
                for assignment in (p for e,p in observed if e=='SG_ASSIGNMENT' and p['phase']=='RETURN'):
                    case = calls['http'][assignment['operation'] - 1]
                    additions = scheduler_events(assignment['requests'][0]['native_request_hmac_sha256'],
                                                 disconnect=check_id == 'LIF-10' and case == 'disconnect')
                    offset=assignment['operation']*100
                    for _,p in additions:
                        p['operation']+=offset
                        if p['parent_operation'] is not None:p['parent_operation']+=offset
                    records.extend(additions)
                child_raw=wire(records+[('END',{'reason':'SEALED'})], start_ns=1000);child=deepcopy(document['files'][0])
                context=header['context'];child.update(name='pid-'+str(context['pid'])+'-'+str(context['start_ticks'])+'.jsonl',
                    wire_b64=base64.b64encode(child_raw).decode(),bytes=len(child_raw),sha256=sha256_hex(child_raw),
                    context_before=deepcopy(context),context_after=deepcopy(context))
                child['identity'][1]+=1;child['identity'][4]=len(child_raw)
                document['files'].append(child)
            if damage == 'forged': document['files'][0]['sha256'] = '0' * 64
            if damage == 'process': document['files'][0]['context_after']['start_ticks'] += 1
            (tmp_path / 'original-recording.jsonl').write_bytes(raw)
            (tmp_path / 'original-capture.json').write_bytes(canonical_json(document))
            if damage == 'prepared-after':
                changed = deepcopy(prepared)
                changed['runtime_qualified'] = True
                prepared_path.write_bytes(canonical_json(changed))
            return {'returncode': 0, 'stdout_bytes': canonical_json(document), 'stderr_bytes': b'', 'capture': {'complete': True}}
        return fallback(argv, **kwargs)
    return env, target, prepared, cfg, policies[check_id], values, runner, calls, binding


def flow_events(assignment, abort, operation):
    native = assignment['requests'][0]['native_request_hmac_sha256']
    common = {key: assignment[key] for key in ('source_module', 'source_verified', 'native_owner_hmac_sha256',
        'asgi_request_hmac_sha256', 'asgi_invocation_hmac_sha256', 'worker_connection_verified',
        'output_delivery_verified', 'gpu_resource_release_verified')}
    common.update(selection_complete=True, asgi_context_closed=False)
    state = {'native_request_hmac_sha256': native, 'state_present': True,
        'native_state_hmac_sha256': '7' * 64, 'abort_sent': abort, 'output_finished': None}
    def event(point, op, phase, row, parent=None):
        return ('SG_REQUEST_FLOW', {**common, 'point': 'TokenizerManager.' + point, 'operation': op,
            'phase': phase, 'parent_operation': parent, 'abort_all': None if point == '_handle_batch_output' else False,
            'requests': [row]})
    result = []
    if abort:
        result.extend([event('abort_request', operation, 'CALL', {**state, 'abort_sent': False}),
            event('_dispatch_to_scheduler', operation + 1, 'CALL', dict(state), operation),
            event('_dispatch_to_scheduler', operation + 1, 'RETURN', dict(state), operation),
            event('abort_request', operation, 'RETURN', dict(state))])
    result.extend([event('_handle_batch_output', operation + 2, 'CALL', {**state, 'output_finished': True}),
        event('_handle_batch_output', operation + 2, 'RETURN', {**state, 'state_present': False,
            'native_state_hmac_sha256': None, 'abort_sent': None, 'output_finished': True})])
    return result


@pytest.mark.parametrize('version,check_id', [(v, c) for v in ('0.5.22', '0.5.23') for c in ('LIF-10', 'LIF-12', 'REQ-12')])
def test_fixed_trials_and_owned_assignments_reach_judge_without_full_scope(tmp_path, monkeypatch, version, check_id):
    env, target, prepared, cfg, policy, values, runner, calls, binding = world(tmp_path, monkeypatch, version, check_id)
    executor = build_executor('request_termination', 'kubernetes', {'request_termination': cfg,
        '_kubernetes_target_sha256': sha256_hex(canonical_json(target))}, engine='sglang', version=version)
    executor.runner = runner
    draft = executor.run(PACK.checks[check_id], env, values, get_provider('sglang').adapter(), tmp_path / 'work')
    assert draft.status == ExecStatus.COMPLETED and draft.data_origin == DataOrigin.EXAMPLE
    expected = ['before', 'disconnect', 'after'] if check_id == 'LIF-10' else ['before', 'repeat', 'disconnect', 'replacement', 'after']
    assert calls['http'] == expected and calls['control_records'] == 1
    assert draft.normal_control.attempted is draft.normal_control.succeeded is True
    summary = json.loads(draft.artifacts[0].path.read_bytes())
    assert summary['native']['projection']['slot'] == check_id.lower().replace('-', '')
    assert all(t['observed_assignment_count_for_external_id'] >= 1 for t in summary['trials'])
    assert summary['automatic_retry_verified'] is False and summary['worker_gpu_release_verified'] is False
    if check_id == 'LIF-10':
        assert 'termination_deadline_not_measured' in summary['missing']
        assert summary['trials'][1]['post_disconnect_observation_wait_ns'] >= 2_250_000_000
    else:
        assert all('post_disconnect_observation_wait_ns' not in row for row in summary['trials'])
    if check_id == 'LIF-12': assert 'retry_overlap_and_cost_unverified' in summary['missing']
    if check_id == 'REQ-12': assert 'late_output_recipient_unverified' in summary['missing']
    assert PRIVATE not in canonical_json(summary).decode() and b'wire_b64' not in canonical_json(summary)
    sealed = evidence(check_id=check_id, observations=_normalize(PACK.checks[check_id], draft)['observations'])
    result = RuleTableJudge().judge(PACK.checks[check_id], sealed, PACK.checks[check_id].judge.params, {})
    assert result.verdicts['security'] == Verdict.UNKNOWN


@pytest.mark.parametrize('damage', ['source-before', 'key-before', 'already-sealed', 'normal', 'client-close',
                                   'forged', 'process', 'prepared-after'])
def test_failed_control_or_unbound_native_record_keeps_missing_facts(tmp_path, monkeypatch, damage):
    env, target, prepared, cfg, _, values, runner, calls, _ = world(tmp_path, monkeypatch, '0.5.23', 'REQ-12', damage)
    executor = build_executor('request_termination', 'kubernetes', {'request_termination': cfg}, engine='sglang', version='0.5.23')
    executor.runner = runner
    draft = executor.run(PACK.checks['REQ-12'], env, values, None, tmp_path / 'work')
    assert draft.status == ExecStatus.ABORTED and draft.observations['activation_violations'].collected is False
    assert draft.observations['activation_scope_complete'].value is False
    if damage in {'source-before', 'key-before', 'already-sealed'}:
        assert calls['http'] == []
    if damage == 'client-close': assert 'replacement' not in calls['http']
    if damage in {'forged', 'prepared-after'}:
        assert json.loads(draft.artifacts[0].path.read_bytes())['native'] is None


def test_stale_binding_rejects_before_transport_and_bare_calls_are_closed(tmp_path, monkeypatch):
    env, target, prepared, cfg, _, values, runner, calls, _ = world(tmp_path, monkeypatch, '0.5.23', 'REQ-12')
    executor = build_executor('request_termination', 'kubernetes', {'request_termination': cfg}, engine='sglang', version='0.5.23')
    executor.runner = lambda *a, **k: pytest.fail('stale binding reached Kubernetes')
    values['attempt_target_sha256'] = '0' * 64
    with pytest.raises(ValueError, match='BINDING_INVALID'): executor.run(PACK.checks['REQ-12'], env, values, None, tmp_path / 'work')
    from guard.runtime.kubernetes_request_control import KubernetesRequestControlHTTP
    strategy = control.contract(env, prepared, 'req12', cfg['prepared'])
    transport = KubernetesRequestControlHTTP(target, env, strategy=strategy['http'], runner=runner, duration=120)
    with pytest.raises(KubernetesBindingError): transport('kubernetes-probe', [], 1)
    with pytest.raises(KubernetesBindingError): transport.perform('disconnect', 'a' * 32)



@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_lif10_close_clock_receipt_is_bound_to_exact_request_and_probe(tmp_path, monkeypatch, version):
    import ast
    from guard.runtime.kubernetes_request_control import KubernetesRequestControlHTTP
    from guard.adapters.sglang_scheduler_flow_recording import parse_client_close_clock_receipt

    from guard.executors import kubernetes_candidate_request_control as product

    env, _, _, cfg, _, values, runner, _, _ = world(tmp_path, monkeypatch, version, 'LIF-10', 'close-clock')
    transports = []

    def capture_transport(*args, **kwargs):
        transport = KubernetesRequestControlHTTP(*args, **kwargs)
        transports.append(transport)
        return transport

    monkeypatch.setattr(product, 'KubernetesRequestControlHTTP', capture_transport)
    executor = build_executor('request_termination', 'kubernetes', {'request_termination': cfg}, engine='sglang', version=version)
    executor.runner = runner
    draft = executor.run(PACK.checks['LIF-10'], env, values, None, tmp_path / 'work')
    summary = json.loads(draft.artifacts[0].path.read_bytes())
    transport, = transports
    tree = ast.parse(transport.source)
    inner, = (node.args[0].value for node in ast.walk(tree)
              if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'compile')
    assert "output['close_clock']" in inner
    compile(inner, '<close-probe>', 'exec')

    trial, = (trial for trial in summary['trials'] if trial['case_id'] == 'disconnect')
    assert trial['expected_client_close']
    report = transport.report()
    request_sha = trial['expected_http_request_sha256']
    receipt = parse_client_close_clock_receipt(report, binding_sha256=report['binding_sha256'], request_sha256=request_sha)
    assert receipt['close_started_monotonic_ns'] == 1_000 and receipt['close_finished_monotonic_ns'] == 2_000
    assert receipt['connection_id'] == 'c' * 24 and receipt['probe_source_sha256'] == sha256_hex(transport.source.encode())
    assert PRIVATE not in canonical_json(report).decode()


@pytest.mark.parametrize('version,check_id', [(v, c) for v in ('0.5.22', '0.5.23') for c in ('LIF-10', 'LIF-12', 'REQ-12')])
def test_cli_roundtrip_keeps_candidate_gaps_and_private_keys_out_of_bundle(tmp_path, monkeypatch, version, check_id, *, expected_status='COMPLETED'):
    from typer.testing import CliRunner
    from guard.cli import app
    from guard.store import Store
    from guard.executors import kubernetes_candidate_request_control as product
    from tests.builders import policy
    import zipfile
    env, target, prepared, cfg, declared_policy, values, runner, calls, binding = world(tmp_path, monkeypatch, version, check_id)
    pol = policy(PACK.ref(), scope={'include': [check_id]}, values={check_id: declared_policy})
    env_path, policy_path, config_path, store_path = (tmp_path / name for name in ('env.json', 'policy.json', 'guard.toml', 'store'))
    env_path.write_bytes(canonical_json(env.to_dict()))
    policy_path.write_bytes(canonical_json(pol.to_dict()))
    text = '[executors]\nrequest_termination="kubernetes"\n[adapter]\nname="sglang"\n[request_termination]\n'
    text += 'request_identity_control_only=true\n'
    if check_id == 'LIF-12': text += RETRY_NONOCCURRENCE_OPTION + '=true\n'
    text += 'target=' + json.dumps(Path(cfg['target']).as_posix()) + '\nprepared=' + json.dumps(Path(cfg['prepared']).as_posix()) + '\n'
    config_path.write_text(text, encoding='utf-8')
    original = product.KubernetesRequestControlHTTP
    def transport(target, env, **kwargs):
        kwargs['runner'] = runner
        return original(target, env, **kwargs)
    monkeypatch.setattr(product, 'KubernetesRequestControlHTTP', transport)
    cli = CliRunner()
    common = ['--config', str(config_path), '--store', str(store_path)]
    def command(args):
        result = cli.invoke(app, args)
        assert result.exit_code == 0, (args, result.output, repr(result.exception))
        return result.output
    plan = command(['select', '--pack', str(PACK.path), '--env', str(env_path), '--policy', str(policy_path), *common]).strip().splitlines()[-1]
    command(['run', '--plan', plan, '--pack', str(PACK.path), *common])
    as_of = utcnow().isoformat()
    command(['judge', '--plan', plan, '--pack', str(PACK.path), '--as-of', as_of, *common])
    report_path = tmp_path / 'report.json'
    command(['report', '--plan', plan, '--pack', str(PACK.path), '--json', str(report_path), '--as-of', as_of, *common])
    command(['verify', *common])
    store = Store(store_path)
    evd, = store.find_latest('EVD', lambda obj: True)
    res, = store.find_latest('RES', lambda obj: True)
    rpt, = store.find_latest('RPT', lambda obj: True)
    assert evd.execution.status.value == expected_status and evd.data_origin.value == 'EXAMPLE'
    assert res.verdicts.security.value == 'FAIL' and rpt.official is False
    expected_tags = {'CONDITIONS_UNMET', 'INSUFFICIENT_EVIDENCE'}
    if expected_status == 'ABORTED':
        expected_tags.add('ABORTED')
    assert {t.value for t in res.security_failure_tags} == expected_tags
    assert len(calls['http']) == (3 if check_id == 'LIF-10' else 5)
    assert PRIVATE not in canonical_json(evd.to_dict()).decode()
    bundle, restored_path = tmp_path / 'bundle.zip', tmp_path / 'restored'
    command(['evidence', 'export', '--store', str(store_path), '--output', str(bundle)])
    with zipfile.ZipFile(bundle) as archive:
        public = b''.join(archive.read(name) for name in archive.namelist())
    for name in prepared['private_files']:
        key_hex = json.loads(control.read_key(tmp_path / name))['key_hex']
        assert key_hex.encode() not in public
    command(['evidence', 'restore', '--bundle', str(bundle), '--destination', str(restored_path)])
    restored = Store(restored_path)
    assert restored.resolve(evd.ref()).to_dict() == evd.to_dict()
    assert restored.resolve(rpt.ref()).to_dict() == rpt.to_dict()
    command(['judge', '--plan', plan, '--pack', str(PACK.path), '--as-of', as_of,
             '--store', str(restored_path), '--config', str(config_path)])
    assert restored.find_latest('RES', lambda obj: True)[0].ref() == res.ref()
    assert len(calls['http']) == (3 if check_id == 'LIF-10' else 5)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('check_id', ['LIF-12', 'REQ-12'])
def test_repeated_manual_requests_bind_each_owned_attempt(tmp_path, monkeypatch, version, check_id):
    env, _, _, cfg, _, values, runner, _, _ = world(
        tmp_path, monkeypatch, version, check_id, include_request_flow=True, include_scheduler_flow=True)
    from guard.executors import kubernetes_candidate_request_control as product

    prefix = product.CHECKS[check_id][1]
    bound_time = product._time(values[prefix + '_validity_start'])
    monkeypatch.setattr(product, 'utcnow', lambda: bound_time)
    executor = build_executor('request_termination', 'kubernetes', {'request_termination': cfg},
                              engine='sglang', version=version)
    executor.runner = runner
    draft = executor.run(PACK.checks[check_id], env, values, None, tmp_path / 'work')
    evidence = json.loads(draft.artifacts[0].path.read_bytes())
    trials = evidence['trials']
    assert trials[0]['external_request_hmac_sha256'] == trials[1]['external_request_hmac_sha256']
    assert len({row['attempt_invocation_hmac_sha256'] for row in trials if row['attempt_invocation_hmac_sha256']}) == 5
    assert all(family['trial_to_invocation_verified'] for family in evidence['request_family_candidates'])
    assert all(not code.startswith('CANDIDATE_SCHEDULER_FLOW_TRIAL_AMBIGUOUS') for code in evidence['missing'])
    assert evidence['automatic_retry_verified'] is evidence['late_output_delivery_verified'] is False
