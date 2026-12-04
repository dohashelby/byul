"""SGLang normal controls through real collection and judge, EXAMPLE only."""
from copy import deepcopy
from datetime import timedelta
from pathlib import Path
import json
import base64

import pytest

from guard.adapters.engine_provider import get_provider
from guard.adapters.sglang_profiler_control import contract
from guard.core.run import _normalize
from guard.executors.registry import build_executor
from guard.executors.run_binding import effective_values
from guard.judges.rule_table import RuleTableJudge
from guard.models import DataOrigin, ExecStatus, Verdict, canonical_json, sha256_hex, utcnow
from guard.runtime.kubernetes_profiler_control import KubernetesProfilerControlHTTP, SLOTS, CONTROL_PATHS
from guard.runtime.kubernetes_http import KubernetesBindingError
from tests.builders import evidence
from tests.test_sglang_graph_capture import inputs
from tests.test_sglang_profiler_collection import packet
from tests.test_sglang_record_consumers import PACK

PRIVATE = 'EXAMPLE-private-completion-or-error'


def world(tmp_path, version='0.5.23', fault=None, *, combined=False):
    if combined:
        from tests.test_sglang_request_identity_collection import setup
        env, target, bundle, _, _, fallback, calls = setup(tmp_path, version, 'req12',
            damage='source-before' if fault == 'source-before' else None)
        target_path = tmp_path / 'target.json'
        target_path.write_bytes(canonical_json(target))
    else:
        env, target, target_path, fallback, calls = inputs(tmp_path, version,
            'source-before' if fault == 'source-before' else None, bootstrap_mode=True)
    prepared, wire = packet(version, 'seal')
    if combined:
        from tests.test_sglang_profiler_recording import wire as encode_wire
        values = [(row['event'], row['payload']) for row in map(json.loads,
            base64.b64decode(wire['files'][0]['wire_b64']).splitlines())]
        profiled = bundle['profiler']
        values[0][1].update(session=profiled['session'],
            settings_sha256=profiled['assets']['profiler-settings.json']['sha256'])
        raw = encode_wire(values)
        wire.update(session=profiled['session'], settings_sha256=profiled['assets']['profiler-settings.json']['sha256'])
        wire['files'][0].update(wire_b64=base64.b64encode(raw).decode(), bytes=len(raw), sha256=sha256_hex(raw))
        wire['files'][0]['identity'][4] = len(raw)
        prepared = bundle
    profiled = prepared['profiler'] if combined else prepared
    prepared_path = tmp_path / 'prepared.json'
    prepared_path.write_bytes(canonical_json(prepared))
    strategy = contract(env, prepared)
    calls.update(armed=True, http=[], private=0, records=0)

    def runner(argv, **kwargs):
        if 'exec' in argv and 'input_bytes' in kwargs:
            request, = json.loads(kwargs['input_bytes'])['requests']
            slot = request['id']
            assert calls['source'] and calls['assets'] and calls['private']
            assert request['method'] == 'POST' and request['url'].endswith(CONTROL_PATHS.get(slot, '/v1/completions'))
            if slot in {'start', 'next-start'}:
                assert request['body'] == strategy['http']['start_body'](slot)
                assert request['body']['activities'] == ['GPU'] and request['body']['with_stack'] is False
            elif slot in CONTROL_PATHS:
                assert request['body'] is None
            calls['http'].append(slot)
            text = ('Start profiling.\n' if slot in {'start', 'next-start'} else 'Stop profiling. This will take some time.\n') if slot in CONTROL_PATHS else json.dumps({'model': 'fixture-model', 'choices': [{'text': PRIVATE}]})
            if fault == 'unexpected-response' and slot == 'start':
                text = 'Unexpected source response'
            status = 500 if fault == 'stop-error' and slot == 'stop' else 200
            row = {'id': slot, 'method': 'POST', 'mode': 'json', 'outcome': status, 'body': text,
                'body_bytes': len(text.encode()), 'body_sha256': sha256_hex(text.encode()), 'eof': True,
                'capture_complete': True, 'utf8_valid': True, 'body_truncated': False}
            return {'returncode': 0, 'stdout_bytes': canonical_json([row]), 'stderr_bytes': PRIVATE.encode(),
                    'capture': {'complete': True}}
        if 'exec' in argv and argv[-1] == strategy['preflight_profile']['inventory_script']:
            calls['private'] += 1
            document = {'schema': 'guard-sglang-profiler-control-preflight/1', 'session': profiled['session'],
                'settings_sha256': profiled['assets']['profiler-settings.json']['sha256'], 'uid': 1000,
                'trace_root_identity': [1, 2, 1000, 0o40700], 'trace_session_absent': True,
                'observer_session_unsealed': fault != 'already-sealed', 'private_directories_verified': True}
            return {'returncode': 0, 'stdout_bytes': canonical_json(document), 'stderr_bytes': b'', 'capture': {'complete': True}}
        if 'exec' in argv and argv[-1] == strategy['collection']['reader_source']:
            calls['records'] += 1
            document = deepcopy(wire)
            if fault == 'native-forged':
                document['files'][0]['sha256'] = '0' * 64
            return {'returncode': 0, 'stdout_bytes': canonical_json(document), 'stderr_bytes': b'', 'capture': {'complete': True}}
        return fallback(argv, **kwargs)

    cfg = {'normal_profiler_control_only': True, 'target': str(target_path), 'prepared': str(prepared_path)}
    policy = {'profiler_backend_kind': 'torch', 'profiler_required_ranks': ['0'], 'profiler_case': 'normal',
        'profiler_control_scope': 'dedicated-owned-profiler', 'profiler_control_owner_ref': 'approval:EXAMPLE-owned-session'}
    now = utcnow()
    binding, values = effective_values(PACK.checks['LIF-14'], cfg, env, policy,
        side='baseline', attempt_id='EXAMPLE-profiler', issued_at=now)
    return env, target, prepared, cfg, values, runner, calls, binding


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_bound_normal_control_and_candidate_records_reach_judge_without_native_stop_claim(tmp_path, version):
    env, target, prepared, cfg, values, runner, calls, binding = world(tmp_path, version)
    executor = build_executor('profiler_observation', 'kubernetes', {'profiler_observation': cfg,
        '_kubernetes_target_sha256': values['profiler_target_sha256']}, engine='sglang', version=version)
    executor.runner = runner
    draft = executor.run(PACK.checks['LIF-14'], env, values, get_provider('sglang').adapter(), tmp_path / 'work')
    assert draft.status == ExecStatus.COMPLETED and draft.data_origin == DataOrigin.EXAMPLE
    assert calls['http'] == list(SLOTS) and calls['records'] == 1
    assert draft.normal_control.attempted is draft.normal_control.succeeded is True
    raw = draft.artifacts[0].path.read_bytes()
    summary = json.loads(raw)
    assert PRIVATE.encode() not in raw and b'request_id_sha256' not in raw and b'wire_b64' not in raw
    assert summary['native']['projection']['recordings'][0]['summary']['physical_process_binding_verified'] is True
    assert summary['actual_backend_collection_stopped_verified'] is False
    assert all(not c.attempted for c in draft.challenges)
    sealed = evidence(check_id='LIF-14', observations=_normalize(PACK.checks['LIF-14'], draft)['observations'])
    result = RuleTableJudge().judge(PACK.checks['LIF-14'], sealed, PACK.checks['LIF-14'].judge.params, {})
    assert result.verdicts['security'] == Verdict.UNKNOWN
    assert binding['files']['profiler_prepared_sha256'] == values['profiler_prepared_sha256']


def test_owned_profiler_admin_credential_stays_in_control_requests(tmp_path):
    env, _, _, cfg, values, runner, _, _ = world(tmp_path)
    cfg['admin_key_env'] = 'EXAMPLE_PROFILER_ADMIN'
    secret = 'EXAMPLE-profiler-private-key'
    credential_slots = []

    def inspect_request(argv, **kwargs):
        assert all(secret not in arg for arg in argv)
        if 'input_bytes' in kwargs:
            request, = json.loads(kwargs['input_bytes'])['requests']
            if 'Authorization' in request['headers']:
                assert request['headers']['Authorization'] == 'Bearer ' + secret
                credential_slots.append(request['id'])
        return runner(argv, **kwargs)

    executor = build_executor('profiler_observation', 'kubernetes',
        {'profiler_observation': cfg, '_runtime_environ': {cfg['admin_key_env']: secret}},
        engine='sglang', version=env.engine.version)
    executor.runner = inspect_request
    draft = executor.run(PACK.checks['LIF-14'], env, values, None, tmp_path / 'work')
    assert credential_slots == list(CONTROL_PATHS)
    assert all(secret.encode() not in artifact.path.read_bytes() for artifact in draft.artifacts)
    missing = build_executor('profiler_observation', 'kubernetes',
        {'profiler_observation': cfg, '_runtime_environ': {}}, engine='sglang', version=env.engine.version)
    missing.runner = lambda *_, **__: pytest.fail('Missing admin key reached a transport call')
    with pytest.raises(ValueError, match='CANDIDATE_PROFILER_CONTROL_CONFIGURATION_INVALID'):
        missing.run(PACK.checks['LIF-14'], env, values, None, tmp_path / 'missing')


@pytest.mark.parametrize('fault', ['source-before', 'already-sealed', 'stop-error', 'native-forged', 'unexpected-response'])
def test_source_precondition_control_or_wire_failure_preserves_missing_evidence(tmp_path, fault):
    env, target, prepared, cfg, values, runner, calls, binding = world(tmp_path, fault=fault)
    executor = build_executor('profiler_observation', 'kubernetes', {'profiler_observation': cfg}, engine='sglang', version='0.5.23')
    executor.runner = runner
    draft = executor.run(PACK.checks['LIF-14'], env, values, None, tmp_path / 'work')
    assert draft.status == ExecStatus.ABORTED and draft.observations['activation_scope_complete'].value is False
    assert draft.observations['activation_violations'].collected is False
    if fault in {'source-before', 'already-sealed'}:
        assert calls['http'] == [] and calls['records'] == 0
        assert draft.normal_control.attempted is False and draft.normal_control.succeeded is None
    if fault == 'stop-error':
        assert 'next-start' not in calls['http']
        assert 'normal-after' in calls['http'] and draft.cleanup_errors
    if fault == 'native-forged':
        assert json.loads(draft.artifacts[0].path.read_bytes())['native'] is None


@pytest.mark.parametrize('damage', ['owner', 'case', 'ranks', 'expired', 'prepared', 'target'])
def test_unapproved_control_scope_or_stale_pins_fail_before_any_transport_io(tmp_path, damage):
    env, target, prepared, cfg, values, runner, calls, binding = world(tmp_path)
    if damage == 'owner':
        values['profiler_control_scope'] = 'shared'
    elif damage == 'case':
        values['profiler_case'] = 'prepared-stop-failure'
    elif damage == 'ranks':
        values['profiler_required_ranks'] = ['0', '1']
    elif damage == 'expired':
        values['profiler_validity_start'] = (utcnow() - timedelta(minutes=2)).isoformat()
        values['profiler_validity_end'] = (utcnow() - timedelta(minutes=1)).isoformat()
    else:
        values['profiler_' + damage + '_sha256'] = '0' * 64
    executor = build_executor('profiler_observation', 'kubernetes', {'profiler_observation': cfg}, engine='sglang', version='0.5.23')
    executor.runner = lambda *a, **k: pytest.fail('invalid scope reached transport')
    with pytest.raises(ValueError):
        executor.run(PACK.checks['LIF-14'], env, values, None, tmp_path / 'work')


def test_transport_cannot_use_candidate_strategy_without_pinned_dedicated_ownership(tmp_path):
    env, target, prepared, cfg, values, runner, calls, binding = world(tmp_path)
    strategy = contract(env, prepared)['http']
    with pytest.raises(KubernetesBindingError):
        KubernetesProfilerControlHTTP(target, env, control_strategy=strategy, runner=runner)
    with pytest.raises(KubernetesBindingError):
        KubernetesProfilerControlHTTP(target, env, runner=runner)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_full_cli_persists_original_evd_res_rpt_and_rejudges_candidate_gaps(tmp_path, monkeypatch, version):
    from typer.testing import CliRunner
    from guard.cli import app
    from guard.store import Store
    from guard.executors import kubernetes_candidate_profiler_control as product
    from guard.adapters.sglang_profiler_preparation import candidate_session
    from tests.builders import policy
    env, target, prepared, cfg, values, runner, calls, binding = world(tmp_path, version)
    # A real PLAN recipe snapshots these exact assets beside the manifest.
    assets, receipt = candidate_session(version, prepared['session'])
    assert receipt == prepared
    for name, raw in assets.items():
        (tmp_path / name).write_bytes(raw)
    pol = policy(PACK.ref(), scope={'include': ['LIF-14']}, values={'LIF-14': {
        key: value for key, value in values.items() if key in {'profiler_backend_kind', 'profiler_required_ranks',
            'profiler_case', 'profiler_control_scope', 'profiler_control_owner_ref'}}})
    env_path, policy_path, config_path, store_path = (tmp_path / name for name in ('env.json', 'policy.json', 'guard.toml', 'store'))
    env_path.write_bytes(canonical_json(env.to_dict()))
    policy_path.write_bytes(canonical_json(pol.to_dict()))
    config_path.write_text('[executors]\nprofiler_observation="kubernetes"\n[adapter]\nname="sglang"\n'
        '[profiler_observation]\nnormal_profiler_control_only=true\n'
        'target=' + json.dumps(Path(cfg['target']).as_posix()) + '\nprepared=' + json.dumps(Path(cfg['prepared']).as_posix()) + '\n', encoding='utf-8')
    original = product.KubernetesProfilerControlHTTP

    def transport(target, env, **kwargs):
        kwargs['runner'] = runner
        return original(target, env, **kwargs)

    monkeypatch.setattr(product, 'KubernetesProfilerControlHTTP', transport)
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
    evd, = store.find_latest('EVD', lambda e: True)
    res, = store.find_latest('RES', lambda e: True)
    rpt, = store.find_latest('RPT', lambda e: True)
    assert evd.execution.status.value == 'COMPLETED' and evd.data_origin.value == 'EXAMPLE'
    assert res.verdicts.security.value != 'PASS' and rpt.official is False
    assert {tag.value for tag in res.security_failure_tags} == {'CONDITIONS_UNMET', 'INSUFFICIENT_EVIDENCE'}
    assert calls['http'] == list(SLOTS)
    assert PRIVATE not in canonical_json(evd.to_dict()).decode()
    bundle, restored_path = tmp_path / 'bundle.zip', tmp_path / 'restored'
    command(['evidence', 'export', '--store', str(store_path), '--output', str(bundle)])
    command(['evidence', 'restore', '--bundle', str(bundle), '--destination', str(restored_path)])
    restored = Store(restored_path)
    assert restored.resolve(evd.ref()).to_dict() == evd.to_dict()
    assert restored.resolve(rpt.ref()).to_dict() == rpt.to_dict()
    command(['judge', '--plan', plan, '--pack', str(PACK.path), '--as-of', as_of, '--store', str(restored_path), '--config', str(config_path)])
    assert restored.find_latest('RES', lambda e: True)[0].ref() == res.ref()
    assert calls['http'] == list(SLOTS)  # Rejudge issued no new profiler calls.
