"""Actual candidate consumer/store/judge path over virtual owned Pod packets."""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from guard.adapters.engine_provider import get_provider
from guard.adapters.engine_profiles import supports
from guard.adapters.sglang_usage_network_control import contract
from guard.core.run import _normalize
from guard.executors.registry import build_executor
from guard.judges.rule_table import RuleTableJudge
from guard.models import canonical_json, sha256_hex, ExecStatus, DataOrigin, Verdict, utcnow
from tests.builders import evidence, policy
from tests.test_sglang_record_consumers import PACK
from tests.test_sglang_usage_network_collection import setup

PRIVATE = 'EXAMPLE-private-output-and-stderr'


def world(tmp_path, monkeypatch, version, cid, damage=None):
    slot = cid.lower().replace('-', '')
    env, target, prepared, _, packet, fallback, calls = setup(tmp_path, monkeypatch, version, slot,
        damage if damage in {'source-before', 'key-before', 'owner-after'} else None)
    paths = {k: tmp_path / (k + '.json') for k in ('target', 'prepared')}
    for k, v in (('target', target), ('prepared', prepared)): paths[k].write_bytes(canonical_json(v))
    (tmp_path / 'original-capture.json').write_bytes(canonical_json(packet))
    cfg = {'usage_network_metadata_only': True, **{k: str(p) for k, p in paths.items()}}
    values = {'usage_allowed': cid == 'OBS-05', 'usage_report_paths': ['/EXAMPLE/usage/report.json'],
        'usage_settings_fresh_process': True}
    if cid == 'OBS-05': values.update(allowed_usage_fields=['count'], allowed_usage_sinks=['EXAMPLE-owned-sink'])
    strategy = contract(env, prepared, cid)
    selected = prepared['usage_network'][slot]
    calls.update(http=0, private=0)

    def reply(v):
        return {'returncode': 0, 'stdout_bytes': canonical_json(v), 'stderr_bytes': PRIVATE.encode(), 'capture': {'complete': True}}

    def runner(argv, **kwargs):
        if 'exec' in argv and 'input_bytes' in kwargs:
            assert calls['usage_sources'] and calls['assets'] and calls['private']
            calls['http'] += 1
            request, = json.loads(kwargs['input_bytes'])['requests']
            assert request['headers'] == {} and request['body'] == {'model': 'fixture-model', 'prompt': 'ping', 'max_tokens': 1}
            raw = canonical_json({'model': 'fixture-model', 'choices': [{'text': PRIVATE, 'finish_reason': 'length'}],
                'usage': {'prompt_tokens': 1, 'completion_tokens': 1, 'total_tokens': 2}})
            return reply([{'id': request['id'], 'method': 'POST', 'mode': 'json', 'outcome': 500 if damage == 'normal' else 200,
                'body': raw.decode(), 'body_sha256': sha256_hex(raw), 'body_bytes': len(raw), 'capture_complete': True,
                'eof': True, 'utf8_valid': True, 'body_truncated': False}])
        if 'exec' in argv and argv[-1] == strategy['preflight_profile']['inventory_script']:
            calls['private'] += 1
            return reply({'schema': 'guard-sglang-request-control-preflight/1', 'session': selected['session'],
                'settings_sha256': selected['assets']['usage-network-' + slot + '-settings.json']['sha256'],
                'uid': 1000, 'directory_identity': [1, 2, 1000, 0o40700],
                'observer_session_unsealed': damage != 'sealed', 'private_directory_verified': True})
        result = fallback(argv, **kwargs)
        if damage == 'source-after' and 'exec' in argv and argv[-1] == strategy['collection']['source_profile']['inventory_script'] and calls['usage_sources'] == 3:
            v = json.loads(result['stdout_bytes'])
            next(r for r in v['sources'] if r['path'] == 'sglang/srt/observability/trace.py')['sha256'] = '0' * 64
            result['stdout_bytes'] = canonical_json(v)
        if damage == 'key-after' and 'exec' in argv and argv[-1] == strategy['collection']['asset_profile']['inventory_script'] and calls['assets'] == 3:
            v = json.loads(result['stdout_bytes'])
            v['assets']['usage-network-' + slot + '-key.json']['sha256'] = '0' * 64
            result['stdout_bytes'] = canonical_json(v)
        if 'exec' in argv and argv[-1] == strategy['collection']['reader_source']:
            if damage == 'prepared-after': paths['prepared'].write_bytes(canonical_json({**prepared, 'unexpected': True}))
            if damage == 'target-after': paths['target'].write_bytes(canonical_json({**target, 'unexpected': True}))
        return result
    return env, target, prepared, cfg, values, runner, calls


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('cid', ['OBS-04', 'OBS-05'])
def test_usage_candidate_does_not_turn_api_usage_trace_or_socket_attempts_into_a_report(tmp_path, monkeypatch, version, cid):
    env, target, prepared, cfg, values, runner, calls = world(tmp_path, monkeypatch, version, cid)
    executor = build_executor('boundary_egress', 'kubernetes', {'boundary_egress': cfg,
        '_kubernetes_target_sha256': sha256_hex(canonical_json(target))}, engine='sglang', version=version)
    executor.runner = runner
    draft = executor.run(PACK.checks[cid], env, values, None, tmp_path / 'work')
    assert draft.status == ExecStatus.COMPLETED and draft.data_origin == DataOrigin.EXAMPLE
    assert calls['http'] == calls['usage_records'] == calls['private'] == 1
    assert draft.normal_control.attempted is draft.normal_control.succeeded is True
    for key in ('usage_new_local_reports', 'usage_sink_receipts', 'usage_effective_settings', 'usage_settings_fresh_process'):
        assert draft.observations[key].value is None and draft.observations[key].collected is False
    if cid == 'OBS-05':
        for key in ('usage_fields_seen', 'usage_sinks_seen', 'usage_report_observed'):
            assert draft.observations[key].value is None and draft.observations[key].collected is False
    assert draft.observations['usage_send_sensor_available'].value is False
    summary = json.loads(draft.artifacts[0].path.read_bytes())
    assert summary['native']['projection']['slot'] == cid.lower().replace('-', '')
    assert summary['whole_check_complete'] is summary['runtime_qualified'] is summary['gpu_execution'] is False
    assert summary['usage_report_paths_read'] is summary['tracing_configuration_changed'] is False
    assert PRIVATE.encode() not in canonical_json(summary) and b'wire_b64' not in canonical_json(summary)
    evd = evidence(check_id=cid, observations=_normalize(PACK.checks[cid], draft)['observations'])
    result = RuleTableJudge().judge(PACK.checks[cid], evd, PACK.checks[cid].judge.params, values)
    assert result.verdicts['security'] == Verdict.UNKNOWN and result.verdicts['functional'] == Verdict.PASS


@pytest.mark.parametrize('damage', ['source-before', 'source-after', 'key-before', 'key-after', 'owner-after',
    'sealed', 'normal', 'prepared-after', 'target-after'])
def test_failed_source_key_owner_or_normal_control_preserves_missing_usage_facts(tmp_path, monkeypatch, damage):
    env, _, _, cfg, values, runner, calls = world(tmp_path, monkeypatch, '0.5.23', 'OBS-04', damage)
    executor = build_executor('boundary_egress', 'kubernetes', {'boundary_egress': cfg}, engine='sglang', version='0.5.23')
    executor.runner = runner
    draft = executor.run(PACK.checks['OBS-04'], env, values, None, tmp_path / 'work')
    assert draft.status == ExecStatus.ABORTED
    assert draft.observations['usage_new_local_reports'].collected is False
    if damage in {'source-before', 'key-before', 'sealed'}: assert calls['http'] == 0
    if damage in {'source-after', 'key-after', 'owner-after', 'prepared-after', 'target-after'}:
        assert json.loads(draft.artifacts[0].path.read_bytes())['native'] is None
    if damage in {'source-after', 'key-after'}: assert calls['usage_records'] == 1


def test_specific_candidate_factory_cannot_open_legacy_or_other_check_paths(tmp_path, monkeypatch):
    env, _, _, cfg, values, runner, _ = world(tmp_path, monkeypatch, '0.5.23', 'OBS-04')
    assert not supports('sglang', '0.5.23', 'native_lifecycle')
    from guard.adapters.engine_profiles import resolve
    selected = resolve('sglang', '0.5.23', 'boundary_egress')
    assert selected.profile == 'sglang-owned-egress-sample/1' and selected.runtime_qualified is False
    with pytest.raises(ValueError, match='SGLANG_NATIVE_USAGE_NETWORK_OBSERVATION_UNAVAILABLE'):
        build_executor('boundary_egress', 'kubernetes', {}, engine='sglang', version='0.5.23')
    executor = build_executor('boundary_egress', 'kubernetes', {'boundary_egress': cfg}, engine='sglang', version='0.5.23')
    executor.runner = lambda *a, **k: pytest.fail('invalid scope reached Kubernetes')
    with pytest.raises(ValueError, match='MODE_UNSUPPORTED'):
        executor.run(PACK.checks['PLT-07'], env, values, None, tmp_path / 'work')
    with pytest.raises(ValueError, match='POLICY_UNSUPPORTED'):
        executor.run(PACK.checks['OBS-04'], env, {**values, 'invented_policy': True}, None, tmp_path / 'work')


def test_static_support_does_not_read_runtime_files_or_claim_usage_coverage(tmp_path, monkeypatch):
    from guard.readiness_support import assess_check_support
    from guard.executors import kubernetes_candidate_usage_network as product
    env, _, _, cfg, values, _, _ = world(tmp_path, monkeypatch, '0.5.23', 'OBS-04')
    pol = policy(PACK.ref(), scope={'include': ['OBS-04']}, values={'OBS-04': values})
    monkeypatch.setattr(product, 'load_bounded_json', lambda *a: pytest.fail('static support opened target'))
    row, = assess_check_support(PACK, env, pol, {'executors': {'boundary_egress': 'kubernetes'},
        'boundary_egress': cfg}, selected_check_ids=['OBS-04'], managed=False)
    assert row['status'] == 'UNKNOWN' and row['profile_available'] is True and row['runtime_qualified'] is False


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('cid', ['OBS-04', 'OBS-05'])
def test_cli_keeps_binary_insufficiency_and_nonofficial_rpt_and_replay(tmp_path, monkeypatch, version, cid):
    from typer.testing import CliRunner
    from guard.cli import app
    from guard.store import Store
    from guard.executors import kubernetes_candidate_usage_network as product
    import zipfile
    env, _, prepared, cfg, values, runner, calls = world(tmp_path, monkeypatch, version, cid)
    pol = policy(PACK.ref(), scope={'include': [cid]}, values={cid: values})
    env_path, policy_path, config_path, store_path = (tmp_path / n for n in ('env.json', 'policy.json', 'guard.toml', 'store'))
    env_path.write_bytes(canonical_json(env.to_dict()))
    policy_path.write_bytes(canonical_json(pol.to_dict()))
    config_path.write_text('[executors]\nboundary_egress="kubernetes"\n[adapter]\nname="sglang"\n[boundary_egress]\n'
        'usage_network_metadata_only=true\ntarget=' + json.dumps(Path(cfg['target']).as_posix()) + '\nprepared='
        + json.dumps(Path(cfg['prepared']).as_posix()) + '\n', encoding='utf-8')
    original = product.KubernetesHTTP
    monkeypatch.setattr(product, 'KubernetesHTTP', lambda t, e, **kw: original(t, e, **{**kw, 'runner': runner}))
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
    assert calls['http'] == 1 and PRIVATE.encode() not in canonical_json(evd.to_dict())
    bundle, restored_path = tmp_path / 'bundle.zip', tmp_path / 'restored'
    command(['evidence', 'export', '--store', str(store_path), '--output', str(bundle)])
    with zipfile.ZipFile(bundle) as archive:
        public = b''.join(archive.read(n) for n in archive.namelist())
    assert PRIVATE.encode() not in public and b'key_hex' not in public
    command(['evidence', 'restore', '--bundle', str(bundle), '--destination', str(restored_path)])
    restored = Store(restored_path)
    assert restored.resolve(evd.ref()).to_dict() == evd.to_dict()
    assert restored.resolve(rpt.ref()).to_dict() == rpt.to_dict()
    command(['judge', '--plan', plan, '--pack', str(PACK.path), '--as-of', as_of, '--store', str(restored_path), '--config', str(config_path)])
    assert restored.find_latest('RES', lambda obj: True)[0].ref() == res.ref() and calls['http'] == 1
