"""Full limited OBS-09 procedure with owned EXAMPLE source/probe/log/record paths."""
import base64
from copy import deepcopy
import json
from pathlib import Path

import pytest

from guard.adapters import sglang_log_integrity_control as control
from guard.adapters.engine_provider import get_provider
from guard.adapters.sglang_combined_preparation import candidate_session
from guard.adapters.sglang_log_integrity_projection import PROFILE
from guard.adapters.sglang_log_integrity_sensor import KEY_FILE, fingerprint
from guard.adapters.sglang_request_identity_sensor import decode_key
from guard.core.run import _normalize
from guard.executors import kubernetes_log_integrity as old_capture
from guard.executors.registry import build_executor
from guard.judges.rule_table import RuleTableJudge
from guard.models import ExecStatus, DataOrigin, Verdict, canonical_json, sha256_hex, utcnow
from guard.runtime.kubernetes_candidate_log import KubernetesCandidateLogHTTP
from tests.builders import evidence
from tests.test_sglang_log_integrity_collection import setup, packet
from tests.test_sglang_log_integrity_recording import packets, wire
from tests.test_sglang_record_consumers import PACK


def world(tmp_path, monkeypatch, version, damage=None):
    assets, private, prepared = candidate_session(version, include_log_integrity=True)
    env, target, _, _, _, fallback, calls = setup(tmp_path, version, 'seal',
        damage=damage if damage in {'source-before', 'source-after', 'key-before', 'key-after', 'owner-after'} else None,
        prepared=prepared)
    target['comparison_config']['launch']['argv'].extend(['--log-requests', '--log-requests-format', 'json', '--log-requests-level', '0'])
    target_path, prepared_path = tmp_path / 'target-control.json', tmp_path / 'candidate-session.json'
    target_path.write_bytes(canonical_json(target))
    prepared_path.write_bytes(canonical_json(prepared))
    monkeypatch.setattr(control, 'read_key', lambda path: private[path.name])
    monkeypatch.setattr(old_capture, 'ATTACH_SETTLE_SECONDS', 0)
    strategy = control.contract(env, prepared, str(prepared_path))
    cfg = {'candidate_log_integrity_only': True, 'target': str(target_path), 'prepared': str(prepared_path)}
    policy = {'collector_profile': PROFILE, 'required_trusted_fields': ['process', 'level', 'source'],
              'client_request_id_trust': 'untrusted_correlation'}
    native_template = packets(prepared['log_integrity'])
    observed, lines = deepcopy(native_template[:3]), []
    _, key, _ = decode_key(private[KEY_FILE])
    calls.update(http=[], private=0, sidecar=0, attach=0)

    class Stream:
        def stop(self):
            if damage == 'attach-forbidden':
                return {'returncode': 1, 'stdout_bytes': b'',
                        'stderr_bytes': b'Error from server (Forbidden): cannot create resource "pods/attach"',
                        'capture': {'complete': False, 'ended_before_stop': True}}
            return {'returncode': 0, 'stdout_bytes': b''.join(raw for stamp, raw in lines),
                    'stderr_bytes': b'', 'capture': {'complete': damage != 'attach-incomplete'}}
    def attach(self, cap, **kwargs):
        self._verify()
        calls['attach'] += 1
        return Stream()
    monkeypatch.setattr(KubernetesCandidateLogHTTP, 'engine_attach', attach)

    def runner(argv, **kwargs):
        if 'input_bytes' in kwargs:
            request, = json.loads(kwargs['input_bytes'])['requests']
            assert calls['source'] and calls['assets'] and calls['private']
            case, rid = request['id'].removeprefix('obs09-'), request['body']['rid']
            calls['http'].append(case)
            digest = fingerprint(key, rid)
            operation = 2 * len(calls['http'])
            shared = {**native_template[3][1], 'operation': operation, 'rid_hmac_sha256': digest}
            handler = {**native_template[4][1], 'operation': operation, 'emission': operation + 1, 'rid_hmac_sha256': digest}
            if case == 'cr' and damage == 'trusted-level': handler['level'] = 'ERROR'
            if case == 'cr' and damage == 'trusted-source': handler['native_source_matched'] = False
            observed.extend([('SG_LOG_JSON', shared), ('SG_LOG_HANDLER', handler),
                ('SG_LOG_HANDLER', {**handler, 'phase': 'RETURN'}), ('SG_LOG_JSON', {**shared, 'phase': 'RETURN'})])
            native = ('[2026-12-01 00:00:00] ' + json.dumps({'event': 'request.received', 'rid': rid,
                'obj': {'text': 'EXAMPLE-private-prompt', 'output': 'EXAMPLE-private-output'}}, ensure_ascii=False) + '\n').encode()
            if damage != 'missing-line' or case != 'cr':
                lines.append((utcnow().isoformat().replace('+00:00', 'Z'), native))
            if damage == 'duplicate-line' and case == 'html': lines.append((utcnow().isoformat().replace('+00:00', 'Z'), native))
            text = json.dumps({'id': rid if damage != 'response-id' else 'EXAMPLE-foreign-id',
                'model': 'fixture-model', 'choices': [{'text': 'EXAMPLE-private-output'}]})
            response = {'id': request['id'], 'method': 'POST', 'mode': 'json', 'outcome': 200,
                'body': text, 'body_sha256': sha256_hex(text.encode()), 'body_bytes': len(text.encode()),
                'capture_complete': True, 'eof': True, 'utf8_valid': True, 'body_truncated': False}
            return {'returncode': 0, 'stdout_bytes': canonical_json([response]), 'stderr_bytes': b'', 'capture': {'complete': True}}
        if 'exec' in argv and argv[-1] == strategy['preflight_profile']['inventory_script']:
            calls['private'] += 1
            selected = prepared['log_integrity']
            document = {'schema': 'guard-sglang-request-control-preflight/1', 'session': selected['session'],
                'settings_sha256': selected['assets']['log-integrity-settings.json']['sha256'], 'uid': 1000,
                'directory_identity': [1, 2, 1000, 0o40700], 'observer_session_unsealed': damage != 'sealed',
                'private_directory_verified': True}
            return {'returncode': 0, 'stdout_bytes': canonical_json(document), 'stderr_bytes': b'', 'capture': {'complete': True}}
        if 'logs' in argv:
            output = b''.join(stamp.encode() + b' ' + raw for stamp, raw in lines)
            if damage == 'cri-unstamped':
                output += b'EXAMPLE unstamped fixture\n'
            return {'returncode': 0, 'stdout_bytes': output,
                'stderr_bytes': b'', 'capture': {'complete': damage != 'cri-incomplete'}}
        if 'exec' in argv and argv[-1] == strategy['collection']['reader_source']:
            calls['sidecar'] += 1
            document = packet(prepared, 'seal')
            raw = wire(observed + [('END', {'reason': 'SEALED'})])
            document['files'][0].update(wire_b64=base64.b64encode(raw).decode(), bytes=len(raw), sha256=sha256_hex(raw))
            document['files'][0]['identity'][4] = len(raw)
            if damage == 'wire-hash': document['files'][0]['sha256'] = '0' * 64
            (tmp_path / 'original-recording.jsonl').write_bytes(raw)
            (tmp_path / 'original-capture.json').write_bytes(canonical_json(document))
            if damage == 'prepared-after':
                changed = deepcopy(prepared)
                changed['runtime_qualified'] = True
                prepared_path.write_bytes(canonical_json(changed))
            return {'returncode': 0, 'stdout_bytes': canonical_json(document), 'stderr_bytes': b'', 'capture': {'complete': True}}
        return fallback(argv, **kwargs)
    return env, target, prepared, cfg, policy, runner, calls


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_all_trials_reach_raw_native_and_rule_input_without_candidate_pass(tmp_path, monkeypatch, version):
    env, _, _, cfg, policy, runner, calls = world(tmp_path, monkeypatch, version)
    executor = build_executor('log_integrity', 'kubernetes', {'log_integrity': cfg}, engine='sglang', version=version)
    executor.runner = runner
    draft = executor.run(PACK.checks['OBS-09'], env, policy, get_provider('sglang').adapter(), tmp_path / 'work')
    assert draft.status == ExecStatus.COMPLETED and draft.data_origin == DataOrigin.EXAMPLE
    assert calls['http'] == list(control.SUFFIXES) and calls['sidecar'] == calls['attach'] == 1
    summary = json.loads(draft.artifacts[0].path.read_bytes())
    assert summary['analysis']['limited_trial_correspondence_verified'] is True
    assert summary['analysis']['reached'] == list(control.SUFFIXES)
    assert summary['analysis']['gaps'] == ['native_producer_unregistered']
    assert summary['saved_display_verified'] is True
    assert 'EXAMPLE-private' not in repr(summary) and 'byul-obs09-' not in repr(summary)
    assert draft.observations['log_identity_verified'].collected is False
    assert all(row.value is None for row in draft.observations.values() if row.collected is False)
    assert draft.observations['log_security_violations'].collected is False
    assert draft.normal_control.succeeded is True and all(row.attempted for row in draft.challenges)
    observed = evidence(check_id='OBS-09', observations=_normalize(PACK.checks['OBS-09'], draft)['observations'])
    assert RuleTableJudge().judge(PACK.checks['OBS-09'], observed, PACK.checks['OBS-09'].judge.params, policy).verdicts['security'] == Verdict.UNKNOWN


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_normal_log_scope_only_sends_ordinary_requests(tmp_path, monkeypatch, version):
    env, _, _, cfg, policy, runner, calls = world(tmp_path, monkeypatch, version)
    cfg['candidate_log_normal_only'] = True
    executor = build_executor('log_integrity', 'kubernetes', {'log_integrity': cfg}, engine='sglang', version=version)
    executor.runner = runner
    draft = executor.run(PACK.checks['OBS-09'], env, policy, None, tmp_path / 'work')

    assert draft.status is ExecStatus.COMPLETED and draft.data_origin is DataOrigin.EXAMPLE
    assert calls['http'] == ['before', 'after']
    assert calls['sidecar'] == 1 and calls['attach'] == 0
    assert draft.normal_control.succeeded is True
    assert draft.challenges and all(not row.attempted for row in draft.challenges)
    assert not draft.observations['log_identity_verified'].collected
    summary = json.loads(draft.artifacts[0].path.read_bytes())
    assert summary['normal_observations_only'] is True
    assert summary['saved_display_sha256'] == sha256_hex(draft.artifacts[1].path.read_bytes())
    assert summary['analysis']['reached'] == ['before', 'after']
    assert summary['capture']['cri_window_complete'] is True
    assert summary['capture']['source_complete'] is False
    assert 'normal_log_evidence_scope' in summary['analysis']['gaps']
    assert not summary['analysis']['limited_trial_correspondence_verified']
    assert not summary['whole_check_complete']


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('damage', [None, 'attach-incomplete', 'attach-forbidden'])
def test_normal_log_attach_collects_only_owned_normal_requests(tmp_path, monkeypatch, version, damage):
    env, _, _, cfg, policy, runner, calls = world(tmp_path, monkeypatch, version, damage)
    cfg.update(candidate_log_normal_only=True, candidate_log_normal_attach=True)
    executor = build_executor('log_integrity', 'kubernetes', {'log_integrity': cfg}, engine='sglang', version=version)
    executor.runner = runner
    draft = executor.run(PACK.checks['OBS-09'], env, policy, None, tmp_path / 'work')

    assert calls['http'] == ['before', 'after'] and calls['attach'] == 1
    assert draft.normal_control.succeeded is True
    assert all(not row.attempted for row in draft.challenges)
    summary = json.loads(draft.artifacts[0].path.read_bytes())
    assert summary['normal_raw_attach_requested'] is True
    assert summary['capture']['cri_window_complete'] is True
    assert summary['capture']['source_complete'] is (damage is None)
    assert summary['raw_source']['alignment']['aligned'] is (damage is None)
    assert draft.status is (ExecStatus.COMPLETED if damage is None else ExecStatus.ABORTED)
    assert summary['capture']['cri_stderr_present'] is False
    if damage == 'attach-forbidden':
        assert summary['capture']['stderr_present'] is True
        assert summary['raw_source']['attach_permission_denied'] is True
        assert 'CANDIDATE_LOG_ATTACH_PERMISSION_DENIED' in summary['analysis']['gaps']
        assert 'Error from server' not in repr(summary)
        assert len(summary['projection']['events']) == 2
    assert not draft.observations['log_identity_verified'].collected
    assert not summary['whole_check_complete']


def test_normal_log_attach_cannot_select_legacy_probes(tmp_path, monkeypatch):
    env, _, _, cfg, policy, runner, calls = world(tmp_path, monkeypatch, '0.5.23')
    cfg['candidate_log_normal_attach'] = True
    executor = build_executor('log_integrity', 'kubernetes', {'log_integrity': cfg}, engine='sglang', version=env.engine.version)
    executor.runner = runner
    with pytest.raises(ValueError, match='CANDIDATE_LOG_INTEGRITY_MODE_UNSUPPORTED'):
        executor.run(PACK.checks['OBS-09'], env, policy, None, tmp_path / 'work')
    assert not calls['http'] and calls['attach'] == 0


@pytest.mark.parametrize('damage', ['response-id', 'cri-unstamped', 'cri-incomplete'])
def test_normal_log_scope_aborts_without_complete_owned_cri_and_matching_calls(tmp_path, monkeypatch, damage):
    env, _, _, cfg, policy, runner, calls = world(tmp_path, monkeypatch, '0.5.23', damage)
    cfg['candidate_log_normal_only'] = True
    executor = build_executor('log_integrity', 'kubernetes', {'log_integrity': cfg}, engine='sglang', version='0.5.23')
    executor.runner = runner
    draft = executor.run(PACK.checks['OBS-09'], env, policy, None, tmp_path / 'work')

    assert draft.status is ExecStatus.ABORTED
    assert draft.abort_reason == 'CANDIDATE_LOG_NORMAL_EVIDENCE_INCOMPLETE'
    assert calls['http'] == ['before', 'after'] and calls['attach'] == 0


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_normal_log_scope_retains_cri_when_native_record_is_invalid(tmp_path, monkeypatch, version):
    env, _, _, cfg, policy, runner, calls = world(tmp_path, monkeypatch, version, 'wire-hash')
    cfg['candidate_log_normal_only'] = True
    executor = build_executor('log_integrity', 'kubernetes', {'log_integrity': cfg}, engine='sglang', version=version)
    executor.runner = runner
    draft = executor.run(PACK.checks['OBS-09'], env, policy, None, tmp_path / 'work')

    summary = json.loads(draft.artifacts[0].path.read_bytes())
    assert draft.status is ExecStatus.ABORTED
    assert draft.data_origin is DataOrigin.EXAMPLE
    assert calls['http'] == ['before', 'after'] and calls['attach'] == 0
    assert summary['native'] is None and not summary['whole_check_complete']
    assert 'CANDIDATE_LOG_NATIVE_COLLECTION_UNAVAILABLE' in summary['analysis']['gaps']
    assert summary['capture']['cri_window_complete'] is True
    assert len(summary['projection']['events']) == 2
    assert not draft.observations['log_identity_verified'].collected


def test_normal_log_scope_withholds_display_when_output_is_unavailable(tmp_path, monkeypatch):
    env, _, _, cfg, policy, runner, _ = world(tmp_path, monkeypatch, '0.5.23')
    cfg['candidate_log_normal_only'] = True
    executor = build_executor('log_integrity', 'kubernetes', {'log_integrity': cfg},
                              engine='sglang', version='0.5.23')
    executor.runner = runner
    workdir = tmp_path / 'work'
    workdir.mkdir()
    existing = workdir / 'log-integrity-candidate.html'
    existing.write_bytes(b'existing result')

    draft = executor.run(PACK.checks['OBS-09'], env, policy, None, workdir)

    assert draft.status is ExecStatus.ABORTED
    assert existing.read_bytes() == b'existing result'
    summary, = draft.artifacts
    record = json.loads(summary.path.read_bytes())
    assert record['capture']['cri_window_complete'] is True
    assert record['saved_display_verified'] is False
    assert record['saved_display_sha256'] is None
    assert not draft.observations['log_display_verified'].collected


@pytest.mark.parametrize('damage', ['source-before', 'key-before', 'sealed', 'wire-hash', 'prepared-after',
    'missing-line', 'duplicate-line', 'attach-incomplete', 'response-id', 'trusted-level', 'trusted-source'])
def test_failed_inputs_and_partial_correspondence_cannot_become_pass(tmp_path, monkeypatch, damage):
    env, _, _, cfg, policy, runner, calls = world(tmp_path, monkeypatch, '0.5.23', damage)
    executor = build_executor('log_integrity', 'kubernetes', {'log_integrity': cfg}, engine='sglang', version='0.5.23')
    executor.runner = runner
    draft = executor.run(PACK.checks['OBS-09'], env, policy, None, tmp_path / 'work')
    summary = json.loads(draft.artifacts[0].path.read_bytes())
    assert summary['analysis']['limited_trial_correspondence_verified'] is False
    assert draft.observations['log_identity_verified'].collected is False
    if damage == 'wire-hash':
        assert draft.status is ExecStatus.ABORTED
        assert summary['native'] is None and summary['projection']['events']
        assert 'CANDIDATE_LOG_NATIVE_COLLECTION_UNAVAILABLE' in summary['analysis']['gaps']
    if damage in {'source-before', 'key-before', 'sealed'}: assert calls['http'] == []
    if damage in {'duplicate-line', 'trusted-level', 'trusted-source'}:
        assert summary['analysis']['violation_candidates']
    assert summary['whole_check_complete'] is False


def test_static_readiness_reports_candidate_scope_without_runtime_or_legacy_profile_claim(tmp_path, monkeypatch):
    from guard.readiness_support import assess_check_support
    from tests.builders import policy as make_policy
    env, _, _, cfg, values, _, _ = world(tmp_path, monkeypatch, '0.5.23')
    declared = make_policy(PACK.ref(), scope={'include': ['OBS-09']}, values={'OBS-09': values})
    def forbidden(*args, **kwargs): pytest.fail('static readiness read runtime files')
    monkeypatch.setattr('guard.executors.kubernetes_candidate_log_integrity.load_bounded_json', forbidden)
    row, = assess_check_support(PACK, env, declared,
        {'adapter': {'name': 'sglang'}, 'executors': {'log_integrity': 'kubernetes'}, 'log_integrity': cfg},
        selected_check_ids=['OBS-09'], managed=False)
    assert row['status'] == 'UNKNOWN' and row['profile_available'] is True
    assert row['runtime_qualified'] is False and row['policy_supported'] is None
    assert not any('no inspected native logging contract' in text for text in row['reasons'])


@pytest.mark.parametrize('damage', ['missing-format', 'unsafe-level', 'file-target', 'duplicate-level', 'headers'])
def test_logging_settings_are_checked_before_http(tmp_path, monkeypatch, damage):
    env, target, prepared, cfg, values, runner, calls = world(tmp_path, monkeypatch, '0.5.23')
    args = target['comparison_config']['launch']['argv']
    if damage == 'missing-format':
        index = args.index('--log-requests-format')
        del args[index:index + 2]
    elif damage == 'unsafe-level': args[args.index('--log-requests-level') + 1] = '2'
    elif damage == 'file-target': args.extend(['--log-requests-target', '/tmp/other'])
    elif damage == 'duplicate-level': args.append('--log_requests_level=0')
    else:
        # The current Pod spec, not an HTTP response, supplies this setting.
        original = runner
        def with_headers(argv, **kwargs):
            result = original(argv, **kwargs)
            if 'get' in argv and 'engine-pod' in argv:
                pod = json.loads(result['stdout_bytes'])
                pod['spec']['containers'][0]['env'].append({'name': 'SGLANG_LOG_REQUEST_HEADERS', 'value': 'authorization'})
                result['stdout_bytes'] = canonical_json(pod)
            return result
        runner = with_headers
    Path(cfg['target']).write_bytes(canonical_json(target))
    executor = build_executor('log_integrity', 'kubernetes', {'log_integrity': cfg}, engine='sglang', version='0.5.23')
    executor.runner = runner
    draft = executor.run(PACK.checks['OBS-09'], env, values, None, tmp_path / 'work')
    assert draft.status == ExecStatus.ABORTED and calls['http'] == []
    assert draft.observations['log_identity_verified'].value is None


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_cli_roundtrip_preserves_candidate_gaps_and_no_private_keys(tmp_path, monkeypatch, version):
    from typer.testing import CliRunner
    from guard.cli import app
    from guard.store import Store
    from guard.executors import kubernetes_candidate_log_integrity as product
    from tests.builders import policy as make_policy
    import zipfile
    env, _, prepared, cfg, values, runner, calls = world(tmp_path, monkeypatch, version)
    pol = make_policy(PACK.ref(), scope={'include': ['OBS-09']}, values={'OBS-09': values})
    env_path, policy_path, config_path, store_path = (tmp_path / name for name in ('env.json', 'policy.json', 'guard.toml', 'store'))
    env_path.write_bytes(canonical_json(env.to_dict()))
    policy_path.write_bytes(canonical_json(pol.to_dict()))
    config_path.write_text('[executors]\nlog_integrity="kubernetes"\n[adapter]\nname="sglang"\n[log_integrity]\n'
        'candidate_log_integrity_only=true\ntarget=' + json.dumps(Path(cfg['target']).as_posix())
        + '\nprepared=' + json.dumps(Path(cfg['prepared']).as_posix()) + '\n', encoding='utf-8')
    original = product.KubernetesCandidateLogHTTP
    def transport(target, env, **kwargs):
        kwargs['runner'] = runner
        return original(target, env, **kwargs)
    monkeypatch.setattr(product, 'KubernetesCandidateLogHTTP', transport)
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
    assert len(calls['http']) == 7
    bundle, restored_path = tmp_path / 'bundle.zip', tmp_path / 'restored'
    command(['evidence', 'export', '--store', str(store_path), '--output', str(bundle)])
    with zipfile.ZipFile(bundle) as archive:
        public = b''.join(archive.read(name) for name in archive.namelist())
    for name in prepared['private_files']:
        assert json.loads(control.read_key(tmp_path / name))['key_hex'].encode() not in public
    assert b'EXAMPLE-private' not in public and b'byul-obs09-' not in public
    command(['evidence', 'restore', '--bundle', str(bundle), '--destination', str(restored_path)])
    restored = Store(restored_path)
    assert restored.resolve(evd.ref()).to_dict() == evd.to_dict()
    assert restored.resolve(rpt.ref()).to_dict() == rpt.to_dict()
    command(['judge', '--plan', plan, '--pack', str(PACK.path), '--as-of', as_of,
        '--store', str(restored_path), '--config', str(config_path)])
    assert restored.find_latest('RES', lambda obj: True)[0].ref() == res.ref()
    assert len(calls['http']) == 7
