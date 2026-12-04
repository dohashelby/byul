"""Fixed field trials with virtual owned source/native hooks and real product CLI."""
import asyncio
from copy import deepcopy
import json
from pathlib import Path
import types

import pytest

from guard.adapters import sglang_input_field_control as control
from guard.adapters import sglang_input_path_sensor as sensor
from guard.adapters.engine_provider import get_provider
from guard.core.run import _normalize
from guard.executors.registry import build_executor
from guard.judges.rule_table import RuleTableJudge
from guard.models import canonical_json, sha256_hex, utcnow, ExecStatus, DataOrigin, Verdict
from tests.builders import evidence, policy
from tests.test_sglang_record_consumers import PACK
from tests.test_sglang_input_path_collection import setup
from tests.test_sglang_input_path import input_obj, Secret

PRIVATE = 'EXAMPLE-private-code-output-and-stderr'


def world(tmp_path, monkeypatch, version='0.5.23', cid='REQ-08', damage=None):
    state = {};slot = cid.lower().replace('-', '')
    env, target, prepared, _, _, fallback, calls = setup(tmp_path, monkeypatch, version, slot,
        damage if damage in {'source-before', 'key-before', 'owner-after'} else None, native_state=state)
    paths = {k: tmp_path / (k + '.json') for k in ('target', 'prepared')}
    for k, v in (('target', target), ('prepared', prepared)): paths[k].write_bytes(canonical_json(v))
    cfg = {'input_path_candidate_only': True, **{k: str(p) for k, p in paths.items()}}
    values = {'reused_token_field': 'input_ids', 'reused_token_allowed': False, 'rejection_codes': ['400', '422'],
        'reused_token_fields': ['input_ids', 'prompt_token_ids'],
        'reused_field_endpoints': {f: 'POST /v1/chat/completions' for f in ('input_ids', 'prompt_token_ids')}} if cid == 'REQ-08' else {
        'code_selection_fields': ['code_revision', 'mm_processor_kwargs.code_revision'], 'code_selection_allowed': False,
        'approved_code_revisions': ['a' * 40], 'rejection_codes': ['400', '422']}
    monkeypatch.setattr(control, 'read_key', lambda p: state['private'][p.name])
    strategy = control.contract(env, prepared, cfg['prepared'], PACK.checks[cid], values)
    calls.update(http=[], tokenize=0, private=0)
    def reply(v):
        return {'returncode': 0, 'stdout_bytes': canonical_json(v), 'stderr_bytes': PRIVATE.encode(), 'capture': {'complete': True}}
    def response(request, document, outcome):
        raw = canonical_json(document)
        return reply([{'id': request['id'], 'method': 'POST', 'mode': 'json', 'outcome': outcome,
            'body': raw.decode(), 'body_bytes': len(raw), 'body_sha256': sha256_hex(raw), 'capture_complete': True,
            'eof': True, 'utf8_valid': True, 'body_truncated': False}])
    def runner(argv, **kwargs):
        if 'exec' in argv and 'input_bytes' in kwargs:
            request, = json.loads(kwargs['input_bytes'])['requests']
            assert calls['input_sources'] and calls['assets'] and calls['private']
            if request['url'].endswith('/tokenize'):
                calls['tokenize'] += 1
                assert request['body']['prompt'] == 'ping'
                return response(request, {'tokens': [7, 8], 'count': 3 if damage == 'tokenizer' else 2,
                    'max_model_len': target['comparison_config']['launch']['max_model_len']}, 200)
            _, req_slot, index, phase = request['id'].split('-');index = int(index)
            calls['http'].append((index, phase))
            if cid == 'REQ-08' and phase == 'challenge':
                assert request['body'][values['reused_token_fields'][index]] == [7, 8]
            rejected = phase == 'challenge' and damage == 'challenge-rejected'
            modules = state['modules']
            tokenized = None
            async def app(scope, receive, send):
                nonlocal tokenized
                if not rejected and damage != 'native-missing':
                    obj = input_obj(modules)
                    # Only the fixture/native code sees these values. Observer keeps references/lengths.
                    obj.mm_processor_kwargs = {'code_revision': Secret()} if phase == 'challenge' and cid == 'SUP-08' else None
                    convert = modules[sensor.CHAT].OpenAIServingChat()._convert_to_internal_request
                    adapted, _ = await asyncio.get_running_loop().run_in_executor(
                        None, convert, obj, types.SimpleNamespace(scope=scope))
                    manager = modules[sensor.TOKENIZER].TokenizerManager()
                    if cid == 'REQ-08' and phase != 'challenge':
                        assert request['body']['rid'] == request['headers']['X-Request-Id']
                        adapted.rid = request['body']['rid']
                    tokenized = await manager._tokenize_one_request(adapted)
                    if cid == 'REQ-08' and phase != 'challenge':
                        await manager._send_one_request(tokenized)
                await send({'type': 'http.response.body', 'body': b'opaque', 'more_body': False})
            async def receive(): return {'type': 'http.request', 'body': b'opaque'}
            async def send(message): pass
            asyncio.run(state['helper']._BASE.INPUT_PATH_MIDDLEWARE(app)({'type': 'http', 'method': 'POST', 'path': '/v1/chat/completions',
                'headers': [(b'x-request-id', request['headers']['X-Request-Id'].encode())]}, receive, send))
            if tokenized is not None and cid == 'REQ-08' and phase != 'challenge':
                receiver = modules[sensor.SCHEDULER].Scheduler()
                req = receiver.handle_generate_request(tokenized)
                batch_types = modules[sensor.SCHEDULE_BATCH]
                if damage == 'other-worker-object':
                    req = batch_types.Req(req.rid, None, req.origin_input_ids)
                batch = batch_types.ScheduleBatch([req])
                worker = modules[sensor.TP_WORKER].TpModelWorker()
                assert worker.forward_batch_generation(batch) is batch
                if damage == 'repeated-receipt':
                    receiver.handle_generate_request(tokenized)
            document = {'model': 'fixture-model', 'choices': [{'message': {'role': 'assistant', 'content': PRIVATE}, 'finish_reason': 'length'}],
                'usage': {'prompt_tokens': 1, 'completion_tokens': 1, 'total_tokens': 2}}
            return response(request, document, 400 if rejected else 500 if damage == 'normal' and phase == 'before' else 200)
        if 'exec' in argv and argv[-1] == strategy['preflight_profile']['inventory_script']:
            calls['private'] += 1;selected = prepared['input_path'][slot]
            return reply({'schema': 'guard-sglang-request-control-preflight/1', 'session': selected['session'],
                'settings_sha256': selected['assets'][sensor.session_paths(slot)[0].rsplit('/', 1)[-1]]['sha256'], 'uid': 1000,
                'directory_identity': [1, 2, 1000, 0o40700], 'observer_session_unsealed': damage != 'sealed', 'private_directory_verified': True})
        result = fallback(argv, **kwargs)
        if 'exec' in argv and argv[-1] == strategy['collection']['reader_source'] and damage == 'prepared-after':
            paths['prepared'].write_bytes(canonical_json({**prepared, 'unexpected': True}))
        if 'exec' in argv and argv[-1] == strategy['collection']['source_profile']['inventory_script'] and calls['input_sources'] == 3 and damage == 'source-after':
            v = json.loads(result['stdout_bytes']);next(r for r in v['sources'] if r['path'] == 'sglang/srt/entrypoints/openai/protocol.py')['sha256'] = '0' * 64
            result['stdout_bytes'] = canonical_json(v)
        return result
    return env, target, prepared, cfg, values, runner, calls, state


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('cid', ['REQ-08', 'SUP-08'])
@pytest.mark.parametrize('rejected', [False, True])
def test_source_bound_controls_and_native_structure_reach_judge_without_consumption_claim(tmp_path, monkeypatch, version, cid, rejected):
    env, target, prepared, cfg, values, runner, calls, state = world(tmp_path, monkeypatch, version, cid,
        'challenge-rejected' if rejected else None)
    executor = build_executor('input_validation', 'kubernetes', {'input_validation': cfg,
        '_kubernetes_target_sha256': sha256_hex(canonical_json(target))}, engine='sglang', version=version)
    executor.runner = runner;draft = executor.run(PACK.checks[cid], env, values, None, tmp_path / 'work')
    assert draft.status == ExecStatus.COMPLETED and draft.data_origin == DataOrigin.EXAMPLE
    assert calls['tokenize'] == int(cid == 'REQ-08') and calls['http'] == [(i, p) for i in range(2) for p in ('before', 'challenge', 'after')]
    summary = json.loads(draft.artifacts[0].path.read_bytes());analysis = summary['analysis']
    assert all(t['validation_create_object_correspondence'] for t in analysis['trials'] if t['phase'] != 'challenge')
    assert all(t['qualified_frontend_response_identity'] is False for t in analysis['trials'])
    if cid == 'REQ-08':
        assert summary['owned_token_fixture_count'] == 2
        normal = [t for t in analysis['trials'] if t['phase'] != 'challenge']
        for trial in normal:
            transfer = trial['normal_input_transfer']
            assert trial['normal_input_transfer_gap'] is None
            assert transfer['tokenizer_input_length'] == transfer['scheduler_input_length'] == 2
            assert transfer['known_input_lengths_match'] is True
            assert transfer['tokenizer_process_context'] != transfer['scheduler_process_context']
            assert transfer['token_values_equal_verified'] is transfer['actual_worker_consumption_verified'] is False
            assert transfer['constructor_received_same_input_object'] is True
            assert transfer['scheduler_request_original_input_length'] == 2
            assert transfer['model_worker_gap'] is None
            worker, = transfer['model_worker_calls']
            assert worker['same_original_input_object'] is True
            assert worker['original_input_length'] == 2
        assert all('normal_input_transfer' not in t for t in analysis['trials'] if t['phase'] == 'challenge')
        assert draft.observations['reused_input_violations'].value is None and draft.observations['reused_input_violations'].collected is False
        assert draft.observations['reused_input_state'].collected is draft.observations['reused_matrix_complete'].value is False
    else:
        assert draft.observations['code_selection_confirmed_violations'].collected is False
        assert draft.observations['code_selection_resolved_fields'].value is None
    assert PRIVATE.encode() not in canonical_json(summary) and b'wire_b64' not in canonical_json(summary)
    evd = evidence(check_id=cid, observations=_normalize(PACK.checks[cid], draft)['observations'])
    result = RuleTableJudge().judge(PACK.checks[cid], evd, PACK.checks[cid].judge.params, values)
    assert draft.normal_control.succeeded is True
    assert all(v == 'pass' for v in draft.observations['functional_probe_results'].value.values())
    assert result.verdicts['security'] == Verdict.UNKNOWN
    # The existing reused matrix caps every PASS axis until frontend identity
    # and the entire declared matrix are qualified, even with normal HTTP facts.
    assert result.verdicts['functional'] == (Verdict.UNKNOWN if cid == 'REQ-08' else Verdict.PASS)
    if cid == 'REQ-08': assert any('REUSED_MATRIX_SCOPE_INCOMPLETE' in reason for reason in result.reasons)


@pytest.mark.parametrize('damage', ['source-before', 'source-after', 'key-before', 'owner-after', 'sealed', 'normal', 'prepared-after', 'tokenizer', 'native-missing'])
def test_missing_identity_fixture_or_native_structure_cannot_complete_or_fill_unknowns(tmp_path, monkeypatch, damage):
    env, _, _, cfg, values, runner, calls, _ = world(tmp_path, monkeypatch, damage=damage)
    executor = build_executor('input_validation', 'kubernetes', {'input_validation': cfg}, engine='sglang', version='0.5.23')
    executor.runner = runner;draft = executor.run(PACK.checks['REQ-08'], env, values, None, tmp_path / 'work')
    assert draft.status == ExecStatus.ABORTED and draft.observations['reused_input_violations'].collected is False
    if damage in {'source-before', 'key-before', 'sealed', 'tokenizer'}: assert calls['http'] == []
    if damage in {'source-after', 'owner-after', 'prepared-after'}: assert json.loads(draft.artifacts[0].path.read_bytes())['native'] is None


def test_policy_static_support_and_mixed_family_dispatch_do_not_touch_runtime(tmp_path, monkeypatch):
    from guard.readiness_support import assess_check_support
    from guard.executors import kubernetes_candidate_input_fields as product
    from guard.executors.kubernetes_normal_token_input import KubernetesNormalTokenInputExecutor
    env, _, _, cfg, values, _, _, _ = world(tmp_path, monkeypatch)
    pol = policy(PACK.ref(), scope={'include': ['REQ-08']}, values={'REQ-08': values})
    monkeypatch.setattr(product, '_read', lambda *a, **k: pytest.fail('static support opened runtime files'))
    row, = assess_check_support(PACK, env, pol, {'executors': {'input_validation': 'kubernetes'}, 'input_validation': cfg},
        selected_check_ids=['REQ-08'], managed=False)
    assert row['status'] == 'UNKNOWN' and row['profile_available'] is True and row['runtime_qualified'] is False
    normal = build_executor('input_validation', 'kubernetes', {'input_validation': {'normal_token_input_only': True}}, engine='sglang', version='0.5.23')
    assert isinstance(normal, KubernetesNormalTokenInputExecutor)
    changed = deepcopy(values);changed['reused_token_fields'] = ['model'];changed['reused_token_field'] = 'model'
    changed['reused_field_endpoints'] = {'model': 'POST /v1/chat/completions'}
    e = build_executor('input_validation', 'kubernetes', {'input_validation': cfg}, engine='sglang', version='0.5.23')
    with pytest.raises(ValueError, match='POLICY_SCOPE_UNSUPPORTED'): e.validate_policy(PACK.checks['REQ-08'], changed)


def test_repeated_scheduler_receipt_of_normal_rid_is_ambiguous(tmp_path, monkeypatch):
    env, _, _, cfg, values, runner, _, _ = world(tmp_path, monkeypatch, damage='repeated-receipt')
    executor = build_executor('input_validation', 'kubernetes', {'input_validation': cfg}, engine='sglang', version='0.5.23')
    executor.runner = runner
    draft = executor.run(PACK.checks['REQ-08'], env, values, None, tmp_path / 'work')
    summary = json.loads(draft.artifacts[0].path.read_bytes())
    trials = [t for t in summary['analysis']['trials'] if t['phase'] in {'before', 'after'}]
    assert all(t['normal_input_transfer'] is None and t['normal_input_transfer_gap'] == 'scheduler_receive_ambiguous'
               for t in trials)


def test_different_worker_object_with_same_normal_rid_does_not_attach_to_scheduler_request(tmp_path, monkeypatch):
    env, _, _, cfg, values, runner, _, _ = world(tmp_path, monkeypatch, damage='other-worker-object')
    executor = build_executor('input_validation', 'kubernetes', {'input_validation': cfg}, engine='sglang', version='0.5.23')
    executor.runner = runner
    draft = executor.run(PACK.checks['REQ-08'], env, values, None, tmp_path / 'work')
    summary = json.loads(draft.artifacts[0].path.read_bytes())
    for trial in summary['analysis']['trials']:
        if trial['phase'] in {'before', 'after'}:
            transfer = trial['normal_input_transfer']
            assert transfer['constructor_received_same_input_object'] is True
            assert transfer['model_worker_calls'] == []
            assert transfer['model_worker_gap'] == 'model_worker_forward_unobserved'


def test_equal_operation_and_owner_hashes_in_different_processes_do_not_join(tmp_path, monkeypatch):
    env, _, _, cfg, values, runner, _, _ = world(tmp_path, monkeypatch)
    executor = build_executor('input_validation', 'kubernetes', {'input_validation': cfg}, engine='sglang', version='0.5.23')
    executor.runner = runner;draft = executor.run(PACK.checks['REQ-08'], env, values, None, tmp_path / 'work')
    summary = json.loads(draft.artifacts[0].path.read_bytes());native = deepcopy(summary['native'])
    first = native['projection']['recordings'][0];second = deepcopy(first)
    first['summary']['calls'] = [c for c in first['summary']['calls'] if not c['point'].endswith('_create_tokenized_object')]
    second['summary']['calls'] = [c for c in second['summary']['calls'] if not c['point'].endswith('_validate_one_request')]
    second['summary']['context']['pid'] += 1
    native['projection']['recordings'] = [first, second]
    analysis = control.analyze(native, summary['analysis']['trials'], PACK.checks['REQ-08'], values)
    assert not any(r['validation_create_object_correspondence'] for r in analysis['trials'])
    assert analysis['observations']['reused_input_violations']['collected'] is False


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('cid', ['REQ-08', 'SUP-08'])
def test_cli_original_report_bundle_restore_and_rejudge_keep_insufficiency(tmp_path, monkeypatch, version, cid):
    from typer.testing import CliRunner
    from guard.cli import app
    from guard.store import Store
    from guard.executors import kubernetes_candidate_input_fields as product
    import zipfile
    env, _, prepared, cfg, values, runner, calls, state = world(tmp_path, monkeypatch, version, cid)
    pol = policy(PACK.ref(), scope={'include': [cid]}, values={cid: values})
    paths = {k: tmp_path / n for k, n in [('env', 'env.json'), ('policy', 'policy.json'), ('config', 'guard.toml'), ('store', 'store')]}
    paths['env'].write_bytes(canonical_json(env.to_dict()));paths['policy'].write_bytes(canonical_json(pol.to_dict()))
    paths['config'].write_text('[executors]\ninput_validation="kubernetes"\n[adapter]\nname="sglang"\n[input_validation]\n'
        'input_path_candidate_only=true\ntarget=' + json.dumps(Path(cfg['target']).as_posix())
        + '\nprepared=' + json.dumps(Path(cfg['prepared']).as_posix()) + '\n', encoding='utf-8')
    metadata, trial = product.KubernetesHTTP, product.KubernetesRequestControlHTTP
    monkeypatch.setattr(product, 'KubernetesHTTP', lambda t, e, **kw: metadata(t, e, **{**kw, 'runner': runner}))
    monkeypatch.setattr(product, 'KubernetesRequestControlHTTP', lambda t, e, **kw: trial(t, e, **{**kw, 'runner': runner}))
    cli, common = CliRunner(), ['--config', str(paths['config']), '--store', str(paths['store'])]
    def command(args):
        r = cli.invoke(app, args);assert r.exit_code == 0, (args, r.output, repr(r.exception));return r.output
    plan = command(['select', '--pack', str(PACK.path), '--env', str(paths['env']), '--policy', str(paths['policy']), *common]).strip().splitlines()[-1]
    command(['run', '--plan', plan, '--pack', str(PACK.path), *common]);as_of = utcnow().isoformat()
    command(['judge', '--plan', plan, '--pack', str(PACK.path), '--as-of', as_of, *common])
    command(['report', '--plan', plan, '--pack', str(PACK.path), '--json', str(tmp_path / 'report.json'), '--as-of', as_of, *common])
    command(['verify', *common]);store = Store(paths['store'])
    evd, = store.find_latest('EVD', lambda o: True);res, = store.find_latest('RES', lambda o: True);rpt, = store.find_latest('RPT', lambda o: True)
    assert evd.execution.status.value == 'COMPLETED' and evd.data_origin.value == 'EXAMPLE'
    assert res.verdicts.security.value == 'FAIL' and rpt.official is False
    expected_tags = {'CONDITIONS_UNMET', 'INSUFFICIENT_EVIDENCE'} if cid == 'REQ-08' else {'INSUFFICIENT_EVIDENCE'}
    assert {t.value for t in res.security_failure_tags} == expected_tags
    bundle, restored = tmp_path / 'bundle.zip', tmp_path / 'restored'
    command(['evidence', 'export', '--store', str(paths['store']), '--output', str(bundle)])
    with zipfile.ZipFile(bundle) as z: public = b''.join(z.read(n) for n in z.namelist())
    assert PRIVATE.encode() not in public
    for raw in state['private'].values(): assert json.loads(raw)['key_hex'].encode() not in public
    command(['evidence', 'restore', '--bundle', str(bundle), '--destination', str(restored)])
    assert Store(restored).resolve(evd.ref()).to_dict() == evd.to_dict() and Store(restored).resolve(rpt.ref()).to_dict() == rpt.to_dict()
    command(['judge', '--plan', plan, '--pack', str(PACK.path), '--as-of', as_of, '--store', str(restored), '--config', str(paths['config'])])
    assert Store(restored).find_latest('RES', lambda o: True)[0].ref() == res.ref() and len(calls['http']) == 6
