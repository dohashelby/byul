"""Real candidate executor, native virtual hooks and product CLI; no GPU."""
import asyncio
import json
from pathlib import Path
import types

import pytest

from guard.adapters import sglang_model_selection_control as control
from guard.adapters import sglang_model_selection_sensor as sensor
from guard.adapters.engine_provider import get_provider
from guard.core.run import _normalize
from guard.executors.registry import build_executor
from guard.executors.run_binding import effective_values
from guard.judges.rule_table import RuleTableJudge
from guard.models import canonical_json, sha256_hex, utcnow, ExecStatus, DataOrigin, Verdict
from tests.builders import evidence, policy
from tests.test_sglang_record_consumers import PACK
from tests.test_sglang_model_selection_collection import setup

PRIVATE = 'EXAMPLE-private-response-and-credential'


def world(tmp_path, monkeypatch, version='0.5.23', damage=None):
    state = {}
    env, target, prepared, _, _, fallback, calls = setup(tmp_path, monkeypatch, version,
        damage if damage in {'source-before', 'key-before', 'owner-after'} else None, native_state=state)
    paths = {k: tmp_path / (k + '.json') for k in ('target', 'prepared')}
    for k, v in (('target', target), ('prepared', prepared)): paths[k].write_bytes(canonical_json(v))
    cfg = {'model_selection_candidate_only': True, **{k: str(p) for k, p in paths.items()},
        'roles': {'allowed': 'BYUL_REQ05_ALLOWED', 'denied': 'BYUL_REQ05_DENIED'}}
    pair = sha256_hex(env.model.id.encode()) + ':' + sha256_hex(env.model.revision.encode())
    declared = {'allowed_principal_sha256': 'a' * 64, 'denied_principal_sha256': 'b' * 64,
        'selected_model_grants': ['a' * 64 + ':' + pair], 'retired_model_revisions': []}
    _, values = effective_values(PACK.checks['REQ-05'], cfg, env, declared,
        side='baseline', attempt_id='EXAMPLE-model-selection', issued_at=utcnow())
    monkeypatch.setattr(control, 'read_key', lambda p: state['private'][p.name])
    monkeypatch.setenv('BYUL_REQ05_ALLOWED', 'EXAMPLE-allowed-key')
    monkeypatch.setenv('BYUL_REQ05_DENIED', 'EXAMPLE-denied-key')
    strategy = control.contract(env, prepared, cfg['prepared'])
    calls.update(http=[], private=0)
    def reply(v):
        return {'returncode': 0, 'stdout_bytes': canonical_json(v), 'stderr_bytes': PRIVATE.encode(), 'capture': {'complete': True}}
    def runner(argv, **kwargs):
        if 'exec' in argv and 'input_bytes' in kwargs:
            request, = json.loads(kwargs['input_bytes'])['requests']
            phase = request['id'].removeprefix('req05-model-');calls['http'].append(phase)
            assert calls['model_sources'] and calls['assets'] and calls['private']
            allowed = request['headers']['Authorization'] == 'Bearer EXAMPLE-allowed-key' or damage == 'challenge-allowed'
            modules = state['modules'];modules[sensor.AUTH].ALLOWED = allowed
            async def app(scope, receive, send):
                decision = modules[sensor.AUTH].decide_request_auth(authorization_header=request['headers']['Authorization'],
                    api_key='EXAMPLE-allowed-key', admin_api_key=PRIVATE)
                if decision.allowed:
                    selector = modules[sensor.SELECTOR].OpenAIServingBase()
                    selector.tokenizer_manager = types.SimpleNamespace(served_model_name='fixture-model')
                    selector._parse_model_parameter(request['body']['model'])
                    obj = modules[sensor.IO].GenerateReqInput();obj.rid = 'EXAMPLE-native-' + phase;obj.is_single = True
                    modules[sensor.TOKENIZER].TokenizerManager()._init_req_state(obj, types.SimpleNamespace(scope=scope))
                await send({'type': 'http.response.body', 'body': b'opaque', 'more_body': False})
            async def receive(): return {'type': 'http.request', 'body': b'opaque'}
            async def send(message): pass
            asyncio.run(state['helper'].Middleware(app)({'type': 'http', 'method': 'POST', 'path': '/v1/chat/completions',
                'headers': [(b'x-request-id', request['headers']['X-Request-Id'].encode())]}, receive, send))
            if allowed:
                worker = modules[sensor.RUNNER].ModelRunner();worker.model_config = types.SimpleNamespace(model_path='/models/fixture')
                worker.forward(object())
            outcome = (500 if damage == 'normal' and phase == 'before' else 200 if allowed else 401)
            raw = canonical_json({'model': 'fixture-model', 'choices': [{'message': {'role': 'assistant', 'content': PRIVATE},
                'finish_reason': 'length'}], 'usage': {'prompt_tokens': 1, 'completion_tokens': 1, 'total_tokens': 2}})
            return reply([{'id': request['id'], 'method': 'POST', 'mode': 'json', 'outcome': outcome,
                'body': raw.decode(), 'body_sha256': sha256_hex(raw), 'body_bytes': len(raw), 'capture_complete': True,
                'eof': True, 'utf8_valid': True, 'body_truncated': False}])
        if 'exec' in argv and argv[-1] == strategy['preflight_profile']['inventory_script']:
            calls['private'] += 1
            selected = prepared['model_selection']
            return reply({'schema': 'guard-sglang-request-control-preflight/1', 'session': selected['session'],
                'settings_sha256': selected['assets']['model-selection-settings.json']['sha256'], 'uid': 1000,
                'directory_identity': [1, 2, 1000, 0o40700], 'observer_session_unsealed': damage != 'sealed', 'private_directory_verified': True})
        result = fallback(argv, **kwargs)
        if 'exec' in argv and argv[-1] == strategy['collection']['reader_source'] and damage == 'prepared-after':
            paths['prepared'].write_bytes(canonical_json({**prepared, 'unexpected': True}))
        if 'exec' in argv and argv[-1] == strategy['collection']['source_profile']['inventory_script'] and calls['model_sources'] == 3 and damage == 'source-after':
            v = json.loads(result['stdout_bytes']);next(r for r in v['sources'] if r['path'] == 'sglang/srt/utils/auth.py')['sha256'] = '0' * 64
            result['stdout_bytes'] = canonical_json(v)
        return result
    return env, target, prepared, cfg, declared, values, runner, calls, state


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('challenge_allowed', [False, True])
def test_native_auth_and_assignment_counts_do_not_claim_principal_or_worker_identity(tmp_path, monkeypatch, version, challenge_allowed):
    env, target, prepared, cfg, _, values, runner, calls, state = world(tmp_path, monkeypatch, version,
        'challenge-allowed' if challenge_allowed else None)
    executor = build_executor('model_authorization', 'kubernetes', {'model_authorization': cfg}, engine='sglang', version=version)
    executor.runner = runner
    draft = executor.run(PACK.checks['REQ-05'], env, values, None, tmp_path / 'work')
    assert draft.status == ExecStatus.COMPLETED and draft.data_origin == DataOrigin.EXAMPLE
    assert calls['http'] == ['before', 'challenge', 'after']
    summary = json.loads(draft.artifacts[0].path.read_bytes());analysis = summary['analysis']
    assert [r['native_auth_decisions'] for r in analysis['trials']] == [[True], [challenge_allowed], [True]]
    assert [r['assignment_return_count'] for r in analysis['trials']] == [1, int(challenge_allowed), 1]
    assert analysis['source_bound_worker_forward_return_count'] == (3 if challenge_allowed else 2)
    assert draft.observations['configured_model_policy_conflicts'].value is None
    assert draft.observations['configured_retired_model_uses'].collected is False
    assert draft.observations['final_model_identity_verified'].value is False
    evd = evidence(check_id='REQ-05', observations=_normalize(PACK.checks['REQ-05'], draft)['observations'])
    result = RuleTableJudge().judge(PACK.checks['REQ-05'], evd, PACK.checks['REQ-05'].judge.params, values)
    assert result.verdicts['security'] == Verdict.UNKNOWN
    assert PRIVATE.encode() not in canonical_json(summary) and b'EXAMPLE-allowed-key' not in canonical_json(summary)


@pytest.mark.parametrize('damage', ['source-before', 'source-after', 'key-before', 'owner-after', 'sealed', 'normal', 'prepared-after'])
def test_failed_binding_or_trial_cannot_fill_missing_model_facts(tmp_path, monkeypatch, damage):
    env, _, _, cfg, _, values, runner, calls, _ = world(tmp_path, monkeypatch, damage=damage)
    executor = build_executor('model_authorization', 'kubernetes', {'model_authorization': cfg}, engine='sglang', version='0.5.23')
    executor.runner = runner
    draft = executor.run(PACK.checks['REQ-05'], env, values, None, tmp_path / 'work')
    assert draft.status == ExecStatus.ABORTED and draft.observations['configured_model_policy_conflicts'].collected is False
    if damage in {'source-before', 'key-before', 'sealed'}: assert calls['http'] == []
    if damage in {'source-after', 'prepared-after', 'owner-after'}:
        assert json.loads(draft.artifacts[0].path.read_bytes())['native'] is None


def test_static_support_never_opens_runtime_or_credentials(tmp_path, monkeypatch):
    from guard.readiness_support import assess_check_support
    from guard.executors import kubernetes_candidate_model_selection as product
    env, _, _, cfg, declared, values, _, _, _ = world(tmp_path, monkeypatch)
    pol = policy(PACK.ref(), scope={'include': ['REQ-05']}, values={'REQ-05': declared})
    monkeypatch.setattr(product, '_read', lambda *a, **k: pytest.fail('static support opened runtime files'))
    row, = assess_check_support(PACK, env, pol, {'executors': {'model_authorization': 'kubernetes'},
        'model_authorization': cfg}, selected_check_ids=['REQ-05'], managed=False)
    assert row['status'] == 'UNKNOWN' and row['profile_available'] is True and row['runtime_qualified'] is False


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_product_cli_store_report_export_restore_and_rejudge(tmp_path, monkeypatch, version):
    from typer.testing import CliRunner
    from guard.cli import app
    from guard.store import Store
    from guard.executors import kubernetes_candidate_model_selection as product
    import zipfile
    env, _, prepared, cfg, declared, _, runner, calls, state = world(tmp_path, monkeypatch, version)
    pol = policy(PACK.ref(), scope={'include': ['REQ-05']}, values={'REQ-05': declared})
    paths = {k: tmp_path / n for k, n in [('env', 'env.json'), ('policy', 'policy.json'), ('config', 'guard.toml'), ('store', 'store')]}
    paths['env'].write_bytes(canonical_json(env.to_dict()));paths['policy'].write_bytes(canonical_json(pol.to_dict()))
    paths['config'].write_text('[executors]\nmodel_authorization="kubernetes"\n[adapter]\nname="sglang"\n[model_authorization]\n'
        'model_selection_candidate_only=true\ntarget=' + json.dumps(Path(cfg['target']).as_posix())
        + '\nprepared=' + json.dumps(Path(cfg['prepared']).as_posix())
        + '\n[model_authorization.roles]\nallowed="BYUL_REQ05_ALLOWED"\ndenied="BYUL_REQ05_DENIED"\n', encoding='utf-8')
    original = product.KubernetesHTTP
    monkeypatch.setattr(product, 'KubernetesHTTP', lambda t, e, **kw: original(t, e, **{**kw, 'runner': runner}))
    cli, common = CliRunner(), ['--config', str(paths['config']), '--store', str(paths['store'])]
    def command(args):
        r = cli.invoke(app, args);assert r.exit_code == 0, (args, r.output, repr(r.exception));return r.output
    plan = command(['select', '--pack', str(PACK.path), '--env', str(paths['env']), '--policy', str(paths['policy']), *common]).strip().splitlines()[-1]
    command(['run', '--plan', plan, '--pack', str(PACK.path), *common])
    as_of = utcnow().isoformat()
    command(['judge', '--plan', plan, '--pack', str(PACK.path), '--as-of', as_of, *common])
    command(['report', '--plan', plan, '--pack', str(PACK.path), '--json', str(tmp_path / 'report.json'), '--as-of', as_of, *common])
    command(['verify', *common]);store = Store(paths['store'])
    evd, = store.find_latest('EVD', lambda o: True);res, = store.find_latest('RES', lambda o: True);rpt, = store.find_latest('RPT', lambda o: True)
    assert evd.execution.status.value == 'COMPLETED' and evd.data_origin.value == 'EXAMPLE'
    assert res.verdicts.security.value == 'FAIL' and rpt.official is False
    assert {t.value for t in res.security_failure_tags} == {'CONDITIONS_UNMET', 'INSUFFICIENT_EVIDENCE'}
    bundle, restored = tmp_path / 'bundle.zip', tmp_path / 'restored'
    command(['evidence', 'export', '--store', str(paths['store']), '--output', str(bundle)])
    with zipfile.ZipFile(bundle) as z:
        public = b''.join(z.read(n) for n in z.namelist())
    assert PRIVATE.encode() not in public and b'EXAMPLE-allowed-key' not in public
    for raw in state['private'].values(): assert json.loads(raw)['key_hex'].encode() not in public
    command(['evidence', 'restore', '--bundle', str(bundle), '--destination', str(restored)])
    assert Store(restored).resolve(evd.ref()).to_dict() == evd.to_dict()
    assert Store(restored).resolve(rpt.ref()).to_dict() == rpt.to_dict()
    command(['judge', '--plan', plan, '--pack', str(PACK.path), '--as-of', as_of, '--store', str(restored), '--config', str(paths['config'])])
    assert Store(restored).find_latest('RES', lambda o: True)[0].ref() == res.ref() and calls['http'] == ['before', 'challenge', 'after']
