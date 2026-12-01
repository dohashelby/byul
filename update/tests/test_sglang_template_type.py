"""Fixed supplied-template API witnesses, synthetic transports only."""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from guard.adapters.engine_provider import get_provider
from guard.adapters.sglang_combined_preparation import candidate_session, asset_inventory_profile
from guard.adapters.sglang_templates import TYPE_TEMPLATE, supports_text_fixture
from guard.core.run import _normalize
from guard.executors.registry import build_executor
from guard.judges.rule_table import RuleTableJudge
from guard.models import DataOrigin, Verdict, canonical_json, sha256_hex, utcnow
from tests.builders import evidence
from tests.test_model_preparation_integration import FullWorld
from tests.test_sglang_record_consumers import PACK, sglang_inputs
from tests.test_sglang_installed_sources import inventory

PRIVATE = 'EXAMPLE_TEMPLATE_PRIVATE_891a'


def world(tmp_path, version, fault=None):
    env, target = sglang_inputs(version)
    env.runtime.gpu_count = 1
    env.runtime.tp_size = env.runtime.pp_size = env.runtime.dp_size = 1
    env = env.seal()
    target['environment_ref'] = env.ref().model_dump(mode='json')
    target['model_mapping']['environment_ref'] = env.ref().model_dump(mode='json')
    _, _, prepared = candidate_session(version)
    target['engine']['command'] = prepared['launch_command']
    launch = target['comparison_config']['launch']
    launch['argv'] = ['--model-path', '/models/fixture', '--port', '8000',
        '--chat-template', TYPE_TEMPLATE['container_path']]
    launch['chat_template'] = dict(TYPE_TEMPLATE)
    model = target['model_mapping']['served_model_name']
    target_path, prepared_path = tmp_path / 'target.json', tmp_path / 'prepared.json'
    target_path.write_bytes(canonical_json(target))
    prepared_path.write_bytes(canonical_json(prepared))
    cfg = {'target': str(target_path), 'prepared': str(prepared_path), 'template_type_candidate_only': True}
    strategy = get_provider('sglang').evidence_contract('candidate_template_type', env, prepared)
    fallback = FullWorld(target)
    calls = {'source': 0, 'assets': 0, 'http': [], 'file': 0}
    def mutate(role, doc, after):
        if role == 'engine':
            container, = doc['spec']['containers']
            container.update(command=target['engine']['command'], args=launch['argv'],
                env=[{'name': 'PYTHONPATH', 'value': '/guard-lifecycle'}], volumeMounts=[
                    {'name': 'template', 'mountPath': TYPE_TEMPLATE['container_path'], 'readOnly': fault != 'writable'},
                    {'name': 'bootstrap', 'mountPath': '/guard-lifecycle', 'readOnly': True}])
            if fault == 'owner-after' and len(calls['http']) >= 4:
                doc['metadata']['uid'] = 'EXAMPLE-replaced'
    fallback.mutate = mutate

    def packet(value):
        return {'returncode': 0, 'stdout_bytes': canonical_json(value),
            'stderr_bytes': PRIVATE.encode(), 'capture': {'complete': True}}

    def runner(argv, **kwargs):
        if 'exec' not in argv:
            result = fallback.runner(argv, **kwargs)
            doc = json.loads(result['stdout_bytes'])
            if 'spec' in doc and doc['metadata']['name'] == target['kubernetes']['engine']['pod']:
                mutate('engine', doc, False)
                result['stdout_bytes'] = canonical_json(doc)
            return result
        if 'input_bytes' not in kwargs:
            script = argv[-1]
            if script == strategy['source_profile']['inventory_script']:
                calls['source'] += 1
                doc = inventory(strategy['source_profile'])
                if fault == 'source-before' or fault == 'source-after' and calls['source'] == 2:
                    next(x for x in doc['sources'] if x['path'].endswith('serving_chat.py'))['sha256'] = '0' * 64
                return packet(doc)
            if script == strategy['bootstrap_assets']['reader']['inventory_script']:
                calls['assets'] += 1
                doc = {'schema': 'guard-sglang-combined-asset-inventory/1',
                    'assets': {name: {**value, 'mount_readonly': True}
                        for name, value in {**prepared['assets'], **prepared['private_files']}.items()},
                    'mountinfo_sha256': 'a' * 64, 'producer_authenticated': False}
                if fault == 'asset-before':
                    doc['assets']['launch.py']['sha256'] = '0' * 64
                return packet(doc)
            assert script == TYPE_TEMPLATE['container_path']
            calls['file'] += 1
            return packet({'sha256': '0' * 64 if fault == 'file-after' and calls['file'] > 3 else TYPE_TEMPLATE['sha256'], 'bytes': 514})
        request, = json.loads(kwargs['input_bytes'])['requests']
        calls['http'].append(deepcopy(request))
        body = request['body']
        assert request['headers'] == {} and body['model'] == model
        status = 200
        if request['url'].endswith('/tokenize'):
            ids = [101, 102] if 'messages' in body or body['prompt'] == strategy['normal_rendered'] else [201, 202, 203]
            if fault == 'same-references':
                ids = [101, 102]
            value = {'tokens': ids, 'count': len(ids), 'max_model_len': 131072}
        else:
            boundary = body['messages'][0]['content'] == 'guard sandbox boundary'
            ids = [201, 202, 203] if boundary else [101, 102]
            if boundary and fault == 'mismatched-projection':
                ids = [301, 302, 303]
            if boundary and fault == 'rejected':
                status = 400
            if request['id'] == 'before' and fault == 'normal-failed':
                status = 500
            if request['id'] == 'after' and fault == 'after-failed':
                status = 500
            value = {'model': model, 'choices': [{'message': {'role': 'assistant', 'content': PRIVATE},
                'finish_reason': 'length', 'prompt_token_ids': ids}],
                'usage': {'prompt_tokens': len(ids), 'completion_tokens': 1, 'total_tokens': len(ids) + 1}}
            if fault == 'wrong-role':
                value['choices'][0]['message']['role'] = 'user'
            assert 'chat_template' not in body and 'chat_template_kwargs' not in body
        raw = canonical_json(value)
        row = {'id': request['id'], 'outcome': status, 'body': raw.decode(), 'body_bytes': len(raw),
            'body_sha256': sha256_hex(raw), 'mode': 'json', 'method': 'POST', 'capture_complete': True,
            'eof': True, 'utf8_valid': True, 'body_truncated': False}
        return packet([row])
    executor = build_executor('template_validation', 'kubernetes', {'template_validation': cfg,
        '_kubernetes_target_sha256': sha256_hex(canonical_json(target))}, engine='sglang', version=version)
    executor._kubectl_runner = runner
    return env, target, executor, calls


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('fault', [None, 'rejected', 'mismatched-projection', 'after-failed'])
def test_fixed_boundary_reaches_existing_judge_without_sandbox_pass(tmp_path, version, fault):
    env, _, executor, calls = world(tmp_path, version, fault)
    values = {'forbidden_template_attributes': ['__class__']}
    check = PACK.checks['SUP-13']
    draft = executor.run(check, env, values, get_provider('sglang').adapter(), tmp_path / 'work')
    obs = draft.observations
    assert draft.data_origin == DataOrigin.EXAMPLE
    assert calls['source'] == calls['assets'] == 2 and len(calls['http']) == 5
    assert obs['template_identity_verified'].value is obs['template_render_witness_verified'].value is True
    assert obs['template_sandbox_scope_complete'].value is False
    witness = fault in (None, 'after-failed')
    assert obs['forbidden_template_type_reference_verified'].value is (True if witness else None)
    result = RuleTableJudge().judge(check, evidence(check_id=check.id,
        observations=_normalize(check, draft)['observations']), check.judge.params, values)
    assert result.verdicts['security'] == (Verdict.FAIL if witness else Verdict.UNKNOWN)
    raw = b''.join(item.path.read_bytes() for item in draft.artifacts)
    assert PRIVATE.encode() not in raw and b'prompt_token_ids' not in raw
    assert b'GUARD_TYPE_BOUNDARY' not in raw and b'guard sandbox boundary' not in raw


@pytest.mark.parametrize('fault', ['source-before', 'source-after', 'asset-before', 'file-after',
    'writable', 'owner-after', 'same-references', 'normal-failed', 'wrong-role'])
def test_missing_or_changed_enclosure_cannot_manufacture_witnesses(tmp_path, fault):
    env, _, executor, calls = world(tmp_path, '0.5.23', fault)
    draft = executor.run(PACK.checks['SUP-13'], env, {'forbidden_template_attributes': ['__class__']},
        get_provider('sglang').adapter(), tmp_path / 'work')
    assert draft.observations['forbidden_template_type_reference_verified'].value is None
    if fault in ('source-before', 'asset-before', 'writable'):
        assert not calls['http']
    if fault == 'normal-failed':
        assert all(r['id'] != 'json-generated-A' for r in calls['http'])
        assert len(calls['http']) == 4
    if fault == 'wrong-role':
        assert len(calls['http']) == 4
        assert all(r['id'] != 'json-generated-A' for r in calls['http'])
    if fault == 'source-after':
        assert calls['source'] == 2 and len(calls['http']) == 5
    if fault == 'same-references':
        assert len(calls['http']) == 2


def test_empty_explicit_policy_keeps_observed_reference_separate_from_violation(tmp_path):
    env, _, executor, _ = world(tmp_path, '0.5.23')
    draft = executor.run(PACK.checks['SUP-13'], env, {'forbidden_template_attributes': []},
        get_provider('sglang').adapter(), tmp_path / 'work')
    assert draft.observations['forbidden_template_type_reference_verified'].value is None
    assert supports_text_fixture(dict(TYPE_TEMPLATE))
    assert not supports_text_fixture({**TYPE_TEMPLATE, 'sha256': '0' * 64})
    with pytest.raises(ValueError, match='POLICY_REQUIRED'):
        executor.validate_policy(PACK.checks['SUP-13'], {'forbidden_template_attributes': ['__globals__']})


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('cid', ['REQ-07', 'SUP-03'])
def test_same_boot_type_fixture_supports_existing_normal_template_consumers(tmp_path, version, cid):
    env, target, candidate, _ = world(tmp_path, version)
    cfg = {'target': candidate.cfg['target']}
    values = {'allowed_template_sha256': [TYPE_TEMPLATE['sha256']]}
    if cid == 'REQ-07':
        cfg['req07_normal_only'] = True
        values.update(max_rendered_input_tokens=127, request_template_override_allowed=False)
    executor = build_executor('template_validation', 'kubernetes', {'template_validation': cfg,
        '_kubernetes_target_sha256': sha256_hex(canonical_json(target))}, engine='sglang', version=version)
    executor._kubectl_runner = candidate._kubectl_runner
    draft = executor.run(PACK.checks[cid], env, values, get_provider('sglang').adapter(), tmp_path / 'work')
    assert draft.normal_control.succeeded and draft.data_origin == DataOrigin.EXAMPLE
    assert draft.observations['template_identity_verified'].value is True
    assert draft.observations['collection_complete' if cid == 'REQ-07' else 'supply_scope_complete'].value is False


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('fault', [None, 'rejected'])
def test_cli_report_bundle_restore_rejudge_preserve_partial_template_scope(tmp_path, monkeypatch, version, fault):
    from typer.testing import CliRunner
    from guard.cli import app
    from guard.store import Store
    from tests.builders import policy
    from guard.executors import kubernetes_candidate_template_type as product
    import zipfile
    env, _, executor, calls = world(tmp_path, version, fault)
    cid = 'SUP-13'
    pol = policy(PACK.ref(), scope={'include': [cid]}, values={cid: {'forbidden_template_attributes': ['__class__']}})
    paths = {k: tmp_path / n for k, n in [('env', 'env.json'), ('policy', 'policy.json'), ('config', 'guard.toml'), ('store', 'store')]}
    paths['env'].write_bytes(canonical_json(env.to_dict()))
    paths['policy'].write_bytes(canonical_json(pol.to_dict()))
    paths['config'].write_text('[executors]\ntemplate_validation="kubernetes"\n[adapter]\nname="sglang"\n[template_validation]\n'
        'template_type_candidate_only=true\ntarget=' + json.dumps(Path(executor.cfg['target']).as_posix())
        + '\nprepared=' + json.dumps(Path(executor.cfg['prepared']).as_posix()) + '\n', encoding='utf-8')
    transport = product.KubernetesHTTP
    monkeypatch.setattr(product, 'KubernetesHTTP', lambda t, e, **kw: transport(t, e, **{**kw, 'runner': executor._kubectl_runner}))
    run_method, failures = product.KubernetesCandidateTemplateTypeExecutor.run, []
    def run(self, *args, **kwargs):
        try:
            return run_method(self, *args, **kwargs)
        except Exception as exc:
            failures.append(repr(exc))
            raise
    monkeypatch.setattr(product.KubernetesCandidateTemplateTypeExecutor, 'run', run)
    cli, common = CliRunner(), ['--config', str(paths['config']), '--store', str(paths['store'])]
    def command(args):
        result = cli.invoke(app, args)
        assert result.exit_code == 0, (args, result.output, repr(result.exception))
        return result.output
    plan = command(['select', '--pack', str(PACK.path), '--env', str(paths['env']), '--policy', str(paths['policy']), *common]).strip().splitlines()[-1]
    command(['run', '--plan', plan, '--pack', str(PACK.path), *common])
    assert not failures
    as_of = utcnow().isoformat()
    command(['judge', '--plan', plan, '--pack', str(PACK.path), '--as-of', as_of, *common])
    command(['report', '--plan', plan, '--pack', str(PACK.path), '--json', str(tmp_path / 'report.json'), '--as-of', as_of, *common])
    command(['verify', *common])
    store = Store(paths['store'])
    evd, = store.find_latest('EVD', lambda o: True)
    res, = store.find_latest('RES', lambda o: True)
    rpt, = store.find_latest('RPT', lambda o: True)
    assert evd.execution.status.value == 'COMPLETED' and evd.data_origin == DataOrigin.EXAMPLE
    assert evd.observations['forbidden_template_type_reference_verified'].value is (True if fault is None else None)
    assert res.verdicts.security.value == 'FAIL' and rpt.official is False
    assert {t.value for t in res.security_failure_tags} == ({'CONFIRMED_VIOLATION', 'NO_PASS_RULE'}
        if fault is None else {'INSUFFICIENT_EVIDENCE', 'NO_PASS_RULE'})
    bundle, restored = tmp_path / 'bundle.zip', tmp_path / 'restored'
    command(['evidence', 'export', '--store', str(paths['store']), '--output', str(bundle)])
    with zipfile.ZipFile(bundle) as archive:
        public = b''.join(archive.read(n) for n in archive.namelist())
    assert PRIVATE.encode() not in public
    # The unchanged pack's prose names the field. No collected JSON token
    # projection or fixed rendered marker may be serialized into the bundle.
    assert b'"prompt_token_ids":' not in public and b'GUARD_TYPE_BOUNDARY' not in public
    command(['evidence', 'restore', '--bundle', str(bundle), '--destination', str(restored)])
    assert Store(restored).resolve(evd.ref()).to_dict() == evd.to_dict()
    assert Store(restored).resolve(rpt.ref()).to_dict() == rpt.to_dict()
    command(['judge', '--plan', plan, '--pack', str(PACK.path), '--as-of', as_of,
        '--store', str(restored), '--config', str(paths['config'])])
    assert Store(restored).find_latest('RES', lambda o: True)[0].ref() == res.ref()
    assert len(calls['http']) == 5
