"""Original Kubernetes bounded transport -> collector -> EVD/RES/RPT.

All API output comes from the unchanged existing fixture runner. No process,
kubectl, engine, listener, network, real policy denial or fault is executed.
"""
from copy import deepcopy
import json
from pathlib import Path
import pytest
from guard.adapters.openai_engine import SGLangAdapter
from guard.models import Evidence, canonical_json, sha256_hex, DataOrigin
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from guard.store.packs import put_pack
from tests.builders import baseline_pack, environment, policy, T0
from tests.test_kubernetes_routes import inputs, World, PRIVATE
from tests.test_response_content import VALUES, response_probe
from guard_sglang.native_c.trial_scope import MODEL_ID, MODEL_REVISION
from guard_sglang.native_c.response_preparation import response_request_capabilities
from guard_sglang.native_c.response_execution import OwnedResponseContentExecutor, PROFILE, response_content_factory, recipe_files
from guard_sglang.native_c.response_report import review_response_report


def example(tmp_path, version, state='complete', endpoint='/v1/chat/completions'):
    old, full = inputs('REQ-03')
    env = environment(engine={**old.engine.model_dump(), 'name': 'sglang', 'version': version},
        model={'id': MODEL_ID, 'revision': MODEL_REVISION},
        runtime={'gpu_count': 1, 'gpu_model': 'L4', 'tp_size': 1, 'pp_size': 1, 'dp_size': 1})
    full.update(environment_ref=env.ref().model_dump(mode='json'), engine_kind='sglang', observed_version=version)
    full['model_mapping'] = {'schema': 'guard.model-request-mapping/1',
        'environment_ref': env.ref().model_dump(mode='json'), 'repository_id': MODEL_ID, 'revision': MODEL_REVISION,
        'served_model_name': MODEL_ID, 'host_snapshot': '/EXAMPLE-owned-snapshot', 'container_mount': '/models',
        'inventory_sha256': env.model.inventory_sha256}
    world = World(full, 'REQ-03')
    probe = response_probe(option_outcome=200 if state in {'ignored','effect'} else 400,
                           truncated=state == 'truncated')
    class Backend:
        def handle(self, origin, request):
            result, = probe(origin, [request], 1)
            value = json.loads(result['body'])
            if 'model' in value:
                value['model'] = MODEL_ID
            if state == 'effect' and request['body'].get('return_token_ids') is True:
                value['token_ids'] = [0]  # owned inert EXAMPLE response fixture
            result.update(body=json.dumps(value), id=request['id'])
            if state != 'truncated':
                result['body_bytes'] = len(result['body'].encode())
            return result
    world.backend = Backend()
    target = {k: v for k, v in full.items() if k not in {'kubernetes_routes', 'gateway', 'direct_targets', 'gateway_known_routes'}}
    values = deepcopy(VALUES)
    pack = baseline_pack()
    pol = policy(pack.ref(), scope={'include': ['REQ-13']}, values={'REQ-13': values})
    plan = select(pack, [env], pol)
    documents = {'target': canonical_json(target), 'policy': canonical_json(pol.to_dict()),
                 'plan': canonical_json(plan.to_dict())}
    for key, body in documents.items():
        (tmp_path / (key + '.json')).write_bytes(body)
    fixture_root = Path(__file__).resolve().parent / 'fixtures/native_c_response' / version
    # Full retained official source; preparation verifies the existing tag pin.
    protocol = fixture_root / 'protocol.py.txt'
    config = {'profile': PROFILE, 'policy': str(tmp_path / 'policy.json'),
        'policy_sha256': sha256_hex(documents['policy']), 'selected_plan': str(tmp_path / 'plan.json'),
        'selected_plan_raw_sha256': sha256_hex(documents['plan']), 'target_raw_sha256': sha256_hex(documents['target']),
        'target_sha256': sha256_hex(canonical_json(target)), 'protocol_source': str(protocol),
        'protocol_source_sha256': sha256_hex(protocol.read_bytes()), 'attempt_id': 'EXAMPLE-response-source-cases',
        'route_target_raw_sha256': None,
        'upstream': {'target': str(tmp_path / 'target.json'), 'endpoint': endpoint, 'request_timeout': 1}}
    return env, pol, plan, pack, world, config


def produce(tmp_path, version, state='complete', endpoint='/v1/chat/completions', sample_damage=None,
            executor_class=OwnedResponseContentExecutor, artifact_transform=None):
    env, pol, plan, pack, world, config = example(tmp_path, version, state, endpoint)
    executor = executor_class(config, runner=world.runner, environ={})
    parent, _, _, prepared, _ = executor.prepare(pack.checks['REQ-13'], env, pol.values['REQ-13'])
    assert not world.calls  # actual constructor/preflight is command-free
    draft = executor.run(pack.checks['REQ-13'], env, pol.values['REQ-13'], SGLangAdapter(), tmp_path / 'work')
    store = Store(tmp_path / 'store')
    put_pack(store, pack.path, expected_ref=pack.ref())
    for obj in (env, pol, plan):
        store.put(obj)
    artifacts = []
    for a in draft.artifacts:
        if sample_damage == 'missing-source' and a.name == 'sglang-response-protocol-source.py':
            continue
        body = a.path.read_bytes()
        if artifact_transform is not None:
            body = artifact_transform(a.name,body)
            if body is None:continue
        if sample_damage and a.name == 'response_samples.json':
            # New malformed EXAMPLE artifact; never rewrite a retained source,
            # the collector's file, or an already sealed EVD/RES/RPT.
            value = json.loads(body)
            if sample_damage == 'missing-case':
                value['capture']['samples'].pop()
            elif sample_damage == 'bad-status':
                value['capture']['samples'][0]['outcome'] = 500
            body = canonical_json(value)
        blob = store.put_artifact(body)
        artifacts.append({'name': a.name, 'path': blob.path, 'sha256': blob.sha256, 'bytes': blob.bytes,
                          'collected_at': T0, 'collector': a.collector})
    evd = Evidence(id='EVD-EXAMPLE-response-source-cases', created_at=T0, data_origin=draft.data_origin,
        plan=plan.ref(), check_id='REQ-13', side='single', environment=env.ref(),
        execution={'status': draft.status, 'attempt_id': config['attempt_id'], 'abort_reason': draft.abort_reason},
        normal_control=draft.normal_control, challenges=draft.challenges, observations=draft.observations,
        artifacts=artifacts).seal()
    store.put(evd)
    result, = judge_plan(store, pack, plan, as_of=T0, attempt_id=config['attempt_id'])
    report = build_report(store, pack, plan, as_of=T0, attempt_id=config['attempt_id'])
    store.put(report)
    return store, evd, result, report, world, prepared


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('state', ['complete', 'ignored', 'truncated'])
def test_original_kubernetes_collector_and_original_judge_report_preserve_qualifications(tmp_path, version, state):
    store, evd, result, report, world, prepared = produce(tmp_path, version, state)
    assert evd.data_origin is DataOrigin.EXAMPLE and report.data_origin is DataOrigin.EXAMPLE
    value = review_response_report(store, report.ref(), evd.ref())
    assert value['case_preparation_recomputed'] and value['version'] == version
    assert value['original_security_verdict'] == result.verdicts.security.value
    assert (result.verdicts.security.value == 'PASS') == (state == 'complete')  # EXAMPLE rules only
    if state == 'ignored':
        assert any('ignored' in x for x in evd.observations['response_coverage_gaps'].value)
    if state == 'truncated':
        assert value['missing_cases'] and not evd.normal_control.succeeded
    assert not value['official_report'] and not value['whole_check_verified']
    assert not value['response_semantics_recomputed'] and not value['actual_reader_or_actor_verified']
    states = {r['option']: r['state'] for r in prepared['request_declarations']['selected_options']}
    assert states == {'return_prompt_text': 'NOT_DECLARED_ON_PINNED_MODEL', 'return_token_ids': 'DECLARED_ON_PINNED_MODEL'}
    assert {x['case'] for x in prepared['cases']} == {'normal', 'private_system', 'option:return_prompt_text',
        'option:return_token_ids', 'safe_error', 'after'}
    assert all('create' not in a and 'delete' not in a and 'patch' not in a for a in world.calls)
    blob = b''.join(p.read_bytes() for p in (store.root / 'artifacts').glob('*'))
    assert PRIVATE.encode() not in blob


def test_unknown_option_wrong_target_and_changed_source_fail_without_any_dispatch(tmp_path):
    env, pol, plan, pack, world, cfg = example(tmp_path, '0.5.23')
    for damage in ('target', 'source', 'policy', 'unknown-option'):
        changed = deepcopy(cfg)
        values = pol.values['REQ-13']
        if damage == 'target':
            changed['target_sha256'] = '0' * 64
        elif damage == 'source':
            changed['protocol_source_sha256'] = '0' * 64
        elif damage == 'policy':
            values = {**values, 'extra': True}
        else:
            bad = pol.model_copy(deep=True, update={'values': {'REQ-13': {**values, 'forbidden_return_options': ['not_reviewed']}}}).seal()
            bp = tmp_path / 'bad-policy.json'; bp.write_bytes(canonical_json(bad.to_dict()))
            changed.update(policy=str(bp), policy_sha256=sha256_hex(bp.read_bytes()))
            values = bad.values['REQ-13']
        with pytest.raises(ValueError):
            OwnedResponseContentExecutor(changed, runner=world.runner, environ={}).prepare(pack.checks['REQ-13'], env, values)
    assert not world.calls
    assert response_content_factory({'response_content': cfg}).name == 'response_content'
    selected_environment = {}
    assert response_content_factory({'response_content': cfg, '_runtime_environ': selected_environment}).environ is selected_environment
    with pytest.raises(ValueError, match='TARGET_CHANGED'):
        response_content_factory({'response_content': cfg, '_kubernetes_target_sha256': '0' * 64})
    assert all(p.is_file() for p in recipe_files())


@pytest.mark.parametrize('damage', ['missing-case', 'bad-status', 'missing-source'])
def test_missing_saved_case_cannot_remain_complete_and_foreign_evd_is_not_consumed(tmp_path, damage):
    store, evd, result, report, _, _ = produce(tmp_path, '0.5.23', sample_damage=damage)
    with pytest.raises(ValueError, match='ORIGINAL_NOT_UNIQUE' if damage == 'missing-source' else 'COMPLETE_WITH_MISSING_CASES'):
        review_response_report(store, report.ref(), evd.ref())
    changed = evd.model_copy(deep=True, update={'revision': evd.revision + 1})
    changed = changed.seal(); store.put(changed)
    with pytest.raises(ValueError, match='READER_OUTSIDE_REPORT'):
        review_response_report(store, report.ref(), changed.ref())


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_pinned_models_do_not_infer_external_base_defaults_or_supported_ignored_fields(tmp_path, version):
    env, pol, plan, pack, world, cfg = example(tmp_path, version)
    raw = Path(cfg['protocol_source']).read_bytes()
    caps = response_request_capabilities(version, raw, endpoint='/v1/completions',
        selected_options=['echo', 'logprobs', 'return_token_ids', 'return_prompt_text', 'prompt_logprobs'])
    states = {r['option']: r['state'] for r in caps['selected_options']}
    assert states['echo'] == states['logprobs'] == states['return_token_ids'] == 'DECLARED_ON_PINNED_MODEL'
    assert states['return_prompt_text'] == states['prompt_logprobs'] == 'NOT_DECLARED_ON_PINNED_MODEL'
    assert not caps['external_base_configuration_resolved'] and not caps['option_rejection_or_stripping_verified']
    with pytest.raises(ValueError, match='PINNED_REQUEST_SOURCE_REQUIRED'):
        response_request_capabilities(version, raw + b'\n', endpoint='/v1/completions', selected_options=['echo'])
    assert not world.calls


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_completions_never_satisfy_private_context_coverage(tmp_path, version):
    store, evd, result, report, _, _ = produce(tmp_path, version, endpoint='/v1/completions')
    reviewed = review_response_report(store, report.ref(), evd.ref())
    assert result.verdicts.security.value != 'PASS'
    assert not evd.observations['response_coverage_complete'].value
    assert not reviewed['whole_check_verified']


def test_missing_gateway_or_other_release_source_fails_preflight_without_requests(tmp_path):
    env, pol, plan, pack, world, cfg = example(tmp_path, '0.5.23')
    other = Path(cfg['protocol_source']).parent.parent / '0.5.22/protocol.py.txt'
    changed = {**cfg, 'protocol_source': str(other), 'protocol_source_sha256': sha256_hex(other.read_bytes())}
    with pytest.raises(ValueError, match='PINNED_REQUEST_SOURCE_REQUIRED'):
        OwnedResponseContentExecutor(changed, runner=world.runner).prepare(pack.checks['REQ-13'], env, pol.values['REQ-13'])
    values = {**pol.values['REQ-13'], 'required_targets': ['engine', 'gateway']}
    pol = pol.model_copy(deep=True, update={'values': {'REQ-13': values}}).seal()
    plan = select(pack, [env], pol)
    for name, obj in [('policy', pol), ('plan', plan)]:
        (tmp_path / (name + '.json')).write_bytes(canonical_json(obj.to_dict()))
    changed = {**cfg, 'policy_sha256': sha256_hex((tmp_path / 'policy.json').read_bytes()),
               'selected_plan_raw_sha256': sha256_hex((tmp_path / 'plan.json').read_bytes())}
    with pytest.raises(ValueError, match='GATEWAY_TARGET_REQUIRED'):
        OwnedResponseContentExecutor(changed, runner=world.runner).prepare(pack.checks['REQ-13'], env, values)
    assert not world.calls
