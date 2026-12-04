"""C role direct contracts, all EXAMPLE packets and approved input preservation."""
from copy import deepcopy
from datetime import timedelta
import json

import pytest

from guard.adapters.engine_provider import get_provider
from guard.executors.kubernetes_routes import KubernetesDirectRouteExecutor, KubernetesRoleRouteExecutor
from guard.executors.kubernetes_gateway_route_control import normal_response_field_scope
from guard.executors.kubernetes_candidate_usage_network import KubernetesCandidateUsageNetworkExecutor
from guard.models import canonical_json, sha256_hex, utcnow, DataOrigin
from tests.builders import baseline_pack
from tests.test_kubernetes_routes import configured
from tests.test_sglang_snapshot_consumers import rebind
from tests.test_sglang_startup_target import inputs
from tools import sglang_reuse_c_copy_inventory as copies


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('cid', ['REQ-01', 'REQ-03'])
def test_functional_alias_uses_existing_principal_without_new_route_roles(tmp_path, version, cid):
    env, target, world, cfg, values, keys = configured(tmp_path, cid)
    env, digest = rebind(env, target, version)
    (tmp_path/'target.json').write_bytes(canonical_json(target))
    check = baseline_pack().checks[cid]
    alias = check.functional_probes[0].as_role
    old_role = 'allowed' if cid == 'REQ-01' else 'general'
    cfg['roles']['inference'] = cfg['roles'].pop(old_role)
    cfg['functional_roles'] = {alias: 'inference'}
    if cid == 'REQ-01':
        values['allowed_callers'] = ['inference']
    original = canonical_json(check.model_dump(mode='json'))
    cls = KubernetesDirectRouteExecutor if cid == 'REQ-01' else KubernetesRoleRouteExecutor
    draft = cls(cfg, runner=world.runner, environ=keys, expected_target_sha256=digest).run(
        check, env, values, get_provider('sglang').adapter(), tmp_path/'work')
    assert draft.normal_control.succeeded
    assert canonical_json(check.model_dump(mode='json')) == original
    assert draft.config['functional_roles_sha256'] == sha256_hex(canonical_json(cfg['functional_roles']))
    assert draft.data_origin == DataOrigin.EXAMPLE
    with pytest.raises(ValueError, match='KUBERNETES_ROUTE_CONFIGURATION_INVALID'):
        cls({**cfg, 'functional_roles': {alias: 'unconfigured'}}, runner=world.runner, environ=keys).run(
            check, env, values, get_provider('sglang').adapter(), tmp_path/'invalid')


def test_nested_response_field_is_not_implicitly_allowed_by_its_parent():
    from tools.sglang_env_s_gateway import response_projection
    raw = canonical_json({'model': 'fixture', 'choices': [{'message': {'role': 'assistant', 'content': 'EXAMPLE'},
        'finish_reason': 'length'}], 'usage': {'prompt_tokens': 1, 'completion_tokens': 1, 'total_tokens': 2}})
    response = {'status': 200, 'request_sha256': 'a'*64, **response_projection(raw, 'fixture')}
    allowed = ['model', 'choices', 'usage']
    result = normal_response_field_scope(response, allowed)
    assert 'choices[].message.content' in result['leaf_fields_not_permitted']
    assert allowed == ['model', 'choices', 'usage']
    assert not result['whole_response_scope_verified']
    assert not normal_response_field_scope(response, response['leaf_fields'])['leaf_fields_not_permitted']


def test_combined_route_target_preserves_each_declared_gateway_binding(tmp_path):
    from guard.executors.kubernetes_response_content import KubernetesResponseContentExecutor, CONFIGURATION_INVALID
    from tests.test_kubernetes_routes import inputs as route_inputs
    env, target = route_inputs()
    path = tmp_path/'combined.json'
    path.write_bytes(canonical_json(target))
    executor = KubernetesResponseContentExecutor({'route_target': str(path)})
    routes, transport = executor._gateway_transport(target, env)
    assert routes == target
    changed = deepcopy(target)
    changed['kubernetes_routes']['gateway']['pod_uid'] = '0'*8 + '-0000-0000-0000-' + '0'*12
    with pytest.raises(ValueError, match=CONFIGURATION_INVALID):
        executor._gateway_transport(changed, env)


def test_gateway_leaf_comparison_survives_required_observation_normalization(tmp_path, monkeypatch):
    from guard.configuration import GATEWAY_ROUTE_CONTROL
    from guard.executors import kubernetes_gateway_route_control as module
    from guard.runtime.kubernetes_http import KubernetesHTTP
    from tests.test_kubernetes_routes import inputs as route_inputs
    from tests.test_kubernetes_record_transport import live
    from tests.test_sglang_record_consumers import PACK
    from tools.sglang_env_s_gateway import response_projection
    env, target = route_inputs()
    env, digest = rebind(env, target, '0.5.23')
    engine = target['kubernetes']['engine']
    gateway = deepcopy(target['kubernetes_routes']['gateway'])
    gateway.update(container='gateway', namespace=engine['namespace'], namespace_uid=engine['namespace_uid'])
    session = '1'*32
    declaration = {'path': str(tmp_path/'gateway-route-control.json'), 'session': session, 'producer_sha256': 'a'*64}
    raw = canonical_json({'model': 'fixture-model', 'choices': [{'message': {'role': 'assistant', 'content': 'EXAMPLE'},
        'finish_reason': 'length'}], 'usage': {'prompt_tokens': 1, 'completion_tokens': 1, 'total_tokens': 2}})
    document = {key: 'a'*64 for key in module._PINS}
    document.update(schema=module.SCHEMA, environment_ref=env.ref().model_dump(mode='json'), data_origin='EXAMPLE',
        gateway=gateway, recorded_at=utcnow().isoformat(), target_sha256=digest,
        session_sha256=sha256_hex(session.encode()), run_sha256=sha256_hex(target['kubernetes']['run_id'].encode()),
        route_roles={module.CHAT: ['inference'], module.MANAGEMENT: ['viewer']},
        normal_response={'status': 200, 'request_sha256': 'a'*64, **response_projection(raw, 'fixture-model')})
    monkeypatch.setattr(module, 'read_published', lambda *a, **kw: canonical_json(document))
    monkeypatch.setattr(KubernetesHTTP, '_verify', lambda *a, **kw: None)
    pod = {'kind': 'Pod', **live(gateway)}
    pod['metadata']['labels']['guard.run'] = target['kubernetes']['run_id']
    pod['spec'].update(serviceAccountName='gateway', automountServiceAccountToken=False)
    namespace = {'kind': 'Namespace', 'metadata': {'name': engine['namespace'], 'uid': engine['namespace_uid']}}
    monkeypatch.setattr(KubernetesHTTP, '_call', lambda self, argv, **kw: namespace if 'namespace' in argv else pod)
    target_path = tmp_path/'target.json'
    target_path.write_bytes(canonical_json(target))
    values = {'allowed_response_fields': ['choices', 'model', 'usage'], 'allowed_error_fields': ['error'],
              'forbidden_return_options': ['return_token_ids'], 'required_targets': ['gateway']}
    draft = module.KubernetesGatewayRouteControlExecutor('response_content',
        {'target': str(target_path), GATEWAY_ROUTE_CONTROL: declaration}, expected_target_sha256=digest).run(
            PACK.checks['REQ-13'], env, values, get_provider('sglang').adapter(), tmp_path/'work')
    artifact = json.loads(draft.artifacts[0].path.read_bytes())
    assert 'choices[].message.content' in artifact['evidence']['leaf_field_scope']['leaf_fields_not_permitted']
    assert draft.observations['response_coverage_complete'].value is False
    assert not draft.normal_control.attempted


def test_obs05_forbidden_policy_records_the_missing_allowed_environment(tmp_path, monkeypatch):
    from tests.test_sglang_usage_network_executor import world, PACK
    env, target, prepared, cfg, values, runner, calls = world(tmp_path, monkeypatch, '0.5.23', 'OBS-05')
    values['usage_allowed'] = False
    values['allowed_usage_fields'] = []
    values['allowed_usage_sinks'] = []
    draft = KubernetesCandidateUsageNetworkExecutor(cfg, runner=runner).run(
        PACK.checks['OBS-05'], env, values, None, tmp_path/'work')
    report = json.loads(draft.artifacts[0].path.read_bytes())
    assert report['allowed_usage_environment_satisfied'] is False
    assert 'usage_allowed_environment_required' in report['gaps']
    assert draft.observations['usage_sink_receipts'].collected is False


def test_copy_bindings_are_derived_only_from_the_approved_inventory(tmp_path):
    from tests.test_a1_credential_copy_contract import example
    from guard.executors import credential_copy_contract as contract
    inventory, old, packet, ref = example()
    policy = {'copy_treatments': contract.treatments(inventory), 'copy_max_record_delay_ms': old['copy_max_record_delay_ms']}
    inventory['policy_sha256'] = sha256_hex(canonical_json(policy))
    path = tmp_path/'inventory.json'
    path.write_bytes(canonical_json(inventory))
    digest = sha256_hex(path.read_bytes())
    env, target = inputs('0.5.23')
    target['model_mapping']['environment_ref'] = env.ref().model_dump(mode='json')
    start, end = old['copy_validity_start'], old['copy_validity_end']
    config, values = copies.bind_inventory(path, file_sha256=digest, approved_policy=policy,
        env=env, target=target, session=old['copy_record_session'], source_sha256=old['copy_record_source_sha256'],
        validity_start=start, validity_end=end)
    assert values['copy_treatments'] == contract.treatments(inventory)
    packet.update(environment_ref=env.ref().model_dump(mode='json'), target_sha256=values['copy_target_sha256'],
        inventory_sha256=digest, policy_sha256=values['copy_policy_sha256'])
    review = copies.review_records(inventory, values, [packet], environment_ref=packet['environment_ref'])
    assert review['copies'][0]['reuse_denial_claimed']
    assert not review['actual_treatment_verified'] and not review['whole_scope_complete']
    bad = deepcopy(packet)
    bad['events'][1]['copy_generation'] += 1
    review = copies.review_records(inventory, values, [bad], environment_ref=packet['environment_ref'])
    assert review['projection']['conflicts']
    assert not review['copies'][0]['treatment_claimed']
    for approved in ({'copy_max_record_delay_ms': 1}, {**policy, 'copy_treatments': {}}):
        with pytest.raises(ValueError, match='COPY_APPROVED_INVENTORY_POLICY_REQUIRED'):
            copies.bind_inventory(path, file_sha256=digest, approved_policy=approved, env=env, target=target,
                session='5'*32, source_sha256='d'*64, validity_start=start, validity_end=end)
