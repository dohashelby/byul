"""Bounded EXAMPLE contracts; no deployment, socket, engine or GPU."""
from copy import deepcopy
import json

import pytest

from guard.executors import record_transport
from guard.executors.kubernetes_api_transport import KubernetesAPITransportExecutor
from guard.executors.kubernetes_record_transport import KubernetesSender
from guard.models import DataOrigin, canonical_json, sha256_hex
from tests.test_kubernetes_record_transport import (CHECK, VALUES, SEGMENTS, TARGET, ENGINE, COLLECTOR,
    DELIVERED, REFUSED_PEER, NO_SENDER, Kubectl, live, run)
from tests.test_sglang_startup_target import inputs
from tools import sglang_reuse_c_record_transport as preparation


@pytest.mark.parametrize('anonymous', [
    {**DELIVERED, 'delivered': False},
    {'tcp': True, 'tls': False, 'reason': 'no_tls'},
    {'tcp': False, 'tls': False, 'reason': 'unreachable'},
    {'tcp': True, 'tls': False, 'reason': 'peer_rejected'},
])
def test_missing_ack_or_non_certificate_failure_is_not_sender_verification(anonymous):
    reply = {'expected': DELIVERED, 'wrong': REFUSED_PEER, 'anonymous': anonymous}
    draft, _ = run([reply, reply])
    assert not draft.observations['record_transport_sender_verified'].value
    assert not draft.observations['record_transport_runtime_path_verified'].value
    assert draft.data_origin == DataOrigin.EXAMPLE


def test_restart_after_probe_discards_the_reply():
    class Replaced(Kubectl):
        def __call__(self, argv, **kwargs):
            result = super().__call__(argv, **kwargs)
            if 'exec' in argv:
                self.pods['collector-0']['status']['containerStatuses'][0]['restartCount'] += 1
            return result
    runner = Replaced({'engine-0': live(ENGINE), 'collector-0': live(COLLECTOR)}, {})
    with pytest.raises(ValueError, match='RECORD_TRANSPORT_SENDER_UNVERIFIED'):
        KubernetesSender(TARGET, runner=runner).exec_bounded('engine', ['true'], timeout=1)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_saved_environment_s_receiver_bindings_and_new_target_pin(tmp_path, version):
    env, target = inputs(version)
    target['model_mapping']['environment_ref'] = env.ref().model_dump(mode='json')
    before = canonical_json(target)
    engine = target['kubernetes']['engine']
    namespace = {'kind': 'Namespace', 'metadata': {'name': engine['namespace'], 'uid': engine['namespace_uid']}}
    pods = {}
    for i, role in enumerate(('collector', 'sink'), 3):
        binding = {**engine, 'pod': 'record-' + role, 'container': role,
                   'pod_uid': f'{str(i)*8}-{str(i)*4}-{str(i)*4}-{str(i)*4}-{str(i)*12}',
                   'container_id': 'containerd://' + str(i)*64, 'pod_ip': f'10.0.0.{i}'}
        pods[role] = {'kind': 'Pod', **live(binding)}
        pods[role]['metadata']['labels'] = {'app': 'record-' + role, 'guard.run': target['kubernetes']['run_id']}
    bound, receipt = preparation.bind_target(target, env, namespace=namespace, pods=pods)
    assert canonical_json(target) == before
    assert receipt['target_sha256'] == sha256_hex(canonical_json(bound))
    assert not receipt['runtime_path_verified']
    path = tmp_path/'target.json'
    path.write_bytes(canonical_json(bound))
    all_pods = {engine['pod']: live(engine), **{p['metadata']['name']: p for p in pods.values()}}
    all_pods[engine['pod']]['metadata']['labels']['guard.run'] = target['kubernetes']['run_id']

    class World(Kubectl):
        def __call__(self, argv, **kwargs):
            result = super().__call__(argv, **kwargs)
            if 'namespace' in argv:
                result['stdout_bytes'] = canonical_json(namespace)
            return result

    runner = World(all_pods, {'expected': DELIVERED, 'wrong': REFUSED_PEER, 'anonymous': NO_SENDER})
    executor = KubernetesAPITransportExecutor({'target': str(path)}, runner=runner,
                                               expected_target_sha256=receipt['target_sha256'])
    draft = executor.run(CHECK, env, VALUES, None, tmp_path)
    assert draft.normal_control.succeeded
    assert draft.data_origin == DataOrigin.EXAMPLE
    assert draft.config['environment_sha256'] == env.ref().sha256
    assert not draft.observations['record_transport_sender_verified'].value
    artifact = json.loads(draft.artifacts[0].path.read_bytes())
    assert len(artifact['verifications']) == 12 and artifact['config']['lab_sender_verified']
    assert not artifact['config']['runtime_path_verified']
    from guard.core.run import _normalize
    from guard.judges.rule_table import RuleTableJudge
    from guard.models import Verdict
    from tests.builders import evidence
    evd = evidence(check_id='PLT-09', observations=_normalize(CHECK, draft)['observations'],
                   normal=draft.normal_control.model_dump())
    assert RuleTableJudge().judge(CHECK, evd, CHECK.judge.params, VALUES).verdicts['security'] == Verdict.UNKNOWN
    assert len({r['record_nonce_sha256'] for r in draft.observations['record_transport_trials'].value}) == 2
    for pin in (None, '0'*64):
        with pytest.raises(ValueError, match='KUBERNETES_RECORD_TRANSPORT_CONFIGURATION_INVALID'):
            KubernetesAPITransportExecutor({'target': str(path)}, runner=runner, expected_target_sha256=pin).run(
                CHECK, env, VALUES, None, tmp_path)


def test_render_keeps_the_environment_s_namespace_run_and_two_hops_separate(tmp_path):
    image = 'example/engine@sha256:' + 'a'*64
    result = preparation.render_receivers(namespace='serving-lab', run_id='round-123', node='engine-l4', image=image,
        directories={role: tmp_path/role for role in ('engine', 'collector', 'sink')})
    assert len(result['pods']) == 2 and len(result['network_policies']) == 4
    for pod in result['pods']:
        assert pod['metadata']['namespace'] == 'serving-lab'
        assert pod['metadata']['labels']['guard.run'] == 'round-123'
        assert pod['spec']['automountServiceAccountToken'] is False
        assert pod['spec']['nodeName'] == 'engine-l4'
        assert pod['spec']['containers'][0]['securityContext']['runAsUser'] == 2000
    for policy in result['network_policies']:
        assert policy['spec']['podSelector']['matchLabels']['guard.run'] == 'round-123'
    assert 'nonce_sha256' in preparation.RECORD_SERVER
    assert result['engine_mount']['readOnly']
    assert not result['runtime_path_verified']
