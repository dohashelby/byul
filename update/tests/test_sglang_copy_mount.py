"""PLT-12 samples one owned mount with temporary EXAMPLE metadata."""

from copy import deepcopy
import os
import runpy

import pytest

from guard.executors import credential_copy_contract as contract, sglang_copy_mount as module
from guard.executors.kubernetes_credential_copy import KubernetesCredentialCopyRecordExecutor, SNAPSHOT_OPTION
from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex
from guard.runtime.kubernetes_http import KubernetesHTTP
from tests.test_a1_credential_copy_contract import example
from tests.test_sglang_record_consumers import PACK
from tests.test_sglang_startup_target import inputs


@pytest.mark.skipif(os.name != 'posix', reason='Linux projected volume metadata')
@pytest.mark.parametrize('fault', [None, 'leaf-link', 'generation-link', 'missing', 'mode'])
def test_admin_projection_inspects_stat_without_opening_the_file(tmp_path, monkeypatch, fault):
    scan = runpy.run_path(str(module.SOURCE))['scan']
    root = tmp_path / 'admin'
    generation = root / '..2026_12_02'
    generation.mkdir(parents=True)
    (root / 'config.yaml').symlink_to('../outside' if fault == 'leaf-link' else '..data/config.yaml')
    (root / '..data').symlink_to('../outside' if fault == 'generation-link' else generation.name)
    marker = b'EXAMPLE-NONSECRET-PROJECTION-CONTENTS'
    if fault != 'missing':
        path = generation / 'config.yaml'
        path.write_bytes(marker)
        path.chmod(0o660 if fault == 'mode' else 0o440)
    original = os.open

    def only_directories(path, flags, *args, **kwargs):
        assert path in {root, generation.name}
        assert flags == os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
        return original(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, 'open', only_directories)
    if fault:
        with pytest.raises((OSError, ValueError)):
            scan(root)
        return
    packet = scan(root)
    assert packet['state'] == 'present' and packet['mode'] == 0o440
    assert marker not in canonical_json(packet)
    assert set(packet) == {'schema', 'state', 'mode', 'metadata_sha256'}


@pytest.mark.parametrize('version,fault', [('0.5.22', None), ('0.5.23', None), ('0.5.23', 'wrong-location'),
                                           ('0.5.23', 'mount-changed'), ('0.5.23', 'unexpected-packet')])
def test_bound_copy_executor_preserves_only_location_observation(tmp_path, monkeypatch, version, fault):
    env, target = inputs(version)
    target['model_mapping']['environment_ref'] = env.ref().model_dump(mode='json')
    inventory, values, _, _ = example()
    inventory['copies'][0].update(location_id=module.LOCATION_ID if fault != 'wrong-location' else '0' * 32,
                                  recipient_id=module.RECIPIENT_ID)
    values['copy_treatments'] = contract.treatments(inventory)
    business = {key: values[key] for key in ('copy_treatments', 'copy_max_record_delay_ms')}
    inventory['policy_sha256'] = values['copy_policy_sha256'] = sha256_hex(canonical_json(business))
    inventory_path, target_path = (tmp_path / name for name in ('inventory.json', 'target.json'))
    inventory_path.write_bytes(canonical_json(inventory))
    target_path.write_bytes(canonical_json(target))
    values.update(copy_inventory_sha256=sha256_hex(inventory_path.read_bytes()),
                  copy_target_sha256=sha256_hex(target_path.read_bytes()), copy_environment_sha256=env.ref().sha256,
                  copy_record_source_sha256=module.SOURCE_SHA256)
    pod = {'spec': {'containers': [{'name': 'engine', 'args': ['--config', module.FILE],
        'volumeMounts': [{'name': 'admin-key', 'mountPath': module.MOUNT, 'readOnly': True}]}],
        'volumes': [{'name': 'admin-key', 'secret': {'secretName': 'serving-sglang-admin', 'defaultMode': 0o440}}]}}
    calls = []

    def verify(_):
        calls.append('verify')
        current = deepcopy(pod)
        if fault == 'mount-changed' and len(calls) > 1:
            current['spec']['containers'][0]['volumeMounts'][0]['readOnly'] = False
        return {'engine': current}

    def call(_, argv, **kwargs):
        calls.append('stat')
        assert argv[-7:] == ['--', 'python3', '-I', '-S', '-B', '-c', module.source()]
        assert kwargs == {'cap': 1024, 'budget': 5}
        result = {'schema': module.SCHEMA, 'state': 'present', 'mode': 0o440, 'metadata_sha256': 'e' * 64}
        if fault == 'unexpected-packet':
            result['contents'] = 'EXAMPLE-DO-NOT-RETAIN'
        return result

    monkeypatch.setattr(KubernetesHTTP, '_verify', verify)
    monkeypatch.setattr(KubernetesHTTP, '_call', call)
    executor = KubernetesCredentialCopyRecordExecutor({'target': str(target_path), 'copy_inventory': str(inventory_path),
        SNAPSHOT_OPTION: True}, expected_target_sha256=values['copy_target_sha256'], runner=lambda *a, **kw: None)
    check = PACK.checks['PLT-12']
    if fault == 'wrong-location':
        with pytest.raises(ValueError, match='SGLANG_COPY_MOUNT_DECLARATION_REQUIRED'):
            executor.prepared_copy_record_snapshot(check, env, values)
        assert calls == []
        return
    executor.prepared_copy_record_snapshot(check, env, values)
    assert calls == []
    draft = executor.run(check, env, values, object(), tmp_path / 'evidence')
    assert calls == ['verify', 'stat', 'verify'] and draft.data_origin == DataOrigin.EXAMPLE
    for key in ('copy_treatment_verified', 'copy_reuse_enforcer_verified', 'copy_issuer_verified',
                'copy_membership_verified', 'copy_scope_complete'):
        assert draft.observations[key].value is False
    if fault:
        assert draft.status == ExecStatus.ABORTED
        assert draft.abort_reason == 'COPY_RECORD_SNAPSHOT_INCOMPLETE'
        assert b'EXAMPLE-DO-NOT-RETAIN' not in draft.artifacts[0].path.read_bytes()
        return
    assert draft.status == ExecStatus.COMPLETED
    claim, = draft.observations['copy_event_declarations'].value
    assert claim['type'] == 'COPY_INVENTORY_CLAIM' and claim['outcome'] == 'present'
    observation, = draft.observations['copy_collection'].value
    assert observation['file_contents_read'] is False and observation['owner_binding_verified'] is True
