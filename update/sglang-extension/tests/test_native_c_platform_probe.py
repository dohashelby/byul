"""Actual existing Linux kernel metadata and socketpair, no engine or payload IO."""
import os
from pathlib import Path
import socket
import pytest
from guard.models import sha256_hex
from tests.builders import environment
from guard_sglang.native_c.platform_probe import read_owned_process,inspect_existing_socket,_start
from guard_sglang.native_c.platform_preparation import prepare_platform_probe
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION


def test_actual_self_identity_capabilities_namespaces_and_selected_device_stat_do_not_become_access_effects(tmp_path,monkeypatch):
    monkeypatch.setenv('BYUL_EXAMPLE_PRIVATE','EXAMPLE-NEVER-RECORDED-SECRET')
    value=read_owned_process(pid=os.getpid(),expected_start_ticks=_start(Path('/proc/self/stat')),
        expected_uid=os.getuid(),device_paths=['/dev/null'],channel_paths=[],mount_roots=['/dev'],environment_names=['BYUL_EXAMPLE_PRIVATE'])
    assert value['pid']==os.getpid() and value['uids'][0]==os.getuid()
    assert value['namespaces']['pid']['inode']==os.stat('/proc/self/ns/pid').st_ino
    assert value['selected_devices'][0]['kind']=='char' and value['selected_devices'][0]['major']==1
    assert value['selected_environment_name_sha256']==[sha256_hex(b'BYUL_EXAMPLE_PRIVATE')]
    assert 'EXAMPLE-NEVER-RECORDED-SECRET' not in str(value) and 'BYUL_EXAMPLE_PRIVATE' not in str(value)
    assert not value['access_control_effect_verified'] and not value['physical_worker_role_verified']
    assert not value['trust_group_is_independent_user_boundary'] and not value['target_clock_synchrony_verified']


def test_another_generation_is_rejected_before_process_scope_is_reported():
    with pytest.raises(ValueError,match='GENERATION_CHANGED'):
        read_owned_process(pid=os.getpid(),expected_start_ticks=_start(Path('/proc/self/stat'))+1,
            expected_uid=os.getuid(),device_paths=[],channel_paths=[],mount_roots=[],environment_names=[])


def test_actual_connected_Unix_peer_credentials_are_read_without_connect_or_send():
    left,right=socket.socketpair()
    try:
        result=inspect_existing_socket(left)
        assert result['peer_credentials']=={'pid':os.getpid(),'uid':os.getuid(),'gid':os.getgid()}
        assert result['TLS'] is None and not result['connection_or_payload_effect_verified']
        assert not result['whole_transport_scope_verified']
    finally:left.close();right.close()


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_prepare_actual_PID_source_does_not_launch_or_open_device(version):
    env=environment(engine={'name':'sglang','version':version},model={'id':MODEL_ID,'revision':MODEL_REVISION},
        runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    assets,receipt=prepare_platform_probe(env=env,pid=os.getpid(),start_ticks=_start(Path('/proc/self/stat')),uid=os.getuid(),
        device_paths=['/dev/null'],channel_paths=[],mount_roots=['/dev'],environment_names=[],decision_sha256='a'*64)
    assert all(sha256_hex(assets[k])==v['sha256'] for k,v in receipt['assets'].items())
    assert not receipt['target_process_modified'] and not receipt['network_operation'] and not receipt['device_opened']


def test_actual_source_snapshot_is_consumed_with_exact_parameters_and_never_owner_or_effect_claim():
    from copy import deepcopy
    from guard.models import canonical_json
    from guard_sglang.native_c.platform_review import review_platform_metadata
    env=environment(engine={'name':'sglang','version':'0.5.23'},model={'id':MODEL_ID,'revision':MODEL_REVISION},
        runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    assets,prepared=prepare_platform_probe(env=env,pid=os.getpid(),start_ticks=_start(Path('/proc/self/stat')),uid=os.getuid(),
        device_paths=['/dev/null'],channel_paths=[],mount_roots=['/dev'],environment_names=[],decision_sha256='a'*64)
    import json
    parameters=json.loads(assets['sglang-platform-inputs.json']);snapshot=read_owned_process(**parameters)
    result=review_platform_metadata(canonical_json(snapshot),prepared,parameters)
    assert result['source_and_input_pin_checked'] and result['selected_process_generation_and_metadata_shape_consistent']
    assert not result['actual_worker_role_authenticated'] and not result['actual_access_effect_verified']
    changed=deepcopy(snapshot);changed['producer_authenticated']=True
    with pytest.raises(ValueError):review_platform_metadata(canonical_json(changed),prepared,parameters)


@pytest.mark.parametrize('changed_field',['environment_scope','no_new_privs'])
def test_invalid_scope_metadata_never_enters_the_platform_fact_report(changed_field):
    from guard.models import canonical_json
    from guard_sglang.native_c.platform_review import review_platform_metadata
    import json
    env=environment(engine={'name':'sglang','version':'0.5.23'},model={'id':MODEL_ID,'revision':MODEL_REVISION},
        runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    assets,prepared=prepare_platform_probe(env=env,pid=os.getpid(),start_ticks=_start(Path('/proc/self/stat')),uid=os.getuid(),
        device_paths=[],channel_paths=[],mount_roots=[],environment_names=[],decision_sha256='a'*64)
    parameters=json.loads(assets['sglang-platform-inputs.json']);snapshot=read_owned_process(**parameters)
    snapshot[changed_field]='EXAMPLE-unregistered-label' if changed_field=='environment_scope' else True
    with pytest.raises(ValueError):review_platform_metadata(canonical_json(snapshot),prepared,parameters)
