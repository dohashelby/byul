"""Actual Linux-owned sockets/maps metadata only; never traffic or engine IPC."""
from pathlib import Path
import json,mmap,os,socket,uuid
import pytest
from guard.models import canonical_json,sha256_hex
from guard.adapters import vllm_worker_security_sensor as helper
from tests.builders import environment
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION
from guard_sglang.native_c.channel_inventory import prepare_channel_inventory,review_channel_inventory
from guard_sglang.native_c.channel_inventory_agent import inventory,endpoint


def setup(version):
    env=environment(engine={'name':'sglang','version':version},model={'id':MODEL_ID,'revision':MODEL_REVISION},
        runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    assets,prepared=prepare_channel_inventory(env=env,context=helper.context(),network_namespace=os.stat('/proc/self/ns/net').st_ino,
        session=uuid.uuid4().hex,target_sha256='a'*64,plan_sha256='b'*64,attempt_sha256='c'*64)
    return env,assets,prepared


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_real_owned_Unix_FDs_and_SHM_mapping_are_collected_without_contents_or_effect_upgrade(version):
    directory=Path('/dev/shm');directory.mkdir(exist_ok=True)
    path=directory/('EXAMPLE-private-map-'+uuid.uuid4().hex)
    with path.open('x+b') as stream,socket.socketpair()[0] as unused:
        stream.truncate(4096)
        with mmap.mmap(stream.fileno(),4096) as memory:
            # Neither collector reads the page nor sends a socket message.
            left,right=socket.socketpair()
            try:
                env,assets,prepared=setup(version);value=inventory(prepared['input'],helper)
                result=review_channel_inventory(canonical_json(value),prepared,env=env)
                fds={fd for row in value['sockets'] if row['kind']=='unix' for fd in row['fds']}
                assert {left.fileno(),right.fileno()}<=fds
                assert any(r['path_sha256']==sha256_hex(str(path).encode()) and r['mapping_bytes']==4096 for r in value['shared_memory_maps'])
                assert path.name not in str(result) and str(path) not in str(result)
                assert not value['peer_UID_or_TLS_verified'] and not value['connection_or_consumption_effect_verified']
                assert not result['whole_channel_inventory_complete'] and not result['whole_check_verified']
                assert assets['guard_os_security_helpers.py']==Path(helper.__file__).read_bytes()
            finally:left.close();right.close()


def test_other_network_namespace_is_not_read_as_same_process_channel_scope():
    env,assets,prepared=setup('0.5.23');prepared['input']['network_namespace']+=1
    with pytest.raises(ValueError,match='PROCESS_SCOPE_CHANGED'):inventory(prepared['input'],helper)


def test_current_FD_metadata_cannot_assert_actual_peer_or_flow_authentication():
    env,assets,prepared=setup('0.5.23');value=inventory(prepared['input'],helper)
    value['peer_UID_or_TLS_verified']=True
    with pytest.raises(ValueError,match='ORIGINAL_SCOPE_INVALID'):review_channel_inventory(canonical_json(value),prepared,env=env)


def test_native_endpoint_digest_has_explicit_normalized_IP_port_domain():
    assert endpoint('0100007F:1F90',4)=={'endpoint_sha256':sha256_hex(canonical_json({'address':'127.0.0.1','port':8080})),'port':8080}
