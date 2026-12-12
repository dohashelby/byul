"""Strict metadata ABI examples; never actual worker/permission/GPU evidence."""
from copy import deepcopy
import json
import pytest
from guard.models import canonical_json
from tests.builders import environment
from guard_sglang.native_c.platform_preparation import prepare_platform_probe
from guard_sglang.native_c.platform_review import review_platform_metadata
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION


def example():
    env=environment(engine={'name':'sglang','version':'0.5.23'},model={'id':MODEL_ID,'revision':MODEL_REVISION},
        runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    assets,prepared=prepare_platform_probe(env=env,pid=17,start_ticks=20,uid=1000,
        device_paths=[],channel_paths=[],mount_roots=[],environment_names=[],decision_sha256='a'*64)
    parameters=json.loads(assets['sglang-platform-inputs.json'])
    value={'schema':'guard-sglang-owned-process-metadata/1','pid':17,'start_ticks':20,'uids':[1000]*4,'gids':[1000]*4,
        'groups':[],'capabilities':{'CapEff':0},'no_new_privs':1,'seccomp':2,
        'namespaces':{k:{'inode':i+1,'link_sha256':'b'*64} for i,k in enumerate(('pid','mnt','user','net','ipc','uts','time'))},
        'status_sha256':'c'*64,'mountinfo_sha256':'d'*64,'selected_mounts':[],'selected_devices':[],'selected_channels':[],
        'selected_environment_name_sha256':[],'environment_scope':'approved names in self only','cgroup_sha256':'e'*64,'boot_sha256':'f'*64,
        'clock_source':'collector-local wall/monotonic samples','target_clock_synchrony_verified':False,
        'clock':{'epoch_ns':[1,2],'monotonic_ns':[1,2]},'physical_worker_role_verified':False,'access_control_effect_verified':False,
        'trust_group_is_independent_user_boundary':False,'whole_check_verified':False,'producer_authenticated':False}
    return value,prepared,parameters


def test_valid_example_metadata_does_not_authenticate_process_or_permission_effect():
    value,prepared,parameters=example();result=review_platform_metadata(canonical_json(value),prepared,parameters)
    assert result['selected_process_generation_and_metadata_shape_consistent']
    assert not result['actual_worker_role_authenticated'] and not result['actual_access_effect_verified'] and not result['whole_check_verified']


@pytest.mark.parametrize('field',['environment_scope','no_new_privs'])
def test_unregistered_scope_or_boolean_not_integer_cannot_enter_fact_report(field):
    value,prepared,parameters=example();value[field]='EXAMPLE-not-a-scope' if field=='environment_scope' else True
    with pytest.raises(ValueError):review_platform_metadata(canonical_json(value),prepared,parameters)
