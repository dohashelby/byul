"""Use the existing Guard factory extension ABI, no registry replacement."""
from copy import deepcopy
import os
import pytest
from guard.models import load_pack
from guard.core.select import select
from guard.executors.registry import build_executor
from tests.builders import ROOT, policy
from test_native_c_copy_inputs import inputs
from guard_sglang.native_c.copy_inputs import prepare_copy_inputs
from guard_sglang.native_c.copy_action_files import (
    prepare_copy_action_file_inputs,selected_copy_action_file_factory,PROFILE)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_Guard_factory_call_consumes_only_explicit_copy_section(tmp_path,version):
    kw=inputs(version);env=kw['env'];pack=load_pack(ROOT/'packs/PACK-BASELINE');check=pack.checks['PLT-12']
    pol=policy(pack.ref(),scope={'include':['PLT-12']},values=kw['policy'].values);kw['policy']=pol
    prepared=prepare_copy_inputs(**kw);plan=select(pack,[env],pol)
    ready=prepare_copy_action_file_inputs(check=check,env=env,policy=pol,plan=plan,
        attempt_id='EXAMPLE-core-copy-factory',target_sha256=kw['target_sha256'],prepared=prepared,
        actions=[],owner_uid=os.geteuid(),workdir=tmp_path/'inputs')
    raw={'required_event_record':ready['config'],'unrelated':{'preserved':True},'update':{}}
    before=deepcopy(raw)
    # Explicit factory is the upstream contribution interface. Do not register
    # a fake provider/producer or change the shared executor registry here.
    executor=build_executor('required_event_record','sglang-owned-copy-action-files-v1',raw,
        engine='sglang',version=version,factory=selected_copy_action_file_factory)
    assert executor.name=='required_event_record' and executor.config['profile']==PROFILE
    executor.prepare(check,env,pol.values['PLT-12'])
    assert raw==before and not (tmp_path/'capture').exists()
