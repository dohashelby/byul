"""Duplicate operation descriptors fail before any source read/publication."""
import os
import pytest
from guard.models import load_pack
from guard.core.select import select
from tests.builders import ROOT, policy
from test_native_c_copy_inputs import inputs
from guard_sglang.native_c.copy_inputs import prepare_copy_inputs
from guard_sglang.native_c.copy_action_files import prepare_copy_action_file_inputs


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('duplicate',[False,True])
def test_logical_operation_inventory_is_unique_before_control_files_are_written(tmp_path,version,duplicate):
    kw=inputs(version);env=kw['env'];pack=load_pack(ROOT/'packs/PACK-BASELINE');check=pack.checks['PLT-12']
    pol=policy(pack.ref(),scope={'include':['PLT-12']},values=kw['policy'].values);kw['policy']=pol
    prepared=prepare_copy_inputs(**kw);plan=select(pack,[env],pol)
    refs=[{'path':str(tmp_path/str(i)/('copy-action-'+op*32+'.json')),'sha256':'a'*64}
        for i,op in [(1,'1'),(2,'1' if duplicate else '2')]]
    workdir=tmp_path/'inputs';kwargs=dict(check=check,env=env,policy=pol,plan=plan,
        attempt_id='EXAMPLE-copy-input-selection',target_sha256=kw['target_sha256'],
        prepared=prepared,actions=refs,owner_uid=os.geteuid(),workdir=workdir)
    if duplicate:
        with pytest.raises(ValueError,match='FILE_DUPLICATED'):prepare_copy_action_file_inputs(**kwargs)
        assert not workdir.exists()
    else:
        result=prepare_copy_action_file_inputs(**kwargs)
        assert not result['action_files_read'] and not result['credential_accessed']
        assert result['config']['actions']==refs and not result['actual_issuer_verified']
    assert not any(__import__('pathlib').Path(ref['path']).exists() for ref in refs)
