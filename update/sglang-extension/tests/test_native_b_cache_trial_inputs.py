"""Cache trial preparation/private root metadata, not a native cache trial."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import types
import pytest
from guard.models import canonical_json, sha256_hex
from guard_sglang.native_b import cache_trial_inputs as subject, startup_inputs, supply
from tests.builders import environment
from test_native_b_ancestry_journal import base


def inputs(version):
    env=environment(engine={'name':'sglang','version':version},model={'id':startup_inputs.MODEL,'revision':startup_inputs.REVISION})
    scope={k:sha256_hex(k.encode()) for k in subject.SCOPE};scope['environment_sha256']=env.ref().sha256
    normal={'OWN-secret-key':'OWN-secret-value'};root='/cache/owned-b133-'+scope['attempt_sha256']
    approval={'schema':'guard-sglang-cache-trial-approval/1','version':version,'data_origin':'EXAMPLE','scope':scope,
        'cache_root':root,'normal_environment_sha256':sha256_hex(canonical_json(normal)),
        'planned_environment_sha256':sha256_hex(canonical_json({**normal,'SGLANG_JIT_CACHE_DIR':root})),
        'cold_attempt_sha256':'1'*64,'warm_attempt_sha256':'2'*64}
    return env,scope,normal,approval


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_fixed_native_root_selection_matches_transient_delta_without_importing_engine(version):
    env,scope,normal,approval=inputs(version);raw=canonical_json(approval)
    value=subject.prepare_cache_trial_inputs(env,approval_raw=raw,approval_sha256=sha256_hex(raw),normal_environment=normal,**scope)
    assert value['launch_environment_delta']=={'SGLANG_JIT_CACHE_DIR':approval['cache_root']}
    receipt=value['receipt'];assert receipt['requires_fresh_interpreter'] and receipt['native_cache_hit_may_touch_mtime']
    assert not receipt['execution_authorized'] and not receipt['producer_authenticated']
    assert 'OWN-secret-value' not in repr(value) and 'OWN-secret-key' not in repr(value)
    # Compile only the selected fixed-source function. Neither module imports,
    # cache_once decoration, toolchain nor GPU/kernel/cache operation executes.
    root=Path(__file__).resolve().parents[3].parent
    repository=root/'output/sglang-source-review-20261130.git'
    commit=supply.release(version)['source_commit']
    source=subprocess.check_output(['git','--git-dir',str(repository),'show',commit+':python/sglang/kernels/jit/utils/compile/cache.py'])
    assert sha256_hex(source)==receipt['required_sources']['sglang/kernels/jit/utils/compile/cache.py']['sha256']
    compiled=compile(source,'OWN-fixed-cache.py','exec',dont_inherit=True,optimize=0)
    code=next(c for c in compiled.co_consts if type(c) is types.CodeType and c.co_name=='cache_root')
    fn=types.FunctionType(code,{'envs':types.SimpleNamespace(SGLANG_JIT_CACHE_DIR=types.SimpleNamespace(
        get=lambda:approval['cache_root'])),'pathlib':__import__('pathlib')})
    assert fn()==Path(approval['cache_root'])


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['root','normal','planned','attempt','scope','hash'])
def test_unapproved_launch_delta_never_becomes_a_cache_run(version,damage):
    env,scope,normal,a=inputs(version)
    if damage=='root':a['cache_root']='/cache/../shared'
    elif damage=='normal':normal['OWN-extra']='changed'
    elif damage=='planned':a['planned_environment_sha256']='0'*64
    elif damage=='attempt':a['warm_attempt_sha256']=a['cold_attempt_sha256']
    elif damage=='scope':a['scope']={**scope,'target_sha256':'0'*64}
    raw=canonical_json(a);pin='0'*64 if damage=='hash' else sha256_hex(raw)
    with pytest.raises(ValueError):subject.prepare_cache_trial_inputs(env,approval_raw=raw,approval_sha256=pin,normal_environment=normal,**scope)


@pytest.mark.parametrize('count',[0,1,129])
def test_existing_private_helper_reads_only_owned_directory_metadata(count,tmp_path):
    module,source=base(tmp_path,'cache_root_reader')
    with tempfile.TemporaryDirectory(prefix='owned-b133-') as directory:
        path=directory if os.name=='posix' else '/owned-not-executed'
        for index in range(count):(Path(directory)/('OWN-never-exported-'+str(index))).write_bytes(b'OWN-not-a-library')
        if os.name!='posix':
            with pytest.raises(ValueError,match='REQUIRES_POSIX'):subject.inspect_cache_trial_root(path,base_module=module,base_source=source)
            return
        before={p.name:p.read_bytes() for p in Path(directory).iterdir()}
        value=subject.inspect_cache_trial_root(path,base_module=module,base_source=source)
        assert value['entries_observed']==min(count,128) and value['entry_bound_reached'] is (count>128)
        assert value['empty_at_sample'] is (count==0)
        assert 'OWN-never-exported' not in repr(value) and 'OWN-not-a-library' not in repr(value)
        assert not value['actual_cache_use_verified'] and not value['exclusive_mount_or_writer_verified']
        assert before=={p.name:p.read_bytes() for p in Path(directory).iterdir()}
