"""Model session/source/key/reader closure, without real credentials or GPU."""
import base64
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
import types

import pytest
from guard.models import sha256_hex
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from guard_sglang.native_a import sglang_reuse_a_model_selection_sensor as sensor
from guard_sglang.native_a.sglang_reuse_a_model_collection import SCHEMA,project_model_capture
from guard_sglang.native_a.sglang_reuse_a_model_grant_originals import bind_grant_originals
from test_native_a_model_selection import fixture,recording
from test_native_a_model_inputs import grant_args
from test_native_a_identity_collection import template


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_model_bundle_and_actual_restricted_helper_key_reader(version,tmp_path):
    assets,private,prepared=evidence_contract('sglang_owned_model_session',version)
    assert 'guard_request_identity_sensor.py' not in assets
    raw=assets['owned_a/sglang_reuse_a_identity_sensor.py']
    assert sha256_hex(raw)==sensor.HELPER_SHA256
    helper=types.ModuleType('_owned_model_key_example');helper.__file__=str(tmp_path/'helper.py')
    exec(compile(raw,helper.__file__,'exec',dont_inherit=True,optimize=0),vars(helper))
    base=types.ModuleType('_owned_model_base_example')
    exec(compile(assets['guard_lifecycle_base.py'],'base.py','exec',dont_inherit=True,optimize=0),vars(base))
    helper.ROOT=tmp_path
    fd=os.open(tmp_path/sensor.KEY_FILE,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'wb') as stream:stream.write(private[sensor.KEY_FILE])
    assert helper._read_key(base,sensor.KEY_FILE)==private[sensor.KEY_FILE]
    assert prepared['runtime_qualified'] is prepared['gpu_execution'] is False


def test_model_source_import_and_helper_without_guard_or_engine(tmp_path):
    assets,_,_=evidence_contract('sglang_owned_model_session','0.5.23')
    for name,raw in assets.items():
        path=tmp_path/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    code="""import sys,json
sys.path.insert(0,sys.argv[1])
from owned_a import sglang_reuse_a_model_selection_sensor as sensor
assert sensor.install(expected_key_sha256='0'*64,helper_source=b'invalid') is False
print(json.dumps([n for n in sys.modules if n=='guard' or n.startswith('guard.') or n in {'sglang','torch','vllm'}]))
"""
    result=subprocess.run([sys.executable,'-S','-c',code,str(tmp_path)],check=True,capture_output=True,text=True)
    assert json.loads(result.stdout)==[]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_current_model_wire_reaches_existing_reader_and_factory_parse(version,tmp_path,monkeypatch):
    assets,private,prepared,base,helper,observer,writer,modules=fixture(tmp_path,monkeypatch,version)
    modules[sensor.AUTH].decide_request_auth()
    raw=recording(prepared,writer.events,writer.context)
    _,summary=evidence_contract('sglang_owned_model_parse',raw,prepared)
    assert summary['principal_identity_verified'] is summary['whole_check_complete'] is False
    ctx=writer.context;now=time.monotonic_ns()
    capture=dict(schema=SCHEMA,session=prepared['session'],
        settings_sha256=prepared['assets']['model-selection-settings.json']['sha256'],action='seal',
        sealed_marker_verified=True,directory_identity=[1,2,ctx['uid'],stat.S_IFDIR|0o700,0,1,1],
        reader_context={**ctx,'pid':ctx['pid']+100},started_ns=now,finished_ns=now+1,producer_authenticated=False,
        files=[dict(name=f"pid-{ctx['pid']}-{ctx['start_ticks']}.jsonl",sha256=sha256_hex(raw),bytes=len(raw),
            identity=[1,3,ctx['uid'],stat.S_IFREG|0o600,len(raw),1,1],wire_b64=base64.b64encode(raw).decode(),
            context_before=ctx,context_after=ctx,same_executable_before=True,same_executable_after=True)])
    contract=evidence_contract('sglang_owned_model_capture',prepared,reader_template=template())
    result=contract['project'](capture)
    assert result['recordings'][0]['sha256']==sha256_hex(raw)
    assert result['all_current_process_contexts_verified'] is True  # Declared CPU packet consistency.
    assert result['principal_identity_verified'] is result['final_model_identity_verified'] is result['whole_check_complete'] is False
    capture['files'][0]['context_after']=None
    result=contract['project'](capture)
    assert result['all_current_process_contexts_verified'] is False


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_grant_binding_is_merged_into_capture_projection_without_promoting_identity(version,tmp_path,monkeypatch):
    _,_,prepared,_,_,_,writer,modules=fixture(tmp_path,monkeypatch,version)
    modules[sensor.AUTH].decide_request_auth()
    raw=recording(prepared,writer.events,writer.context)
    ctx=writer.context;now=time.monotonic_ns()
    capture=dict(schema=SCHEMA,session=prepared['session'],
        settings_sha256=prepared['assets']['model-selection-settings.json']['sha256'],action='seal',
        sealed_marker_verified=True,directory_identity=[1,2,ctx['uid'],stat.S_IFDIR|0o700,0,1,1],
        reader_context={**ctx,'pid':ctx['pid']+100},started_ns=now,finished_ns=now+1,producer_authenticated=False,
        files=[dict(name=f"pid-{ctx['pid']}-{ctx['start_ticks']}.jsonl",sha256=sha256_hex(raw),bytes=len(raw),
            identity=[1,3,ctx['uid'],stat.S_IFREG|0o600,len(raw),1,1],wire_b64=base64.b64encode(raw).decode(),
            context_before=ctx,context_after=ctx,same_executable_before=True,same_executable_after=True)])
    binding=bind_grant_originals(**grant_args(version))
    bound=project_model_capture(capture,prepared=prepared,action='seal',grant_binding=binding)
    assert bound['grant_binding_sha256']==binding['binding_sha256']
    assert bound['grant_exact_target_verified'] and bound['grant_fixed_model_revision_alias_mapping_verified']
    assert bound['grant_approved_gateway_principal_verified'] and not bound['grant_receiving_paths_verified']
    assert bound['principal_identity_verified'] is bound['final_model_identity_verified'] is False
    assert 'receiving_path_original_required:sglang.srt.model_executor.model_runner' in bound['gaps']
    tampered={**binding,'gaps':binding['gaps']+['tampered']}
    with pytest.raises(ValueError,match='GRANT_BINDING_INVALID'):
        project_model_capture(capture,prepared=prepared,action='seal',grant_binding=tampered)


def test_revision_absent_none_opaque_and_commit_are_not_filled_from_expected_policy():
    key=b'owned-example-key-value-32bytes!!'
    identify=sensor.sglang_reuse_a_revision_identity
    assert identify(key,None,present=False)['kind']=='absent'
    assert identify(key,None,present=True)['kind']=='none'
    assert identify(key,'',present=True)['kind']=='empty'
    alias='owned-private-revision-alias'
    assert identify(key,alias,present=True)['git_commit'] is None
    assert alias not in json.dumps(identify(key,alias,present=True))
    commit='66285546d2b821cf421d4f5eb2576359d3770cd3'
    assert identify(key,commit,present=True)['git_commit']==commit
