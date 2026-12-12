"""Private input recipe/helper/reader CPU contracts, not installed GPU evidence."""
import base64
from copy import deepcopy
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
import types

import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from guard_sglang.native_a import sglang_reuse_a_input_path_sensor as sensor
from guard_sglang.native_a.sglang_reuse_a_input_collection import SCHEMA
from test_native_a_input_path import fixture,recording
from test_native_a_identity_collection import template


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('slot',['req08','req09','sup08'])
def test_private_recipe_retains_fixed_source_helper_key_ABI_and_no_shared_alias(version,slot,tmp_path):
    assets,private,prepared=evidence_contract('sglang_owned_input_session',version,slot=slot)
    helper_path='owned_a/sglang_reuse_a_identity_sensor.py'
    assert sha256_hex(assets[helper_path])==sensor.HELPER_SHA256
    assert sha256_hex(assets['guard_lifecycle_base.py'])==sensor.BASE_SHA256
    assert 'guard_request_identity_sensor.py' not in assets
    helper=types.ModuleType('_owned_fixture_private_key_helper')
    helper.__file__=str(tmp_path/'helper.py')
    exec(compile(assets[helper_path],helper.__file__,'exec',dont_inherit=True,optimize=0),vars(helper))
    base=types.ModuleType('_owned_fixture_exact_immutable_base')
    exec(compile(assets['guard_lifecycle_base.py'],'guard_lifecycle_base.py','exec',dont_inherit=True,optimize=0),vars(base))
    helper.ROOT=tmp_path
    filename=sensor.session_paths(slot)[1]
    fd=os.open(tmp_path/filename,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'wb') as stream:stream.write(private[filename])
    # Real protected open and the actual key filename allowlist, not a stub.
    assert helper._read_key(base,filename)==private[filename]
    assert prepared['native_producer_registered'] is prepared['whole_check_complete'] is False


def test_input_source_import_and_private_helper_execution_do_not_require_guard_or_engine(tmp_path):
    assets,private,prepared=evidence_contract('sglang_owned_input_session','0.5.23',slot='req08')
    for name,raw in assets.items():
        path=tmp_path/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    code="""import sys,json,types,hashlib
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from owned_a import sglang_reuse_a_input_path_sensor as sensor
p=Path(sys.argv[1])/'owned_a/sglang_reuse_a_identity_sensor.py'
raw=p.read_bytes();assert hashlib.sha256(raw).hexdigest()==sensor.HELPER_SHA256
h=types.ModuleType('_owned_private_example');h.__file__=str(p)
exec(compile(raw,str(p),'exec',dont_inherit=True,optimize=0),vars(h))
assert 'input-path-req08-key.json' in h._OWNED_KEY_FILES
assert sensor.install(slot='req08',expected_key_sha256='0'*64,helper_source=b'invalid') is False
print(json.dumps([n for n in sys.modules if n=='guard' or n.startswith('guard.') or n in {'sglang','torch','vllm'}]))
"""
    result=subprocess.run([sys.executable,'-S','-c',code,str(tmp_path)],check=True,capture_output=True,text=True)
    assert json.loads(result.stdout)==[]


@pytest.mark.parametrize('damage',['slot','version','private','promotion'])
def test_unowned_slot_or_invalid_source_session_is_not_admitted(damage):
    from guard_sglang.native_a.sglang_reuse_a_input_preparation import validate_session
    _,_,prepared=evidence_contract('sglang_owned_input_session','0.5.23',slot='req08')
    if damage=='slot':prepared['slot']='sup13'
    if damage=='version':prepared['version']='0.5.24'
    if damage=='private':prepared['private_files']['input-path-req08-key.json']['sha256']='0'*64
    if damage=='promotion':prepared['gpu_execution']=True
    if damage=='private':
        # A receipt binds declared private bytes; the host has no key here.
        # A changed hash remains a new declared receipt until install compares
        # the actual protected key. It cannot by itself authenticate a key.
        assert validate_session(prepared)
    else:
        with pytest.raises(ValueError):validate_session(prepared)


def test_current_private_input_wire_reaches_pinned_reader_consumer_with_original_hash(tmp_path,monkeypatch):
    assets,private,prepared,base,helper,observer,writer,modules=fixture(tmp_path,monkeypatch)
    modules[sensor.TOKENIZER].TokenizerManager().init_tokenizer_and_processor()
    raw=recording(prepared,writer.events,writer.context)
    _,parsed=evidence_contract('sglang_owned_input_parse',raw,prepared)
    assert parsed['recording_closed'] is True and parsed['actual_worker_consumption_verified'] is False
    ctx=writer.context;now=time.monotonic_ns();reader={**ctx,'pid':ctx['pid']+100}
    capture=dict(schema=SCHEMA,session=prepared['session'],
        settings_sha256=prepared['assets']['input-path-req08-settings.json']['sha256'],action='seal',
        sealed_marker_verified=True,directory_identity=[1,2,ctx['uid'],stat.S_IFDIR|0o700,0,1,1],
        reader_context=reader,started_ns=now,finished_ns=now+1,producer_authenticated=False,
        files=[dict(name=f"pid-{ctx['pid']}-{ctx['start_ticks']}.jsonl",sha256=sha256_hex(raw),bytes=len(raw),
            identity=[1,3,ctx['uid'],stat.S_IFREG|0o600,len(raw),1,1],wire_b64=base64.b64encode(raw).decode(),
            context_before=ctx,context_after=ctx,same_executable_before=True,same_executable_after=True)])
    contract=evidence_contract('sglang_owned_input_capture',prepared,reader_template=template())
    result=contract['project'](capture)
    assert result['recordings'][0]['sha256']==sha256_hex(raw)
    assert result['all_current_process_contexts_verified'] is True  # CPU fixture consistency only.
    assert result['producer_authenticated'] is result['runtime_qualified'] is result['whole_check_complete'] is False
    assert '__GUARD_' not in contract['reader_source']
    with pytest.raises(ValueError):evidence_contract('sglang_owned_input_capture',prepared,reader_template=b'invalid')
