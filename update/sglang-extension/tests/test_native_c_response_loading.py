"""Fixed public files compiled, never executed/imported as an engine.

Explicit module table and synthetic protected-reader metadata are EXAMPLE.
The real POSIX reader is not replaced or claimed as verified on Windows.
"""
from copy import deepcopy
from pathlib import Path
import os,sys,time,types
import pytest
from guard.adapters.vllm_lifecycle_sensor import code_digest
from guard.models import sha256_hex
from guard_sglang.native_c.response_loading import inspect_loaded_response_handler,review_loaded_response_pair,MODULE,POINTS
from guard_sglang.native_c.sglang_audit_auth_preparation import release
from guard_sglang.native_c.candidate_recording_files import _context


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('endpoint',['/v1/completions','/v1/chat/completions'])
def test_current_selected_body_corresponds_to_both_exact_fixed_files_without_execution_or_actor_promotion(version,endpoint,tmp_path):
    raw=(Path(__file__).parent/'fixtures/native_c_response'/version/'http_server.py.txt').read_bytes()
    pin=release(version)['sources']['sglang/srt/entrypoints/http_server.py'];assert sha256_hex(raw)==pin['sha256'] and len(raw)==pin['size']
    path=tmp_path/'http_server.py';path.write_bytes(raw)
    module=types.ModuleType(MODULE);module.__file__=str(path);work=[compile(raw,str(path),'exec',dont_inherit=True,optimize=sys.flags.optimize)];found=[]
    while work:
        c=work.pop()
        if c.co_qualname==POINTS[endpoint]:found.append(c)
        work.extend(x for x in c.co_consts if type(x) is types.CodeType)
    assert len(found)==1
    fn=types.FunctionType(found[0],vars(module));setattr(module,POINTS[endpoint],fn)
    context={'pid':os.getpid(),'uid':os.geteuid() if os.name=='posix' else 0,'start_ticks':1,'boot_sha256':'a'*64,
        'pid_namespace':1,'time_namespace':1,'time_offsets_sha256':'b'*64}
    def read(path,expected):
        actual=Path(path).read_bytes()
        if sha256_hex(actual)!=expected:raise ValueError('EXAMPLE-read-mismatch')
        return actual,[1,2,0o100600,context['uid'],0,len(actual),7,8,1]
    reader=types.SimpleNamespace(_context=_context,_read_source=read)
    args=dict(code_digest=code_digest,context_reader=lambda:context,file_reader=reader,module_table={MODULE:module})
    before=inspect_loaded_response_handler(version,endpoint,**args);after=inspect_loaded_response_handler(version,endpoint,**args)
    reviewed=review_loaded_response_pair(before,after,version=version,endpoint=endpoint,context=context,latest_ns=time.monotonic_ns())
    assert reviewed['same_loaded_body_file_observed_at_both_reads'] and reviewed['data_scope']=='EXAMPLE_explicit_module_table'
    assert not reviewed['actual_handler_execution_verified'] and not reviewed['option_parsing_or_application_verified']
    assert not reviewed['same_request_attribution_verified'] and not reviewed['actual_actor_authority_verified']
    # Missing module and a changed selected body remain gaps, not source approval.
    missing=inspect_loaded_response_handler(version,endpoint,**{**args,'module_table':{}})
    assert missing['selected_body_file_snapshot']['gap']=='selected_body_unverified'
    setattr(module,POINTS[endpoint],lambda:None)
    changed=inspect_loaded_response_handler(version,endpoint,**args)
    value=review_loaded_response_pair(before,changed,version=version,endpoint=endpoint,context=context,latest_ns=time.monotonic_ns())
    assert not value['same_loaded_body_file_observed_at_both_reads'] and value['gaps']
    tampered=deepcopy(after);tampered['actual_handler_execution_verified']=True
    with pytest.raises(ValueError,match='SNAPSHOT_CHANGED'):
        review_loaded_response_pair(before,tampered,version=version,endpoint=endpoint,context=context,latest_ns=time.monotonic_ns())
    assert MODULE not in sys.modules
