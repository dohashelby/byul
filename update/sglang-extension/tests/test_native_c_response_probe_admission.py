"""Required client observer unavailable -> no call to the original HTTP probe."""
import http.client,sys,types
import pytest
from guard.adapters import vllm_lifecycle_sensor as base
from guard_sglang.native_c.role_probe import original_probe_bytes,PROBE_SHA256
from guard_sglang.native_c.role_probe_monitor import run_original_batch
from test_native_c_role_probe import scope


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['busy','missing_context'])
def test_required_metadata_admission_fails_before_any_HTTP_call(monkeypatch,version,state):
    calls=[]
    def forbidden(*args,**kwargs):calls.append(True);raise AssertionError('No HTTP call expected')
    monkeypatch.setattr(http.client,'HTTPConnection',forbidden)
    selected_base=base if state=='busy' else types.SimpleNamespace(_context=lambda:None,code_digest=base.code_digest)
    if state=='busy':sys.monitoring.use_tool_id(4,'owned-existing-observer')
    try:
        with pytest.raises(RuntimeError,match='REQUIRED_MONITOR_UNAVAILABLE'):
            run_original_batch(original_probe_bytes(),source_sha256=PROBE_SHA256,base=selected_base,
                scope=scope(version),spec={'requests':[{'id':'normal','method':'POST',
                    'url':'http://127.0.0.1:9/v1/chat/completions','body':{'EXAMPLE':'own'}}],'timeout':1},
                require_monitor=True)
    finally:
        if state=='busy':sys.monitoring.free_tool_id(4)
    assert not calls and sys.monitoring.get_tool(4) is None
