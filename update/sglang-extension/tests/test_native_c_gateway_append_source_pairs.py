"""Exact reviewed Runtime byte pairs, never normalization during admission."""
import hashlib
import os
from pathlib import Path
import sys
import time
import pytest
import serving_runtime
from guard.adapters import vllm_lifecycle_sensor as base
from guard_sglang.native_c import gateway_auth_monitor as helpers
from guard_sglang.native_c.gateway_append_observer import GatewayAppendObserver,SOURCE_VARIANTS
from guard_sglang.obs11_notice_contract import scope_digest
from test_native_c_gateway_record_originals import data
from test_native_c_gateway_append_observer import test_actual_selected_append_and_child_serialization_match_only_exact_original_lines as _normal


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exact_loaded_source_pair_without_normalizing_or_replacing_Runtime_modules(tmp_path,version,monkeypatch):
    mode=os.environ.get('C_APPEND_RUNTIME_VARIANT','installed')
    if mode in {'mixed','unknown'}:
        args=data(version,monkeypatch)
        from serving_runtime.gateway.request_records import RequestRecords
        writer=RequestRecords(tmp_path/'own-records','2'*32,lambda:None,'sglang');now=time.monotonic_ns()
        with pytest.raises(ValueError,match='SOURCE_COMBINATION_UNREVIEWED' if mode=='mixed' else 'SOURCE_CHANGED'):
            GatewayAppendObserver(writer,scope_sha256=scope_digest(args['scope']),version=version,
                context=base._context(),window_ns=[now,now+30*10**9],base=base,helpers=helpers)
        assert sys.monitoring.get_tool(5) is None
    else:
        _normal(tmp_path,version,'normal',monkeypatch)
        observed={name:hashlib.sha256(Path(sys.modules[name].__file__).read_bytes()).hexdigest()
            for name in next(iter(SOURCE_VARIANTS.values()))}
        assert observed in SOURCE_VARIANTS.values()
        if mode in {'lf','crlf'}:
            assert observed==SOURCE_VARIANTS['reviewed_lf' if mode=='lf' else 'reviewed_main_crlf']
