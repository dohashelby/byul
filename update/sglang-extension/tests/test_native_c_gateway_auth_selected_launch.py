"""Selected exact source families through original preparation and launch ABI."""
from pathlib import Path
import json,os
import pytest
from guard.models import sha256_hex,canonical_json
from guard_sglang.native_c import gateway_auth_monitor as sensor
from guard_sglang.native_c.gateway_auth_launch import prepare_launch,_checked,REQUEST
from guard_sglang.native_c.gateway_auth_launch_agent import begin
from guard_sglang.native_c.auth_subject_inputs import prepare_subject_inputs
from test_native_c_gateway_auth_launch import inputs


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_explicit_source_family_reaches_subject_parser_and_canonical_stdlib_launch(tmp_path,version):
    mode=os.environ['C_AUTH_RUNTIME_VARIANT'];family='reviewed_lf' if mode=='lf' else 'reviewed_main_crlf'
    selected=sensor.RUNTIME_SOURCE_VARIANTS[family]
    kw,state,world,keys=inputs(tmp_path,version);raw=Path(state.path).read_bytes()
    args=dict(env=kw['env'],target=kw['target'],auth_original=raw,auth_original_sha256=sha256_hex(raw),
        principal_ids={'general':'inference-subject','admin':'viewer-subject'},approval_document_sha256='a'*64,
        runtime_source=selected)
    if mode=='unknown':
        with pytest.raises(ValueError,match='PARSER_SOURCE_CHANGED'):prepare_subject_inputs(**args)
        return
    # Mixed full source family remains unreviewed for monitor; parser validates only its exact selected module.
    if mode=='mixed':
        with pytest.raises(ValueError,match='PARSER_SOURCE_CHANGED'):prepare_subject_inputs(**args)
        return
    value=prepare_subject_inputs(**args)
    assert value['subjects']==kw['subjects'] and value['parser_source_sha256']==selected['serving_runtime.gateway.auth']
    assert not value['actual_authorization_decision_verified']
    assets,prepared=prepare_launch(**kw,runtime_source=selected)
    request=assets[REQUEST];doc,_,_,_=_checked(request,prepared['request_sha256'])
    assert doc['runtime_source']==selected and not world.calls
    assert b'from guard' not in assets['gateway-auth-launch-bootstrap.py']
    other=sensor.RUNTIME_SOURCE_VARIANTS['reviewed_main_crlf' if mode=='lf' else 'reviewed_lf']
    with pytest.raises(ValueError,match='SELECTED_RUNTIME_SOURCE_CHANGED'):
        begin(request,expected_sha256=sha256_hex(request),base_raw=b'',
            monitor_raw=assets['gateway-auth-launch-monitor.py'],wire_raw=b'',runtime_source=other)
    # An old/default request without the new optional field remains pinned to LF, not caller-selected CRLF.
    default_assets,default_prep=prepare_launch(**kw)
    assert 'runtime_source' not in json.loads(default_assets[REQUEST])
    with pytest.raises(ValueError,match='SELECTED_RUNTIME_SOURCE_CHANGED'):
        begin(default_assets[REQUEST],expected_sha256=default_prep['request_sha256'],base_raw=b'',
            monitor_raw=default_assets['gateway-auth-launch-monitor.py'],wire_raw=b'',
            runtime_source=sensor.RUNTIME_SOURCE_VARIANTS['reviewed_main_crlf'])
    assert not world.calls
