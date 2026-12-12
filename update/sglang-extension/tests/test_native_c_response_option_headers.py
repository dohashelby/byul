"""Header-correlated option events; no Gateway/engine/GPU or actor proof."""
import asyncio,json
from copy import deepcopy
from pathlib import Path
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_c.role_probe import validate_scope,build_program
from guard_sglang.native_c.response_option_review import review_native_option_application
from test_native_c_response_header_native_join import _originals
from test_native_c_response_native import fixture


def option_originals(tmp_path,version):
    first=tmp_path/'header';first.mkdir()
    _,prepared,wire,headers=_originals(first,version)
    root=tmp_path/'option';root.mkdir()
    monitor,app,_=fixture(root,version,prepared,full_chat=True,executor_thread=True)
    request_id='EXAMPLE-same-request-option';payload={'model':'EXAMPLE-owned','max_tokens':1,
        'messages':[{'role':'user','content':'EXAMPLE-private-not-reported'}],'return_token_ids':True}
    body=json.dumps(payload).encode();sent=[]
    async def receive():return {'type':'http.request','body':body,'more_body':False}
    async def send(message):sent.append(message)
    scope={'type':'http','method':'POST','path':prepared['endpoint'],
        'headers':[(b'x-request-id',request_id.encode())]}
    monitor.start()
    try:
        asyncio.run(app(scope,receive,send));raw=monitor.seal()
    finally:monitor.abort()
    row=json.loads(raw)['rows'][0];assert row['request_header_sha256']==sha256_hex(request_id.encode())
    case='option:return_token_ids';wire=deepcopy(wire);headers=deepcopy(headers)
    wire['rows'][0].update(case=case,request_fixture_sha256=row['request_fixture_sha256'],
        probe_body_utf8_sha256='0'*64,option_field_effect_observed=True)
    link=headers['rows'][0];record=link['receipt_recording'];receipt=record['receipt']
    receipt['logical_id_sha256']=sha256_hex(case.encode())
    receipt['header'].update(request_header_sha256=row['request_header_sha256'],response_header_sha256=row['request_header_sha256'])
    link.update(case=case,request_fixture_sha256=row['request_fixture_sha256'],
        request_header_sha256=row['request_header_sha256'],receipt_recording_sha256=sha256_hex(canonical_json(record)))
    return raw,prepared,wire,headers


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['normal','hidden_output','wrong_header','wrong_attempt','without_header'])
def test_same_native_option_uses_validated_header_not_rewritten_body(tmp_path,version,state):
    raw,p,w,h=option_originals(tmp_path,version)
    if state=='hidden_output':w['rows'][0]['option_field_effect_observed']=False
    if state=='wrong_header':h['rows'][0]['request_header_sha256']='f'*64
    if state=='wrong_attempt':
        h['scope']['attempt_sha256']='f'*64;h['scope_sha256']=validate_scope(h['scope'])
        h['probe_program_sha256']=sha256_hex(build_program(h['scope']).encode())
    if state in ('wrong_header','wrong_attempt'):
        with pytest.raises(ValueError,match='HEADER_SOURCE_CHANGED'):
            review_native_option_application(raw,prepared=p,wire_packet=w,header_links=h)
        return
    review=review_native_option_application(raw,prepared=p,wire_packet=w,
        header_links=None if state=='without_header' else h);case,=review['cases']
    assert not case['native_body_and_probe_utf8_bytes_correlated']
    if state=='without_header':assert not case['native_handler_conversion_builder_complete']
    else:
        assert case['native_handler_conversion_builder_complete']
        assert case['parsed_option_category_stable_across_native_boundaries']
        assert case['scoped_internal_option_application_observed']
        assert case['native_option_internal_and_output_correlated'] is (state=='normal')
    assert not review['category_equality_is_exact_value_equality']
    assert not review['actual_native_consumption_qualified'] and not review['whole_check_verified']
