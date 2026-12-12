"""Source checkpoint/callback ordering only; capture is an inert test callback."""
from copy import deepcopy
from types import SimpleNamespace
import json
import pytest
from guard.executors.base import EvidenceDraft
from guard_sglang.native_c import response_gateway_execution as selected
from guard_sglang.native_c.gateway_loaded_auth import checkpoint_loaded_auth
from guard_sglang.native_c.gateway_req13_inference_monitor import monitor_class
from test_native_c_req13_inference_wrapper import fixture,parent,neutral


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('mode',['normal','wrong_phase','wrong_scope','expired','wrong_role','raises'])
def test_AFTER_is_consumed_once_before_capture_and_invalid_source_does_not_capture(version,mode,tmp_path,monkeypatch):
    _,state,env,policy,prepared=fixture(tmp_path,version)
    monitor=monitor_class(parent,neutral.code_digest)(prepared['scope'],context_provider=lambda:prepared['scope']['context'],
        emit=lambda *args:None,code_digest=neutral.code_digest)
    assert monitor.start()['state']=='INSTALLED'
    subjects={'normal':'general'};routes={'normal':'POST /v1/chat/completions'}
    checkpoint_loaded_auth(monitor,state,phase='BEFORE_REQUESTS',case_subjects=subjects,case_routes=routes)
    trace=[]
    def callback():
        trace.append('AFTER')
        value=checkpoint_loaded_auth(monitor,state,phase='AFTER_REQUESTS',case_subjects=subjects,case_routes=routes)
        monitor.stop();trace.append('CLOSED')
        if mode=='wrong_phase':value['phase']='BEFORE_REQUESTS'
        if mode=='wrong_scope':value['scope_sha256']='0'*64
        if mode=='expired':value['monotonic_ns']=prepared['scope']['window_ns']['end_ns']+1
        if mode=='wrong_role':value['cases'][0]['roles']=['admin']
        if mode=='raises':raise RuntimeError('EXAMPLE-no-source-details')
        return value
    def capture(draft,**kwargs):
        trace.append('CAPTURE');assert monitor.stopped
    monkeypatch.setattr(selected,'collect_response_gateway_observer',capture)
    binding=selected.ResponseGatewayBinding(lambda *args:None)
    binding.original=selected.GatewayObservation(prepared,subjects,callback)
    binding.transport=object();binding.selection={};binding.descriptor={'endpoint':'/v1/chat/completions',
        'gateway_cases':['normal'],'scope_sha256':prepared['scope_sha256']};binding.links=[{'case':'normal'}]
    draft=EvidenceDraft(status='COMPLETED',data_origin='EXAMPLE',normal_control={'attempted':True,'succeeded':True})
    try:result=binding.collect(draft,recorder=SimpleNamespace(loss=0),workdir=tmp_path/'capture')
    finally:
        if not monitor.stopped:monitor.stop()
    assert binding.before_capture_called and trace[:2]==['AFTER','CLOSED']
    if mode=='normal':
        assert trace==['AFTER','CLOSED','CAPTURE'] and result.status.value=='COMPLETED'
        artifact=next(a for a in result.artifacts if a.name=='sglang-response-gateway-before-capture.json')
        body=json.loads(artifact.path.read_bytes());assert body['checkpoint']['phase']=='AFTER_REQUESTS'
        assert body['checkpoint']['readiness_only'] and not body['whole_check_verified']
    else:
        assert 'CAPTURE' not in trace and result.status.value=='ABORTED'
        assert 'SGLANG_RESPONSE_GATEWAY_BEFORE_CAPTURE_INCOMPLETE' in result.abort_reason
        assert not any(a.name=='sglang-response-gateway-before-capture.json' for a in result.artifacts)
