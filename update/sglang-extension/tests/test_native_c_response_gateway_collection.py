"""EXAMPLE protected packet framing; no actual reader/independent process claim."""
from copy import deepcopy
import base64,json,stat
from pathlib import Path
import pytest
from guard.models import sha256_hex
import test_native_c_response_gateway_graph as existing
from guard_sglang.native_c import response_gateway_collection as selected


def packet_for(raw,prepared):
    context=deepcopy(prepared['scope']['context']);reader=deepcopy(context)
    reader['pid']+=100000 # Explicit structural EXAMPLE, not a measured reader PID.
    uid=context['uid'];rows=[json.loads(line) for line in raw.splitlines()]
    return {'schema':'guard-sglang-gateway-auth-capture/1','session':prepared['session'],
        'settings_sha256':prepared['assets']['gateway-auth-settings.json']['sha256'],'action':'seal',
        'sealed_marker_verified':True,'directory_identity':[1,1,uid,stat.S_IFDIR|0o700,0,1,1],
        'reader_context':reader,'started_ns':rows[0]['monotonic_ns'],'finished_ns':rows[-1]['monotonic_ns']+1,
        'files':[{'name':'pid-'+str(context['pid'])+'-'+str(context['start_ticks'])+'.jsonl',
            'sha256':sha256_hex(raw),'bytes':len(raw),'identity':[1,2,uid,stat.S_IFREG|0o600,len(raw),1,1],
            'wire_b64':base64.b64encode(raw).decode(),'context_before':context,'context_after':deepcopy(context),
            'same_executable_before':True,'same_executable_after':True}],
        'producer_authenticated':False}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['normal','changed_context','changed_wire','missing_capture'])
def test_same_source_packet_is_consumed_by_existing_Guard_graph_and_report(tmp_path,version,state,monkeypatch):
    def attach(draft,*,gateway_raw,**kwargs):
        packet=packet_for(gateway_raw,kwargs['gateway_prepared'])
        if state=='changed_context':packet['files'][0]['context_after']['start_ticks']+=1
        if state=='changed_wire':packet['files'][0]['sha256']='0'*64
        before=deepcopy(draft.observations);old=deepcopy(draft.artifacts)
        try:value=selected.attach_collected_response_gateway(draft,packet=packet,**kwargs)
        except ValueError:
            assert draft.artifacts==old and draft.observations==before
            assert not (Path(kwargs['workdir'])/selected.CAPTURE).exists()
            assert not (Path(kwargs['workdir'])/selected.AUTH).exists()
            raise
        assert draft.observations==before
        if state=='missing_capture':draft.artifacts=[a for a in draft.artifacts if a.name!=selected.CAPTURE]
        return value
    def review(*args,**kwargs):
        value=selected.review_collected_response_gateway_report(*args,**kwargs)
        assert value['same_original_Gateway_bytes_verified']
        assert not value['producer_authenticated'] and not value['independent_clock_calibrated']
        return value
    monkeypatch.setattr(existing,'attach_response_gateway_observer',attach)
    monkeypatch.setattr(existing,'review_response_gateway_report',review)
    if state=='normal':
        existing.test_same_case_source_and_header_originals_replay_through_original_EVD_RES_RPT(tmp_path,version,'normal')
    else:
        with pytest.raises(ValueError):
            existing.test_same_case_source_and_header_originals_replay_through_original_EVD_RES_RPT(tmp_path,version,'normal')
