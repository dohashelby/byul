"""Declared CPU reader packets; metadata consistency is not live qualification."""
import base64
from copy import deepcopy
import os
from pathlib import Path
import stat
import time
import pytest
from guard.models import sha256_hex
from guard_sglang.native_a.sglang_reuse_a_identity_collection import identity_capture_contract,READER_TEMPLATE_SHA256,CAPTURE_SCHEMA
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from test_native_a_identity_recording import wire


def packet(version):
    raw,prepared,_,_=wire(version)
    from guard_sglang.native_a.sglang_reuse_a_identity_recording import parse_recording
    _,summary=parse_recording(raw,prepared);ctx=summary['context'];clock={**ctx,'pid':ctx['pid']+100}
    now=time.monotonic_ns()
    capture={'schema':CAPTURE_SCHEMA,'session':prepared['session'],
        'settings_sha256':prepared['assets']['request-identity-lif10-settings.json']['sha256'],
        'action':'seal','sealed_marker_verified':True,
        'directory_identity':[1,2,ctx['uid'],stat.S_IFDIR|0o700,0,1,1],
        'reader_context':clock,'started_ns':now,'finished_ns':now+1,
        'files':[{'name':f"pid-{ctx['pid']}-{ctx['start_ticks']}.jsonl",'sha256':sha256_hex(raw),
            'bytes':len(raw),'identity':[1,3,ctx['uid'],stat.S_IFREG|0o600,len(raw),1,1],
            'wire_b64':base64.b64encode(raw).decode(),'context_before':ctx,'context_after':ctx,
            'same_executable_before':True,'same_executable_after':True}],
        'producer_authenticated':False}
    return capture,prepared


def template():
    raw=Path(os.environ['BYUL_A_READER_TEMPLATE']).read_bytes()
    assert sha256_hex(raw)==READER_TEMPLATE_SHA256
    return raw


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_reader_abi_closed_packet_reaches_exact_private_send_source(version):
    capture,prepared=packet(version)
    contract=evidence_contract('sglang_owned_identity_capture',prepared,reader_template=template(),action='seal')
    assert contract['template_sha256']==READER_TEMPLATE_SHA256
    assert contract['reader_source_sha256']==sha256_hex(contract['reader_source'].encode())
    assert '__GUARD_' not in contract['reader_source']
    assert contract['current_target_and_assets_verified'] is contract['producer_authenticated'] is False
    result=contract['project'](capture)
    assert result['all_current_process_contexts_verified'] is True  # Declared consistency only.
    assert result['current_target_and_assets_verified'] is result['runtime_qualified'] is result['gpu_execution'] is False
    summary,=[record['summary'] for record in result['recordings']]
    assert summary['observed_assignment_count']==1 and len(summary['asgi_send_wait_events'])==2
    assert summary['producer_authenticated'] is summary['whole_check_complete'] is False


def test_absent_current_process_metadata_stays_explicitly_unverified():
    capture,prepared=packet('0.5.23');capture['files'][0]['context_after']=None
    result=identity_capture_contract(prepared,reader_template=template(),action='seal')['project'](capture)
    assert result['all_current_process_contexts_verified'] is False
    assert 'current_process_context_unverified' in result['gaps']
    assert result['current_target_and_assets_verified'] is False


@pytest.mark.parametrize('mutation',['file_mode','source_hash','session','unknown_field'])
def test_owned_invalid_reader_packet_fails_closed(mutation):
    capture,prepared=packet('0.5.22')
    if mutation=='file_mode':capture['files'][0]['identity'][3]=stat.S_IFREG|0o644
    elif mutation=='source_hash':capture['files'][0]['sha256']='0'*64
    elif mutation=='session':capture['session']='0'*32
    else:capture['unrelated_payload']='OWNED EXAMPLE NEVER EXPORT'
    with pytest.raises(ValueError):identity_capture_contract(prepared,reader_template=template(),action='seal')['project'](capture)


def test_original_reader_source_cannot_be_changed_or_new_action_inferred():
    _,prepared=packet('0.5.23')
    with pytest.raises(ValueError,match='SGLANG_A_CAPTURE_READER_SOURCE_UNVERIFIED'):
        identity_capture_contract(prepared,reader_template=template()+b' ',action='seal')
    with pytest.raises(ValueError,match='SGLANG_A_CAPTURE_ACTION_INVALID'):
        identity_capture_contract(prepared,reader_template=template(),action='unsupported')
