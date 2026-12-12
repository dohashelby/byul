"""Own bounded original bytes; never substitute detail that was not parsed."""
import base64
import json
import pytest
from guard.models import sha256_hex
from guard_sglang.native_b import armed_exit as consumer,armed_exit_observation as reader
from test_native_b_armed_exit import final_frame,frame


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('large_prefix',[False,True])
def test_reader_bound_original_is_retained_but_one_mib_detail_parser_remains_closed(version,large_prefix):
    config,receipt,env,raw=final_frame(version);p=env['packet'];arm=json.loads(env['arm_raw'])
    # Malformed large journal is an owned boundary fixture. Its literal bytes
    # must survive but it cannot produce parsed termination/source facts.
    raw+=b'x'*(1024**2)+b'\n'
    assert 1024**2<len(raw)<=2*1024**2
    if large_prefix:
        arm.update(prefix_sha256=sha256_hex(raw),prefix_bytes=len(raw))
        arm['file_identity'][5]=len(raw)
        env['arm_raw']=reader.canonical(arm)+b'\n';p['arm_sha256']=sha256_hex(env['arm_raw'])
    p.update(recording_base64=base64.b64encode(raw).decode(),recording_bytes=len(raw),recording_sha256=sha256_hex(raw))
    p['file_identity_after'][5]=len(raw)
    value=consumer.project_armed_exit(env,config=config,receipt=receipt)
    assert value['facts']['original_recording_sha256']==sha256_hex(raw)
    assert value['facts']['historical_summary'] is None
    assert 'historical_termination_parser_rejected' in value['missing'] and not value['collection_usable']
    assert not value['facts']['actual_OS_exit_interval_observed'] and not value['whole_scope_complete']


@pytest.mark.parametrize('damage',['too-large','noncanonical-base64','prefix-too-large'])
def test_bytes_outside_fixed_reader_abi_or_ambiguous_encoding_are_not_accepted(damage):
    config,receipt,env,raw=final_frame();p=env['packet']
    if damage=='too-large':
        raw+=b'x'*(2*1024**2);p.update(recording_base64=base64.b64encode(raw).decode(),recording_bytes=len(raw),recording_sha256=sha256_hex(raw))
    elif damage=='noncanonical-base64':p['recording_base64']+='===='
    else:
        arm=json.loads(env['arm_raw']);arm['prefix_bytes']=2*1024**2+1;arm['file_identity'][5]=arm['prefix_bytes']
        env['arm_raw']=reader.canonical(arm)+b'\n';p['arm_sha256']=sha256_hex(env['arm_raw'])
    with pytest.raises(ValueError):consumer.project_armed_exit(env,config=config,receipt=receipt)
