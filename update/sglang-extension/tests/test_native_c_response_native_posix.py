"""Selected Linux-only direct invocation; never selected by Windows runner.

Real protected file reads and private publication; engine globals remain the
explicit EXAMPLE fixture. No engine/network, fake Linux result or new skip.
"""
import json,os,stat,sys
from pathlib import Path
import pytest
from guard.models import sha256_hex
from guard_sglang.native_c.response_native import publish_native_response
from guard_sglang.native_c.response_native_review import review_native_response_recording
from test_native_c_response_native import prepared,fixture,dispatch,wire


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_POSIX_source_reader_and_private_native_original_publication(version,tmp_path):
    assert sys.platform=='linux' and sys.version_info[:3]==(3,12,3)
    p=prepared(tmp_path,version);m,app,_=fixture(tmp_path,version,p,real_reader=True);m.start()
    directory=tmp_path/'private';directory.mkdir(mode=0o700)
    try:
        dispatch(app,p['endpoint'],{'model':'EXAMPLE','prompt':'EXAMPLE-private-POSIX','max_tokens':1,'return_token_ids':True})
        receipt=publish_native_response(m,directory)
    finally:m.abort()
    path=directory/receipt['name'];raw=path.read_bytes();packet=json.loads(raw)
    assert stat.S_IMODE(path.stat().st_mode)==0o600 and stat.S_IMODE(directory.stat().st_mode)==0o700
    assert receipt['sha256']==sha256_hex(raw) and receipt['bytes']==len(raw) and path.stat().st_uid==os.geteuid()
    review=review_native_response_recording(raw,prepared=p,wire_packet=wire(p,packet))
    assert review['cases'][0]['native_handler_conversion_builder_complete'] and review['input_kind']=='EXAMPLE'
    assert not review['producer_authenticated'] and not review['whole_check_verified']
    before=raw
    with pytest.raises(ValueError):publish_native_response(m,directory)
    assert path.read_bytes()==before and b'EXAMPLE-private-POSIX' not in raw
