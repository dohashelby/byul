"""Private OS-pipe target commit ACK, no network/server/engine permissions."""
import os
from pathlib import Path
import threading
import pytest
from guard.models import sha256_hex
from guard_sglang.native_a.sglang_reuse_a_case_cohort import publish_case_permit
from guard_sglang.native_a.sglang_reuse_a_permit_pipe import SglangPermitPipePublisher,SglangPermitPipeRelay


@pytest.mark.parametrize('target_fails',[False,True])
def test_private_pipe_returns_only_matching_actual_target_commit_and_never_retries(target_fails,tmp_path):
    request_read,request_write=os.pipe();ack_read,ack_write=os.pipe()
    directory=tmp_path/'private';directory.mkdir(mode=0o700)
    try:
        calls=[];results=[]
        def target(name,raw):
            calls.append(name)
            if target_fails:raise RuntimeError('PRIVATE-NEVER-PRINT')
            return publish_case_permit(directory,name,raw)
        publisher=SglangPermitPipePublisher(ack_read,request_write,1000)
        relay=SglangPermitPipeRelay(request_read,ack_write,1000,allowed_cases=('0-before',),publish_target=target)
        thread=threading.Thread(target=lambda:results.append(relay.serve_one()));thread.start()
        raw=b'{"opaque":"owned signed control specimen, not raw request content"}'
        ack=publisher('0-before',raw);thread.join(timeout=2)
        assert not thread.is_alive() and calls==['0-before']
        assert ack['permit_sha256']==sha256_hex(raw) and ack['committed'] is (not target_fails)
        assert results[0]['committed'] is (not target_fails)
        assert ack['producer_authenticated'] is False
        assert 'PRIVATE-NEVER' not in repr(results)
        if not target_fails:assert (directory/'0-before.json').read_bytes()==raw
    finally:
        for fd in (request_read,request_write,ack_read,ack_write):os.close(fd)


def test_missing_controller_times_out_without_resend_or_new_listener():
    request_read,request_write=os.pipe();ack_read,ack_write=os.pipe()
    try:
        publisher=SglangPermitPipePublisher(ack_read,request_write,10)
        with pytest.raises(ValueError,match='TIMEOUT'):publisher('0-before',b'owned-opaque-control')
        raw=os.read(request_read,8192)
        assert raw.count(b'\n')==1
        with pytest.raises(ValueError,match='PRIVATE_PIPE_INVALID'):
            SglangPermitPipePublisher(0,1,10)
    finally:
        for fd in (request_read,request_write,ack_read,ack_write):os.close(fd)
