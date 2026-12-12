"""Official receiver method body + protected callback, EXAMPLE IO without sockets."""
from copy import deepcopy
from email.message import Message
from io import BytesIO
from pathlib import Path
import json
import types
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_c.usage_arrival import BoundArrivalWriter,review_bound_arrivals

SOURCE=Path(__file__).with_name('test_native_c_main_usage_sink.py.txt')


def prepared(version):
    scope={'plan_sha256':'a'*64,'policy_sha256':'b'*64,'environment_sha256':'c'*64,
        'version':version,'sink_id_sha256':'d'*64,'side':'candidate' if version=='0.5.23' else 'baseline'}
    return {'schema':'guard-sglang-usage-receiver-preparation/1','scope':scope,'scope_sha256':sha256_hex(canonical_json(scope)),
        'allowed_fields':['request_count'],'receiver_started':False,'sender_supported':None,'target_transport_and_clock_pending':True}


def handler(writer,preparation):
    # Compile the exact retained official method in an unregistered EXAMPLE
    # namespace. A memory HTTPServer fixture prevents even a local socket bind.
    module=types.ModuleType('_EXAMPLE_official_receiver');module.__file__=str(SOURCE)
    exec(compile(SOURCE.read_bytes(),str(SOURCE),'exec',dont_inherit=True,optimize=0),vars(module))
    class MemoryServer:
        def __init__(self,address,handler):self.RequestHandlerClass=handler
    module.HTTPServer=MemoryServer
    server=module.open_usage_sink(address='127.0.0.1',port=0,scope_sha256=preparation['scope_sha256'],
        allowed_fields=preparation['allowed_fields'],receive=writer)
    return server.RequestHandlerClass.do_POST


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_official_arrival_original_and_own_callback_clock_remain_separate_from_sender(tmp_path,version):
    tmp_path.chmod(0o700);prep=prepared(version);pin=sha256_hex(SOURCE.read_bytes())
    writer=BoundArrivalWriter(prep,journal_path=tmp_path/'arrival.jsonl',target_sha256='e'*64,session='f'*32,attempt=1,main_source_sha256=pin)
    method=handler(writer,prep);writer.bind_handler(method)
    raw=canonical_json({'request_count':7});status=[];headers=Message();headers['Content-Length']=str(len(raw));headers['Content-Type']='application/json'
    obj=types.SimpleNamespace(path='/usage',headers=headers,rfile=BytesIO(raw),_finish=status.append)
    method(obj);writer.close();assert status==[204]
    result=review_bound_arrivals(prep,(tmp_path/'arrival.jsonl').read_bytes(),target_sha256='e'*64,session='f'*32,attempt=1,main_source_sha256=pin)
    receipt=result['receipts'][0];arrival=receipt['original_receipt']
    assert arrival['payload_sha256']==sha256_hex(raw) and arrival['unapproved_field_count']==0
    assert receipt['receiver_process']['pid']>0 and receipt['callback_clock']['monotonic_ns'][1]>=arrival['receiver_monotonic_ns']
    assert not receipt['receiver_socket_observed'] # No actual listener/socket in this CPU fixture.
    assert not receipt['same_engine_send_verified'] and not receipt['independent_arrival_authenticated']
    assert not result['whole_check_verified'] and not result['sender_authenticated']
    assert b'"request_count":7' not in (tmp_path/'arrival.jsonl').read_bytes()
    assert (tmp_path/'arrival.jsonl').stat().st_mode&0o777==0o600


def test_unbound_callback_cannot_turn_an_arbitrary_saved_receipt_into_a_live_arrival(tmp_path):
    tmp_path.chmod(0o700);writer=BoundArrivalWriter(prepared('0.5.23'),journal_path=tmp_path/'arrival.jsonl',
        target_sha256='e'*64,session='f'*32,attempt=1,main_source_sha256=sha256_hex(SOURCE.read_bytes()))
    with pytest.raises(OSError,match='CAPTURE_REJECTED'):writer(b'{}\n')
    writer.close();assert (tmp_path/'arrival.jsonl').read_bytes()==b''
