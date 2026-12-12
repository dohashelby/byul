"""Own CPU integer inputs and existing private loader; no engine/GPU evidence."""
from array import array
from copy import deepcopy
import pytest
from guard.models import canonical_json
from guard_sglang.native_a.sglang_reuse_a_token_witness import token_sequence_witness,review_token_witness_events
from guard_sglang.native_a.sglang_reuse_a_sampling_binding import PARAMS
from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import IO
from test_native_a_renderer_recording import fixture


@pytest.mark.parametrize('value',[[],[0,1,2],[-1,2**63-1],array('I',[0,1,2])])
def test_only_digest_and_count_leave_existing_builtin_cpu_values(value):
    key=b'x'*32;result=token_sequence_witness(value,key=key)
    assert set(result)=={'schema','tokens','sequence_hmac_sha256','token_values_retained'}
    assert result['tokens']==len(value) and not result['token_values_retained']
    assert result==token_sequence_witness(list(value),key=key)
    assert result!=token_sequence_witness(value,key=b'y'*32)
    if value:
        other=list(value);other[0]+=1
        assert result['sequence_hmac_sha256']!=token_sequence_witness(other,key=key)['sequence_hmac_sha256']


@pytest.mark.parametrize('value',[[True],[1.0],[object()],[2**63],array('f',[1.0]),(1,2),None,list(range(262145))])
def test_nonliteral_out_of_range_or_oversize_input_never_materializes_tensor_or_custom_values(value):
    assert token_sequence_witness(value,key=b'x'*32) is None


def events_fixture(tmp_path,version,changed=False):
    front,events,owner,Chat,scopes,context,member,request,ids,result,calls,failure=fixture(tmp_path,version)
    ids[:]=[12,345,6789]
    assert front.wrap_renderer(Chat._render_and_encode_chat_template)(owner,[],template_kwargs={}) is result
    cls=front.exported(IO,'TokenizedGenerateReqInput');params=front.exported(PARAMS,'SamplingParams')
    dto=cls();dto.rid='own-token-digest-native';dto.sampling_params=params();dto.input_ids=array('I',ids)
    if changed:dto.input_ids[1]+=1
    def original():return dto
    front.dto_return(dto,original)
    return front,events,scopes,member,calls,ids


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('changed',[False,True])
def test_actual_private_same_request_renderer_and_typed_dto_compare_values_not_length_or_object(version,changed,tmp_path):
    front,events,scopes,member,calls,ids=events_fixture(tmp_path,version,changed)
    tokens=[p for e,p in events if e=='TOKEN'];assert len(tokens)==2
    result=review_token_witness_events(tokens,version=version,scopes=scopes)
    pair=result['pairs'][0];assert pair['unique_renderer'] and pair['same_keyed_token_values'] is (not changed)
    assert pair['dto']['tokens']['tokens']==3 and pair['renderers'][0]['tokens']['tokens']==3
    assert not pair['worker_consumption_verified'] and not result['actual_target_qualified']
    assert calls==['actual-only'] and b'[12,345,6789]' not in canonical_json(result)
    assert b'own-token-digest-native' not in canonical_json(result)


@pytest.mark.parametrize('damage',['source','context','scope','operation-reuse','raw','digest','different-invocation'])
def test_token_original_scope_source_closed_wire_and_pairing_guards(damage,tmp_path):
    front,events,scopes,member,calls,ids=events_fixture(tmp_path,'0.5.23')
    rows=deepcopy([p for e,p in events if e=='TOKEN'])
    if damage=='source':rows[0]['source_sha256']='0'*64
    elif damage=='context':rows[0]['context']['pid']+=1
    elif damage=='scope':rows[0]['scope_sha256']='0'*64
    elif damage=='operation-reuse':rows.append(deepcopy(rows[0]))
    elif damage=='raw':rows[0]['raw_tokens']=[12,345,6789]
    elif damage=='digest':rows[0]['tokens']['sequence_hmac_sha256']='bad'
    else:rows[1]['asgi_invocation_hmac_sha256']='0'*64
    if damage=='different-invocation':
        result=review_token_witness_events(rows,version='0.5.23',scopes=scopes)
        assert not result['pairs'][0]['unique_renderer'] and not result['pairs'][0]['same_keyed_token_values']
    else:
        with pytest.raises(ValueError):review_token_witness_events(rows,version='0.5.23',scopes=scopes)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_separate_sealed_packet_parser_consumes_digest_events_with_original_source_session_guards(version,tmp_path):
    from guard.models import sha256_hex
    from guard_sglang.native_a.sglang_reuse_a_input_preparation import _assets,_receipt
    from guard_sglang.native_a.sglang_reuse_a_sampling_preparation import prepare_sampling_session
    from guard_sglang.native_a.sglang_reuse_a_sampling_collection import parse_sampling_recording
    from guard_sglang.native_a.sglang_reuse_a_sampling_session import SCHEMA,PROFILE
    from guard_sglang.native_a.sglang_reuse_a_sampling_worker import sampling_source_release
    from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import BASE_SHA256
    front,events,scopes,member,calls,ids=events_fixture(tmp_path,version)
    selected=member.members['0-before'];keyraw=canonical_json(dict(schema='guard-lifecycle-request-key/1',
        session=selected.session,key_hex=selected.key.hex()))
    private={'input-path-req08-key.json':dict(bytes=len(keyraw),sha256=sha256_hex(keyraw))}
    assert private['input-path-req08-key.json']['sha256']==scopes['0-before']['identity_session_sha256']
    assets=_assets(version,'req08',selected.session)
    prepared=_receipt(version,'req08',selected.session,assets,private,cohort_scopes=scopes)
    assets,receipt=prepare_sampling_session(prepared,tool_id=3)
    context=front.context();tokens=[p for e,p in events if e=='TOKEN']
    start=dict(schema=SCHEMA,profile=PROFILE,commit=sampling_source_release(version)['source_commit'],
        session=receipt['session'],input_session=prepared['session'],cohort_sha256=receipt['cohort_sha256'],
        settings_sha256=receipt['config_sha256'],sensor_sha256=receipt['assets']['owned_a/sglang_reuse_a_sampling_session.py']['sha256'],
        writer_helper_sha256=BASE_SHA256,context=context,producer_authenticated=False)
    rows=[('START',start),*[('TOKEN',p) for p in tokens],('END',dict(reason='SEALED'))]
    previous='0'*64;wire=[];stamp=tokens[0]['monotonic_ns']-1
    for seq,(event,payload) in enumerate(rows):
        stamp=max(stamp+1,payload.get('monotonic_ns',stamp))
        line=canonical_json(dict(seq=seq,event=event,monotonic_ns=stamp,previous_sha256=previous,payload=payload))+b'\n'
        previous=sha256_hex(line);wire.append(line)
    raw=b''.join(wire);_,summary=parse_sampling_recording(raw,receipt=receipt,prepared=prepared)
    assert summary['recording_closed'] and summary['token_review']['pairs'][0]['same_keyed_token_values']
    assert not summary['token_review']['worker_consumption_verified'] and not summary['whole_scope_complete']
    assert b'[12,345,6789]' not in raw


def test_target_hash_import_works_without_guard_or_engine_and_never_calls_unknown_iterators():
    import subprocess,sys
    from pathlib import Path
    source=Path(__file__).resolve().parents[1]/'src'
    code='''import sys,importlib.util
sys.path.insert(0,sys.argv[1]);assert importlib.util.find_spec('guard') is None
from guard_sglang.native_a.sglang_reuse_a_token_witness import token_sequence_witness
class Opaque:
 def __iter__(self):raise AssertionError('tensor iteration')
 def tolist(self):raise AssertionError('tensor copy')
assert token_sequence_witness(Opaque(),key=b'x'*32) is None
assert token_sequence_witness([1,2],key=b'x'*32)['tokens']==2
assert not any(n in sys.modules for n in ('guard','torch','sglang','vllm'))
'''
    result=subprocess.run([sys.executable,'-I','-S','-c',code,str(source)],capture_output=True,text=True)
    assert result.returncode==0,result.stderr
