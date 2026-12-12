"""Exact selected sync tokenizer boundaries, not token contents or worker values."""
from array import array
import json
import time

import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a import sglang_reuse_a_request_options_sensor as sensor
from guard_sglang.native_a.sglang_reuse_a_request_options_recording import RequestOptionsParser
from test_native_a_exact_asgi import context
from test_native_a_request_options import SamplingParams,Opaque,fields,KEY,actual_fingerprint


class TokenizedGenerateReqInput:
    __slots__=('input_ids','sampling_params')
    def __init__(self,params):
        self.input_ids=array('q',[0,1]);self.sampling_params=params


class TokenizerManager:
    def __init__(self):self.calls=0;self.params=SamplingParams()
    def _validate_one_request(self,obj,input_ids):self.calls+=1;return None
    def _create_tokenized_object(self,obj,input_text,input_ids):
        self.calls+=1;return TokenizedGenerateReqInput(self.params)


def world(version,point,original,*,selected=True):
    events=[]
    binding=sensor.SglangReuseAOptionsBinding('a'*64,'b'*64,'c'*64,None,
        sha256_hex(canonical_json(context())),'d'*64)
    exports={(sensor.TOKENIZER,'TokenizerManager'):TokenizerManager,
             (sensor.IO,'TokenizedGenerateReqInput'):TokenizedGenerateReqInput}
    wrapped=sensor.wrap_options_call(original,module=sensor.TOKENIZER,point=point,version=version,
        binding_provider=lambda *args:binding if selected else None,context_provider=context,
        fingerprint=lambda domain,raw:actual_fingerprint(KEY,domain,raw),
        emit=lambda event,payload:events.append((event,payload,time.monotonic_ns())),fields=fields,
        exported=lambda module,name:exports.get((module,name)))
    def parse():
        parser=RequestOptionsParser(version=version,scope_sha256='a'*64,context=context())
        for seq,(event,payload,stamp) in enumerate(events):parser.consume(event,payload,stamp,seq)
        return parser.finish()
    return wrapped,events,parse


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('point',['TokenizerManager._validate_one_request','TokenizerManager._create_tokenized_object'])
def test_literal_input_length_and_normalized_object_without_tokens_or_text(version,point):
    owner=TokenizerManager();method=getattr(TokenizerManager,point.split('.')[-1])
    wrapped,events,parse=world(version,point,method)
    values=[Opaque(),Opaque()]
    result=wrapped(owner,Opaque(),values) if point.endswith('_validate_one_request') else wrapped(owner,Opaque(),Opaque(),values)
    assert owner.calls==1
    pair,=parse()['pairs'];state=pair['state']
    assert state['argument_input']['length']==2
    if point.endswith('_create_tokenized_object'):
        assert type(result) is TokenizedGenerateReqInput
        assert state['returned_input']['kind']=='array' and state['returned_input']['length']==2
        assert state['returned_input']['object_hmac_sha256']!=state['argument_input']['object_hmac_sha256']
        assert state['returned_sampling_params_object_hmac_sha256']==actual_fingerprint(KEY,'native-state',
            b'request-options-object/1\0'+str(id(owner.params)).encode())
    else:
        assert result is None and state['returned_class_verified'] is False
    assert state['token_values_equal_verified'] is state['worker_consumption_verified'] is False
    assert 'Opaque' not in json.dumps(events)


def test_unverified_return_class_or_foreign_property_is_never_read():
    class Foreign:
        @property
        def input_ids(self):raise AssertionError('foreign property read')
        @property
        def sampling_params(self):raise AssertionError('foreign property read')
    marker=Foreign()
    def original(self,obj,input_text,input_ids):return marker
    wrapped,events,parse=world('0.5.23','TokenizerManager._create_tokenized_object',original)
    assert wrapped(TokenizerManager(),Opaque(),Opaque(),[Opaque()]) is marker
    assert parse()['pairs'][0]['state']['returned_class_verified'] is False


def test_unselected_tokenizer_call_has_no_source_events():
    wrapped,events,parse=world('0.5.22','TokenizerManager._validate_one_request',
                              TokenizerManager._validate_one_request,selected=False)
    assert wrapped(TokenizerManager(),Opaque(),[Opaque()]) is None and events==[]


def test_native_exception_instance_and_arguments_are_preserved():
    error=ValueError('OWNED PRIVATE DETAIL')
    def original(self,obj,input_ids):raise error
    wrapped,events,parse=world('0.5.23','TokenizerManager._validate_one_request',original)
    with pytest.raises(ValueError) as caught:wrapped(TokenizerManager(),Opaque(),[Opaque()])
    assert caught.value is error and parse()['pairs'][0]['phase']=='RAISE'
    assert 'OWNED PRIVATE DETAIL' not in json.dumps(events)


@pytest.mark.parametrize('mutation',['extra','promotion','length','class_flag'])
def test_closed_boundary_schema_rejects_malformed_or_promoted_owned_rows(mutation):
    wrapped,events,parse=world('0.5.23','TokenizerManager._validate_one_request',TokenizerManager._validate_one_request)
    wrapped(TokenizerManager(),Opaque(),[Opaque()]);state=events[0][1]['state']
    if mutation=='extra':state['tokens']=[1]
    if mutation=='promotion':state['worker_consumption_verified']=True
    if mutation=='length':state['argument_input']['length']=True
    if mutation=='class_flag':state['returned_class_verified']=True;state['returned_object_hmac_sha256']=None
    if mutation=='class_flag':
        # Exact class return cannot be claimed without a corresponding object.
        state['returned_input']['kind']='unknown';state['returned_input']['length']=7
    with pytest.raises(ValueError,match='SGLANG_OPTIONS_SOURCE_ROW_INVALID'):parse()
