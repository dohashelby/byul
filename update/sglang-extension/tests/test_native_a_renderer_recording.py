"""Same real private witness/context, inert own renderer; no engine or GPU.

Source/export claims below are declared CPU specimens, never installed source
authority. Token elements and decoded output fail if the observer reads them.
"""
from copy import deepcopy
from types import SimpleNamespace
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import CHAT,fingerprint
from guard_sglang.native_a.sglang_reuse_a_renderer_recording import review_renderer_events,renderer_input_candidates
from test_native_a_sampling_normalized import fixture as frontend_fixture


def fixture(tmp_path,version):
    front,events,Params,DTO,scopes,context,member,request=frontend_fixture(tmp_path,version)
    class Opaque:
        def __str__(self):pytest.fail('observer rendered token/output')
        def __int__(self):pytest.fail('observer decoded token')
        def __eq__(self,other):pytest.fail('observer compared token')
    ids=[Opaque(),Opaque()];result=(ids,Opaque());calls=[];failure=ValueError('OWNED-PRIVATE-EXCEPTION')
    class Chat:
        def __init__(self):
            self._prompt_text_round_trip_is_lossy=False
            self.template_manager=SimpleNamespace(python_chat_template=None)
            self.tokenizer_manager=SimpleNamespace(tokenizer=SimpleNamespace(chat_template='OWNED-TEMPLATE'))
        def _render_and_encode_chat_template(self,messages,*,template_kwargs,fail=False,change=False):
            calls.append('actual-only')
            if fail:raise failure
            if change:self.tokenizer_manager.tokenizer.chat_template='OWNED-CHANGED-TEMPLATE'
            return result
    original_export=front.exported
    front.exported=lambda module,name:Chat if (module,name)==(CHAT,'OpenAIServingChat') else original_export(module,name)
    pin=front.input['sources'][CHAT.replace('.','/')+'.py']
    front.modules[CHAT]=dict(source_sha256=pin['sha256'],code_sha256='a'*64)
    return front,events,Chat(),Chat,scopes,context,member,request,ids,result,calls,failure


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_same_input_context_private_salt_template_and_native_dto_metadata_without_token_value_claim(version,tmp_path):
    front,events,owner,Chat,scopes,context,member,request,ids,result,calls,failure=fixture(tmp_path,version)
    wrapped=front.wrap_renderer(Chat._render_and_encode_chat_template)
    assert wrapped(owner,[dict(role='user',content='OWNED-PRIVATE-PROMPT')],template_kwargs={}) is result
    assert calls==['actual-only'] and [e for e,p in events]==['RENDER','RENDER']
    review=review_renderer_events([p for e,p in events],version=version,scopes=scopes)
    pair=review['pairs'][0];assert pair['native_return_observed'] and pair['rendered_result_observed']
    assert pair['selected_template_sha256']==sha256_hex(b'OWNED-TEMPLATE')
    returned=pair['finished'];leaf=member.members['0-before'];rid='owned-native-render'
    assert leaf.publish(rid,context,dict(pid=context['pid'],closed=False,request='1'*64,invocation='2'*64))
    native=fingerprint(leaf.key,'native-request',rid)
    call=dict(point='TokenizerManager._create_tokenized_object',phase='RETURN',source_pair_verified=True,
        asgi_active_through_call=True,asgi_request_hmac_sha256='1'*64,asgi_invocation_hmac_sha256='2'*64,
        started_ns=returned['monotonic_ns']+1,state=dict(object_hmac_sha256='b'*64,native_request_hmac_sha256=[native],
            input=dict(kind='list',length=2,object_hmac_sha256=front.object_id(ids))))
    records=[dict(summary=dict(context=context,calls=[call]))]
    candidates=renderer_input_candidates([review],records);one=candidates['cases'][0]
    assert one['unique_native_dto'] and one['candidates'][0]['same_frontend_list_object']
    assert one['candidates'][0]['rendered_to_dto_length_equal']
    # A same-length mutation leaves identity unchanged. This candidate MUST
    # still refuse an exact token-value equality claim.
    ids[0]=object()
    changed=renderer_input_candidates([review],records)
    assert changed['cases'][0]['candidates'][0]['same_frontend_list_object']
    assert changed['cases'][0]['token_values_exact_match_verified'] is False
    assert b'OWNED-PRIVATE-PROMPT' not in canonical_json(review) and b'OWNED-TEMPLATE' not in canonical_json(review)


@pytest.mark.parametrize('mode',['raise','changed-template','unselected','unknown-source','sink-error','bound'])
def test_metadata_failures_and_unselected_source_preserve_original_native_behavior_and_unknowns(mode,tmp_path):
    front,events,owner,Chat,scopes,context,member,request,ids,result,calls,failure=fixture(tmp_path,'0.5.23')
    if mode=='unselected':request.set(None)
    if mode=='unknown-source':front.modules[CHAT]['source_sha256']='0'*64
    if mode=='sink-error':
        def unavailable(*args):raise RuntimeError('OWNED-PRIVATE-SINK')
        front.emit=unavailable
    if mode=='bound':front.maximum=1
    wrapper=front.wrap_renderer(Chat._render_and_encode_chat_template)
    if mode=='raise':
        with pytest.raises(ValueError) as error:wrapper(owner,[],template_kwargs={},fail=True)
        assert error.value is failure
    else:assert wrapper(owner,[],template_kwargs={},change=mode=='changed-template') is result
    assert calls==['actual-only']
    if mode in {'unselected','unknown-source','sink-error'}:assert events==[]
    elif mode=='bound':assert review_renderer_events([p for e,p in events],version='0.5.23',scopes=scopes)['incomplete_calls']==1
    else:
        pair=review_renderer_events([p for e,p in events],version='0.5.23',scopes=scopes)['pairs'][0]
        if mode=='raise':assert not pair['native_return_observed'] and not pair['rendered_result_observed']
        else:assert pair['selected_template_sha256'] is None and not pair['template_candidate_stable']


@pytest.mark.parametrize('damage',['raw','context','scope','template-type','owner-pair','wrong-invocation'])
def test_closed_renderer_source_pair_and_same_request_dto_guards(damage,tmp_path):
    front,events,owner,Chat,scopes,context,member,request,ids,result,calls,failure=fixture(tmp_path,'0.5.23')
    front.wrap_renderer(Chat._render_and_encode_chat_template)(owner,[],template_kwargs={})
    rows=deepcopy([p for e,p in events])
    if damage=='raw':rows[0]['raw_tokens']=[123]
    elif damage=='context':rows[0]['context']={**context,'pid':context['pid']+1}
    elif damage=='scope':rows[0]['scope_sha256']='0'*64
    elif damage=='template-type':rows[0]['state']['template_candidate']['kind']='unreviewed-template'
    elif damage=='owner-pair':rows[-1]['owner_object_hmac_sha256']='0'*64
    else:rows[-1]['asgi_invocation_hmac_sha256']='0'*64
    with pytest.raises(ValueError):review_renderer_events(rows,version='0.5.23',scopes=scopes)


def test_current_separate_sealed_packet_reader_reaches_renderer_candidate_without_fabricating_dto_or_token_equality(tmp_path,monkeypatch):
    import base64,json,time
    from dataclasses import replace
    from guard_sglang.native_a.sglang_reuse_a_renderer_recording import renderer_original_candidates
    from test_native_a_sampling_trial_native import originals,packet
    from test_native_a_input_path import recording
    from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
    front,events,owner,Chat,scopes,context,member,request,ids,result,calls,failure=fixture(tmp_path,'0.5.23')
    front.wrap_renderer(Chat._render_and_encode_chat_template)(owner,[],template_kwargs={})
    location=tmp_path/'packets';location.mkdir()
    plan,expected,policy,send,sent,cohort,receipt,original=originals(location,'0.5.23')
    prepared=deepcopy(cohort['prepared'])
    # These are declared CHAT specimens. Reprepare all dependent hashes;
    # never put renderer metadata under a completions selection scope.
    for scope in prepared['cohort_selection_scopes'].values():scope['path']='/v1/chat/completions'
    _,receipt=evidence_contract('sglang_owned_sampling_session_prepare',prepared,tool_id=3)
    capture=json.loads(original.sampling_packet);file=capture['files'][0]
    rows=[json.loads(line) for line in base64.b64decode(file['wire_b64']).splitlines()]
    capture.update(session=receipt['session'],settings_sha256=receipt['config_sha256'])
    rows[0]['payload'].update(session=receipt['session'],cohort_sha256=receipt['cohort_sha256'],settings_sha256=receipt['config_sha256'])
    scope=prepared['cohort_selection_scopes']['0-before'];digest=sha256_hex(canonical_json(scope))
    rendered=[{**p,'scope_sha256':digest,'context':rows[0]['payload']['context']} for e,p in events]
    values=[('START',rows[0]['payload']),*[('RENDER',p) for p in rendered],('END',{'reason':'SEALED'})]
    now=time.monotonic_ns();wire=[];previous='0'*64
    for seq,(event,payload) in enumerate(values):
        line=canonical_json(dict(seq=seq,event=event,monotonic_ns=now+seq,previous_sha256=previous,payload=payload))+b'\n'
        wire.append(line);previous=sha256_hex(line)
    raw=b''.join(wire);file.update(wire_b64=base64.b64encode(raw).decode(),sha256=sha256_hex(raw),bytes=len(raw))
    file['identity'][4]=len(raw);capture['finished_ns']=now+len(wire)+1
    context=rows[0]['payload']['context']
    input_packet=canonical_json(packet('guard-sglang-owned-a-input-recording-capture/1',prepared['session'],
        prepared['assets']['input-path-req08-settings.json']['sha256'],recording(prepared,[],context),context))
    result=renderer_original_candidates(input_packet,canonical_json(capture),prepared=prepared,receipt=receipt)
    assert len(result['cases'])==1 and result['cases'][0]['candidates']==[]
    assert result['cases'][0]['unique_native_dto'] is False
    assert result['current_source_and_template_qualified'] is result['token_values_exact_match_verified'] is False
