"""Own transient count API specimens and source bytes, not HTTP/engine/GPU.

Counts/typed caps below are explicit EXAMPLE contract inputs, never tokenizer
or template qualification. No actual server, renderer or model is executed.
"""
from copy import deepcopy
from dataclasses import replace
import json,os
from pathlib import Path
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from guard_sglang.native_a.sglang_reuse_a_template_count import (
    CATALOG_SHA256,template_count_sources,SglangReuseARenderLengthProbe,
    SglangReuseATemplateCountOriginal,SglangReuseATemplateCountCapture,
    prepare_template_inputs_with_count_api)
from test_native_a_exact_asgi import fixture
from guard_sglang.native_a.sglang_reuse_a_tokenize_count_stream import project_tokenize_count


def selected(version='0.5.23'):
    scope=deepcopy(fixture(version)[0].scope);scope['path']='/v1/chat/completions';return scope


def sources(version):
    root=Path(os.environ['BYUL_A_TEMPLATE_COUNT_SOURCE_ROOT'])/version/'python'
    return {name:(root/name).read_bytes() for name in template_count_sources(version)['sources']}


def sender(scope,*,damage=None,template='a'*64):
    requests=[];scope_sha=sha256_hex(canonical_json(scope))
    def send(spec):
        requests.append(spec)
        assert spec.method=='POST' and spec.path=='/tokenize' and 'max_tokens' not in spec.body
        assert spec.header_sha256==sha256_hex(spec.request_id.encode())
        assert spec.request_body_sha256==sha256_hex(canonical_json(spec.body))
        # Inert own fixture only. Actual native counts are field inputs.
        text=spec.body['prompt'] if spec.mode=='plain' else spec.body['messages'][0]['content']
        n=text.count('guard') or 1;count=n+(2 if spec.mode=='messages' else 0)
        raw=canonical_json(dict(tokens=[700007]*count,count=count,max_model_len=4096))
        cap=SglangReuseATemplateCountCapture(scope['version'],scope_sha,spec.case_binding_sha256,sha256_hex(raw),
            scope['source_manifest_sha256'],CATALOG_SHA256,template if spec.mode=='messages' else None,'b'*64,'c'*64,True)
        if damage=='exception':raise RuntimeError('PRIVATE-DO-NOT-EXPORT')
        if damage=='dict-cap':cap=cap.__dict__
        if damage=='version':cap=replace(cap,version='0.5.22' if scope['version']=='0.5.23' else '0.5.23')
        if damage=='scope':cap=replace(cap,scope_sha256='0'*64)
        if damage=='case':cap=replace(cap,case_binding_sha256='0'*64)
        if damage=='source':cap=replace(cap,source_manifest_sha256='0'*64)
        if damage=='catalog':cap=replace(cap,source_catalog_sha256='0'*64)
        if damage=='body':cap=replace(cap,response_body_sha256='0'*64)
        if damage=='incomplete':cap=replace(cap,response_complete=False)
        if damage=='template' and spec.mode=='messages':cap=replace(cap,selected_template_sha256=None)
        return SglangReuseATemplateCountOriginal(project_tokenize_count([raw]),200,cap)
    return send,requests


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_native_count_api_prepares_exact_owned_normal_boundary_plusone_without_generation_or_token_storage(version):
    scope=selected(version);send,requests=sender(scope)
    values=dict(allowed_template_sha256=['a'*64],max_rendered_input_tokens=4,request_template_override_allowed=False)
    plan,snapshot=prepare_template_inputs_with_count_api(scope,values,model_alias='owned-model',
        installed_sources=sources(version),send_count=send,max_candidates=3)
    assert len(requests)==6 and len({r.request_id for r in requests})==6
    assert [r.mode for r in requests]==['plain','messages']*3
    specimens={c['role']:c for c in plan['cases']}
    assert specimens['normal']['length_probe']['rendered_tokens']==3
    assert specimens['boundary']['length_probe']['rendered_tokens']==4
    assert specimens['rendered-plus-one']['length_probe']['rendered_tokens']==5
    assert specimens['rendered-plus-one']['length_probe']['input_tokens']==3
    assert snapshot['candidate_completed']==3
    assert snapshot['native_api_source']['source_handler_dispatches_generation'] is False
    assert snapshot['native_api_source']['tokenize_instance_equals_inference_instance'] is False
    assert snapshot['actual_inference_worker_consumption_verified'] is False
    assert b'700007' not in canonical_json(snapshot) and b'guard control ' not in canonical_json(snapshot)
    assert 'guard control ' not in repr(requests[0])
    assert plan['whole_scope_complete'] is False


@pytest.mark.parametrize('damage',['dict-cap','version','scope','case','source','catalog','body','incomplete','template','exception'])
def test_expected_policy_or_json_flags_and_bad_source_response_never_replace_actual_typed_count_capture(damage):
    scope=selected();send,requests=sender(scope,damage=damage)
    probe=SglangReuseARenderLengthProbe(scope,model_alias='owned-model',installed_sources=sources('0.5.23'),send_count=send)
    body=dict(model='owned-model',messages=[dict(role='user',content='guard control ')],max_tokens=1)
    with pytest.raises(ValueError,match='SOURCE_OR_RESPONSE_UNQUALIFIED') as error:probe(body)
    assert 'PRIVATE' not in str(error.value)
    attempted=len(requests)
    with pytest.raises(ValueError,match='ALREADY_ATTEMPTED'):probe(body)
    assert len(requests)==attempted
    assert 'PRIVATE' not in str(probe.snapshot())


def test_actual_observed_template_not_in_selected_policy_remains_explicit_gap_instead_of_expected_hash_fill():
    scope=selected();send,requests=sender(scope,template='d'*64)
    policy=dict(allowed_template_sha256=['a'*64],max_rendered_input_tokens=4,request_template_override_allowed=False)
    plan,snapshot=evidence_contract('sglang_owned_template_count_inputs',scope,policy,model_alias='owned-model',
        installed_sources=sources('0.5.23'),send_count=send,max_candidates=3)
    assert 'selected_template_not_in_explicit_policy' in plan['preparation_gaps']
    assert snapshot['events'][0]['counts'][1]['template_sha256']=='d'*64
    assert len(requests)==2


def test_source_pin_mismatch_and_wrong_route_stop_before_any_actual_sender_call():
    scope=selected();send,requests=sender(scope);files=sources('0.5.23');files[next(iter(files))]+=b'\n'
    with pytest.raises(ValueError,match='SOURCE_BYTES_MISMATCH'):
        SglangReuseARenderLengthProbe(scope,model_alias='owned-model',installed_sources=files,send_count=send)
    scope['path']='/v1/completions'
    with pytest.raises(ValueError,match='PROBE_CONFIGURATION_INVALID'):
        SglangReuseARenderLengthProbe(scope,model_alias='owned-model',installed_sources=sources('0.5.23'),send_count=send)
    assert not requests


def test_unique_specimen_budget_and_success_cache_do_not_repeat_a_working_request():
    scope=selected();send,requests=sender(scope)
    probe=SglangReuseARenderLengthProbe(scope,model_alias='owned-model',installed_sources=sources('0.5.23'),send_count=send,max_candidates=1)
    body=dict(model='owned-model',messages=[dict(role='user',content='guard control ')],max_tokens=1)
    first=probe(body);assert probe(deepcopy(body))==first and len(requests)==2
    body['messages'][0]['content']+='guard control '
    with pytest.raises(ValueError,match='BOUND_REACHED'):probe(body)
    assert len(requests)==2
