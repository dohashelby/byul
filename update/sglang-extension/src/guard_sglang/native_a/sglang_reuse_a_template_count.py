"""Existing native /tokenize count API for owned REQ-07 input preparation.

No renderer service, inference request, engine import or transport is created.
Raw native replies are transient private callback values only. Token elements
are never accessed, exported or stored; artifacts contain counts and hashes.
Source bytes alone do not qualify an installed target/template equivalence.
"""
from copy import deepcopy
from dataclasses import dataclass,field
import json,re,threading,uuid
from pathlib import Path
from guard.models import canonical_json,sha256_hex
from .sglang_reuse_a_options_preparation import _scope,_policy,prepare_template_inputs
from .sglang_reuse_a_send_wait import _hash
from .sglang_reuse_a_tokenize_count_stream import SglangReuseATokenizeCountProjection

CATALOG_SHA256='9789295c6e30d244cebe48f636c9c14d6d22d589de0239ac053c4c4e121377ec'


def template_count_sources(version):
    raw=Path(__file__).with_name('assets').joinpath('sglang_reuse_a_template_count_sources.json').read_bytes()
    if sha256_hex(raw)!=CATALOG_SHA256:raise ValueError('SGLANG_TEMPLATE_COUNT_CATALOG_CHANGED')
    rows=[r for r in json.loads(raw)['releases'] if r['version']==version]
    if len(rows)!=1:raise ValueError('SGLANG_TEMPLATE_COUNT_VERSION_UNSUPPORTED')
    return rows[0]


def template_count_source_preflight(version,installed_files):
    release=template_count_sources(version)
    if type(installed_files) is not dict or set(installed_files)!=set(release['sources']):
        raise ValueError('SGLANG_TEMPLATE_COUNT_SOURCE_SET_INVALID')
    for name,pin in release['sources'].items():
        raw=installed_files[name]
        if type(raw) is not bytes or len(raw)!=pin['bytes'] or sha256_hex(raw)!=pin['sha256']:
            raise ValueError('SGLANG_TEMPLATE_COUNT_SOURCE_BYTES_MISMATCH')
    return dict(version=version,source_commit=release['source_commit'],catalog_sha256=CATALOG_SHA256,
        source_files=release['sources'],native_count_api_path='/tokenize',source_only=True,
        source_handler_dispatches_generation=False,
        native_messages_use_existing_process_messages=True,installed_target_qualified=False,
        tokenize_instance_equals_inference_instance=False,
        selected_template_equivalence_requires_current_source_receipt=True,producer_authenticated=False)


@dataclass(frozen=True)
class SglangReuseATemplateCountRequest:
    request_id:str=field(repr=False)
    header_sha256:str
    case_binding_sha256:str
    request_body_sha256:str
    mode:str
    method:str='POST'
    path:str='/tokenize'
    body:dict=field(default_factory=dict,repr=False)


@dataclass(frozen=True)
class SglangReuseATemplateCountCapture:
    version:str
    scope_sha256:str
    case_binding_sha256:str
    response_body_sha256:str
    source_manifest_sha256:str
    source_catalog_sha256:str
    selected_template_sha256:str|None
    template_equivalence_receipt_sha256:str
    verification_receipt_sha256:str
    response_complete:bool


@dataclass(frozen=True)
class SglangReuseATemplateCountOriginal:
    response:SglangReuseATokenizeCountProjection=field(repr=False)
    status:int
    capture:SglangReuseATemplateCountCapture|None=None


class SglangReuseARenderLengthProbe:
    """Two existing count requests per unique own specimen, no retry.

    send_count(private_request) returns original transient native response.
    Main's typed capture issuer binds actual source/target/clock/PLAN/attempt,
    actual request/body and the selected count/inference template equivalence.
    A JSON boolean or the expected policy template hash cannot substitute.
    """
    def __init__(self,scope,*,model_alias,installed_sources,send_count,max_candidates=256):
        self.scope,self.scope_sha=_scope(scope)
        if (self.scope['path']!='/v1/chat/completions' or type(model_alias) is not str
                or re.fullmatch('[A-Za-z0-9_./:-]{1,160}',model_alias) is None or not callable(send_count)
                or type(max_candidates) is not int or not 1<=max_candidates<=256):
            raise ValueError('SGLANG_TEMPLATE_COUNT_PROBE_CONFIGURATION_INVALID')
        self.sources=template_count_source_preflight(self.scope['version'],installed_sources)
        self.model=model_alias;self.send=send_count;self.maximum=max_candidates
        self.lock=threading.Lock();self.attempted=set();self.events=[];self.completed={}

    def __call__(self,body):
        if (type(body) is not dict or set(body)!={'model','messages','max_tokens'} or body['model']!=self.model
                or type(body['max_tokens']) is not int or body['max_tokens']!=1
                or type(body['messages']) is not list or len(body['messages'])!=1
                or type(body['messages'][0]) is not dict or set(body['messages'][0])!={'role','content'}
                or body['messages'][0]['role']!='user' or type(body['messages'][0]['content']) is not str):
            raise ValueError('SGLANG_TEMPLATE_COUNT_OWN_SPECIMEN_INVALID')
        try:size=len(body['messages'][0]['content'].encode())
        except UnicodeError:raise ValueError('SGLANG_TEMPLATE_COUNT_OWN_SPECIMEN_INVALID') from None
        if not 0<size<=262144:raise ValueError('SGLANG_TEMPLATE_COUNT_OWN_SPECIMEN_INVALID')
        specimen=sha256_hex(canonical_json(body))
        with self.lock:
            if specimen in self.completed:return deepcopy(self.completed[specimen])
            if specimen in self.attempted:raise ValueError('SGLANG_TEMPLATE_COUNT_SPECIMEN_ALREADY_ATTEMPTED')
            if len(self.attempted)>=self.maximum:raise ValueError('SGLANG_TEMPLATE_COUNT_CANDIDATE_BOUND_REACHED')
            self.attempted.add(specimen)
        candidates={};references=[]
        for mode in ('plain','messages'):
            payload=({'model':self.model,'prompt':body['messages'][0]['content'],'add_special_tokens':False} if mode=='plain'
                     else {'model':self.model,'messages':deepcopy(body['messages'])})
            rid=uuid.uuid4().hex;header=sha256_hex(rid.encode());request_sha=sha256_hex(canonical_json(payload))
            binding=sha256_hex(canonical_json(dict(scope_sha256=self.scope_sha,mode=mode,specimen_sha256=specimen,
                method='POST',path='/tokenize',request_body_sha256=request_sha,header_sha256=header)))
            request=SglangReuseATemplateCountRequest(rid,header,binding,request_sha,mode,body=payload)
            try:
                original=self.send(request)
                if (type(original) is not SglangReuseATemplateCountOriginal
                        or type(original.response) is not SglangReuseATokenizeCountProjection
                        or type(original.status) is not int or original.status!=200):
                    raise ValueError()
                decoded=original.response
                if (not _hash(decoded.response_body_sha256) or type(decoded.response_body_bytes) is not int
                        or not 0<decoded.response_body_bytes<=4*1024**2 or type(decoded.count) is not int
                        or not 0<decoded.count<=262144 or type(decoded.token_count) is not int or decoded.token_count!=decoded.count
                        or type(decoded.max_model_len) is not int or not 1<decoded.max_model_len<2**31
                        or decoded.token_values_decoded is not False or decoded.response_body_retained is not False):raise ValueError()
                cap=original.capture
                if (type(cap) is not SglangReuseATemplateCountCapture or cap.version!=self.scope['version']
                        or cap.scope_sha256!=self.scope_sha or cap.case_binding_sha256!=binding
                        or cap.response_body_sha256!=decoded.response_body_sha256
                        or cap.source_manifest_sha256!=self.scope['source_manifest_sha256']
                        or cap.source_catalog_sha256!=CATALOG_SHA256 or cap.response_complete is not True
                        or any(not _hash(v) for v in (cap.template_equivalence_receipt_sha256,cap.verification_receipt_sha256))
                        or mode=='messages' and not _hash(cap.selected_template_sha256)
                        or mode=='plain' and cap.selected_template_sha256 is not None):raise ValueError()
                row=dict(mode=mode,case_binding_sha256=binding,request_body_sha256=request_sha,
                    response_body_sha256=decoded.response_body_sha256,count=decoded.count,
                    max_model_len=decoded.max_model_len,template_sha256=cap.selected_template_sha256,
                    source_receipt_sha256=cap.verification_receipt_sha256,
                    template_equivalence_receipt_sha256=cap.template_equivalence_receipt_sha256)
                candidates[mode]=row;references.append(row)
            except Exception:
                with self.lock:self.events.append(dict(specimen_sha256=specimen,mode=mode,error='TEMPLATE_COUNT_SOURCE_OR_RESPONSE_UNQUALIFIED'))
                raise ValueError('SGLANG_TEMPLATE_COUNT_SOURCE_OR_RESPONSE_UNQUALIFIED') from None
        if candidates['plain']['max_model_len']!=candidates['messages']['max_model_len']:
            raise ValueError('SGLANG_TEMPLATE_COUNT_MODEL_CONTEXT_CHANGED')
        result=dict(input_tokens=candidates['plain']['count'],rendered_tokens=candidates['messages']['count'],
            template_sha256=candidates['messages']['template_sha256'],
            source_receipt_sha256=sha256_hex(canonical_json(references)))
        with self.lock:
            self.completed[specimen]=result
            self.events.append(dict(specimen_sha256=specimen,counts=references))
        return deepcopy(result)

    def snapshot(self):
        with self.lock:return dict(candidate_attempts=len(self.attempted),candidate_completed=len(self.completed),
            events=deepcopy(self.events),native_api_source=self.sources,automatic_retries=0,
            actual_inference_worker_consumption_verified=False,whole_scope_complete=False)


def prepare_template_inputs_with_count_api(scope,values,*,model_alias,installed_sources,send_count,max_candidates=256):
    """Use the existing bounded input preparer, retain all its exact gaps."""
    _policy('REQ-07',values)
    probe=SglangReuseARenderLengthProbe(scope,model_alias=model_alias,installed_sources=installed_sources,
        send_count=send_count,max_candidates=max_candidates)
    plan=prepare_template_inputs(scope,values,model_alias=model_alias,length_probe=probe,max_candidates=max_candidates)
    return plan,probe.snapshot()
