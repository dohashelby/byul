"""Selected SGLang Relay ID metadata, preserving its original classification.

No Runtime patch/global replacement, response rewriting, body logging or ID
normalization. The Relay raw source is a checkout candidate until Main checks
the installed fixed image. Installation on different bytes fails closed.
"""
import hashlib,hmac,os,sys,threading,time,types
from collections import OrderedDict
from . import sglang_reuse_a_identity_sensor as identity
from . import sglang_reuse_a_input_path_sensor as inputs
from .sglang_reuse_a_gateway_case_binding import SglangOwnedGatewayCaseBinding
from .sglang_reuse_a_gateway_permits import _checked_source_file
from .sglang_reuse_a_gateway_image_sources import IMAGE_REFERENCE,VERSIONS
from .sglang_reuse_a_recording_context import _context
from .sglang_reuse_a_send_wait import canonical_json,sha256_hex,_hash

RELAY_CANDIDATE_SHA256='f143aaede4c4e3a5ba46650abdfef374cb4a73395e99642f5ed03f0bc7d6505a'
IDENTITY_SHA256='922bf5a704d4010608028abf4ec95d2d7fe75cae9746f0a3ba6e03d7466a3aae'
INPUT_SHA256='ca1a7810e874e954cdad70bc7eedbb5d59e7a821275a2d12518548b3c29bca06'


def _checked_code(module,digest,names):
    raw=_checked_source_file(vars(module)['__file__'],digest)
    compiled=compile(raw,vars(module)['__file__'],'exec',dont_inherit=True,optimize=sys.flags.optimize)
    codes={}
    def visit(code):
        codes[code.co_qualname]=code
        for child in code.co_consts:
            if type(child) is types.CodeType:visit(child)
    visit(compiled)
    for name in names:
        parts=name.split('.');owner=module
        for part in parts[:-1]:owner=vars(owner).get(part)
        actual=vars(owner).get(parts[-1]) if owner is not None else None
        if (type(actual) is not types.FunctionType or actual.__globals__ is not vars(module)
                or actual.__code__!=codes.get(name)):
            raise ValueError('SGLANG_RESPONSE_ID_LOADED_CODE_UNVERIFIED')


class SglangOwnedResponseIds:
    def __init__(self,original,*,binding,key,version,context_provider,source_receipt_sha256,emit,include_stream=False):
        if (type(binding) is not SglangOwnedGatewayCaseBinding or type(key) is not bytes or len(key)!=32
                or not hmac.compare_digest(key,binding.key) or version not in VERSIONS
                or any(s['version']!=version for s in binding.scopes.values())
                or not callable(context_provider) or not callable(emit) or not _hash(source_receipt_sha256) or type(include_stream) is not bool):
            raise ValueError('SGLANG_RESPONSE_ID_DEPENDENCY_INVALID')
        ctx=context_provider()
        if not _context(ctx) or ctx['pid']!=os.getpid():raise ValueError('SGLANG_RESPONSE_ID_CONTEXT_UNVERIFIED')
        self.original=original;self.binding=binding;self.key=key;self.version=version
        self.context_provider=context_provider;self.context_sha=sha256_hex(canonical_json(ctx));self.pid=os.getpid()
        self.source_receipt=source_receipt_sha256;self.emit=emit;self.include_stream=include_stream;self.lock=threading.Lock()
        self.events=[];self.counts={};self.truncated=False;self.emit_failures=0

    def note(self,request_id,value):
        result=self.original.note(request_id,value)
        try:
            ctx=self.context_provider();state=self.binding.current.get()
            if (os.getpid()!=self.pid or not _context(ctx) or ctx['pid']!=self.pid
                    or sha256_hex(canonical_json(ctx))!=self.context_sha or type(state) is not dict
                    or state.get('request_id')!=request_id or state.get('body_reads')!=1
                    or state.get('body_matched') is not True or state.get('claimed') is not True):return result
            selected=state['value'];name=selected['case_id'];scope=self.binding.scopes[name]
            # Explicit SSE selection records only the Runtime first-ID note.
            # It does not observe all chunks, their order, EOF or a recipient.
            if self.binding.stream_modes[name] and not self.include_stream:return result
            if type(request_id) is not str or len(request_id)!=32:return result
            native=inputs.fingerprint(self.key,'native-request',value)
            raw=value.encode('utf-8','surrogatepass') if type(value) is str and 0<len(value)<=512 else None
            event=dict(schema='guard-sglang-response-id-note/1',version=self.version,case_id=name,
                scope_sha256=sha256_hex(canonical_json(scope)),case_binding_sha256=selected['case_binding_sha256'],
                identity_session_sha256=scope['identity_session_sha256'],context=ctx,monotonic_ns=time.monotonic_ns(),
                request_id_sha256=sha256_hex(request_id.encode()),
                asgi_request_hmac_sha256=identity.fingerprint(self.key,'asgi-header',request_id.encode()),
                engine_response_id_sha256=sha256_hex(raw) if raw is not None else None,
                native_request_hmac_sha256=native,relay_source_sha256=RELAY_CANDIDATE_SHA256,
                source_receipt_sha256=self.source_receipt,phase='ORIGINAL_NOTE_RETURN',producer_authenticated=False)
            with self.lock:
                self.counts[name]=self.counts.get(name,0)+1
                if len(self.events)>=64:self.truncated=True;return result
                self.events.append(event)
            try:self.emit(dict(event))
            except Exception:
                with self.lock:self.emit_failures+=1
        except Exception:
            # Observer failures never change the original Relay result/error.
            with self.lock:self.emit_failures+=1
        return result

    def pop(self,request_id):return self.original.pop(request_id)

    def snapshot(self):
        import json
        with self.lock:
            return dict(schema='guard-sglang-response-id-observation/1',version=self.version,
                events=json.loads(canonical_json(self.events)),note_counts=dict(self.counts),truncated=self.truncated,
                emit_failures=self.emit_failures,original_classification_preserved=True,
                installed_source_qualified=False,producer_authenticated=False,whole_scope_complete=False)


def install_response_ids(relay,*,binding,key,version,gateway_image,context_provider,source_receipt_sha256,emit,include_stream=False):
    """One explicit instance mutation before serving; never a class/global patch."""
    module=sys.modules.get('serving_runtime.gateway.relay')
    if (gateway_image!=IMAGE_REFERENCE or type(module) is not types.ModuleType
            or type(relay) is not vars(module).get('Relay') or version not in VERSIONS
            or type(include_stream) is not bool or any(n in vars(relay) for n in ('relay','response_id_receipt'))):
        raise ValueError('SGLANG_RESPONSE_ID_RELAY_UNVERIFIED')
    original=vars(relay).get('_response_ids');cls=vars(module).get('_ResponseIds')
    if (type(original) is not cls or vars(original).get('_backend_kind')!='sglang'
            or type(vars(original).get('_items')) is not OrderedDict or vars(original)['_items']
            or any(n in vars(original) for n in ('note','pop'))):
        raise ValueError('SGLANG_RESPONSE_ID_RELAY_UNVERIFIED')
    _checked_code(module,RELAY_CANDIDATE_SHA256,('Relay.relay','Relay.response_id_receipt',
        '_ResponseIds.note','_ResponseIds.pop','response_id_receipt'))
    if include_stream:
        _checked_code(module,RELAY_CANDIDATE_SHA256,('Relay.relay_stream','Relay._chat_stream',
            'Relay._check_completion_data','_StreamResponseId.feed'))
    _checked_code(identity,IDENTITY_SHA256,('fingerprint',))
    _checked_code(inputs,INPUT_SHA256,('fingerprint',))
    observer=SglangOwnedResponseIds(original,binding=binding,key=key,version=version,
        context_provider=context_provider,source_receipt_sha256=source_receipt_sha256,emit=emit,include_stream=include_stream)
    relay._response_ids=observer
    return observer


def response_gateway_app_class(parent,*,on_installed=None,**selected):
    """Wrap only the already selected owned Gateway class before its startup."""
    from . import sglang_reuse_a_gateway_permits as permits
    if (type(parent) is not type or parent.__module__!=permits.__name__
            or parent.__name__!='OwnedSglangGatewayApp' or on_installed is not None and not callable(on_installed)):
        raise ValueError('SGLANG_RESPONSE_ID_GATEWAY_CLASS_UNVERIFIED')
    class ResponseObservedSglangGatewayApp(parent):
        def _init_request_flow_and_retention(self,config):
            result=super()._init_request_flow_and_retention(config)
            self._owned_response_ids=install_response_ids(self._relay,**selected)
            if on_installed is not None:on_installed(self._owned_response_ids)
            return result
    return ResponseObservedSglangGatewayApp
