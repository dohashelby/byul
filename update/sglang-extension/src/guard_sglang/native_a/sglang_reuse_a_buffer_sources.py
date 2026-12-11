"""Exact preserved HTTP source candidates, independent of SGLang release.

Compilation never imports/executes Uvicorn or an engine. A public wheel/tag
match is not current image/process/loop qualification.
"""
from dataclasses import dataclass,field
from pathlib import Path,PurePosixPath
import hashlib,json,types

CATALOG_SHA256='7f14e3908b7b203470bd40e98b53ecad9e8b73b2c38805c6d7a20c5d649ddcd1'
METRICS_SHA256='c224517c891bf73b2eb1be20d55edfc95416d7938175932ba2bb9fa1ec31b93c'
TARGETS={'uvicorn.protocols.http.h11_impl':{'RequestResponseCycle.send':True,'H11Protocol.connection_lost':False},
    'uvicorn.protocols.http.httptools_impl':{'RequestResponseCycle.send':True,'HttpToolsProtocol.connection_lost':False},
    'uvicorn.protocols.http.flow_control':{'FlowControl.drain':True}}

@dataclass(frozen=True)
class SglangReuseABufferSite:
    version:str
    profile:str
    module:str
    point:str
    source_sha256:str
    source_bytes:int
    filename_sha256:str
    code_sha256:str
    coroutine:bool
    code:types.CodeType=field(repr=False,compare=False)

def _sha(raw):return hashlib.sha256(raw).hexdigest()

def _codes(raw,filename):
    result={}
    def visit(code):
        result.setdefault(code.co_qualname,[]).append(code)
        for child in code.co_consts:
            if type(child) is types.CodeType:visit(child)
    visit(compile(raw,filename,'exec',dont_inherit=True,optimize=0));return result

def compile_buffer_sites(version,originals,filenames,*,catalog_original,code_digest):
    if (type(version) is not str or version not in {'0.5.22','0.5.23'} or not callable(code_digest)
            or type(catalog_original) is not bytes or _sha(catalog_original)!=CATALOG_SHA256
            or type(originals) is not dict or set(originals)!=set(TARGETS)
            or type(filenames) is not dict or set(filenames)!=set(TARGETS)
            or any(type(raw) is not bytes or not 0<len(raw)<=131072 for raw in originals.values())
            or any(type(path) is not str or not 0<len(path)<=1024 or '\x00' in path or not PurePosixPath(path).is_absolute()
                for path in filenames.values())):
        raise ValueError('SGLANG_BUFFER_HTTP_SOURCE_INPUT_INVALID')
    catalog=json.loads(catalog_original);matches=[row for row in catalog['profiles']
        if all(_sha(originals[n])==pin['sha256'] and len(originals[n])==pin['bytes'] for n,pin in row['sources'].items())]
    if len(matches)!=1:raise ValueError('SGLANG_BUFFER_HTTP_SOURCE_UNMATCHED')
    selected=matches[0];sites=[]
    for module,points in TARGETS.items():
        codes=_codes(originals[module],filenames[module]);pin=selected['sources'][module]
        for point,coroutine in points.items():
            found=codes.get(point,[]);args=('self',) if point=='FlowControl.drain' else ('self','message') if point.endswith('.send') else ('self','exc')
            if (len(found)!=1 or found[0].co_argcount!=len(args) or found[0].co_kwonlyargcount!=0
                    or found[0].co_varnames[:len(args)]!=args or bool(found[0].co_flags&0x80)!=coroutine
                    or found[0].co_flags&(0x04|0x08|0x20|0x200)):
                raise ValueError('SGLANG_BUFFER_HTTP_SOURCE_ABI_UNSUPPORTED')
            code=found[0];sites.append(SglangReuseABufferSite(version,selected['uvicorn_profile'],module,point,
                pin['sha256'],pin['bytes'],_sha(filenames[module].encode()),code_digest(code),coroutine,code))
    return tuple(sites)

def buffer_source_bundle(prepared):
    """Reuse immutable utility bytes only; never configure its vLLM observer."""
    from guard.adapters.vllm_file_read_sensor import dependency
    from guard.adapters import vllm_stream_buffer_sensor as utility
    from .sglang_reuse_a_input_preparation import validate_session,input_source_bundle
    validate_session(prepared)
    if prepared['slot']!='req08' or type(prepared.get('cohort_selection_scopes')) is not dict:
        raise ValueError('SGLANG_BUFFER_HTTP_SELECTED_COHORT_REQUIRED')
    root=Path(__file__).parent;assets=dict(input_source_bundle())
    for name in ('sglang_reuse_a_buffer_sources.py','sglang_reuse_a_buffer_sensor.py'):
        assets['owned_a/'+name]=dependency(root/name,None)
    assets['owned_a/assets/sglang_reuse_a_buffer_uvicorn_sources.json']=dependency(root/'assets/sglang_reuse_a_buffer_uvicorn_sources.json',CATALOG_SHA256)
    assets['owned_a/guard_immutable_stream_metrics.py']=dependency(Path(utility.__file__),METRICS_SHA256)
    return dict(assets=assets,asset_metadata={n:dict(bytes=len(raw),sha256=_sha(raw)) for n,raw in assets.items()},
        utility_only=('attrs','integer','transport_metrics'),vllm_observer_configured=False,source_selector_replaced=False,
        actual_installed_protocol_or_loop_verified=False,installed=False,producer_authenticated=False,whole_scope_complete=False)
