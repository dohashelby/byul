"""Read-only provenance of an already selected, never invoked renderer.

No Transformers/Jinja/engine import, renderer invocation or profile callback
installation. The SGLang consumer must separately observe this exact function's
call/return, selected template and request. Source equality alone is not a
sandbox, imported-dependency or policy-effect qualification.
"""
import hashlib
import os
from pathlib import Path
import stat
import sys
import time
import types

SELECTED_MODULE='transformers.tokenization_utils_base'
SELECTED_QUALNAME='PreTrainedTokenizerBase.apply_chat_template'
REASONS=frozenset('SGLANG_RENDERER_'+s for s in (
    'POSIX_SOURCE_READER_REQUIRED','SOURCE_PATH_UNVERIFIED','SOURCE_FILE_UNVERIFIED','SOURCE_BYTES_OR_IDENTITY_UNVERIFIED',
    'EXACT_BODY_UNOBSERVED_OR_AMBIGUOUS','CODE_BOUND_REACHED','CODE_DIGEST_UNVERIFIED',
    'EXACT_FUNCTION_UNVERIFIED','LOADED_MODULE_UNVERIFIED','LOADED_FILENAME_UNVERIFIED',
    'LOADED_BODY_MISMATCH','FINAL_IDENTITY_UNVERIFIED','CURRENT_PROCESS_UNVERIFIED'))


def _hash(value):return type(value) is str and len(value)==64 and all(c in '0123456789abcdef' for c in value)
def _stamp(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink]


def _context(value):
    return (type(value) is dict and set(value)=={'pid','start_ticks','uid','boot_sha256','pid_namespace','time_namespace','time_offsets_sha256'}
        and all(type(value[k]) is int and 0<value[k]<2**63 for k in ('pid','start_ticks','pid_namespace','time_namespace'))
        and type(value['uid']) is int and 0<=value['uid']<2**63
        and all(_hash(value[k]) for k in ('boot_sha256','time_offsets_sha256')))


def compiled_function_digest(raw,filename,*,code_digest,optimize):
    """Compile approved bytes without exec/import; choose one exact code body."""
    if type(raw) is not bytes or not 0<len(raw)<=4194304 or type(filename) is not str or not filename:
        raise ValueError('SGLANG_RENDERER_SOURCE_INPUT_UNVERIFIED')
    if type(optimize) is not int or optimize not in (0,1,2) or not callable(code_digest):
        raise ValueError('SGLANG_RENDERER_CODE_INTERFACE_UNVERIFIED')
    root=compile(raw,filename,'exec',dont_inherit=True,optimize=optimize)
    work=[root];selected=[];count=0
    while work:
        code=work.pop();count+=1
        if count>16384:raise ValueError('SGLANG_RENDERER_CODE_BOUND_REACHED')
        if code.co_qualname==SELECTED_QUALNAME:selected.append(code)
        work.extend(v for v in code.co_consts if type(v) is types.CodeType)
    if len(selected)!=1:raise ValueError('SGLANG_RENDERER_EXACT_BODY_UNOBSERVED_OR_AMBIGUOUS')
    digest=code_digest(selected[0])
    if not _hash(digest):raise ValueError('SGLANG_RENDERER_CODE_DIGEST_UNVERIFIED')
    return digest


def _read_source(path,expected_sha256):
    if os.name!='posix' or not hasattr(os,'O_NOFOLLOW'):
        raise ValueError('SGLANG_RENDERER_POSIX_SOURCE_READER_REQUIRED')
    path=Path(path)
    if (not path.is_absolute() or path.suffix!='.py' or len(str(path))>4096
            or any(p.is_symlink() for p in (path,*path.parents))):
        raise ValueError('SGLANG_RENDERER_SOURCE_PATH_UNVERIFIED')
    parents=[(p,_stamp(p.stat())) for p in path.parents]
    before=path.stat();descriptor=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(descriptor,'rb') as stream:
        opened=os.fstat(stream.fileno())
        if (not stat.S_ISREG(opened.st_mode) or opened.st_mode&0o022 or opened.st_nlink!=1
                or not 0<opened.st_size<=4194304):
            raise ValueError('SGLANG_RENDERER_SOURCE_FILE_UNVERIFIED')
        raw=stream.read(4194305);after=os.fstat(stream.fileno())
    if (len(raw)!=opened.st_size or hashlib.sha256(raw).hexdigest()!=expected_sha256
            or any(_stamp(s)!=_stamp(opened) for s in (before,after,path.stat()))
            or any(_stamp(p.stat())!=stamp for p,stamp in parents)):
        raise ValueError('SGLANG_RENDERER_SOURCE_BYTES_OR_IDENTITY_UNVERIFIED')
    return raw,_stamp(opened)


def inspect_selected_renderer(renderer,*,expected_source_sha256,code_digest,context_reader,module_table=None):
    """Called in the actual worker with its already selected underlying body.

    code_digest/context_reader must be the independently source-checked private
    helper capabilities supplied by bootstrap. This function does not certify
    its own caller, approved digest, helper or journal transport.
    """
    if not _hash(expected_source_sha256) or not callable(code_digest) or not callable(context_reader):
        raise ValueError('SGLANG_RENDERER_APPROVAL_OR_HELPER_MISSING')
    started=time.monotonic_ns()
    result={'schema':'guard-sglang-selected-renderer-provenance/1','started_ns':started,'finished_ns':None,
        'module':SELECTED_MODULE,'qualname':SELECTED_QUALNAME,'expected_source_sha256':expected_source_sha256,
        'source_sha256':None,'source_file_identity':None,'body_code_sha256':None,'compiled_body_code_sha256':None,
        'context_before':None,'context_after':None,'same_context':False,'source_and_compiled_body_match':False,
        'module_table_scope':'current_worker_sys_modules' if module_table is None else 'EXAMPLE_explicit_module_table',
        'actual_renderer_called':False,'selected_template_or_request_verified':False,
        'sandbox_dependency_or_policy_verified':False,'producer_authenticated':False,'whole_scope_complete':False,'gap':None}
    # Injection is only an explicit own-test module table. Production omits it
    # and reads current sys.modules; no table/global module is ever changed.
    table=sys.modules if module_table is None else module_table
    if type(table) is not dict:raise ValueError('SGLANG_RENDERER_MODULE_TABLE_INVALID')
    try:
        context=context_reader()
        if (not _context(context) or context['pid']!=os.getpid()
                or os.name=='posix' and context['uid']!=os.geteuid()):
            raise ValueError('SGLANG_RENDERER_CURRENT_PROCESS_UNVERIFIED')
        result['context_before']=dict(context)
        if (type(renderer) is not types.FunctionType or renderer.__module__!=SELECTED_MODULE
                or renderer.__qualname__!=SELECTED_QUALNAME):
            raise ValueError('SGLANG_RENDERER_EXACT_FUNCTION_UNVERIFIED')
        module=table.get(SELECTED_MODULE)
        if type(module) is not types.ModuleType or renderer.__globals__ is not vars(module):
            raise ValueError('SGLANG_RENDERER_LOADED_MODULE_UNVERIFIED')
        filename=vars(module).get('__file__')
        if type(filename) is not str or renderer.__code__.co_filename!=filename:
            raise ValueError('SGLANG_RENDERER_LOADED_FILENAME_UNVERIFIED')
        raw,identity=_read_source(filename,expected_source_sha256)
        compiled=compiled_function_digest(raw,filename,code_digest=code_digest,optimize=sys.flags.optimize)
        actual=code_digest(renderer.__code__)
        if not _hash(actual) or actual!=compiled:raise ValueError('SGLANG_RENDERER_LOADED_BODY_MISMATCH')
        # Recheck both selected function/global identity and source after the
        # compilation, not merely its pre-compilation path/size declaration.
        final_raw,final_identity=_read_source(filename,expected_source_sha256)
        if (table.get(SELECTED_MODULE) is not module or renderer.__globals__ is not vars(module)
                or vars(module).get('__file__')!=filename or renderer.__code__.co_filename!=filename
                or code_digest(renderer.__code__)!=actual
                or final_raw!=raw or final_identity!=identity):
            raise ValueError('SGLANG_RENDERER_FINAL_IDENTITY_UNVERIFIED')
        result.update(source_sha256=hashlib.sha256(raw).hexdigest(),source_file_identity=identity,
            body_code_sha256=actual,compiled_body_code_sha256=compiled,source_and_compiled_body_match=True)
    except ValueError as error:
        # Only our fixed reasons are exposed, never exception/source/path text.
        reason=error.args[0] if type(error) is ValueError and len(error.args)==1 else None
        result['gap']=reason if type(reason) is str and reason in REASONS else 'SGLANG_RENDERER_OBSERVATION_UNAVAILABLE'
    except Exception:result['gap']='SGLANG_RENDERER_OBSERVATION_UNAVAILABLE'
    finally:
        try:
            context=context_reader()
            if (not _context(context) or context['pid']!=os.getpid()
                    or os.name=='posix' and context['uid']!=os.geteuid()):raise ValueError
            result['context_after']=dict(context)
        except Exception:result['gap']='SGLANG_RENDERER_FINAL_CONTEXT_UNAVAILABLE'
        result['same_context']=type(result['context_before']) is dict and result['context_before']==result['context_after']
        if not result['same_context']:result['source_and_compiled_body_match']=False;result['gap']='SGLANG_RENDERER_CURRENT_PROCESS_UNVERIFIED'
        result['finished_ns']=time.monotonic_ns()
    return result
