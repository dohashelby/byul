"""Current selected Python body/file correspondence, stdlib only.

Reuses the source-pinned renderer provenance file reader supplied by bootstrap.
Never imports/invokes the selected function, follows __wrapped__, executes a
property, changes sys.modules or proves import/deployment policy approval.
"""
import hashlib
import re
import os
import sys
import time
import types

FILE_READER_SHA256='d306fb5fbe04bffa9dc239b59f1c99832d2c61702558f1a34bbc6eaf9982bfb2'
SCHEMA='guard-sglang-selected-source-body-file/1'
REASONS={'selected_body_unverified','selected_module_globals_unverified','selected_filename_unverified',
    'compiled_body_ambiguous','compiled_body_bound','body_digest_unverified','selected_body_file_mismatch',
    'selected_module_or_file_changed','current_process_unverified','source_read_unverified'}


def _hash(value):return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None


def compiled_body_digest(raw,filename,qualname,*,code_digest,optimize):
    if (type(raw) is not bytes or not 0<len(raw)<=4194304 or type(filename) is not str or not filename
            or type(qualname) is not str or not 0<len(qualname)<=512
            or re.fullmatch(r'[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*',qualname) is None
            or type(optimize) is not int or optimize not in (0,1,2) or not callable(code_digest)):
        raise ValueError('body_digest_unverified')
    work=[compile(raw,filename,'exec',dont_inherit=True,optimize=optimize)];matches=[];count=0
    while work:
        code=work.pop();count+=1
        if count>16384:raise ValueError('compiled_body_bound')
        if code.co_qualname==qualname:matches.append(code)
        work.extend(item for item in code.co_consts if type(item) is types.CodeType)
    if len(matches)!=1:raise ValueError('compiled_body_ambiguous')
    value=code_digest(matches[0])
    if not _hash(value):raise ValueError('body_digest_unverified')
    return value


def inspect_selected_source_body(body,*,module_name,qualname,expected_source_sha256,code_digest,context_reader,
        file_reader,module_table=None):
    """Read-only snapshot of an already selected underlying function.

    Caller pins this source and FILE_READER_SHA256 capability before use. An
    explicit module table is only EXAMPLE calibration and is labeled as such.
    This receipt is not execution: the existing body-return producer is separate.
    """
    if (type(module_name) is not str or re.fullmatch(r'(sglang|transformers)\.[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*',module_name) is None
            or type(qualname) is not str or not 0<len(qualname)<=512 or not _hash(expected_source_sha256)
            or not callable(code_digest) or not callable(context_reader)):
        raise ValueError('SGLANG_SOURCE_PROVENANCE_INTERFACE_UNVERIFIED')
    table=sys.modules if module_table is None else module_table
    if type(table) is not dict:raise ValueError('SGLANG_SOURCE_PROVENANCE_MODULE_TABLE_UNVERIFIED')
    result={'schema':SCHEMA,'module':module_name,'qualname':qualname,'expected_source_sha256':expected_source_sha256,
        'started_ns':time.monotonic_ns(),'finished_ns':None,'context_before':None,'context_after':None,
        'module_table_scope':'current_worker_sys_modules' if module_table is None else 'EXAMPLE_explicit_module_table',
        'selected_path_sha256':None,'source_file_identity':None,'source_sha256':None,'body_code_sha256':None,
        'compiled_body_code_sha256':None,'same_context':False,'selected_current_body_file_correspondence':False,
        'actual_body_execution_observed':False,'original_import_open_inode_verified':False,
        'dependency_closure_verified':False,'import_or_deployment_authorization_verified':False,
        'producer_authenticated':False,'whole_scope_complete':False,'gap':None}
    try:
        context=context_reader()
        if not file_reader._context(context) or context['pid']!=os.getpid() or os.name=='posix' and context['uid']!=os.geteuid():
            raise ValueError('current_process_unverified')
        result['context_before']=dict(context)
        if (type(body) is not types.FunctionType or body.__module__!=module_name or body.__qualname__!=qualname):
            raise ValueError('selected_body_unverified')
        module=table.get(module_name)
        if type(module) is not types.ModuleType or body.__globals__ is not vars(module):raise ValueError('selected_module_globals_unverified')
        filename=vars(module).get('__file__')
        if type(filename) is not str or body.__code__.co_filename!=filename:raise ValueError('selected_filename_unverified')
        raw,identity=file_reader._read_source(filename,expected_source_sha256)
        if hashlib.sha256(raw).hexdigest()!=expected_source_sha256:raise ValueError('source_read_unverified')
        compiled=compiled_body_digest(raw,filename,qualname,code_digest=code_digest,optimize=sys.flags.optimize)
        actual=code_digest(body.__code__)
        if not _hash(actual) or actual!=compiled:raise ValueError('selected_body_file_mismatch')
        final_raw,final_identity=file_reader._read_source(filename,expected_source_sha256)
        if (table.get(module_name) is not module or body.__globals__ is not vars(module)
                or vars(module).get('__file__')!=filename or body.__code__.co_filename!=filename
                or code_digest(body.__code__)!=actual or raw!=final_raw or identity!=final_identity):
            raise ValueError('selected_module_or_file_changed')
        result.update(selected_path_sha256=hashlib.sha256(filename.encode()).hexdigest(),source_file_identity=identity,
            source_sha256=hashlib.sha256(raw).hexdigest(),body_code_sha256=actual,compiled_body_code_sha256=compiled,
            selected_current_body_file_correspondence=True)
    except ValueError as error:
        reason=error.args[0] if type(error) is ValueError and len(error.args)==1 else None
        result['gap']=reason if type(reason) is str and reason in REASONS else 'source_read_unverified'
    except Exception:result['gap']='source_read_unverified'
    finally:
        try:
            final=context_reader()
            if not file_reader._context(final) or final['pid']!=os.getpid() or os.name=='posix' and final['uid']!=os.geteuid():
                raise ValueError
            result['context_after']=dict(final)
        except Exception:result['gap']='current_process_unverified'
        result['same_context']=result['context_before'] is not None and result['context_before']==result['context_after']
        if not result['same_context']:
            result['selected_current_body_file_correspondence']=False;result['gap']='current_process_unverified'
            for key in ('selected_path_sha256','source_file_identity','source_sha256','body_code_sha256','compiled_body_code_sha256'):
                result[key]=None
        result['finished_ns']=time.monotonic_ns()
    return result


def valid_snapshot(value,*,module_name,qualname,source_sha256,body_code_sha256,context,latest_ns):
    """Strict wire boundary. A missing/gap snapshot remains an observation gap."""
    keys={'schema','module','qualname','expected_source_sha256','started_ns','finished_ns','context_before','context_after',
        'module_table_scope','selected_path_sha256','source_file_identity','source_sha256','body_code_sha256',
        'compiled_body_code_sha256','same_context','selected_current_body_file_correspondence','actual_body_execution_observed',
        'original_import_open_inode_verified','dependency_closure_verified','import_or_deployment_authorization_verified',
        'producer_authenticated','whole_scope_complete','gap'}
    if value is None:return True
    if (type(value) is not dict or set(value)!=keys or value['schema']!=SCHEMA
            or value['module']!=module_name or value['qualname']!=qualname or value['expected_source_sha256']!=source_sha256
            or type(value['started_ns']) is not int or type(value['finished_ns']) is not int
            or not 0<=value['started_ns']<=value['finished_ns']<=latest_ns
            or type(value['module_table_scope']) is not str or value['module_table_scope'] not in
                ('current_worker_sys_modules','EXAMPLE_explicit_module_table')
            or type(value['same_context']) is not bool or type(value['selected_current_body_file_correspondence']) is not bool
            or value['gap'] is not None and (type(value['gap']) is not str or value['gap'] not in REASONS)
            or any(value[k] is not False for k in ('actual_body_execution_observed','original_import_open_inode_verified',
                'dependency_closure_verified','import_or_deployment_authorization_verified','producer_authenticated','whole_scope_complete'))):return False
    if value['selected_current_body_file_correspondence']:
        identity=value['source_file_identity']
        if (value['context_before']!=context or value['context_after']!=context or not value['same_context'] or value['gap'] is not None
                or value['source_sha256']!=source_sha256 or value['body_code_sha256']!=body_code_sha256
                or value['compiled_body_code_sha256']!=body_code_sha256 or not _hash(value['selected_path_sha256'])
                or type(identity) is not list or len(identity)!=9
                or any(type(v) is not int or not 0<=v<2**64 for v in identity)
                or identity[8]!=1 or identity[2]&0o022 or identity[2]&0o170000!=0o100000
                or not 0<identity[5]<=4194304):return False
    else:
        if value['gap'] is None:return False
        if any(value[k] is not None for k in ('selected_path_sha256','source_file_identity','source_sha256','body_code_sha256','compiled_body_code_sha256')):
            return False
        for key in ('context_before','context_after'):
            c=value[key]
            if c is not None and (type(c) is not dict or set(c)!=set(context)
                    or any(type(c[k]) is not type(context[k]) for k in context)
                    or any(not _hash(c[k]) for k in ('boot_sha256','time_offsets_sha256'))
                    or any(type(v) is int and not 0<=v<2**63 for v in c.values())):return False
    return True
