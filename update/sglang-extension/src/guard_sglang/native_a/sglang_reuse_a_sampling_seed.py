"""Actual fixed-source seed-helper entry/return, never tensor values.

Finite original Python functions only; no invocation, wrapping, synchronization
or tensor lifetime extension. A compiled path without these events stays a gap.
"""
import ast,dis,os,threading,time,types
import stat,re
from pathlib import Path,PurePosixPath
from copy import deepcopy
from dataclasses import dataclass,field
from .sglang_reuse_a_sampling_worker import _verify_loaded_sampling_function,SglangReuseASamplingRowBinding
from .sglang_reuse_a_sampling_processing import processing_source_release,MODULE
from .sglang_reuse_a_send_wait import canonical_json,sha256_hex,_hash
from .sglang_reuse_a_recording_context import _context,_integer

HELPERS={'sampling_from_probs_torch':('sampling_seed',1),
         'top_k_top_p_min_p_sampling_from_probs_torch':('sampling_seed',5),
         'multinomial_with_seed':('seed',1)}
PARENTS=('Sampler._sample_from_probs','Sampler._sample_from_logprobs','Sampler._sample_from_logits')


def probe_seed_runtime_sources(sites,*,runtime_module,scope_sha256,context_provider,code_digest):
    """Read only existing export/code/public-library metadata in this process.

    Main runs this on the approved current worker, before selecting a new
    wrapper-argument ABI. No torch import, invocation, closure/argument/tensor
    inspection or qualification is performed. Actual source inputs may be
    absent: dispatch metadata must not manufacture them.
    """
    if (type(sites) is not tuple or not 1<=len(sites)<=3 or any(type(s) is not SglangReuseASeedSite for s in sites)
            or len({s.version for s in sites})!=1 or not _hash(scope_sha256)
            or type(runtime_module) is not types.ModuleType or vars(runtime_module).get('__name__')!='torch'
            or not callable(context_provider) or not callable(code_digest)):
        raise ValueError('SGLANG_SEED_RUNTIME_PROBE_INPUT_INVALID')
    context=context_provider()
    if (not _context(context) or context['pid']!=os.getpid() or not hasattr(os,'getuid')
            or context['uid']!=os.getuid()):raise ValueError('SGLANG_SEED_RUNTIME_PROBE_CONTEXT_INVALID')
    processing_source_release(sites[0].version)
    module_path=vars(runtime_module).get('__file__')
    if type(module_path) is not str or not Path(module_path).is_absolute():
        raise ValueError('SGLANG_SEED_RUNTIME_PROBE_LIBRARY_ROOT_INVALID')
    root=Path(module_path).parent
    if any(p.is_symlink() for p in (root,*root.parents)):raise ValueError('SGLANG_SEED_RUNTIME_PROBE_LIBRARY_ROOT_INVALID')
    cache={};records=[];gaps=set()
    def identity(value):return (value.st_dev,value.st_ino,value.st_mode,value.st_uid,value.st_gid,value.st_size,value.st_mtime_ns,value.st_ctime_ns)
    def read(path):
        if path in cache:return cache[path]
        if (not hasattr(os,'O_NOFOLLOW') or path.suffix!='.py' or any(p.is_symlink() for p in (path,*path.parents))):
            raise ValueError('source_unavailable')
        relative=path.relative_to(root)
        if '..' in relative.parts:raise ValueError('source_unavailable')
        before=path.lstat()
        if (not stat.S_ISREG(before.st_mode) or before.st_uid not in {0,context['uid']}
                or stat.S_IMODE(before.st_mode)&0o022 or not 0<before.st_size<=1024*1024):raise ValueError('source_unavailable')
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as stream:
            opened=os.fstat(stream.fileno());raw=stream.read(1024*1024+1);after=os.fstat(stream.fileno())
        if len(raw)!=opened.st_size or len({identity(v) for v in (before,opened,after,path.lstat())})!=1:
            raise ValueError('source_unavailable')
        value=(raw,dict(relative_path=relative.as_posix(),source_sha256=sha256_hex(raw),bytes=len(raw),
            file_identity=list(identity(opened)),stable_during_probe=True))
        cache[path]=value;return value
    for site in sites:
        if (type(site.wrapper_codes) is not tuple or type(site.wrapper_code_sha256) is not tuple
                or len(site.wrapper_codes)!=len(site.wrapper_code_sha256) or len(site.wrapper_codes)>2
                or any(not _hash(v) for v in site.wrapper_code_sha256)):
            raise ValueError('SGLANG_SEED_RUNTIME_PROBE_SITE_INVALID')
        for index,code in enumerate(site.wrapper_codes):
            row=dict(point=site.point,wrapper_index=index,code_sha256=None,public_source=None,
                loaded_code_matches_public_source=False,argument_abi=None)
            try:
                if type(code) is not types.CodeType or code_digest(code)!=site.wrapper_code_sha256[index]:raise ValueError('source_unavailable')
                row['code_sha256']=site.wrapper_code_sha256[index]
                path=Path(code.co_filename)
                if not path.is_absolute():raise ValueError('source_unavailable')
                raw,metadata=read(path);row['public_source']=metadata;found=[]
                def visit(candidate):
                    if candidate.co_qualname==code.co_qualname and candidate.co_firstlineno==code.co_firstlineno:found.append(candidate)
                    for child in candidate.co_consts:
                        if type(child) is types.CodeType:visit(child)
                visit(compile(raw,str(path),'exec',dont_inherit=True,optimize=0))
                if len(found)!=1 or code_digest(found[0])!=row['code_sha256']:raise ValueError('source_unavailable')
                row['loaded_code_matches_public_source']=True
                generic=(code.co_argcount==0 and code.co_kwonlyargcount==0 and code.co_flags&0x0c==0x0c
                    and not code.co_flags&(0x20|0x80|0x200))
                row['argument_abi']=dict(positional_count=code.co_argcount,keyword_only_count=code.co_kwonlyargcount,
                    variadic_positional=bool(code.co_flags&0x04),variadic_keyword=bool(code.co_flags&0x08),
                    variadic_names=list(code.co_varnames[:2]) if generic else None,
                    generic_variadic_signature=generic,argument_values_read=False)
                if not generic:gaps.add('seed_wrapper_argument_abi_not_prepared')
            except Exception:
                gaps.add('seed_wrapper_current_public_source_unverified')
            records.append(row)
    if not records:gaps.add('seed_export_has_no_observed_python_wrapper')
    return dict(schema='guard-sglang-seed-runtime-source-probe/1',version=sites[0].version,scope_sha256=scope_sha256,
        context=dict(context),observed_wrappers=records,gaps=sorted(gaps),data_origin='DECLARED',
        wrapper_argument_reader_implemented=False,approved_image_source_verified=False,
        seed_argument_verified=False,seed_values_verified=False,device_completion_verified=False,
        producer_authenticated=False,whole_scope_complete=False)


def review_seed_runtime_source_probe(value,sites,*,version,context,scope_sha256):
    """Closed current-cohort diagnostic only; never argument/source authority."""
    flags={'wrapper_argument_reader_implemented','approved_image_source_verified','seed_argument_verified',
        'seed_values_verified','device_completion_verified','producer_authenticated','whole_scope_complete'}
    keys={'schema','version','scope_sha256','context','observed_wrappers','gaps','data_origin',*flags}
    def invalid():raise ValueError('SGLANG_SEED_RUNTIME_SOURCE_RECORD_INVALID')
    if (type(value) is not dict or set(value)!=keys or value['schema']!='guard-sglang-seed-runtime-source-probe/1'
            or value['version']!=version or value['scope_sha256']!=scope_sha256 or not _hash(scope_sha256)
            or not _context(context) or value['context']!=context or value['data_origin']!='DECLARED'
            or any(value[k] is not False for k in flags) or type(value['gaps']) is not list
            or any(type(g) is not str for g in value['gaps']) or value['gaps']!=sorted(set(value['gaps']))):invalid()
    expected=[(site.point,index,digest) for site in sites for index,digest in enumerate(site.wrapper_code_sha256)]
    rows=value['observed_wrappers'];gaps=set()
    if type(rows) is not list or len(rows)!=len(expected) or len(rows)>6:invalid()
    for row,(point,index,digest) in zip(rows,expected):
        if (type(row) is not dict or set(row)!={'point','wrapper_index','code_sha256','public_source','loaded_code_matches_public_source','argument_abi'}
                or row['point']!=point or type(row['wrapper_index']) is not int or row['wrapper_index']!=index
                or row['code_sha256'] not in (None,digest) or type(row['loaded_code_matches_public_source']) is not bool):invalid()
        source=row['public_source'];abi=row['argument_abi'];matched=row['loaded_code_matches_public_source']
        if source is not None:
            if (type(source) is not dict or set(source)!={'relative_path','source_sha256','bytes','file_identity','stable_during_probe'}
                    or type(source['relative_path']) is not str or re.fullmatch('[A-Za-z0-9_./-]{1,240}',source['relative_path']) is None
                    or PurePosixPath(source['relative_path']).is_absolute() or '..' in PurePosixPath(source['relative_path']).parts
                    or not source['relative_path'].endswith('.py') or not _hash(source['source_sha256'])
                    or type(source['bytes']) is not int or not 0<source['bytes']<=1024*1024
                    or source['stable_during_probe'] is not True or type(source['file_identity']) is not list
                    or len(source['file_identity'])!=8 or any(not _integer(n) for n in source['file_identity'])
                    or source['file_identity'][5]!=source['bytes'] or not stat.S_ISREG(source['file_identity'][2])
                    or stat.S_IMODE(source['file_identity'][2])&0o022 or source['file_identity'][3] not in {0,context['uid']}):invalid()
        if matched:
            if (source is None or row['code_sha256']!=digest or type(abi) is not dict
                    or set(abi)!={'positional_count','keyword_only_count','variadic_positional','variadic_keyword','variadic_names','generic_variadic_signature','argument_values_read'}
                    or any(type(abi[k]) is not int or not 0<=abi[k]<=256 for k in ('positional_count','keyword_only_count'))
                    or any(type(abi[k]) is not bool for k in ('variadic_positional','variadic_keyword','generic_variadic_signature'))
                    or abi['argument_values_read'] is not False):invalid()
            generic=abi['generic_variadic_signature'];names=abi['variadic_names']
            if generic:
                if (abi['positional_count']!=0 or abi['keyword_only_count']!=0 or not abi['variadic_positional'] or not abi['variadic_keyword']
                        or type(names) is not list or len(names)!=2
                        or any(type(n) is not str or re.fullmatch('[A-Za-z_][A-Za-z0-9_]{0,127}',n) is None for n in names)
                        or len(set(names))!=2):invalid()
            else:
                if names is not None:invalid()
                gaps.add('seed_wrapper_argument_abi_not_prepared')
        else:
            if abi is not None:invalid()
            gaps.add('seed_wrapper_current_public_source_unverified')
    if not rows:gaps.add('seed_export_has_no_observed_python_wrapper')
    if value['gaps']!=sorted(gaps):invalid()
    return deepcopy(value)


@dataclass(frozen=True)
class SglangReuseASeedParent:
    point:str
    code_sha256:str
    calls:tuple
    code:types.CodeType=field(repr=False)


@dataclass(frozen=True)
class SglangReuseASeedSite:
    version:str
    point:str
    source_sha256:str
    code_sha256:str
    returns:tuple
    parents:tuple
    wrapper_code_sha256:tuple
    code:types.CodeType=field(repr=False)
    wrapper_codes:tuple=field(repr=False)
    module:str=MODULE


def _parent_call_offsets(raw,code,point,helper):
    cls=next(n for n in ast.parse(raw).body if type(n) is ast.ClassDef and n.name=='Sampler')
    method=next(n for n in cls.body if type(n) is ast.FunctionDef and n.name==point.split('.')[1])
    argument,index=HELPERS[helper];nodes=[]
    for node in ast.walk(method):
        if type(node) is not ast.Call or type(node.func) is not ast.Name or node.func.id!=helper:continue
        seed=(node.args[index] if len(node.args)>index else next((k.value for k in node.keywords if k.arg==argument),None))
        if (type(seed) is not ast.Attribute or seed.attr!='sampling_seed' or type(seed.value) is not ast.Name
                or seed.value.id!='sampling_info'):raise ValueError('SGLANG_SEED_ARGUMENT_SOURCE_UNSUPPORTED')
        nodes.append(node)
    result=[];instructions=list(dis.get_instructions(code))
    for index,ins in enumerate(instructions[:-1]):
        if ins.opname not in {'CALL','CALL_KW'}:continue
        p=ins.positions
        matched=[n for n in nodes if (p.lineno,p.end_lineno,p.col_offset,p.end_col_offset)==
            (n.lineno,n.end_lineno,n.col_offset,n.end_col_offset)]
        if len(matched)==1:result.append((ins.offset,instructions[index+1].offset))
    if len(result)!=len(nodes):raise ValueError('SGLANG_SEED_PARENT_CALL_ABI_UNSUPPORTED')
    return tuple(result)


def prepare_seed_site(original,parents,*,version,point,source_path,code_digest):
    if point not in HELPERS or type(parents) is not dict or set(parents)!=set(PARENTS):
        raise ValueError('SGLANG_SEED_SOURCE_SELECTION_INVALID')
    pin=processing_source_release(version);wrappers=[];seen=set();inner=original
    for _ in range(3):
        if type(inner) is not types.FunctionType or id(inner) in seen:raise ValueError('SGLANG_SEED_WRAPPER_ABI_UNSUPPORTED')
        seen.add(id(inner));next_function=vars(inner).get('__wrapped__')
        if next_function is None:break
        if len(wrappers)>=2:raise ValueError('SGLANG_SEED_WRAPPER_ABI_UNSUPPORTED')
        wrappers.append(inner.__code__);inner=next_function
    raw,digest=_verify_loaded_sampling_function(inner,pin=pin,point=point,source_path=source_path,code_digest=code_digest)
    selected=[]
    for name,function in parents.items():
        _,parent_digest=_verify_loaded_sampling_function(function,pin=pin,point=name,source_path=source_path,code_digest=code_digest)
        calls=_parent_call_offsets(raw,function.__code__,name,point)
        if calls:selected.append(SglangReuseASeedParent(name,parent_digest,calls,function.__code__))
    returns=tuple(i.offset for i in dis.get_instructions(inner.__code__) if i.opname in {'RETURN_VALUE','RETURN_CONST'})
    if not selected or not returns:raise ValueError('SGLANG_SEED_SITE_ABI_UNSUPPORTED')
    return SglangReuseASeedSite(version,point,pin['sha256'],digest,returns,tuple(selected),
        tuple(code_digest(c) for c in wrappers),inner.__code__,tuple(wrappers))


def seed_site_descriptor(site):
    return dict(version=site.version,point=site.point,module=site.module,source_sha256=site.source_sha256,
        code_sha256=site.code_sha256,returns=list(site.returns),wrapper_code_sha256=list(site.wrapper_code_sha256),
        parents=[dict(point=p.point,code_sha256=p.code_sha256,calls=[list(c) for c in p.calls]) for p in site.parents],
        producer_authenticated=False)


def seed_site_from_descriptor(value,*,version):
    pin=processing_source_release(version)
    if (type(value) is not dict or set(value)!={'version','point','module','source_sha256','code_sha256','returns',
            'wrapper_code_sha256','parents','producer_authenticated'} or value['version']!=version
            or type(value['point']) is not str or value['point'] not in HELPERS or value['module']!=MODULE
            or value['source_sha256']!=pin['sha256'] or not _hash(value['code_sha256'])
            or value['producer_authenticated'] is not False or type(value['returns']) is not list
            or not 1<=len(value['returns'])<=16 or any(not _integer(v) for v in value['returns'])
            or len(set(value['returns']))!=len(value['returns']) or type(value['wrapper_code_sha256']) is not list
            or len(value['wrapper_code_sha256'])>2 or any(not _hash(v) for v in value['wrapper_code_sha256'])
            or type(value['parents']) is not list or not 1<=len(value['parents'])<=3):
        raise ValueError('SGLANG_SEED_SITE_INVALID')
    parents=[];seen=set()
    for parent in value['parents']:
        if (type(parent) is not dict or set(parent)!={'point','code_sha256','calls'} or type(parent['point']) is not str
                or parent['point'] not in PARENTS or parent['point'] in seen or not _hash(parent['code_sha256'])
                or type(parent['calls']) is not list or not 1<=len(parent['calls'])<=8
                or any(type(c) is not list or len(c)!=2 or any(not _integer(v) for v in c) or c[0]>=c[1] for c in parent['calls'])
                or len({c[0] for c in parent['calls']})!=len(parent['calls'])):
            raise ValueError('SGLANG_SEED_PARENT_DESCRIPTOR_INVALID')
        seen.add(parent['point']);parents.append(SglangReuseASeedParent(parent['point'],parent['code_sha256'],tuple(tuple(c) for c in parent['calls']),None))
    return SglangReuseASeedSite(version,value['point'],pin['sha256'],value['code_sha256'],tuple(value['returns']),
        tuple(parents),tuple(value['wrapper_code_sha256']),None,())


class SglangReuseASeedHelperObserver:
    def __init__(self,sites,*,forward_site,tensor_class,binding_provider,fields,object_fingerprint,context_provider,emit,max_events=256):
        if (type(sites) is not tuple or not 1<=len(sites)<=3 or len({s.point for s in sites})!=len(sites)
                or any(type(s) is not SglangReuseASeedSite or type(s.code) is not types.CodeType for s in sites)
                or len({s.code for s in sites})!=len(sites) or len({s.version for s in sites})!=1
                or not isinstance(tensor_class,type) or not all(callable(v) for v in
                    (binding_provider,fields,object_fingerprint,context_provider,emit))
                or type(max_events) is not int or not 1<=max_events<=1024):raise ValueError('SGLANG_SEED_OBSERVER_DEPENDENCY_INVALID')
        from .sglang_reuse_a_sampling_processing import SglangReuseASamplingProcessingSite
        if (type(forward_site) is not SglangReuseASamplingProcessingSite or type(forward_site.code) is not types.CodeType
                or forward_site.version!=sites[0].version):raise ValueError('SGLANG_SEED_FORWARD_SITE_INVALID')
        for site in sites:seed_site_from_descriptor(seed_site_descriptor(site),version=site.version)
        self.sites={s.code:s for s in sites};self.version=sites[0].version;self.forward=forward_site;self.tensor=tensor_class
        self.bindings=binding_provider;self.fields=fields;self.object_id=object_fingerprint;self.context=context_provider;self.emit=emit
        self.pid=os.getpid();self.maximum=max_events;self.count=0;self.pending={};self.lock=threading.RLock()
        self.dispatch_sites={parent.code for s in sites for parent in s.parents}
        self.dispatch_count=0

    def dispatched(self,code,offset,callee,frame):
        """Actual finite parent/export selection, not a seed argument proof.

        A compiled wrapper may bypass the original Python body. Observe which
        already verified finite export is called without examining its args,
        returned tensor, wrapper closure or engine state. Missing inner events
        never prove compilation, completion or correct seed consumption.
        """
        if self.pid!=os.getpid() or frame.f_code is not code or type(callee) is not types.FunctionType:return
        for site in self.sites.values():
            parents=[p for p in site.parents if p.code is code and any(start==offset for start,end in p.calls)]
            if len(parents)!=1 or frame.f_globals.get(site.point) is not callee:continue
            current=callee
            valid=True
            for wrapper in site.wrapper_codes:
                if type(current) is not types.FunctionType or current.__code__ is not wrapper:
                    valid=False;break
                current=vars(current).get('__wrapped__')
            if not valid or type(current) is not types.FunctionType or current.__code__ is not site.code:continue
            if not site.wrapper_codes and callee.__globals__ is not frame.f_globals:continue
            # Reuse the existing real forward-info/Req witness validation. No
            # argument from the CALL stack or opaque tensor is inspected.
            bound=self._bound(site,types.SimpleNamespace(f_back=frame),read_seed=False)
            if bound is None:continue
            context,rows,info_ref,kind,ref,parent_frame,parent,call=bound
            if call!=offset:continue
            with self.lock:
                for row in rows:
                    if (self.dispatch_count>=self.maximum or not _integer(row.row_index) or row.row_index>=64
                            or any(not _hash(getattr(row,k)) for k in ('scope_sha256','native_request_hmac_sha256',
                                'membership_record_sha256','source_receipt_sha256'))):continue
                    self.dispatch_count+=1
                    self.emit('SEED_DISPATCH',dict(schema='guard-sglang-seed-helper-dispatch/1',version=site.version,
                        point=site.point,module=MODULE,source_sha256=site.source_sha256,code_sha256=site.code_sha256,
                        parent_point=parent.point,parent_code_sha256=parent.code_sha256,parent_call_offset=offset,
                        export_code_sha256=site.wrapper_code_sha256[0] if site.wrapper_codes else site.code_sha256,
                        wrapper_depth=len(site.wrapper_codes),sequence=self.dispatch_count,context=dict(context),
                        monotonic_ns=time.monotonic_ns(),thread_id=threading.get_native_id(),row_index=row.row_index,
                        scope_sha256=row.scope_sha256,native_request_hmac_sha256=row.native_request_hmac_sha256,
                        membership_record_sha256=row.membership_record_sha256,source_receipt_sha256=row.source_receipt_sha256,
                        sampling_info_object_hmac_sha256=info_ref,seed_argument_verified=False,
                        helper_body_entry_inferred=False,wrapper_source_qualified=False,seed_values_verified=False,
                        device_completion_verified=False,producer_authenticated=False,whole_scope_complete=False))

    def _bound(self,site,frame,*,read_seed=True):
        context=self.context()
        if self.pid!=os.getpid() or not _context(context) or context['pid']!=os.getpid():return None
        current=frame.f_back;parents={p.code:p for p in site.parents}
        for _ in range(8):
            if current is None:return None
            parent=parents.get(current.f_code)
            if parent is not None:break
            if current.f_code not in site.wrapper_codes:return None
            current=current.f_back
        else:return None
        call=next((start for start,end in parent.calls if start<=current.f_lasti<end),None)
        if call is None:return None
        # Private source/Req membership admission occurs before argument access.
        bound=self.bindings(site,current,self.forward)
        if type(bound) is not tuple or len(bound)!=2:return None
        rows,info=bound
        if type(rows) is not tuple or not 1<=len(rows)<=64:return None
        context_sha=sha256_hex(canonical_json(context))
        if any(type(r) is not SglangReuseASamplingRowBinding or r.context_sha256!=context_sha for r in rows):return None
        kind,ref='unobserved',None
        if read_seed:
            data=self.fields(info)
            if type(data) is not dict:return None
            kind,ref=self._reference(data.get('sampling_seed'),present='sampling_seed' in data)
        info_ref=self.object_id(info)
        if not _hash(info_ref):return None
        return context,rows,info_ref,kind,ref,id(current),parent,call

    def _reference(self,value,*,present=True):
        if not present:return 'absent',None
        if value is None:return 'none',None
        if type(value) is not self.tensor:return 'unsupported',None
        ref=self.object_id(value)
        return ('tensor',ref) if _hash(ref) else ('unsupported',None)

    def started(self,code,offset,frame):
        site=self.sites.get(code)
        if site is None or frame.f_code is not code:return
        bound=self._bound(site,frame)
        if bound is None:return
        context,rows,info_ref,parent_kind,parent_ref,parent_frame,parent,call=bound
        local=frame.f_locals;argument=HELPERS[site.point][0]
        kind,ref=self._reference(local.get(argument),present=argument in local)
        active=dict(rows=rows,info=info_ref,kind=kind,ref=ref,parent_kind=parent_kind,parent_ref=parent_ref,
            parent_frame=parent_frame,parent=parent,call=call,operation=sha256_hex(os.urandom(32)))
        key=(threading.get_native_id(),id(frame))
        with self.lock:
            # PY_UNWIND is not a local event in CPython3.12. Never enable global
            # exception events. A missing return remains incomplete in the raw
            # journal; reuse/eviction only bounds private metadata, not tensors.
            stale=self.pending.pop(key,None)
            if len(self.pending)>=64:self.pending.pop(next(iter(self.pending)));stale=True
            if stale is not None:
                self.emit('SEED_GAP',dict(point=site.point,code='SEED_HELPER_PRIOR_RETURN_UNOBSERVED',producer_authenticated=False))
            self.pending[key]=active;self._write(site,active,context,offset,'ENTER')

    def returned(self,code,offset,frame):
        site=self.sites.get(code)
        if site is None or frame.f_code is not code or offset not in site.returns:return
        key=(threading.get_native_id(),id(frame))
        with self.lock:active=self.pending.pop(key,None)
        if active is None:return
        bound=self._bound(site,frame)
        if bound is None:return
        context,rows,info_ref,parent_kind,parent_ref,parent_frame,parent,call=bound
        if (rows!=active['rows'] or info_ref!=active['info'] or parent_frame!=active['parent_frame']
                or parent is not active['parent'] or call!=active['call']
                or parent_kind!=active['parent_kind'] or parent_ref!=active['parent_ref']):return
        # Never inspect the returned tensor or the helper's rewritten seed local.
        with self.lock:self._write(site,active,context,offset,'RETURN')

    def _write(self,site,active,context,offset,phase):
        for row in active['rows']:
            if (self.count>=self.maximum or not _integer(row.row_index) or row.row_index>=64
                    or any(not _hash(getattr(row,k)) for k in ('scope_sha256','native_request_hmac_sha256',
                        'membership_record_sha256','source_receipt_sha256'))):continue
            self.count+=1
            self.emit('SEED_HELPER',dict(schema='guard-sglang-seed-helper-event/1',version=site.version,point=site.point,
                module=MODULE,source_sha256=site.source_sha256,code_sha256=site.code_sha256,
                instruction_offset=offset,phase=phase,operation_sha256=active['operation'],
                parent_point=active['parent'].point,parent_code_sha256=active['parent'].code_sha256,
                parent_call_offset=active['call'],context=dict(context),monotonic_ns=time.monotonic_ns(),
                thread_id=threading.get_native_id(),scope_sha256=row.scope_sha256,
                native_request_hmac_sha256=row.native_request_hmac_sha256,membership_record_sha256=row.membership_record_sha256,
                source_receipt_sha256=row.source_receipt_sha256,row_index=row.row_index,
                sampling_info_object_hmac_sha256=active['info'],seed_argument_kind=active['kind'],
                seed_argument_hmac_sha256=active['ref'],parent_seed_kind=active['parent_kind'],
                parent_seed_hmac_sha256=active['parent_ref'],wrapper_depth=len(site.wrapper_codes),
                seed_values_verified=False,wrapper_source_qualified=False,device_completion_verified=False,
                producer_authenticated=False,whole_scope_complete=False))


def review_seed_dispatch_events(events,sites,*,scopes):
    if (type(events) is not list or len(events)>1024 or type(sites) is not tuple or len(sites)>3
            or type(scopes) is not dict):raise ValueError('SGLANG_SEED_DISPATCH_SET_INVALID')
    catalog={s.point:seed_site_from_descriptor(seed_site_descriptor(s),version=s.version) for s in sites}
    if len(catalog)!=len(sites):raise ValueError('SGLANG_SEED_SITE_REUSED')
    selected={sha256_hex(canonical_json(s)):s for s in scopes.values()};records=[];last=0
    hashes={'source_sha256','code_sha256','parent_code_sha256','export_code_sha256','scope_sha256',
        'native_request_hmac_sha256','membership_record_sha256','source_receipt_sha256','sampling_info_object_hmac_sha256'}
    flags={'seed_argument_verified','helper_body_entry_inferred','wrapper_source_qualified','seed_values_verified',
        'device_completion_verified','producer_authenticated','whole_scope_complete'}
    keys={'schema','version','point','module','parent_point','parent_call_offset','wrapper_depth','sequence',
        'context','monotonic_ns','thread_id','row_index',*hashes,*flags}
    for event in events:
        if type(event) is not dict or set(event)!=keys:raise ValueError('SGLANG_SEED_DISPATCH_EVENT_INVALID')
        site=catalog.get(event['point']) if type(event['point']) is str else None
        scope=selected.get(event['scope_sha256']) if _hash(event['scope_sha256']) else None
        parent=next((p for p in site.parents if p.point==event['parent_point']),None) if site else None
        if (site is None or scope is None or parent is None
                or event['schema']!='guard-sglang-seed-helper-dispatch/1' or event['version']!=site.version
                or event['module']!=MODULE or event['source_sha256']!=site.source_sha256 or event['code_sha256']!=site.code_sha256
                or event['parent_code_sha256']!=parent.code_sha256 or type(event['parent_call_offset']) is not int
                or event['parent_call_offset'] not in {a for a,b in parent.calls}
                or type(event['wrapper_depth']) is not int or event['wrapper_depth']!=len(site.wrapper_code_sha256)
                or event['export_code_sha256']!=(site.wrapper_code_sha256[0] if site.wrapper_code_sha256 else site.code_sha256)
                or any(not _hash(event[k]) for k in hashes) or any(event[k] is not False for k in flags)
                or not _integer(event['sequence'],1) or event['sequence']<=last or not _context(event['context'])
                or not _integer(event['thread_id'],1) or not _integer(event['row_index']) or event['row_index']>=64
                or not _integer(event['monotonic_ns'])
                or not scope['window_ns']['start_ns']<=event['monotonic_ns']<=scope['window_ns']['end_ns']):
            raise ValueError('SGLANG_SEED_DISPATCH_BINDING_INVALID')
        last=event['sequence'];records.append(dict(event))
    return dict(records=records,event_bound_reached=len(events)>=256,seed_argument_verified=False,
        helper_body_entry_inferred=False,device_completion_verified=False,producer_authenticated=False,whole_scope_complete=False)


def review_seed_helper_events(events,sites,*,scopes):
    if type(events) is not list or len(events)>1024 or type(sites) is not tuple or len(sites)>3 or type(scopes) is not dict:
        raise ValueError('SGLANG_SEED_EVENT_SET_INVALID')
    catalog={s.point:seed_site_from_descriptor(seed_site_descriptor(s),version=s.version) for s in sites}
    if len(catalog)!=len(sites):raise ValueError('SGLANG_SEED_SITE_REUSED')
    selected={sha256_hex(canonical_json(s)):s for s in scopes.values()};active={};seen=set();pairs=[]
    hashes={'source_sha256','code_sha256','operation_sha256','parent_code_sha256','scope_sha256',
        'native_request_hmac_sha256','membership_record_sha256','source_receipt_sha256','sampling_info_object_hmac_sha256'}
    flags={'seed_values_verified','wrapper_source_qualified','device_completion_verified','producer_authenticated','whole_scope_complete'}
    keys={'schema','version','point','module','instruction_offset','phase','parent_point','parent_call_offset','context',
        'monotonic_ns','thread_id','row_index','seed_argument_kind','seed_argument_hmac_sha256','parent_seed_kind',
        'parent_seed_hmac_sha256','wrapper_depth',*hashes,*flags}
    for event in events:
        if type(event) is not dict or set(event)!=keys:raise ValueError('SGLANG_SEED_EVENT_INVALID')
        site=catalog.get(event['point']) if type(event['point']) is str else None
        scope=selected.get(event['scope_sha256']) if _hash(event['scope_sha256']) else None
        if (site is None or event['schema']!='guard-sglang-seed-helper-event/1' or event['version']!=site.version
                or event['module']!=MODULE or event['source_sha256']!=site.source_sha256 or event['code_sha256']!=site.code_sha256
                or any(not _hash(event[k]) for k in hashes) or any(event[k] is not False for k in flags)
                or not _context(event['context']) or not _integer(event['monotonic_ns']) or not _integer(event['thread_id'],1)
                or not _integer(event['row_index']) or event['row_index']>=64 or scope is None
                or not scope['window_ns']['start_ns']<=event['monotonic_ns']<=scope['window_ns']['end_ns']
                or type(event['wrapper_depth']) is not int or event['wrapper_depth']!=len(site.wrapper_code_sha256)):
            raise ValueError('SGLANG_SEED_EVENT_BINDING_INVALID')
        parent=next((p for p in site.parents if p.point==event['parent_point'] and p.code_sha256==event['parent_code_sha256']),None)
        if (parent is None or type(event['parent_call_offset']) is not int
                or event['parent_call_offset'] not in {p[0] for p in parent.calls}
                or event['phase'] not in {'ENTER','RETURN'} or type(event['instruction_offset']) is not int
                or event['instruction_offset'] not in ((0,) if event['phase']=='ENTER' else site.returns)):
            raise ValueError('SGLANG_SEED_EVENT_CALLSITE_INVALID')
        for kind,reference in (('seed_argument_kind','seed_argument_hmac_sha256'),('parent_seed_kind','parent_seed_hmac_sha256')):
            if (type(event[kind]) is not str or event[kind] not in {'absent','none','tensor','unsupported'}
                    or (not _hash(event[reference]) if event[kind]=='tensor' else event[reference] is not None)):
                raise ValueError('SGLANG_SEED_EVENT_REFERENCE_INVALID')
        key=(sha256_hex(canonical_json(event['context'])),event['operation_sha256'],event['scope_sha256'],event['row_index'])
        if event['phase']=='ENTER':
            if key in seen:raise ValueError('SGLANG_SEED_EVENT_REPLAY')
            seen.add(key);active[key]=event;continue
        entered=active.pop(key,None)
        stable=keys-{'instruction_offset','phase','monotonic_ns'}
        if (entered is None or event['monotonic_ns']<entered['monotonic_ns']
                or any(event[k]!=entered[k] for k in stable)):
            raise ValueError('SGLANG_SEED_EVENT_PAIR_INVALID')
        argument_same=(event['seed_argument_kind']==event['parent_seed_kind']
            and event['seed_argument_kind'] in {'none','tensor'}
            and event['seed_argument_hmac_sha256']==event['parent_seed_hmac_sha256'])
        pairs.append(dict(entered=entered,returned=event,helper_python_entry_return_verified=True,
            helper_argument_matches_parent_info=argument_same,seed_values_verified=False,device_completion_verified=False))
    return dict(pairs=pairs,incomplete_returns=len(active),event_bound_reached=len(events)>=256,
        producer_authenticated=False,whole_scope_complete=False)


def seed_helper_candidates(info_returns,helper_review):
    from .sglang_reuse_a_sampling_info_return import valid_seed_constructor
    fixed=('scope_sha256','native_request_hmac_sha256','membership_record_sha256','source_receipt_sha256','row_index')
    results=[]
    for pair in helper_review['pairs']:
        event=pair['entered'];matches=[]
        for row in info_returns['records']:
            seed=row.get('seed_constructor')
            if (not valid_seed_constructor(seed) or any(row[k]!=event[k] for k in fixed)
                    or row['context']!=event['context'] or row['monotonic_ns']>event['monotonic_ns']
                    or row['sampling_info_object_hmac_sha256']!=event['sampling_info_object_hmac_sha256']):continue
            matches.append(row)
        # An object may be returned/reused again. Ambiguity is never resolved by
        # nearest timestamps or an expected configured seed.
        row=matches[0] if len(matches)==1 else None;seed=row['seed_constructor'] if row else None
        same=bool(seed is not None and pair['helper_argument_matches_parent_info']
            and seed['enable_deterministic'] is True and seed['returned_seed_kind']=='tensor'
            and seed['returned_same_local_tensor'] is True and event['seed_argument_kind']=='tensor'
            and seed['returned_seed_tensor_hmac_sha256']==event['seed_argument_hmac_sha256'])
        results.append(dict(**{k:event[k] for k in fixed},context=event['context'],
            sampling_info_object_hmac_sha256=event['sampling_info_object_hmac_sha256'],
            native_parent_operation_sha256=row['native_parent_operation_sha256'] if row else None,
            helper_point=event['point'],helper_operation_sha256=event['operation_sha256'],
            helper_entered_ns=event['monotonic_ns'],helper_returned_ns=pair['returned']['monotonic_ns'],
            thread_id=event['thread_id'],
            wrapper_depth=event['wrapper_depth'],
            helper_code_sha256=event['code_sha256'],helper_source_sha256=event['source_sha256'],
            helper_python_entry_return_verified=True,helper_argument_matches_parent_info=pair['helper_argument_matches_parent_info'],
            seed_argument_kind=event['seed_argument_kind'],parent_seed_kind=event['parent_seed_kind'],
            matching_constructor_generations=len(matches),seed_helper_argument_bound_to_constructor=same,
            seed_values_verified=False,wrapper_source_qualified=False,device_completion_verified=False))
    return dict(candidates=results,producer_authenticated=False,whole_scope_complete=False)
