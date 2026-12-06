"""Selected host sampling scalar arguments at existing tensor construction CALLs.

No engine import, tensor read/conversion, extra native call or synchronization.
Only source/code-pinned sampling-parameter list comprehensions are eligible;
stop-token, output, logit-bias or arbitrary torch.tensor calls are never read.
Own sys.monitoring slot/local events only, preserving other tools and defaults.
"""
import ast
from dataclasses import dataclass,field
import dis
import hashlib
import json
import math
import os
from pathlib import Path
import stat
import sys
import threading
import time
import types

from .sglang_reuse_a_send_wait import canonical_json,sha256_hex,_hash
from .sglang_reuse_a_recording_context import _context

CATALOG_SHA256='a5507978d40f9d0ad078b86cf8f4364df3114b4e8eaf7074b1ba560935da3fac'
FIELDS={'temperature','top_p','top_k','min_p','min_new_tokens'}


def classify_sampling_scalar(value,*,present=True):
    if not present:return 'unobserved'
    if value is None:return 'none'
    if type(value) is bool:return 'bool'
    if type(value) is int:return 'int' if -(2**63)<=value<2**63 else 'int_out_of_range'
    if type(value) is float:
        return 'finite_float' if math.isfinite(value) else 'nan' if math.isnan(value) else 'positive_infinity' if value>0 else 'negative_infinity'
    return 'unsupported'


def sampling_source_release(version):
    raw=Path(__file__).with_name('assets').joinpath('sglang_reuse_a_sampling_worker_sources.json').read_bytes()
    if sha256_hex(raw)!=CATALOG_SHA256:raise ValueError('SGLANG_SAMPLING_CATALOG_CHANGED')
    data=json.loads(raw)
    rows=[r for r in data['releases'] if r['version']==version]
    if len(rows)!=1:raise ValueError('SGLANG_SAMPLING_VERSION_UNSUPPORTED')
    return rows[0]


def _tensor_sites(raw,point,code):
    cls,name=point.split('.')
    tree=ast.parse(raw)
    classes=[node for node in tree.body if type(node) is ast.ClassDef and node.name==cls]
    functions=[node for owner in classes for node in owner.body if type(node) is ast.FunctionDef and node.name==name]
    if len(functions)!=1:raise ValueError('SGLANG_SAMPLING_SOURCE_ABI_UNSUPPORTED')
    calls=[]
    for node in ast.walk(functions[0]):
        if (type(node) is not ast.Call or type(node.func) is not ast.Attribute or node.func.attr!='tensor'
                or type(node.func.value) is not ast.Name or node.func.value.id!='torch'):continue
        data=node.args[0] if node.args else next((k.value for k in node.keywords if k.arg=='data'),None)
        if type(data) is not ast.ListComp:continue
        value=data.elt
        if (type(value) is not ast.Attribute or value.attr not in FIELDS
                or type(value.value) is not ast.Attribute or value.value.attr!='sampling_params'
                or type(value.value.value) is not ast.Name):continue
        calls.append((node,value.attr))
    result={}
    for instruction in dis.get_instructions(code):
        if instruction.opname not in {'CALL','CALL_KW'}:continue
        pos=instruction.positions
        matched=[name for node,name in calls if (pos.lineno,pos.end_lineno,pos.col_offset,pos.end_col_offset)
            ==(node.lineno,node.end_lineno,node.col_offset,node.end_col_offset)]
        if len(matched)==1:result[instruction.offset]=matched[0]
    if not result:raise ValueError('SGLANG_SAMPLING_CALLSITE_UNAVAILABLE')
    return tuple(sorted(result.items()))


@dataclass(frozen=True)
class SglangReuseASamplingSite:
    version:str
    point:str
    module:str
    source_sha256:str
    code_sha256:str
    offsets:tuple
    code:types.CodeType=field(repr=False)


def prepare_sampling_site(original,*,version,point,source_path,code_digest):
    """Verify current fixed source and loaded code without executing/importing it.

    code_digest is the existing immutable private base's code_digest function,
    passed by Main's source-checked native bootstrap. Consistency is not target
    or channel authority; that qualification remains an independent receipt.
    """
    release=sampling_source_release(version);pin=release['points'].get(point)
    raw,digest=_verify_loaded_sampling_function(original,pin=pin,point=point,source_path=source_path,code_digest=code_digest)
    return SglangReuseASamplingSite(version,point,pin['module'],pin['sha256'],digest,
        _tensor_sites(raw,point,original.__code__),original.__code__)


def _verify_loaded_sampling_function(original,*,pin,point,source_path,code_digest):
    """Private exact verifier shared only by immutable SGLang source catalogs."""
    path=Path(source_path)
    if (sys.implementation.name!='cpython' or sys.version_info[:2]!=(3,12) or sys.flags.optimize!=0
            or type(original) is not types.FunctionType or pin is None or not callable(code_digest)
            or original.__module__!=pin['module'] or original.__qualname__!=point
            or not path.is_absolute() or original.__code__.co_filename!=str(path)
            or any(p.is_symlink() for p in (path,*path.parents))):
        raise ValueError('SGLANG_SAMPLING_SOURCE_OR_ABI_UNSUPPORTED')
    fd=None
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        before=os.fstat(fd);raw=os.read(fd,1024**2+1);after=os.fstat(fd)
        stamp=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        if (not stat.S_ISREG(before.st_mode) or len(raw)!=before.st_size or stamp(before)!=stamp(after)
                or stamp(after)!=stamp(path.stat()) or len(raw)!=pin['bytes'] or sha256_hex(raw)!=pin['sha256']):
            raise ValueError('SGLANG_SAMPLING_SOURCE_BYTES_UNMATCHED')
    finally:
        if fd is not None:os.close(fd)
    candidates=[]
    def visit(code):
        if code.co_qualname==point:candidates.append(code)
        for value in code.co_consts:
            if type(value) is types.CodeType:visit(value)
    visit(compile(raw,str(path),'exec',dont_inherit=True,optimize=0))
    digest=code_digest(original.__code__)
    if len(candidates)!=1 or not _hash(digest) or code_digest(candidates[0])!=digest:
        raise ValueError('SGLANG_SAMPLING_LOADED_CODE_UNMATCHED')
    return raw,digest


@dataclass(frozen=True)
class SglangReuseASamplingRowBinding:
    scope_sha256:str
    native_request_hmac_sha256:str
    membership_record_sha256:str
    source_receipt_sha256:str
    context_sha256:str
    row_index:int


class SglangReuseASamplingCallMonitor:
    """Observe finite selected scalar rows, not tensor contents or device work.

    binding_provider(site, original_frame) supplies current exact request row
    membership after checking actual ScheduleBatch req order/source. No binding
    is constructed from JSON. Unknown/unowned rows and non-scalar args ignored.
    An occupied tool slot is a preflight failure, never replaced or stolen.
    """
    def __init__(self,sites,*,tool_id,tensor_callable,binding_provider,context_provider,emit,max_events=256):
        torch=sys.modules.get('torch')
        if (type(sites) is not tuple or not 1<=len(sites)<=2 or any(type(s) is not SglangReuseASamplingSite for s in sites)
                or any(type(s.code) is not types.CodeType for s in sites)
                or len({s.code for s in sites})!=len(sites) or type(tool_id) is not int or tool_id not in {3,4}
                or not hasattr(sys,'monitoring') or sys.implementation.name!='cpython' or sys.version_info[:2]!=(3,12)
                or type(torch) is not types.ModuleType or vars(torch).get('tensor') is not tensor_callable
                or not callable(tensor_callable) or not all(callable(v) for v in (binding_provider,context_provider,emit))
                or type(max_events) is not int or not 1<=max_events<=1024):
            raise ValueError('SGLANG_SAMPLING_MONITOR_DEPENDENCY_INVALID')
        self.sites={s.code:s for s in sites};self.tool_id=tool_id;self.tensor=tensor_callable
        self.bindings=binding_provider;self.context=context_provider;self.emit=emit;self.maximum=max_events
        self.pid=os.getpid();self.count=0;self.lock=threading.Lock();self.closed=True;self.pending={}
        self.call_observers={};self.return_observers={}
        self.site_return_observers={};self.parent_operations={}
        self.minimum_apply_observer=None
        self.stop_compare_observer=None
        self.seed_helper_observer=None
        self.python_return_callback_installed=False
        mon=sys.monitoring
        if mon.get_tool(tool_id) is not None:raise ValueError('SGLANG_SAMPLING_MONITOR_SLOT_OCCUPIED')
        self.tool_name='byul-sglang-owned-sampling-calls-'+os.urandom(8).hex()
        mon.use_tool_id(tool_id,self.tool_name);self.closed=False
        try:
            mon.register_callback(tool_id,mon.events.CALL,self._call)
            mon.register_callback(tool_id,mon.events.C_RETURN,self._returned)
            for code in self.sites:mon.set_local_events(tool_id,code,mon.events.CALL)
        except BaseException:
            self.close();raise ValueError('SGLANG_SAMPLING_MONITOR_INSTALL_UNAVAILABLE') from None
        if hasattr(os,'register_at_fork'):os.register_at_fork(after_in_child=self.close)

    def _call(self,code,offset,callable_object,arg0):
        seed=self.seed_helper_observer
        if seed is not None and code in seed.dispatch_sites and not self.closed and self.pid==os.getpid():
            try:seed.dispatched(code,offset,callable_object,sys._getframe(1))
            except BaseException:pass
        minimum=self.minimum_apply_observer
        if minimum is not None and code is minimum[0].code and not self.closed and self.pid==os.getpid():
            try:minimum[1](code,offset,callable_object,arg0,sys._getframe(1))
            except BaseException:pass
        callback=self.call_observers.get(code)
        if callback is not None and not self.closed and self.pid==os.getpid():
            try:callback(code,offset,callable_object,arg0,sys._getframe(1))
            except BaseException:pass
        return self._observe(code,offset,callable_object,arg0,'CALL')

    def _python_return(self,code,offset,_value):
        seed=self.seed_helper_observer
        if seed is not None and code in seed.sites and not self.closed and self.pid==os.getpid():
            try:seed.returned(code,offset,sys._getframe(1))
            except BaseException:pass
        minimum=self.minimum_apply_observer
        if minimum is not None and code is minimum[0].code and not self.closed and self.pid==os.getpid():
            try:minimum[3](code,offset,_value,sys._getframe(1))
            except BaseException:pass
        callback=self.return_observers.get(code)
        if callback is not None and not self.closed and self.pid==os.getpid():
            try:callback(code,offset,sys._getframe(1))
            except BaseException:pass
        callback=self.site_return_observers.get(code)
        if callback is not None and not self.closed and self.pid==os.getpid():
            try:
                frame=sys._getframe(1)
                with self.lock:operation=self.parent_operations.pop((threading.get_native_id(),id(frame)),None)
                if operation is not None:callback(code,offset,_value,frame,operation)
            except BaseException:pass

    def _returned(self,code,offset,callable_object,arg0):
        minimum=self.minimum_apply_observer
        if minimum is not None and code is minimum[0].code and not self.closed and self.pid==os.getpid():
            try:minimum[2](code,offset,callable_object,arg0,sys._getframe(1))
            except BaseException:pass
        return self._observe(code,offset,callable_object,arg0,'C_RETURN')

    def _instruction(self,code,offset):
        observer=self.stop_compare_observer
        if observer is not None and code is observer.site.code and not self.closed and self.pid==os.getpid():
            try:observer.instruction(code,offset,sys._getframe(1))
            except BaseException:pass

    def _python_start(self,code,offset):
        seed=self.seed_helper_observer
        if seed is not None and code in seed.sites and not self.closed and self.pid==os.getpid():
            try:seed.started(code,offset,sys._getframe(1))
            except BaseException:pass

    def add_seed_helper_observer(self,observer):
        """At most3 fixed helper bodies, separate from generic CALL capacity."""
        from .sglang_reuse_a_sampling_seed import SglangReuseASeedHelperObserver
        with self.lock:
            forbidden=self.sites.keys()|self.call_observers.keys()
            if self.minimum_apply_observer is not None:forbidden=forbidden|{self.minimum_apply_observer[0].code}
            if self.stop_compare_observer is not None:forbidden=forbidden|{self.stop_compare_observer.site.code}
            if (self.closed or self.pid!=os.getpid() or type(observer) is not SglangReuseASeedHelperObserver
                    or self.seed_helper_observer is not None or observer.version!=next(iter(self.sites.values())).version
                    or not 1<=len(observer.dispatch_sites)<=3
                    or observer.sites.keys()&observer.dispatch_sites
                    or forbidden&(observer.sites.keys()|observer.dispatch_sites)
                    or sys.monitoring.get_tool(self.tool_id)!=self.tool_name):
                raise ValueError('SGLANG_SEED_MONITOR_DEPENDENCY_INVALID')
            mon=sys.monitoring;self.seed_helper_observer=observer
            try:
                mon.register_callback(self.tool_id,mon.events.PY_START,self._python_start)
                mon.register_callback(self.tool_id,mon.events.PY_RETURN,self._python_return)
                self.python_return_callback_installed=True
                for code in observer.sites:mon.set_local_events(self.tool_id,code,mon.events.PY_START|mon.events.PY_RETURN)
                for code in observer.dispatch_sites:mon.set_local_events(self.tool_id,code,mon.events.CALL)
            except BaseException:
                for code in observer.sites:mon.set_local_events(self.tool_id,code,0)
                for code in observer.dispatch_sites:mon.set_local_events(self.tool_id,code,0)
                self.seed_helper_observer=None;mon.register_callback(self.tool_id,mon.events.PY_START,None)
                if not self.return_observers and not self.site_return_observers and self.minimum_apply_observer is None:
                    mon.register_callback(self.tool_id,mon.events.PY_RETURN,None);self.python_return_callback_installed=False
                raise ValueError('SGLANG_SEED_MONITOR_UNAVAILABLE') from None

    def add_stop_comparison_observer(self,observer):
        """One finite source-checked stop method; no global instruction hook."""
        from .sglang_reuse_a_sampling_stop import SglangReuseAStopComparisonObserver
        with self.lock:
            if (self.closed or self.pid!=os.getpid() or type(observer) is not SglangReuseAStopComparisonObserver
                    or self.stop_compare_observer is not None or observer.site.code in self.sites
                    or observer.site.version!=next(iter(self.sites.values())).version
                    or self.minimum_apply_observer is not None and observer.site.code is self.minimum_apply_observer[0].code
                    or self.seed_helper_observer is not None and observer.site.code in (self.seed_helper_observer.sites.keys()|self.seed_helper_observer.dispatch_sites)
                    or observer.site.code in self.call_observers or sys.monitoring.get_tool(self.tool_id)!=self.tool_name):
                raise ValueError('SGLANG_STOP_MONITOR_DEPENDENCY_INVALID')
            mon=sys.monitoring;self.stop_compare_observer=observer
            try:
                mon.register_callback(self.tool_id,mon.events.INSTRUCTION,self._instruction)
                mon.set_local_events(self.tool_id,observer.site.code,mon.events.INSTRUCTION)
            except BaseException:
                self.stop_compare_observer=None
                mon.register_callback(self.tool_id,mon.events.INSTRUCTION,None)
                raise ValueError('SGLANG_STOP_MONITOR_UNAVAILABLE') from None

    def _observe(self,code,offset,callable_object,arg0,phase):
        if self.closed or os.getpid()!=self.pid or callable_object is not self.tensor:return
        site=self.sites.get(code);fields=dict(site.offsets) if site is not None else {}
        if offset not in fields:return
        try:
            frame=sys._getframe(2)
            if frame.f_code is not code:return
            context=self.context();rows=self.bindings(site,frame)
            if (not _context(context) or context['pid']!=os.getpid()
                    or type(rows) is not tuple or not 1<=len(rows)<=64):return
            context_sha=sha256_hex(canonical_json(context));seen=set()
            parent=None
            if code in self.site_return_observers:
                key=(threading.get_native_id(),id(frame))
                with self.lock:
                    if phase=='CALL' and offset==min(fields):
                        if key not in self.parent_operations and len(self.parent_operations)>=64:return
                        self.parent_operations[key]=sha256_hex(os.urandom(32))
                    parent=self.parent_operations.get(key)
            for row in rows:
                if (type(row) is not SglangReuseASamplingRowBinding
                        or any(not _hash(getattr(row,k)) for k in ('scope_sha256','native_request_hmac_sha256',
                            'membership_record_sha256','source_receipt_sha256','context_sha256'))
                        or row.context_sha256!=context_sha or type(row.row_index) is not int
                        or row.row_index in seen or not 0<=row.row_index<64):continue
                seen.add(row.row_index)
                # Never inspect an unknown iterable/tensor or an unowned row.
                known=type(arg0) is list and 0<len(arg0)<=4096 and row.row_index<len(arg0)
                value=arg0[row.row_index] if known else None
                scalar=(type(value) is int and -(2**63)<=value<2**63
                    or type(value) is float and math.isfinite(value))
                with self.lock:
                    if self.count>=self.maximum:return
                    tid=threading.get_native_id()
                    key=(tid,code,offset,row.scope_sha256,row.native_request_hmac_sha256,row.row_index)
                    if phase=='CALL':
                        operation=sha256_hex(os.urandom(32))
                        self.pending.setdefault(key,[]).append(operation)
                    else:
                        stack=self.pending.get(key)
                        if not stack:continue
                        operation=stack.pop()
                        if not stack:self.pending.pop(key)
                    self.count+=1
                payload=dict(schema='guard-sglang-sampling-host-call/3' if parent is not None else 'guard-sglang-sampling-host-call/2',
                    version=site.version,point=site.point,module=site.module,source_sha256=site.source_sha256,
                    code_sha256=site.code_sha256,instruction_offset=offset,field=fields[offset],
                    scope_sha256=row.scope_sha256,native_request_hmac_sha256=row.native_request_hmac_sha256,
                    membership_record_sha256=row.membership_record_sha256,source_receipt_sha256=row.source_receipt_sha256,
                    context=dict(context),row_index=row.row_index,scalar_argument_observed=known and scalar,
                    argument_shape_observed=known,scalar_category=classify_sampling_scalar(value,present=known),
                    scalar=value if known and scalar else None,monotonic_ns=time.monotonic_ns(),
                    phase=phase,operation_sha256=operation,thread_id=tid,
                    native_return_observed=phase=='C_RETURN',device_values_verified=False,device_completion_verified=False,
                    producer_authenticated=False,whole_scope_complete=False)
                if parent is not None:payload['native_parent_operation_sha256']=parent
                self.emit('SG_SAMPLING_HOST_CALL',payload)
        except BaseException:
            # Original call/return/exception continues. No private exception text.
            return

    def close(self):
        if self.closed:return
        self.closed=True;mon=sys.monitoring
        if mon.get_tool(self.tool_id)!=self.tool_name:return
        codes=self.sites.keys()|self.call_observers.keys()
        if self.minimum_apply_observer is not None:codes=codes|{self.minimum_apply_observer[0].code}
        if self.stop_compare_observer is not None:codes=codes|{self.stop_compare_observer.site.code}
        if self.seed_helper_observer is not None:
            codes=codes|self.seed_helper_observer.sites.keys()|self.seed_helper_observer.dispatch_sites
        for code in codes:mon.set_local_events(self.tool_id,code,0)
        mon.register_callback(self.tool_id,mon.events.CALL,None)
        mon.register_callback(self.tool_id,mon.events.C_RETURN,None)
        if self.python_return_callback_installed:mon.register_callback(self.tool_id,mon.events.PY_RETURN,None)
        if self.stop_compare_observer is not None:mon.register_callback(self.tool_id,mon.events.INSTRUCTION,None)
        if self.seed_helper_observer is not None:mon.register_callback(self.tool_id,mon.events.PY_START,None)
        if self.seed_helper_observer is not None:
            with self.seed_helper_observer.lock:self.seed_helper_observer.pending.clear()
        mon.free_tool_id(self.tool_id)

    def add_site_return_observer(self,site,callback):
        """Two original known constructor frames, no new code hook/tool slot.

        The return value is passed transiently to an explicit private observer,
        never serialized by this monitor. Parent IDs bind the four actual host
        constructor arguments to their particular native invocation. The
        minimum-token preparation and SBI parent may be nested independently.
        """
        with self.lock:
            if (self.closed or self.pid!=os.getpid() or type(site) is not SglangReuseASamplingSite
                    or self.sites.get(site.code) is not site or site.code in self.site_return_observers
                    or site.point not in {'SamplingBatchInfo.from_schedule_batch','BatchedMinNewTokensPenalizer._prepare'} or not callable(callback)
                    or sys.monitoring.get_tool(self.tool_id)!=self.tool_name):
                raise ValueError('SGLANG_SAMPLING_SITE_RETURN_OBSERVER_INVALID')
            mon=sys.monitoring;self.site_return_observers[site.code]=callback
            try:
                mon.register_callback(self.tool_id,mon.events.PY_RETURN,self._python_return)
                self.python_return_callback_installed=True
                mon.set_local_events(self.tool_id,site.code,mon.events.CALL|mon.events.PY_RETURN)
            except BaseException:
                self.site_return_observers.pop(site.code,None)
                if not self.return_observers and not self.site_return_observers and self.minimum_apply_observer is None and self.seed_helper_observer is None:
                    mon.register_callback(self.tool_id,mon.events.PY_RETURN,None);self.python_return_callback_installed=False
                raise ValueError('SGLANG_SAMPLING_SITE_RETURN_MONITOR_UNAVAILABLE') from None

    def add_minimum_apply_observer(self,site,call_callback,c_return_callback,return_callback):
        """One separately pinned normal minimum-apply family; generic bound3 stays.

        No arbitrary fourth generic callback, JSON code or global event rule.
        """
        from .sglang_reuse_a_sampling_minimum_apply import SglangReuseAMinimumApplySite,POINT,PREPARE
        version=next(iter(self.sites.values())).version;pin=sampling_source_release(version)['points'][PREPARE]
        with self.lock:
            if (self.closed or self.pid!=os.getpid() or type(site) is not SglangReuseAMinimumApplySite
                    or type(site.code) is not types.CodeType or site.point!=POINT or site.version!=version
                    or site.module!=pin['module'] or site.source_sha256!=pin['sha256']
                    or self.minimum_apply_observer is not None or site.code in self.sites or site.code in self.call_observers
                    or self.stop_compare_observer is not None and site.code is self.stop_compare_observer.site.code
                    or self.seed_helper_observer is not None and site.code in (self.seed_helper_observer.sites.keys()|self.seed_helper_observer.dispatch_sites)
                    or not all(callable(v) for v in (call_callback,c_return_callback,return_callback))
                    or sys.monitoring.get_tool(self.tool_id)!=self.tool_name):
                raise ValueError('SGLANG_MINIMUM_APPLY_MONITOR_DEPENDENCY_INVALID')
            mon=sys.monitoring;self.minimum_apply_observer=(site,call_callback,c_return_callback,return_callback)
            try:
                mon.register_callback(self.tool_id,mon.events.PY_RETURN,self._python_return)
                self.python_return_callback_installed=True
                mon.set_local_events(self.tool_id,site.code,mon.events.CALL|mon.events.PY_RETURN)
            except BaseException:
                self.minimum_apply_observer=None
                if not self.return_observers and not self.site_return_observers and self.seed_helper_observer is None:
                    mon.register_callback(self.tool_id,mon.events.PY_RETURN,None);self.python_return_callback_installed=False
                raise ValueError('SGLANG_MINIMUM_APPLY_MONITOR_UNAVAILABLE') from None

    def snapshot(self):
        with self.lock:
            return dict(schema='guard-sglang-sampling-monitor-state/1',events=self.count,
                event_bound_reached=self.count>=self.maximum,closed=self.closed,
                pending_call_returns=sum(map(len,self.pending.values())),producer_authenticated=False,
                device_completion_verified=False,whole_scope_complete=False)

    def add_site(self,site):
        """Second independently verified source function, same owned tool slot."""
        with self.lock:
            if (self.closed or self.pid!=os.getpid() or type(site) is not SglangReuseASamplingSite
                    or type(site.code) is not types.CodeType or site.code in self.sites or len(self.sites)>=2
                    or self.stop_compare_observer is not None and site.code is self.stop_compare_observer.site.code
                    or self.seed_helper_observer is not None and site.code in (self.seed_helper_observer.sites.keys()|self.seed_helper_observer.dispatch_sites)
                    or site.version!=next(iter(self.sites.values())).version
                    or sys.monitoring.get_tool(self.tool_id)!=self.tool_name):
                raise ValueError('SGLANG_SAMPLING_ADDITIONAL_SITE_INVALID')
            self.sites[site.code]=site
            try:sys.monitoring.set_local_events(self.tool_id,site.code,sys.monitoring.events.CALL)
            except BaseException:
                self.sites.pop(site.code,None)
                raise ValueError('SGLANG_SAMPLING_ADDITIONAL_SITE_UNAVAILABLE') from None

    def add_call_observer(self,code,callback,*,return_callback=None):
        """Finite source-verified processing/staging/forward code, same tool.

        Caller verifies a separate immutable SGLang catalog before this internal
        operation. No JSON callback/module loading or global event activation.
        """
        with self.lock:
            if (self.closed or self.pid!=os.getpid() or type(code) is not types.CodeType
                    or code in self.sites or code in self.call_observers or len(self.call_observers)>=3
                    or self.stop_compare_observer is not None and code is self.stop_compare_observer.site.code
                    or self.seed_helper_observer is not None and code in (self.seed_helper_observer.sites.keys()|self.seed_helper_observer.dispatch_sites)
                    or not callable(callback) or return_callback is not None and not callable(return_callback)
                    or sys.monitoring.get_tool(self.tool_id)!=self.tool_name):
                raise ValueError('SGLANG_SAMPLING_ADDITIONAL_OBSERVER_INVALID')
            mon=sys.monitoring;self.call_observers[code]=callback
            if return_callback is not None:self.return_observers[code]=return_callback
            try:
                events=mon.events.CALL
                if return_callback is not None:
                    mon.register_callback(self.tool_id,mon.events.PY_RETURN,self._python_return)
                    self.python_return_callback_installed=True
                    events|=mon.events.PY_RETURN
                mon.set_local_events(self.tool_id,code,events)
            except BaseException:
                self.call_observers.pop(code,None);self.return_observers.pop(code,None)
                if self.python_return_callback_installed and not self.return_observers and not self.site_return_observers and self.minimum_apply_observer is None and self.seed_helper_observer is None:
                    mon.register_callback(self.tool_id,mon.events.PY_RETURN,None)
                    self.python_return_callback_installed=False
                raise ValueError('SGLANG_SAMPLING_ADDITIONAL_OBSERVER_UNAVAILABLE') from None


def review_sampling_host_calls(events,sites):
    """Closed per-thread CALL/C_RETURN pairs, still not source/channel authority."""
    from .sglang_reuse_a_recording_context import _integer
    if type(events) is not list or len(events)>1024 or type(sites) is not tuple:
        raise ValueError('SGLANG_SAMPLING_EVENT_SET_INVALID')
    by_point={s.point:s for s in sites if type(s) is SglangReuseASamplingSite}
    if len(by_point)!=len(sites):raise ValueError('SGLANG_SAMPLING_EVENT_SITES_INVALID')
    hashes={'source_sha256','code_sha256','scope_sha256','native_request_hmac_sha256',
            'membership_record_sha256','source_receipt_sha256','operation_sha256'}
    flags={'native_return_observed','device_values_verified','device_completion_verified','producer_authenticated','whole_scope_complete'}
    keys={'schema','version','point','module','instruction_offset','field','context','row_index',
        'scalar_argument_observed','scalar','monotonic_ns','phase','thread_id',*hashes,*flags}
    calls={};pairs=[]
    for event in events:
        v3=type(event) is dict and event.get('schema')=='guard-sglang-sampling-host-call/3'
        v2=type(event) is dict and event.get('schema') in {'guard-sglang-sampling-host-call/2','guard-sglang-sampling-host-call/3'}
        current_keys=keys|({'argument_shape_observed','scalar_category'} if v2 else set())
        if v3:current_keys=current_keys|{'native_parent_operation_sha256'}
        if type(event) is not dict or set(event)!=current_keys:raise ValueError('SGLANG_SAMPLING_EVENT_INVALID')
        if v3 and not _hash(event['native_parent_operation_sha256']):raise ValueError('SGLANG_SAMPLING_PARENT_OPERATION_INVALID')
        if type(event['point']) is not str:raise ValueError('SGLANG_SAMPLING_EVENT_INVALID')
        site=by_point.get(event['point']);offsets=dict(site.offsets) if site is not None else {}
        scalar=event['scalar']
        if (site is None or event['schema'] not in {'guard-sglang-sampling-host-call/1','guard-sglang-sampling-host-call/2','guard-sglang-sampling-host-call/3'}
                or event['version']!=site.version or event['module']!=site.module
                or event['source_sha256']!=site.source_sha256 or event['code_sha256']!=site.code_sha256
                or type(event['instruction_offset']) is not int or offsets.get(event['instruction_offset'])!=event['field']
                or any(not _hash(event[k]) for k in hashes) or not _context(event['context'])
                or not _integer(event['thread_id'],1) or not _integer(event['monotonic_ns'])
                or type(event['row_index']) is not int or not 0<=event['row_index']<64
                or type(event['scalar_argument_observed']) is not bool
                or type(event['phase']) is not str or event['phase'] not in {'CALL','C_RETURN'}
                or event['native_return_observed'] is not (event['phase']=='C_RETURN')
                or any(event[k] is not False for k in flags-{'native_return_observed'})
                or (not (type(scalar) is int and -(2**63)<=scalar<2**63
                        or type(scalar) is float and math.isfinite(scalar))
                    if event['scalar_argument_observed'] else scalar is not None)):
            raise ValueError('SGLANG_SAMPLING_EVENT_INVALID')
        if v2:
            categories={'unobserved','none','bool','int','int_out_of_range','finite_float','nan','positive_infinity','negative_infinity','unsupported'}
            if (type(event['argument_shape_observed']) is not bool or type(event['scalar_category']) is not str
                    or event['scalar_category'] not in categories
                    or not event['argument_shape_observed'] and event['scalar_category']!='unobserved'
                    or event['scalar_argument_observed'] and (not event['argument_shape_observed']
                        or classify_sampling_scalar(scalar)!=event['scalar_category'])
                    or not event['scalar_argument_observed'] and event['scalar_category'] in {'int','finite_float'}):
                raise ValueError('SGLANG_SAMPLING_SCALAR_CATEGORY_INVALID')
        key=(event['context']['pid'],event['context']['start_ticks'],event['thread_id'],event['operation_sha256'])
        if event['phase']=='CALL':
            if key in calls:raise ValueError('SGLANG_SAMPLING_CALL_REPLAY')
            calls[key]=event
        else:
            first=calls.get(key)
            if (first is None or set(first)!=current_keys or any(first[k]!=event[k] for k in current_keys-{'phase','monotonic_ns','native_return_observed','scalar','scalar_argument_observed','scalar_category','argument_shape_observed'})
                    or first['monotonic_ns']>event['monotonic_ns']):
                raise ValueError('SGLANG_SAMPLING_RETURN_UNBOUND')
            if any(row['call']==first for row in pairs):raise ValueError('SGLANG_SAMPLING_RETURN_REPLAY')
            pairs.append(dict(call=first,returned=event,
                scalar_argument_stable=first['scalar_argument_observed'] and event['scalar_argument_observed']
                    and type(first['scalar']) is type(event['scalar']) and first['scalar']==event['scalar']))
    return dict(schema='guard-sglang-sampling-host-review/1',pairs=pairs,
        incomplete_call_count=len(calls)-len(pairs),host_argument_observations=len(calls),
        current_target_and_source_qualified=False,producer_authenticated=False,
        device_values_verified=False,device_completion_verified=False,whole_scope_complete=False)
