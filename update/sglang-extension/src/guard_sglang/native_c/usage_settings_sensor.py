"""Fresh-process fixed exporter settings/selection metadata; no payload reads.

Runs only in the explicitly selected private observer module. Original function
returns/exceptions are preserved. No SDK import or report/send is performed here.
"""
import functools
import hashlib
import inspect
from pathlib import Path
import threading
import types

PROFILE='sglang-usage-settings-candidate/1'
SCHEMA='guard-sglang-usage-settings-events/1'
BASE_SHA256='e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
MODULE='sglang.srt.observability.request_metrics_exporter'
PINS={'0.5.22': {'commit': 'baa9befa381511cd4d56f83980951e5a45fffc6d', 'sha256': 'e6ea76deabcb218a3e37ddd8a205cd6f4bf07f77b9395ef65cbebc3bd9692d3e'}, '0.5.23': {'commit': '297e54fd105e974cdf401e5b4d20253a22c16f90', 'sha256': 'e6ea76deabcb218a3e37ddd8a205cd6f4bf07f77b9395ef65cbebc3bd9692d3e'}}
POINTS={MODULE:{'RequestMetricsExporterManager':('__init__','write_record'),
    'FileRequestMetricsExporter':('write_record',)}}
FUNCTIONS={MODULE:('create_request_metrics_exporters',)}
FIELDS={'export_metrics_to_file','export_metrics_to_file_dir'}


def _fields(value):
    try:
        cls=type(value);mro=type.__dict__['__mro__'].__get__(cls,type(cls))
        for parent in mro:
            members=type.__dict__['__dict__'].__get__(parent,type(parent))
            descriptor=members.get('__dict__')
            if descriptor is None:continue
            if type(descriptor) not in (types.GetSetDescriptorType,types.MemberDescriptorType):return {}
            found=descriptor.__get__(value,cls)
            return found if type(found) is dict else {}
    except (AttributeError,TypeError):pass
    return {}


def settings(value):
    fields=_fields(value)
    if not fields:
        # Read only builtin slots, never properties or arbitrary descriptors.
        fields={}
        try:
            cls=type(value);mro=type.__dict__['__mro__'].__get__(cls,type(cls))
            for name in FIELDS:
                for parent in mro:
                    descriptor=type.__dict__['__dict__'].__get__(parent,type(parent)).get(name)
                    if descriptor is None:continue
                    if type(descriptor) in (types.GetSetDescriptorType,types.MemberDescriptorType):
                        fields[name]=descriptor.__get__(value,cls)
                    break
        except (AttributeError,TypeError):pass
    enabled=fields.get('export_metrics_to_file');directory=fields.get('export_metrics_to_file_dir')
    return {'export_metrics_to_file':enabled if type(enabled) is bool else None,
        'directory_configured':bool(directory) if directory is None or type(directory) is str else None,
        'snapshot_complete':type(enabled) is bool and 'export_metrics_to_file_dir' in fields
            and (directory is None or type(directory) is str)}


def selection(value):
    if type(value) is not list or len(value)>128:return None
    file_count=0
    for obj in value:
        cls=type(obj)
        if type.__dict__['__module__'].__get__(cls,type(cls))==MODULE and type.__dict__['__name__'].__get__(cls,type(cls))=='FileRequestMetricsExporter':file_count+=1
    return {'count':len(value),'file_exporters':file_count,'other_exporters':len(value)-file_count}


def configure(base,version,settings_sha256):
    if (type(settings_sha256) is not str or len(settings_sha256)!=64 or any(c not in '0123456789abcdef' for c in settings_sha256)
            or version not in PINS or base.PROFILE!='vllm-native-lifecycle-metadata/8'
            or hashlib.sha256(Path(base.__file__).read_bytes()).hexdigest()!=BASE_SHA256):
        raise ValueError('SGLANG_USAGE_SETTINGS_BASE_UNVERIFIED')
    base.PROFILE,base.SCHEMA,base.COMMIT=PROFILE,SCHEMA,PINS[version]['commit']
    base.CONFIG_PATH='/guard-lifecycle/usage-settings-settings.json'
    base.SOURCE_SHA={MODULE:PINS[version]['sha256']}
    base.POINTS,base.FUNCTION_POINTS,base.HANDLER_POINTS=POINTS,FUNCTIONS,{}
    base.MAX_ROWS,base.MAX_BYTES,base.__file__=2047,2*1024**2,__file__
    parent,writer=base.Observer,base.Writer
    class Writer(writer):
        def __init__(self,*a,**kw):
            self.accounting={'calls':0,'returns':0,'raises':0,'metadata_failures':0}
            super().__init__(*a,**kw)
        def close(self,reason):
            with self.lock:
                if not self.closed:self._append('SG_USAGE_SETTINGS_ACCOUNTING',dict(self.accounting))
                return super().close(reason)
    class Observer(parent):
        def __init__(self,*a,**kw):
            super().__init__(*a,**kw)
            if self.config_sha!=settings_sha256:raise ValueError('SGLANG_USAGE_SETTINGS_CONFIG_CHANGED')
            self.accounting={'calls':0,'returns':0,'raises':0,'metadata_failures':0}
            self.serial_number=0;self.account_lock=threading.RLock()
        def _writer(self):
            found=super()._writer();found.accounting=self.accounting;return found
        def wrap(self,module,point,original):
            allowed={'request_metrics_exporter.create_request_metrics_exporters',
                'RequestMetricsExporterManager.__init__','RequestMetricsExporterManager.write_record',
                'FileRequestMetricsExporter.write_record'}
            if module!=MODULE or point not in allowed or not inspect.isfunction(original) or inspect.isasyncgenfunction(original) or inspect.isgeneratorfunction(original):
                raise ValueError('SGLANG_USAGE_SETTINGS_POINT_UNVERIFIED')
            observer=self
            def begin(args,kwargs):
                with observer.account_lock:observer.serial_number+=1;operation=observer.serial_number
                obj=(args[0] if args else kwargs.get('server_args')) if point.startswith('request_metrics_exporter.') else (args[1] if point.endswith('__init__') and len(args)>1 else kwargs.get('server_args'))
                if obj is None and args:obj=_fields(args[0]).get('server_args')
                return operation,obj
            def emit(operation,obj,phase,result=None):
                with observer.account_lock:
                    observer.accounting[{'CALL':'calls','RETURN':'returns','RAISE':'raises'}[phase]]+=1
                    try:observer.emit('SG_USAGE_SETTINGS',{'point':point,'operation':operation,'phase':phase,
                        'source_verified':module in observer.modules,'settings':settings(obj),
                        'selection':selection(result) if point.startswith('request_metrics_exporter.') and phase=='RETURN' else None,
                        'actual_report_creation_verified':False,'actual_send_verified':False,
                        'independent_receipt_verified':False,'producer_authenticated':False})
                    except Exception:observer.accounting['metadata_failures']+=1
            if inspect.iscoroutinefunction(original):
                @functools.wraps(original)
                async def wrapped(*args,**kwargs):
                    op,obj=begin(args,kwargs);emit(op,obj,'CALL')
                    try:result=await original(*args,**kwargs)
                    except BaseException:emit(op,obj,'RAISE');raise
                    emit(op,obj,'RETURN',result);return result
            else:
                @functools.wraps(original)
                def wrapped(*args,**kwargs):
                    op,obj=begin(args,kwargs);emit(op,obj,'CALL')
                    try:result=original(*args,**kwargs)
                    except BaseException:emit(op,obj,'RAISE');raise
                    emit(op,obj,'RETURN',result);return result
            return wrapped
    base.Writer,base.Observer=Writer,Observer
    return base
