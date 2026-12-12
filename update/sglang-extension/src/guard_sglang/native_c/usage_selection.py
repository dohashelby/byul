"""Version 2 adds actual manager selection, retaining v1 assets/reader behavior."""
from copy import deepcopy
import ast
from pathlib import Path
from guard.models import sha256_hex
from . import usage_settings,usage_settings_sensor

PROFILE='sglang-usage-settings-candidate/2'
SCHEMA='guard-sglang-usage-settings-events/2'

# Appended to the unchanged v1 source in the independent v2 asset only. No old
# source/hash is rewritten, and native __init__ still returns exactly None.
EXTENSION=b"""
import contextvars
PROFILE='sglang-usage-settings-candidate/2'
SCHEMA='guard-sglang-usage-settings-events/2'
_MANAGER=contextvars.ContextVar('guard_sglang_usage_manager_selection',default=None)
def settings(value):
    # ServerArgs is dict=True msgspec: fields may be slots while the dict holds
    # non-field resolution bookkeeping. Inspect only the two approved fields.
    original=_fields(value)
    fields={name:original[name] for name in FIELDS if name in original}
    try:
        cls=type(value);mro=type.__dict__['__mro__'].__get__(cls,type(cls))
        for name in FIELDS-set(fields):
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
_CONFIGURE_V1=configure
def configure(base,version,settings_sha256):
    _CONFIGURE_V1(base,version,settings_sha256)
    parent=base.Observer
    class Observer(parent):
        def wrap(self,module,point,original):
            wrapped=super().wrap(module,point,original)
            if point!='RequestMetricsExporterManager.__init__':return wrapped
            @functools.wraps(original)
            def selected(*args,**kwargs):
                token=_MANAGER.set(args[0] if args else kwargs.get('self'))
                try:return wrapped(*args,**kwargs)
                finally:_MANAGER.reset(token)
            return selected
        def emit(self,event,payload):
            if event=='SG_USAGE_SETTINGS' and payload.get('point')=='RequestMetricsExporterManager.__init__' and payload.get('phase')=='RETURN':
                payload={**payload,'selection':selection(_fields(_MANAGER.get()).get('_exporters'))}
            return super().emit(event,payload)
    base.Observer=Observer
    return base
"""


def _bootstrap_template():
    # Reuse the literal reviewed v1 bootstrap template, not its rendered bytes.
    tree=ast.parse(Path(usage_settings.__file__).read_bytes())
    fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='prepare_usage_settings')
    assignment=next(n for n in fn.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='bootstrap' for t in n.targets))
    strings=[n.value for n in ast.walk(assignment.value) if isinstance(n,ast.Constant) and type(n.value) is str and n.value.startswith('# Explicit SGLang settings observer')]
    if len(strings)!=1:raise ValueError('C_USAGE_SELECTION_BOOTSTRAP_UNREVIEWED')
    return strings[0]


def prepare_exporter_selection(version,session):
    assets,v1=usage_settings.prepare_usage_settings(version,session)
    assets['guard_usage_settings_sensor.py']=assets['guard_usage_settings_sensor.py']+EXTENSION
    hashes={k:sha256_hex(v) for k,v in assets.items() if k!='usage-settings-bootstrap.py'}
    assets['usage-settings-bootstrap.py']=_bootstrap_template().replace('__EXPECTED__',repr(hashes)).replace('__VERSION__',repr(version)).encode()
    prepared=deepcopy(v1);prepared['schema']='guard-sglang-usage-settings-session/2'
    prepared['assets']={k:{'sha256':sha256_hex(v),'bytes':len(v)} for k,v in assets.items()}
    return assets,prepared


def parse_exporter_selection(raw,prepared):
    _,expected=prepare_exporter_selection(prepared.get('version'),prepared.get('session'))
    result=usage_settings._parse_settings_recording(raw,prepared,expected=expected,profile=PROFILE,schema=SCHEMA,allow_manager_selection=True)
    result['schema']='guard-sglang-usage-settings-review/2'
    result['manager_selections']=[c for c in result['calls'] if c['point']=='RequestMetricsExporterManager.__init__' and c['phase']=='RETURN']
    return result
