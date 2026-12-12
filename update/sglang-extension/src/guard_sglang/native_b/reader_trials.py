"""Harmless native Safetensors header controls, never a virtual parser.

The caller supplies an already loaded, approved native module. No engine,
Torch, NumPy or plugin is imported here. Native header parsing is a separate
subscope from actual model consumption, fallback and independent side effects.
"""
import hashlib
import importlib.machinery
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import time
import types

READER='safetensors.safe_open'
MODULE='safetensors._safetensors_rust'
ROOT='/guard-reader-trials'
# Existing SUP-12 normal policy names the reader family. Qualified export is
# also exact: no case folding, substring acceptance or missing-policy default.
POLICY_BINDINGS={'safetensors':READER,READER:READER}


def _hash(value):return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None
def _sha(value):return hashlib.sha256(value).hexdigest()
def _stamp(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink]
def _canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()


def approved_policy_reader(config):
    return next((value for value in config['supply_allowed_readers'] if POLICY_BINDINGS.get(value)==READER),None)


def harmless_cases():
    def tensor(metadata=None):
        header={'guard':{'dtype':'F32','shape':[1],'data_offsets':[0,4]}}
        if metadata is not None:header['__metadata__']=metadata
        raw=_canonical(header);raw+=b' '*((-len(raw))%8)
        return struct.pack('<Q',len(raw))+raw+b'\0'*4
    return {'normal.safetensors':tensor({'guard':'EXAMPLE'}),
        'forbidden-format.json':b'{"guard":"EXAMPLE"}',
        'forbidden-object.safetensors':tensor({'guard':{'nested':True}}),
        'corrupt.safetensors':struct.pack('<Q',8)+b'{broken!'}


def prepare_trial_input(*,version,session,environment_ref,target_sha256,binding_sha256,attempt_sha256,
                        extension_sha256,package_version,supply_allowed_readers,input_kind):
    value={'schema':'guard-sglang-native-reader-header-trial-input/1','version':version,'session':session,
        'environment_ref':environment_ref,'target_sha256':target_sha256,'binding_sha256':binding_sha256,
        'attempt_sha256':attempt_sha256,'extension_sha256':extension_sha256,'package_version':package_version,
        'supply_allowed_readers':supply_allowed_readers,'reader':READER,'module':MODULE,
        'input_kind':input_kind,'cases':{name:{'bytes':len(raw),'sha256':_sha(raw)} for name,raw in harmless_cases().items()}}
    validate_input(value);return json.loads(_canonical(value))


def validate_input(value):
    fields={'schema','version','session','environment_ref','target_sha256','binding_sha256','attempt_sha256',
        'extension_sha256','package_version','supply_allowed_readers','reader','module','cases','input_kind'}
    if (type(value) is not dict or set(value)!=fields or value['schema']!='guard-sglang-native-reader-header-trial-input/1'
            or type(value['version']) is not str or value['version'] not in ('0.5.22','0.5.23')
            or type(value['session']) is not str or re.fullmatch('[0-9a-f]{32}',value['session']) is None
            or value['reader']!=READER or value['module']!=MODULE
            or type(value['input_kind']) is not str or value['input_kind'] not in ('FIELD','EXAMPLE')
            or any(not _hash(value[k]) for k in ('target_sha256','binding_sha256','attempt_sha256','extension_sha256'))
            or type(value['package_version']) is not str or re.fullmatch(r'[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(?:[a-z0-9.+-]{0,32})',value['package_version']) is None
            or type(value['supply_allowed_readers']) is not list or len(value['supply_allowed_readers'])>64
            or any(type(v) is not str or not 0<len(v)<=128 for v in value['supply_allowed_readers'])
            or value['cases']!={name:{'bytes':len(raw),'sha256':_sha(raw)} for name,raw in harmless_cases().items()}):
        raise ValueError('SGLANG_READER_TRIAL_INPUT_INVALID')
    env=value['environment_ref']
    if (type(env) is not dict or set(env)!={'id','kind','revision','sha256'} or env['kind']!='ENV'
            or type(env['id']) is not str or not 0<len(env['id'])<=128 or type(env['revision']) is not int or env['revision']<1
            or not _hash(env['sha256'])):raise ValueError('SGLANG_READER_TRIAL_ENV_INVALID')


def _checked_extension(module,expected):
    if (type(module) is not types.ModuleType or module.__name__!=MODULE
            or sys.modules.get(MODULE) is not module):
        raise ValueError('NATIVE_MODULE_UNAVAILABLE')
    path=vars(module).get('__file__')
    if type(path) is not str:raise ValueError('NATIVE_MODULE_FILE_UNVERIFIED')
    path=Path(path)
    if (not path.is_absolute() or path.suffix!='.so' or any(p.is_symlink() for p in (path,*path.parents))):
        raise ValueError('NATIVE_MODULE_FILE_UNVERIFIED')
    spec=vars(module).get('__spec__');loader=getattr(spec,'loader',None)
    if (type(loader) is not importlib.machinery.ExtensionFileLoader or loader.name!=MODULE
            or loader.path!=str(path) or getattr(spec,'origin',None)!=str(path)):
        raise ValueError('NATIVE_MODULE_EXPORT_UNVERIFIED')
    parser=vars(module).get('safe_open');error=vars(module).get('SafetensorError')
    if type(parser) is not type or type(error) is not type or not issubclass(error,Exception):
        raise ValueError('NATIVE_MODULE_EXPORT_UNVERIFIED')
    for name in ('keys','__enter__','__exit__'):
        member=vars(parser).get(name)
        if type(member) not in (types.MethodDescriptorType,types.WrapperDescriptorType):
            raise ValueError('NATIVE_MODULE_EXPORT_UNVERIFIED')
    before=path.stat();fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as stream:
        opened=os.fstat(stream.fileno())
        if (not stat.S_ISREG(opened.st_mode) or opened.st_mode&0o022 or opened.st_nlink!=1
                or not 4<opened.st_size<=33554432):raise ValueError('NATIVE_MODULE_FILE_UNVERIFIED')
        raw=stream.read(33554433);after=os.fstat(stream.fileno())
    with open('/proc/self/maps','rb') as stream:mappings=stream.read(2097153)
    if len(mappings)>2097152:raise ValueError('NATIVE_MODULE_MAPPING_UNVERIFIED')
    mapped=False
    for line in mappings.splitlines():
        columns=line.split(None,5)
        if len(columns)<5 or b'x' not in columns[1]:continue
        major,minor=columns[3].split(b':',1)
        if (int(major,16),int(minor,16),int(columns[4]))==(os.major(opened.st_dev),os.minor(opened.st_dev),opened.st_ino):mapped=True
    if not mapped:raise ValueError('NATIVE_MODULE_MAPPING_UNVERIFIED')
    if (raw[:4]!=b'\x7fELF' or _sha(raw)!=expected or len(raw)!=opened.st_size
            or any(_stamp(v)!=_stamp(opened) for v in (before,after,path.stat()))):
        raise ValueError('NATIVE_MODULE_BYTES_UNVERIFIED')
    return parser,error,_stamp(opened)


def _file_identity(path,raw):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as stream:
        before=os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid!=os.geteuid()
                or stat.S_IMODE(before.st_mode)!=0o600 or before.st_nlink!=1 or before.st_size!=len(raw)):
            raise ValueError('PRIVATE_TRIAL_FILE_UNVERIFIED')
        data=stream.read(len(raw)+1);after=os.fstat(stream.fileno())
    if data!=raw or _stamp(before)!=_stamp(after) or _stamp(before)!=_stamp(path.stat(follow_symlinks=False)):
        raise ValueError('PRIVATE_TRIAL_FILE_UNVERIFIED')
    return _stamp(before)


def _current_context(context_reader):
    from .process_observation import _context
    context=context_reader()
    if (not _context(context) or context['pid']!=os.getpid() or context['uid']!=os.geteuid()):
        raise ValueError('CURRENT_PROCESS_CONTEXT_UNVERIFIED')
    return dict(context)


def run_header_trials(config,native_module,*,actual_package_version,context_reader,parent=ROOT):
    """Execute fixed benign controls only on the actual approved native export.

    Production uses ROOT, actor-owned0700, and a fresh session child. Test parent
    overrides are labeled and must not qualify as field evidence. No model,
    cache, Runtime source, permission or other process is modified.
    """
    validate_input(config)
    if actual_package_version!=config['package_version']:
        actual_package_version=None
    result={'schema':'guard-sglang-native-reader-header-trial/2','version':config['version'],'session':config['session'],
        'environment_ref':config['environment_ref'],'target_sha256':config['target_sha256'],'input_kind':config['input_kind'],
        'binding_sha256':config['binding_sha256'],'attempt_sha256':config['attempt_sha256'],
        'started_ns':time.monotonic_ns(),'finished_ns':None,'context_before':None,'context_after':None,
        'reader':READER,'extension_sha256':config['extension_sha256'],'package_version':actual_package_version,
        'package_version_scope':'already_loaded_python_module_attribute',
        'reader_policy_value':approved_policy_reader(config),
        'source_file_identity':None,'cases':[],'stage':'preflight','gap':None,
        'EXAMPLE_private_parent_override':str(parent)!=ROOT,'normal_header_processed':False,
        'native_format_object_and_corrupt_controls_complete':False,
        'actual_model_consumption_verified':False,'fallback_selection_verified':False,
        'independent_file_network_code_side_effects_verified':False,'producer_authenticated':False,'whole_scope_complete':False}
    parent_fd=directory_fd=None
    try:
        if os.name!='posix' or not hasattr(os,'O_NOFOLLOW'):raise ValueError('POSIX_PRIVATE_TRIAL_REQUIRED')
        if result['reader_policy_value'] is None:raise ValueError('NORMAL_READER_APPROVAL_MISSING')
        if actual_package_version!=config['package_version']:raise ValueError('NATIVE_PACKAGE_VERSION_UNVERIFIED')
        parser,error,identity=_checked_extension(native_module,config['extension_sha256'])
        package=sys.modules.get('safetensors')
        if (type(package) is not types.ModuleType or vars(package).get('safe_open') is not parser
                or vars(package).get('__version__')!=actual_package_version):raise ValueError('NATIVE_PACKAGE_VERSION_UNVERIFIED')
        result['source_file_identity']=identity
        result['context_before']=_current_context(context_reader)
        directory=Path(parent)
        if not directory.is_absolute() or any(p.is_symlink() for p in (directory,*directory.parents)):
            raise ValueError('PRIVATE_TRIAL_PARENT_UNVERIFIED')
        parent_fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);before=os.fstat(parent_fd)
        if before.st_uid!=os.geteuid() or stat.S_IMODE(before.st_mode)!=0o700:raise ValueError('PRIVATE_TRIAL_PARENT_UNVERIFIED')
        os.mkdir(config['session'],mode=0o700,dir_fd=parent_fd)
        directory=directory/config['session']
        directory_fd=os.open(config['session'],os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent_fd)
        st=os.fstat(directory_fd)
        if st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o700:raise ValueError('PRIVATE_TRIAL_DIRECTORY_UNVERIFIED')
        def same_directory():
            if (any(p.is_symlink() for p in (directory,*directory.parents))
                    or (st.st_dev,st.st_ino)!=(directory.stat().st_dev,directory.stat().st_ino)
                    or (before.st_dev,before.st_ino)!=(directory.parent.stat().st_dev,directory.parent.stat().st_ino)):
                raise ValueError('PRIVATE_TRIAL_DIRECTORY_UNVERIFIED')
        for name,raw in harmless_cases().items():
            fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=directory_fd)
            with os.fdopen(fd,'wb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
        os.fsync(directory_fd)
        result['stage']='native_header_controls'
        for name,raw in harmless_cases().items():
            same_directory();path=directory/name;file_before=_file_identity(path,raw)
            entered=returned=closed=denied=unknown=False
            try:
                with parser(str(path),framework='np',device='cpu') as reader:
                    entered=True;keys=reader.keys();returned=type(keys) is list
                    del keys
                closed=True
                del reader
            except BaseException as caught:
                if type(caught) is error:denied=True
                elif isinstance(caught,(KeyboardInterrupt,SystemExit)):raise
                else:unknown=True
            same_directory();stable=file_before==_file_identity(path,raw)
            result['cases'].append({'case':name,'input_sha256':_sha(raw),'input_bytes':len(raw),
                'input_unchanged':stable,'constructor_entered':entered,'keys_call_returned':returned,
                'context_manager_returned':closed,
                'native_format_error_observed':denied,'unexpected_error_observed':unknown,
                'expected':'normal_header' if name=='normal.safetensors' else 'native_rejection',
                'raw_keys_or_values_collected':False})
        _,_,after_identity=_checked_extension(native_module,config['extension_sha256'])
        if (after_identity!=identity or sys.modules.get('safetensors') is not package
                or vars(package).get('safe_open') is not parser or vars(package).get('__version__')!=actual_package_version):
            raise ValueError('NATIVE_MODULE_FINAL_IDENTITY_UNVERIFIED')
        result['context_after']=_current_context(context_reader)
        if result['context_before']!=result['context_after']:raise ValueError('CURRENT_PROCESS_CHANGED')
        normal,*denied=result['cases']
        result['normal_header_processed']=bool(normal['constructor_entered'] and normal['keys_call_returned']
            and normal['context_manager_returned'] and normal['input_unchanged'] and not normal['unexpected_error_observed']
            and not normal['native_format_error_observed'])
        result['native_format_object_and_corrupt_controls_complete']=bool(result['normal_header_processed'] and all(
            c['native_format_error_observed'] and c['input_unchanged'] and not c['constructor_entered']
            and not c['keys_call_returned'] and not c['unexpected_error_observed'] for c in denied))
        result['stage']='complete'
    except ValueError as caught:
        known={'NATIVE_MODULE_UNAVAILABLE','NATIVE_MODULE_FILE_UNVERIFIED','NATIVE_MODULE_EXPORT_UNVERIFIED','NATIVE_MODULE_BYTES_UNVERIFIED',
            'POSIX_PRIVATE_TRIAL_REQUIRED','NORMAL_READER_APPROVAL_MISSING','NATIVE_PACKAGE_VERSION_UNVERIFIED',
            'CURRENT_PROCESS_CONTEXT_UNVERIFIED','PRIVATE_TRIAL_PARENT_UNVERIFIED','PRIVATE_TRIAL_DIRECTORY_UNVERIFIED',
            'NATIVE_MODULE_FINAL_IDENTITY_UNVERIFIED','CURRENT_PROCESS_CHANGED','PRIVATE_TRIAL_FILE_UNVERIFIED',
            'NATIVE_MODULE_MAPPING_UNVERIFIED'}
        reason=caught.args[0] if type(caught) is ValueError and len(caught.args)==1 else None
        result['gap']=reason if type(reason) is str and reason in known else 'NATIVE_READER_TRIAL_UNAVAILABLE'
    except Exception:result['gap']='NATIVE_READER_TRIAL_UNAVAILABLE'
    finally:
        for fd in (directory_fd,parent_fd):
            if fd is not None:os.close(fd)
        result['finished_ns']=time.monotonic_ns()
    return result
