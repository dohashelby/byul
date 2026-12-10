"""Fixed single private header-export read, never a model/native execution.

Standalone source-pinned worker/Pod reader. No writes, sealing, signals,
engine/native imports, arbitrary paths or unvalidated raw bytes on stdout.
Existing trusted helper sources are supplied as bounded compressed assets.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time
import types
import zlib

ROOT='/guard-reader-trials/exports'
WORKER_ASSET='/guard-lifecycle/guard_reader_worker.py'
WORKER_SOURCE='9bd7e0a71b32db914e6f7516c0064f24537b94e0243234d338537b25e98dab96'
SOURCES={'process':'1c88c6ebf93cdd451c5c17c3145d3181ab5f8f721b748ecc18826923342193b1',
    'reader':'36572218870ea26a718cd5211a1e2552a34b187f1da04b2a0990980523c18f0d',
    'sensor':'c1ba1192c943ebdf9aa6af20b7c9a3acfe1c3a36f3c950d3a2c9b918b5db7004',
    'wire':'e162c98850b84b15e39c3e29b4b063c268f645ee01709a3dafe9959f632d4377'}
MAX_BYTES=65536


def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def stamp(s):return [s.st_dev,s.st_ino,s.st_uid,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def unique(pairs):
    value=dict(pairs)
    if len(value)!=len(pairs):raise ValueError('SGLANG_READER_FILE_DUPLICATE_JSON')
    return value


def dependencies(config):
    values=config.get('sources') if type(config) is dict else None
    if type(values) is not dict or set(values)!=set(SOURCES):raise ValueError('SGLANG_READER_FILE_SOURCE_INPUT_UNVERIFIED')
    modules={}
    for name,expected in SOURCES.items():
        encoded=values[name]
        if type(encoded) is not str or not 0<len(encoded)<=131072:raise ValueError('SGLANG_READER_FILE_SOURCE_BOUND')
        try:
            compressed=base64.b64decode(encoded,validate=True);decoder=zlib.decompressobj()
            raw=decoder.decompress(compressed,262145)
        except (ValueError,zlib.error):raise ValueError('SGLANG_READER_FILE_SOURCE_UNVERIFIED') from None
        if (len(raw)>262144 or not decoder.eof or decoder.unused_data or decoder.unconsumed_tail
                or sha(raw)!=expected):raise ValueError('SGLANG_READER_FILE_SOURCE_UNVERIFIED')
        module=types.ModuleType('_guard_reader_file_'+name);module.__file__='guard_reader_file_'+name+'.py'
        exec(compile(raw,module.__file__,'exec',dont_inherit=True,optimize=0),vars(module));modules[name]=module
    validate_input(config,modules)
    return modules


def validate_input(config,modules):
    fields={'schema','watch','header_config','dependency_config_sha256','expected_model_source_sha256','sources'}
    if type(config) is not dict or set(config)!=fields or config['schema']!='guard-sglang-worker-reader-file-input/1':
        raise ValueError('SGLANG_READER_FILE_INPUT_UNVERIFIED')
    reader,process=modules['reader'],modules['process'];reader.validate_input(config['header_config'])
    c=config['header_config'];watch=config['watch']
    try:
        identity={'schema':'guard-sglang-current-process-metadata/1','current_generation_stable':True,**watch['expected']}
        checked=process.prepare_watch_input(identity,**{k:watch[k] for k in ('version','environment_sha256',
            'target_sha256','binding_sha256','attempt_sha256','timeout_ms')})
        if (checked!=watch or watch['version']!=c['version'] or watch['environment_sha256']!=c['environment_ref']['sha256']
                or any(watch[k]!=c[k] for k in ('target_sha256','binding_sha256','attempt_sha256'))
                or any(not reader._hash(config[k]) for k in ('dependency_config_sha256','expected_model_source_sha256'))):
            raise ValueError
    except (KeyError,TypeError,ValueError):raise ValueError('SGLANG_READER_FILE_SCOPE_UNVERIFIED') from None


def _directory(path):
    parts=Path(path).parts
    if not parts or parts[0]!='/' or any(p in ('.','..') for p in parts):raise ValueError
    fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY)
    try:
        for part in parts[1:]:
            child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            os.close(fd);fd=child
        s=os.fstat(fd)
        if not stat.S_ISDIR(s.st_mode) or stat.S_IMODE(s.st_mode)!=0o700 or s.st_uid!=os.geteuid():raise ValueError
        return fd
    except BaseException:os.close(fd);raise


def _asset(path):
    if any(p.is_symlink() for p in (Path(path),*Path(path).parents)):raise ValueError
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        before=os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or before.st_mode&0o022
                or before.st_uid not in (0,os.geteuid()) or not 0<before.st_size<=131072):raise ValueError
        data=b''
        while len(data)<=131072:
            chunk=os.read(fd,min(16384,131073-len(data)))
            if not chunk:break
            data+=chunk
        if len(data)!=before.st_size or stamp(before)!=stamp(os.fstat(fd)) or stamp(before)!=stamp(Path(path).stat()):raise ValueError
        return sha(data)
    finally:os.close(fd)


def collect_worker_header_file(config,*,root=ROOT,worker_asset=WORKER_ASSET):
    modules=dependencies(config);c=config['header_config'];process=modules['process']
    expected=config['watch']['expected'];context=expected['source_process_context']
    output={'schema':'guard-sglang-worker-reader-export-file/1','input_sha256':sha(canonical(config)),
        'started_ns':time.monotonic_ns(),'finished_ns':None,'observer_before':None,'observer_after':None,
        'actor_before':None,'actor_after':None,'worker_source_before_sha256':None,'worker_source_after_sha256':None,
        'directory_before':None,'directory_after':None,'file_before':None,'file_after':None,
        'filename':f"pid-{context['pid']}-{context['start_ticks']}.jsonl",'original_bytes':None,
        'original_sha256':None,'original_base64':None,'gaps':[],'last_stage':'platform',
        'EXAMPLE_private_path_override':root!=ROOT or worker_asset!=WORKER_ASSET,
        'writer_authenticated':False,'whole_check_verified':False}
    if sys.platform!='linux' or not hasattr(os,'O_NOFOLLOW'):
        output['gaps']=['linux_private_reader_support_unavailable'];output['finished_ns']=time.monotonic_ns();return output
    if output['EXAMPLE_private_path_override'] and c['input_kind']!='EXAMPLE':raise ValueError('SGLANG_READER_FILE_OVERRIDE_UNVERIFIED')
    directory=file=None
    try:
        output['last_stage']='observer_before';output['observer_before']=process.inspect_process(os.getpid())
        output['last_stage']='actor_before';actor=process.inspect_process(expected['context']['pid']);output['actor_before']=actor
        if any(actor[k]!=v for k,v in expected.items()) or actor['context']['uid']!=os.geteuid():raise ValueError
        output['last_stage']='worker_source_before';output['worker_source_before_sha256']=_asset(worker_asset)
        if output['worker_source_before_sha256']!=WORKER_SOURCE:raise ValueError
        output['last_stage']='private_directory';directory=_directory(str(Path(root)/c['session']))
        output['directory_before']=stamp(os.fstat(directory));output['last_stage']='private_file'
        file=os.open(output['filename'],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory);before=os.fstat(file)
        output['file_before']=stamp(before)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or before.st_uid!=os.geteuid()
                or stat.S_IMODE(before.st_mode)!=0o600 or not 0<before.st_size<=MAX_BYTES):raise ValueError
        raw=b''
        while len(raw)<=MAX_BYTES:
            part=os.read(file,min(16384,MAX_BYTES+1-len(raw)))
            if not part:break
            raw+=part
        output['file_after']=stamp(os.fstat(file));named=os.stat(output['filename'],dir_fd=directory,follow_symlinks=False)
        if len(raw)!=before.st_size or output['file_before']!=output['file_after'] or stamp(named)!=output['file_before']:raise ValueError
        output['last_stage']='public_metadata_validation';value=json.loads(raw,object_pairs_hook=unique)
        if canonical(value)+b'\n'!=raw:raise ValueError
        modules['wire'].validate_worker_export(value,c,trial=modules['reader'],_context=process._context,
            body_receipt=modules['sensor'].sglang_reuse_b_load_body_receipt,
            dependency_config_sha256=config['dependency_config_sha256'],expected_model_source_sha256=config['expected_model_source_sha256'],
            expected_context=context)
        # Only this closed metadata shape may leave the Pod. Never echo an
        # arbitrary file, exception text or a partially validated JSON value.
        output.update(original_bytes=len(raw),original_sha256=sha(raw),original_base64=base64.b64encode(raw).decode())
        output['last_stage']='directory_after';output['directory_after']=stamp(os.fstat(directory))
        if output['directory_before']!=output['directory_after']:raise ValueError
        output['last_stage']='actor_after';output['actor_after']=process.inspect_process(expected['context']['pid'])
        if any(output['actor_after'][k]!=v for k,v in expected.items()):raise ValueError
        output['last_stage']='worker_source_after';output['worker_source_after_sha256']=_asset(worker_asset)
        if output['worker_source_after_sha256']!=WORKER_SOURCE:raise ValueError
        output['last_stage']='observer_after';output['observer_after']=process.inspect_process(os.getpid())
        if output['observer_before']['context']!=output['observer_after']['context']:raise ValueError
        output['last_stage']='final_named_file_and_directory'
        output['file_after']=stamp(os.fstat(file));output['directory_after']=stamp(os.fstat(directory))
        if (output['file_before']!=output['file_after']
                or stamp(os.stat(output['filename'],dir_fd=directory,follow_symlinks=False))!=output['file_before']
                or output['directory_before']!=output['directory_after']):raise ValueError
        named_directory=_directory(str(Path(root)/c['session']))
        try:
            if stamp(os.fstat(named_directory))!=output['directory_before']:raise ValueError
        finally:os.close(named_directory)
        output['last_stage']='complete'
    except (OSError,ValueError,TypeError,KeyError,RecursionError):output['gaps'].append('private_header_export_collection_unverified')
    finally:
        for fd in (file,directory):
            if fd is not None:
                try:os.close(fd)
                except OSError:output['gaps'].append('private_header_export_close_unconfirmed')
        output['finished_ns']=time.monotonic_ns()
    return output


if __name__=='__main__':
    try:
        data=sys.stdin.buffer.read(262145)
        if len(data)>262144:raise ValueError
        config=json.loads(data,object_pairs_hook=unique)
        sys.stdout.buffer.write(canonical(collect_worker_header_file(config))+b'\n')
    except Exception:sys.stdout.buffer.write(b'{"schema":"guard-sglang-worker-reader-export-file-error/1","gap":"input_or_dependency_unverified"}\n')
