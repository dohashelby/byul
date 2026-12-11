"""Read only an existing private B46 episode bundle; never repair permissions."""
import os
from pathlib import Path
import re
import stat
from guard.models import sha256_hex
from . import parser_evidence


def _identity(value):
    return (value.st_dev,value.st_ino,value.st_uid,value.st_mode,value.st_nlink,
        value.st_size,value.st_mtime_ns,value.st_ctime_ns)


def read_configuration_episode_directory(directory,*,receipt_sha256):
    return _read_episode_directory(directory,receipt_sha256=receipt_sha256,normal=False)


def read_normal_startup_directory(directory,*,receipt_sha256):
    return _read_episode_directory(directory,receipt_sha256=receipt_sha256,normal=True)


def _read_episode_directory(directory,*,receipt_sha256,normal):
    if normal:
        from . import normal_episode
        receipt_name=normal_episode.RECEIPT;schemas=(normal_episode.SCHEMA,normal_episode.PIPE_SCHEMA,normal_episode.COLLECTION_SCHEMA,normal_episode.READOUT_SCHEMA)
        pins=normal_episode.implementation_pins;replay_originals=normal_episode.replay_normal_startup_files
    else:
        receipt_name='episode-receipt.json';schemas=('guard-sglang-configuration-episode-evidence/1',)
        pins=parser_evidence._implementation_pins;replay_originals=parser_evidence.replay_configuration_episode_files
    if os.name!='posix':raise ValueError('SGLANG_EPISODE_PRIVATE_READ_REQUIRES_POSIX')
    if type(receipt_sha256) is not str or re.fullmatch('[0-9a-f]{64}',receipt_sha256) is None:
        raise ValueError('SGLANG_EPISODE_RECEIPT_PIN_REQUIRED')
    root=Path(directory).absolute()
    if root.parent.resolve()!=root.parent:raise ValueError('SGLANG_EPISODE_PARENT_UNVERIFIED')
    descriptor=None
    try:
        descriptor=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        before=os.fstat(descriptor)
        if (not stat.S_ISDIR(before.st_mode) or before.st_uid!=os.getuid()
                or stat.S_IMODE(before.st_mode)!=0o700):raise ValueError('SGLANG_EPISODE_DIRECTORY_NOT_PRIVATE')
        def read(name,*,receipt=False):
            if type(name) is not str or re.fullmatch('[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}',name) is None:
                raise ValueError('SGLANG_EPISODE_FILENAME_UNVERIFIED')
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=descriptor)
            try:
                initial=os.fstat(fd)
                modes=(0o600,0o644) if receipt else (0o600,)
                if (not stat.S_ISREG(initial.st_mode) or initial.st_uid!=os.getuid() or initial.st_nlink!=1
                        or stat.S_IMODE(initial.st_mode) not in modes
                        or not 0<initial.st_size<=parser_evidence.MAX_FILE_BYTES):
                    raise ValueError('SGLANG_EPISODE_FILE_NOT_PRIVATE_OR_BOUNDED')
                chunks=[];size=0
                while True:
                    part=os.read(fd,min(65536,parser_evidence.MAX_FILE_BYTES+1-size))
                    if not part:break
                    chunks.append(part);size+=len(part)
                    if size>parser_evidence.MAX_FILE_BYTES:raise ValueError('SGLANG_EPISODE_READ_BOUND')
                final=os.fstat(fd);named=os.stat(name,dir_fd=descriptor,follow_symlinks=False)
                if _identity(initial)!=_identity(final) or _identity(final)!=_identity(named) or size!=initial.st_size:
                    raise ValueError('SGLANG_EPISODE_FILE_CHANGED')
                return b''.join(chunks)
            finally:os.close(fd)
        raw=read(receipt_name,receipt=True)
        if sha256_hex(raw)!=receipt_sha256:raise ValueError('SGLANG_EPISODE_RECEIPT_CHANGED')
        receipt=parser_evidence._json(raw)
        if (type(receipt) is not dict or type(receipt.get('schema')) is not str or receipt.get('schema') not in schemas
                or receipt.get('implementation_pins')!=(pins(ancestry_collection=receipt['schema'] in (normal_episode.COLLECTION_SCHEMA,normal_episode.READOUT_SCHEMA),worker_log_collection=receipt['schema']==normal_episode.READOUT_SCHEMA)
                    if normal else pins())
                or type(receipt.get('files')) is not dict
                or not 1<=len(receipt['files'])<parser_evidence.MAX_FILES):
            raise ValueError('SGLANG_EPISODE_FILE_SET_BOUND')
        payloads={receipt_name:raw};total=len(raw)
        for name,expected in receipt['files'].items():
            if name==receipt_name:raise ValueError('SGLANG_EPISODE_FILE_SET_BOUND')
            content=read(name);total+=len(content)
            if total>parser_evidence.MAX_TOTAL_BYTES:raise ValueError('SGLANG_EPISODE_TOTAL_BOUND')
            if (type(expected) is not dict or set(expected)!={'sha256','bytes'} or type(expected['bytes']) is not int
                    or expected['bytes']!=len(content) or expected['sha256']!=sha256_hex(content)):
                raise ValueError('SGLANG_EPISODE_ORIGINAL_CHANGED')
            payloads[name]=content
        current=os.stat(root,follow_symlinks=False)
        if _identity(before)!=_identity(os.fstat(descriptor)) or _identity(before)!=_identity(current):
            raise ValueError('SGLANG_EPISODE_DIRECTORY_CHANGED')
        # Semantic replay also rejects an extra, swapped or wrong-receipt file.
        replay=replay_originals(payloads,receipt_sha256=receipt_sha256)
        return {'payloads':payloads,'replay':replay,'private_file_boundary_verified':True,
            'scope':'selected receipt files only','writer_or_live_actor_authenticated':False}
    except OSError:
        raise ValueError('SGLANG_EPISODE_PRIVATE_READ_UNAVAILABLE') from None
    finally:
        if descriptor is not None:os.close(descriptor)
