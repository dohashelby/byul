"""Read-only inode/mode witness for main's approved dedicated-store trial.

No chmod, rename, truncate, append, Runtime import, network or fault operation.
The observer's PID/time are not the writer's identity or proof of an IO error.
"""
from pathlib import Path
import hashlib
import os
import stat
import time

NAMES={'gateway_records.jsonl','observations.jsonl'}


def _metadata(info):
    return {'device':info.st_dev,'inode':info.st_ino,'uid':info.st_uid,'gid':info.st_gid,
        'mode':stat.S_IMODE(info.st_mode),'links':info.st_nlink,'size':info.st_size,
        'regular':stat.S_ISREG(info.st_mode)}


def _directory(path):
    flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW
    fd=os.open('/',flags)
    try:
        for part in path.parts[1:]:
            child=os.open(part,flags,dir_fd=fd);os.close(fd);fd=child
        return fd
    except BaseException:
        os.close(fd);raise


class RecordStoreWitness:
    """Hold the original inode without reading record bytes or mutating it.

    Main must independently verify dedicated ownership, current writer/source,
    strict policy and process generation, and own any bounded fault/recovery.
    This class neither authorizes nor performs that operation.
    """
    def __init__(self,path,*,expected_writer_uid):
        self.path=Path(path);self._directory_fd=self._file_fd=None
        if (type(expected_writer_uid) is not int or expected_writer_uid<0
                or not self.path.is_absolute() or '..' in self.path.parts or self.path.name not in NAMES):
            raise ValueError('B_RECORD_STORE_SCOPE_INVALID')
        if os.name!='posix' or any(not hasattr(os,k) for k in ('O_PATH','O_NOFOLLOW','O_DIRECTORY')):
            raise ValueError('B_RECORD_STORE_POSIX_METADATA_UNAVAILABLE')
        self.expected_writer_uid=expected_writer_uid
        try:
            self._directory_fd=_directory(self.path.parent)
            self._file_fd=os.open(self.path.name,os.O_PATH|os.O_NOFOLLOW,dir_fd=self._directory_fd)
            self.directory=_metadata(os.fstat(self._directory_fd))
            self.original=_metadata(os.fstat(self._file_fd))
            if (not self.original['regular'] or self.original['links']!=1
                    or self.original['uid']!=expected_writer_uid):
                raise ValueError('B_RECORD_STORE_FILE_UNVERIFIED')
            self.sample()
        except BaseException:
            self.close();raise

    def sample(self):
        if self._file_fd is None:raise ValueError('B_RECORD_STORE_WITNESS_CLOSED')
        start=(time.monotonic_ns(),time.time_ns())
        directory=_directory(self.path.parent)
        current=None
        try:
            observed_dir=_metadata(os.fstat(directory))
            if any(observed_dir[k]!=self.directory[k] for k in ('device','inode','uid','gid','mode')):
                raise ValueError('B_RECORD_STORE_DIRECTORY_CHANGED')
            current=os.open(self.path.name,os.O_PATH|os.O_NOFOLLOW,dir_fd=directory)
            info=_metadata(os.fstat(current));held=_metadata(os.fstat(self._file_fd))
            if (not info['regular'] or info['links']!=1
                    or any(info[k]!=self.original[k] for k in ('device','inode','uid','gid'))
                    or any(held[k]!=info[k] for k in ('device','inode','uid','gid','mode','links'))):
                raise ValueError('B_RECORD_STORE_ORIGINAL_INODE_CHANGED')
            return {'schema':'byul-b-record-store-inode-snapshot/1',
                'path_sha256':hashlib.sha256(str(self.path).encode()).hexdigest(),
                'observer_pid':os.getpid(),'monotonic_ns':[start[0],time.monotonic_ns()],
                'epoch_ns':[start[1],time.time_ns()],'directory':observed_dir,'file':info,
                'same_original_inode_at_sample':True,'original_mode':self.original['mode'],
                'mode_matches_original':info['mode']==self.original['mode'],
                'baseline_metadata_protected':bool(self.original['mode']==0o600
                    and self.directory['uid']==self.expected_writer_uid and self.directory['mode']&0o022==0),
                'record_contents_read':False,'store_write_attempted':False,
                'Runtime_error_or_recovery_verified':False,'fault_authorized_by_this_hook':False}
        finally:
            if current is not None:os.close(current)
            os.close(directory)

    def close(self):
        for name in ('_file_fd','_directory_fd'):
            fd=getattr(self,name,None)
            if fd is not None:os.close(fd);setattr(self,name,None)

    def __enter__(self):return self
    def __exit__(self,*exception):self.close();return False


def compare_samples(before,during,after):
    """Compare sampled metadata only, without claiming uninterrupted continuity."""
    for sample in (before,during,after):
        if (type(sample) is not dict or sample.get('schema')!='byul-b-record-store-inode-snapshot/1'
                or sample.get('same_original_inode_at_sample') is not True
                or sample.get('record_contents_read') is not False
                or sample.get('store_write_attempted') is not False):
            raise ValueError('B_RECORD_STORE_SAMPLE_UNVERIFIED')
    identity=('device','inode','uid','gid','links','regular')
    same=all(sample['path_sha256']==before['path_sha256']
        and all(sample['file'][k]==before['file'][k] for k in identity)
        and all(sample['directory'][k]==before['directory'][k] for k in ('device','inode','uid','gid','mode'))
        for sample in (during,after))
    return {'sampled_original_file_identity_preserved':same,
        'original_mode_restored':same and after['file']['mode']==before['file']['mode'],
        'different_mode_observed_during_window':during['file']['mode']!=before['file']['mode'],
        'size_not_smaller_at_final_sample':after['file']['size']>=before['file']['size'],
        'continuous_path_or_content_integrity_verified':False,
        'Runtime_error_or_recovery_verified':False,'fault_authorized_by_this_hook':False}
