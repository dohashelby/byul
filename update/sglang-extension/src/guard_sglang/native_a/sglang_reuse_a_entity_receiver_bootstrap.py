"""Guard-free read-only source/key preflight before the selected client registry.

No file/permission/mount/network/process is created or changed. The existing
immutable base directory/context helper and owned600 key reader are reused.
Filesystem/source consistency is not recipient/target/clock/source authority.
"""
import os,stat,types
from pathlib import PurePosixPath
from .sglang_reuse_a_case_cohort import _cases
from .sglang_reuse_a_send_wait import canonical_json,sha256_hex,_hash
from .sglang_reuse_a_identity_sensor import BASE_SHA256
from .sglang_reuse_a_response_ids import IDENTITY_SHA256,_checked_code
from .sglang_reuse_a_entity_arrival import IndependentEntityReceiverRegistry


class IdentityArrivalReceiverBootstrap:
    def __init__(self,recipe,*,base,identity_helper,root='/guard-lifecycle'):
        if (type(recipe) is not dict or set(recipe)!={'schema','session','version','scopes','case_bindings','stream_modes',
                'key_filename','key_sha256','http_source_sha256','source_receipt_sha256','required_assets'}
                or recipe['schema']!='guard-sglang-independent-reader-bootstrap/1'
                or type(recipe['session']) is not str or len(recipe['session'])!=32
                or any(c not in '0123456789abcdef' for c in recipe['session'])
                or type(recipe['version']) is not str or recipe['version'] not in {'0.5.22','0.5.23'} or recipe['key_filename']!='input-path-req08-key.json'
                or any(not _hash(recipe[k]) for k in ('key_sha256','http_source_sha256','source_receipt_sha256'))
                or type(root) is not str or PurePosixPath(root).as_posix()!=root or not root.startswith('/')
                or '..' in PurePosixPath(root).parts or type(base) is not types.ModuleType
                or type(identity_helper) is not types.ModuleType or str(identity_helper.ROOT)!=root
                or type(recipe['required_assets']) is not dict or not 1<=len(recipe['required_assets'])<=64):
            raise ValueError('SGLANG_ENTITY_RECEIVER_BOOTSTRAP_INVALID')
        scopes=_cases(recipe['scopes'])
        if (any(s['version']!=recipe['version'] or s['identity_session_sha256']!=recipe['key_sha256'] for s in scopes.values())
                or type(recipe['case_bindings']) is not dict or set(recipe['case_bindings'])!=set(scopes)
                or any(not _hash(v) for v in recipe['case_bindings'].values()) or type(recipe['stream_modes']) is not dict
                or set(recipe['stream_modes'])!=set(scopes) or any(type(v) is not bool for v in recipe['stream_modes'].values())):
            raise ValueError('SGLANG_ENTITY_RECEIVER_BOOTSTRAP_SCOPE_INVALID')
        _checked_code(base,BASE_SHA256,('_open_directory','_context'))
        _checked_code(identity_helper,IDENTITY_SHA256,('_read_key','decode_key'))
        self.recipe=__import__('json').loads(canonical_json(recipe));self.base=base;self.helper=identity_helper
        self.root=root;self.pid=os.getpid();self.attempted=False;self.receipt=None
    def install(self,*,emit):
        if self.attempted or self.pid!=os.getpid() or not callable(emit):raise ValueError('SGLANG_ENTITY_RECEIVER_BOOTSTRAP_ALREADY_ATTEMPTED')
        self.attempted=True
        def stamp(s):return s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns
        for name,pin in self.recipe['required_assets'].items():
            if type(name) is not str:raise ValueError('SGLANG_ENTITY_RECEIVER_ASSET_INVALID')
            path=PurePosixPath(name)
            if (path.is_absolute() or any(n in {'.','..'} for n in path.parts)
                    or path.as_posix()!=name or type(pin) is not dict or set(pin)!={'sha256','bytes'}
                    or not _hash(pin['sha256']) or type(pin['bytes']) is not int or not 0<pin['bytes']<=1048576):
                raise ValueError('SGLANG_ENTITY_RECEIVER_ASSET_INVALID')
            parent=self.base._open_directory(str(PurePosixPath(self.root)/path.parent));fd=None
            try:
                fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
                before=os.fstat(fd);raw=os.read(fd,1048577);after=os.fstat(fd);current=os.stat(path.name,dir_fd=parent,follow_symlinks=False)
                if (not stat.S_ISREG(before.st_mode) or len(raw)!=pin['bytes'] or len(raw)!=before.st_size
                        or len({stamp(before),stamp(after),stamp(current)})!=1 or sha256_hex(raw)!=pin['sha256']):
                    raise ValueError('SGLANG_ENTITY_RECEIVER_ASSET_CHANGED')
            finally:
                if fd is not None:os.close(fd)
                os.close(parent)
        raw=self.helper._read_key(self.base,self.recipe['key_filename']);session,key,digest=self.helper.decode_key(raw)
        if session!=self.recipe['session'] or digest!=self.recipe['key_sha256']:
            raise ValueError('SGLANG_ENTITY_RECEIVER_KEY_UNMATCHED')
        registry=IndependentEntityReceiverRegistry(self.recipe['scopes'],self.recipe['case_bindings'],self.recipe['stream_modes'],
            key=key,key_id_sha256=digest,http_source_sha256=self.recipe['http_source_sha256'],
            source_receipt_sha256=self.recipe['source_receipt_sha256'],context_provider=self.base._context,emit=emit)
        self.receipt=dict(schema='guard-sglang-independent-reader-bootstrap-receipt/1',recipe_sha256=sha256_hex(canonical_json(self.recipe)),
            context=self.base._context(),key_sha256=digest,assets_sha256=sha256_hex(canonical_json(self.recipe['required_assets'])),
            source_bytes_checked=True,key_file_checked=True,http_source_checked_on_actual_registration=False,
            registry_constructed=True,actual_read_observed=False,producer_authenticated=False,whole_scope_complete=False)
        return registry
