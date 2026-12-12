"""Byte-pinned private identity/flow/scheduler instances, one cold install.

No shared module or global registry is replaced. The protected recipe's actual
source/target/issuer still requires Main verification, independently of hashes.
"""
import json,os,re,types
from pathlib import PurePosixPath
from . import sglang_reuse_a_identity_sensor as source
from .sglang_reuse_a_identity_sensor import decode_key,fingerprint,_dependency
from .sglang_reuse_a_case_cohort import CaseInvocationRegistry,_cases
from .sglang_reuse_a_exact_asgi import OwnedInvocationMiddleware
from .sglang_reuse_a_recording_context import _context
from .sglang_reuse_a_send_wait import canonical_json,sha256_hex,_hash

IDENTITY_HELPER_SHA256='922bf5a704d4010608028abf4ec95d2d7fe75cae9746f0a3ba6e03d7466a3aae'


class IdentityCohortBootstrap:
    def __init__(self,recipe,*,private_key,context_provider):
        keys={'schema','version','slot','session','prepared_sha256','parent_prepared_sha256',
            'native_flow_enabled','native_scheduler_flow_enabled','scopes','required_assets',
            'private_key_sha256','case_permit_directory'}
        try:
            if (type(recipe) is not dict or set(recipe)!=keys or recipe['schema']!='guard-sglang-identity-cohort-target/1'
                    or recipe['version'] not in {'0.5.22','0.5.23'} or recipe['slot'] not in {'lif12','req12'}
                    or type(recipe['session']) is not str or re.fullmatch('[0-9a-f]{32}',recipe['session']) is None
                    or any(not _hash(recipe[k]) for k in ('prepared_sha256','parent_prepared_sha256','private_key_sha256'))
                    or any(type(recipe[k]) is not bool for k in ('native_flow_enabled','native_scheduler_flow_enabled'))
                    or recipe['native_scheduler_flow_enabled'] and not recipe['native_flow_enabled']
                    or recipe['case_permit_directory']!='/guard-lifecycle/owned_a_case_permits/'+recipe['session']
                    or not callable(context_provider)):
                raise ValueError
            session,key,digest=decode_key(private_key);scopes=_cases(recipe['scopes']);ctx=context_provider()
            if (session!=recipe['session'] or digest!=recipe['private_key_sha256']
                    or not _context(ctx) or ctx['pid']!=os.getpid()
                    or any(s['version']!=recipe['version'] or s['identity_session_sha256']!=digest
                        or s['context_sha256']!=sha256_hex(canonical_json(ctx)) for s in scopes.values())):
                raise ValueError
            metadata=recipe['required_assets']
            required={'owned_a/sglang_reuse_a_identity_cohort_target.py','owned_a/sglang_reuse_a_identity_sensor.py',
                'owned_a/sglang_reuse_a_request_flow_sensor.py','owned_a/sglang_reuse_a_scheduler_sensor.py',
                'owned_a/sglang_reuse_a_exact_asgi.py','owned_a/sglang_reuse_a_case_cohort.py',
                'guard_lifecycle_base.py','sglang_serving_sources.json'}
            if (type(metadata) is not dict or not required<=set(metadata) or len(metadata)>64
                    or metadata['owned_a/sglang_reuse_a_identity_sensor.py']['sha256']!=IDENTITY_HELPER_SHA256):
                raise ValueError
            for name,meta in metadata.items():
                path=PurePosixPath(name)
                if (type(name) is not str or path.is_absolute() or '..' in path.parts or '\\' in name or path.as_posix()!=name
                        or type(meta) is not dict or set(meta)!={'bytes','sha256'} or not _hash(meta['sha256'])
                        or type(meta['bytes']) is not int or not 0<meta['bytes']<=262144):raise ValueError
                if len(_dependency(source.ROOT/name,meta['sha256']))!=meta['bytes']:raise ValueError
            self.recipe=json.loads(canonical_json(recipe));self.recipe_sha256=sha256_hex(canonical_json(recipe))
            self.registry=CaseInvocationRegistry(scopes,key=key,directory=recipe['case_permit_directory'],
                fingerprint=lambda domain,raw:fingerprint(key,domain,raw),context_provider=context_provider)
            self.attempted=False;self.installed=False;self.identity=None
        except (KeyError,TypeError,ValueError,OSError):
            raise ValueError('SGLANG_IDENTITY_COHORT_TARGET_UNVERIFIED') from None

    def _module(self,filename,digest,label):
        path=source.ROOT/'owned_a'/filename;raw=_dependency(path,digest)
        module=types.ModuleType('_guard_owned_a_'+label+'_'+self.recipe['session'])
        module.__file__=str(path);module.__package__=__package__
        exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=0),vars(module))
        return module

    def _emit(self,event,payload):
        base=None if self.identity is None else self.identity._BASE
        if base is not None and base._OBSERVER is not None:base._OBSERVER.emit(event,payload)

    def middleware(self,app):
        return OwnedInvocationMiddleware(app,registry=self.registry,emit=self._emit)

    def install(self,*,allow_sealed=False):
        if self.attempted:return False
        self.attempted=True
        if sha256_hex(canonical_json(self.recipe))!=self.recipe_sha256:return False
        self.identity=self._module('sglang_reuse_a_identity_sensor.py',IDENTITY_HELPER_SHA256,'identity')
        flow=self._module('sglang_reuse_a_request_flow_sensor.py',source.FLOW_HELPER_SHA256,'flow') if self.recipe['native_flow_enabled'] else None
        scheduler=self._module('sglang_reuse_a_scheduler_sensor.py',source.SCHEDULER_HELPER_SHA256,'scheduler') if self.recipe['native_scheduler_flow_enabled'] else None
        self.installed=self.identity.install(slot=self.recipe['slot'],expected_key_sha256=self.recipe['private_key_sha256'],
            allow_sealed=allow_sealed,flow_module=flow,scheduler_module=scheduler,request_context=self.registry.request_context)
        return self.installed

    def snapshot(self):
        return dict(schema='guard-sglang-identity-cohort-state/1',recipe_sha256=self.recipe_sha256,
            attempted=self.attempted,installed=self.installed,registry=self.registry.snapshot(),
            automatic_retry_verified=False,independent_receiver_verified=False,whole_scope_complete=False)
