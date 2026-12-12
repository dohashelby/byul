"""Private stdlib target bootstrap; neither Guard nor an engine is imported.

Caller verifies the protected recipe's PLAN/source/target origin before use.
Installed asset bytes and exact private key are checked again locally. No
permit is invented here. A failed install cannot be retried by this object.
"""
import json
import os
import re
from pathlib import PurePosixPath
from . import sglang_reuse_a_model_selection_sensor as sensor
from .sglang_reuse_a_case_cohort import CaseInvocationRegistry,_cases
from .sglang_reuse_a_exact_asgi import OwnedInvocationMiddleware
from .sglang_reuse_a_identity_sensor import decode_key,fingerprint,_dependency
from .sglang_reuse_a_recording_context import _context
from .sglang_reuse_a_send_wait import canonical_json,sha256_hex,_hash


class ModelCohortBootstrap:
    def __init__(self,recipe,*,private_key,context_provider):
        keys={'schema','version','session','prepared_sha256','parent_prepared_sha256','scopes',
              'required_assets','private_key_sha256','case_permit_directory'}
        try:
            if (type(recipe) is not dict or set(recipe)!=keys
                    or recipe['schema']!='guard-sglang-model-cohort-bootstrap/1'
                    or recipe['version'] not in {'0.5.22','0.5.23'}
                    or type(recipe['session']) is not str or re.fullmatch('[0-9a-f]{32}',recipe['session']) is None
                    or any(not _hash(recipe[k]) for k in ('prepared_sha256','parent_prepared_sha256','private_key_sha256'))
                    or recipe['case_permit_directory']!='/guard-lifecycle/owned_a_case_permits/'+recipe['session']
                    or not callable(context_provider)):
                raise ValueError
            session,key,digest=decode_key(private_key)
            if session!=recipe['session'] or digest!=recipe['private_key_sha256']:raise ValueError
            scopes=_cases(recipe['scopes'])
            if (set(scopes)!={'0-before','0-after'}
                    or not scopes['0-before']['attempt_id'].endswith('/allowed-before')
                    or scopes['0-after']['attempt_id']!=scopes['0-before']['attempt_id'].removesuffix('/allowed-before')+'/allowed-after'
                    or any(s['version']!=recipe['version'] or s['identity_session_sha256']!=digest for s in scopes.values())):
                raise ValueError
            context=context_provider()
            if (not _context(context) or context['pid']!=os.getpid()
                    or any(s['context_sha256']!=sha256_hex(canonical_json(context)) for s in scopes.values())):
                raise ValueError
            assets=recipe['required_assets']
            required={'owned_a/sglang_reuse_a_model_cohort_target.py','owned_a/sglang_reuse_a_case_cohort.py',
                'owned_a/sglang_reuse_a_exact_asgi.py','owned_a/sglang_reuse_a_identity_sensor.py',
                'owned_a/sglang_reuse_a_model_selection_sensor.py','model-selection-settings.json',
                'guard_lifecycle_base.py','sglang_model_selection_sources.json'}
            if type(assets) is not dict or not required<=set(assets) or len(assets)>64:raise ValueError
            for name,meta in assets.items():
                path=PurePosixPath(name)
                if (type(name) is not str or path.is_absolute() or '..' in path.parts or '\\' in name
                        or path.as_posix()!=name or type(meta) is not dict or set(meta)!={'bytes','sha256'}
                        or type(meta['bytes']) is not int or not 0<meta['bytes']<=262144 or not _hash(meta['sha256'])):
                    raise ValueError
                if len(_dependency(sensor.ROOT/name,meta['sha256']))!=meta['bytes']:raise ValueError
            self.recipe=json.loads(canonical_json(recipe));self.recipe_sha256=sha256_hex(canonical_json(recipe))
            self.context_provider=context_provider;self.attempted=False;self.installed=False
            self.registry=CaseInvocationRegistry(scopes,key=key,directory=recipe['case_permit_directory'],
                fingerprint=lambda domain,raw:fingerprint(key,domain,raw),context_provider=context_provider)
        except (KeyError,TypeError,ValueError,OSError):
            raise ValueError('SGLANG_MODEL_COHORT_BOOTSTRAP_UNVERIFIED') from None

    def _emit(self,event,payload):
        # The original sensor retains ownership of writer, cutoff and bounds.
        base=sensor._BASE
        if base is not None and base._OBSERVER is not None:base._OBSERVER.emit(event,payload)

    def middleware(self,app):
        return OwnedInvocationMiddleware(app,registry=self.registry,emit=self._emit)

    def install(self,*,helper_source,allow_sealed=False,expected_code_probe_sha256=None):
        if self.attempted:return False
        self.attempted=True
        if sha256_hex(canonical_json(self.recipe))!=self.recipe_sha256:return False
        # Existing install checks installed SGLang version/catalog/private FD,
        # immutable helper ABI, singleton and sealed-session behavior.
        self.installed=sensor.install(expected_key_sha256=self.recipe['private_key_sha256'],
            helper_source=helper_source,allow_sealed=allow_sealed,
            expected_code_probe_sha256=expected_code_probe_sha256,
            request_context=self.registry.request_context,asgi_middleware=self.middleware)
        return self.installed

    def snapshot(self):
        # ExactInvocationRegistry's existing API is registration_receipt(),
        # not snapshot(). Do not call the unrelated legacy cohort snapshot.
        return dict(schema='guard-sglang-model-cohort-bootstrap-state/1',
            recipe_sha256=self.recipe_sha256,attempted=self.attempted,installed=self.installed,
            cases={name:child.registration_receipt() for name,child in self.registry.children.items()},
            gaps=sorted(self.registry.permit_gaps),producer_authenticated=False,
            actual_principal_verified=False,actual_final_model_verified=False,whole_scope_complete=False)
