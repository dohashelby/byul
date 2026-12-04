"""Host-side immutable source recipe for explicit SGLang private installation.

Returns source bytes only. Does not write/deploy, import an engine, read a
session key, construct a permit or install a watcher on the host.
"""
from pathlib import Path
from guard.models import sha256_hex


_SOURCE_FILES=('__init__.py','sglang_reuse_a_recording_context.py','sglang_reuse_a_send_wait.py','sglang_reuse_a_case_cohort.py',
    'sglang_reuse_a_exact_asgi.py','sglang_reuse_a_identity_sensor.py',
    'sglang_reuse_a_request_flow_sensor.py','sglang_reuse_a_scheduler_sensor.py',
    'sglang_reuse_a_request_options_sensor.py')


def identity_source_bundle(*,include_sealed=True):
    from guard.adapters.vllm_file_read_sensor import dependency
    import guard.adapters
    from . import sglang_reuse_a_identity_sensor as identity
    if type(include_sealed) is not bool:
        raise ValueError('SGLANG_A_SOURCE_BUNDLE_CONFIGURATION_INVALID')
    root=Path(__file__).parent;assets={}
    try:
        for name in _SOURCE_FILES:
            assets['owned_a/'+name]=dependency(root/name,None)
        assets['sglang_serving_sources.json']=dependency(root/'assets'/'sglang_reuse_a_serving_sources.json',
            identity.CATALOG_SHA256)
        assets['sglang_scheduler_flow_sources.json']=dependency(root/'assets'/'sglang_reuse_a_scheduler_sources.json',
            identity.SCHEDULER_CATALOG_SHA256)
        from .sglang_reuse_a_request_options_sensor import CATALOG_SHA256 as options_catalog_sha
        assets['owned_a/assets/sglang_reuse_a_request_options_sources.json']=dependency(
            root/'assets'/'sglang_reuse_a_request_options_sources.json',options_catalog_sha)
        assets['guard_lifecycle_base.py']=dependency(Path(guard.adapters.__file__).parent/'vllm_lifecycle_sensor.py',
            identity.BASE_SHA256)
        if include_sealed:
            from ..native_b.supply import _resource
            raw=_resource('sglang_sealed_session.py.txt')
            if sha256_hex(raw)!=identity.SEALED_HELPER_SHA256:
                raise ValueError('source mismatch')
            assets['guard_sealed_session.py']=raw
        # Byte qualification is retained for the explicit configure dependencies.
        if (sha256_hex(assets['owned_a/sglang_reuse_a_request_flow_sensor.py'])!=identity.FLOW_HELPER_SHA256
                or sha256_hex(assets['owned_a/sglang_reuse_a_scheduler_sensor.py'])!=identity.SCHEDULER_HELPER_SHA256):
            raise ValueError('source mismatch')
    except (ImportError,OSError,TypeError,ValueError):
        raise ValueError('SGLANG_A_SOURCE_BUNDLE_UNVERIFIED') from None
    return {'schema':'guard-sglang-owned-a-identity-source-bundle/1','assets':assets,
        'asset_metadata':{name:{'sha256':sha256_hex(raw),'bytes':len(raw)} for name,raw in assets.items()},
        'sealed_helper_included':include_sealed,'engine_imported':False,'key_read':False,
        'installed':False,'producer_authenticated':False,'whole_scope_complete':False}
