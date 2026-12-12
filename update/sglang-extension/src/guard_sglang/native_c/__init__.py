"""Lazy C-owned SGLang contribution; no common registry/module replacement."""
from pathlib import Path

IMPLEMENTATION='sglang-owned-stored-originals-v1'
VERSIONS=frozenset(('0.5.22','0.5.23'))


def stored_factory(config,*,read_original=None):
    if type(config) is not dict or config.get('lab_activation') or config.get('record_attestation'):
        raise ValueError('SGLANG_STORED_FACTORY_SELECTION_INVALID')
    from .sglang_audit_auth_saved_store_executor import SavedStoredExecutor
    return SavedStoredExecutor(config.get('stored_responses'),read_original=read_original)


def recipe_files(factory=None):
    root=Path(__file__).parent
    from guard.adapters import vllm_lifecycle_sensor as lifecycle_base
    return {Path(lifecycle_base.__file__), *(p for p in root.rglob('*')
        if p.is_file() and p.suffix in {'.py','.json','.txt'})}
