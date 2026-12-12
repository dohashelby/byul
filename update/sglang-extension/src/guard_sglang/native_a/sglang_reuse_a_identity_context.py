"""Explicit new cold entry; preserve the saved receipt2 target source bytes."""
from copy import deepcopy
from pathlib import Path
from guard.adapters.vllm_file_read_sensor import dependency
from guard.models import canonical_json,sha256_hex
from .sglang_reuse_a_identity_cohort import identity_cohort_bootstrap

TARGET='owned_a/sglang_reuse_a_identity_context_target.py'


def identity_context_bootstrap(prepared):
    parent=identity_cohort_bootstrap(prepared)
    raw=dependency(Path(__file__).with_name(Path(TARGET).name),None)
    assets={**parent['assets'],TARGET:raw};recipe=deepcopy(parent['recipe'])
    recipe['required_assets'][TARGET]=dict(bytes=len(raw),sha256=sha256_hex(raw))
    return dict(schema='guard-sglang-identity-context-bootstrap/1',assets=assets,recipe=recipe,
        parent_recipe_sha256=sha256_hex(canonical_json(parent['recipe'])),
        target_entrypoint='owned_a.sglang_reuse_a_identity_context_target.ContextBoundIdentityCohortBootstrap',
        prepared_sha256=parent['recipe']['prepared_sha256'],installed=False,
        automatic_retry_generated=False,independent_receiver_verified=False,whole_scope_complete=False)
