"""Opt-in guard-free context check immediately before the original install."""
import os
from .sglang_reuse_a_identity_cohort_target import IdentityCohortBootstrap
from .sglang_reuse_a_recording_context import _context
from .sglang_reuse_a_send_wait import canonical_json,sha256_hex


class ContextBoundIdentityCohortBootstrap(IdentityCohortBootstrap):
    def __init__(self,recipe,*,private_key,context_provider):
        if (type(recipe) is not dict or type(recipe.get('required_assets')) is not dict
                or 'owned_a/sglang_reuse_a_identity_context_target.py' not in recipe['required_assets']):
            raise ValueError('SGLANG_IDENTITY_CONTEXT_ASSET_UNPROVIDED')
        super().__init__(recipe,private_key=private_key,context_provider=context_provider)
        self.context_provider=context_provider;self.pid=os.getpid()
        self.context_sha256=next(iter(self.recipe['scopes'].values()))['context_sha256']

    def install(self,*,allow_sealed=False):
        if self.attempted:return False
        try:
            ctx=self.context_provider()
            current=(os.getpid()==self.pid and _context(ctx) and ctx['pid']==self.pid
                and sha256_hex(canonical_json(ctx))==self.context_sha256)
        except Exception:
            current=False
        if not current:
            self.attempted=True
            return False
        return super().install(allow_sealed=allow_sealed)
