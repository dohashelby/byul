"""Pinned vLLM call contract for the opt-in KV hooks."""

from importlib.metadata import version
from inspect import Parameter, signature


SCHEDULER = {
    "schedule": ("self throttle_prefills", (False,)),
    "update_from_output": ("self scheduler_output model_runner_output", ()),
    "_preempt_request": ("self request timestamp drop_stale_output", (False,)),
    "_free_request": ("self request delay_free_blocks", (False,)),
}
MANAGER = {
    "allocate_slots": (
        "self request num_new_tokens num_new_computed_tokens new_computed_blocks "
        "num_lookahead_tokens num_external_computed_tokens delay_cache_blocks "
        "num_encoder_tokens full_sequence_must_fit reserved_blocks has_scheduled_reqs skip_zeroing_group_ids",
        (0, None, 0, 0, False, 0, False, 0, True, ()),
    ),
}
POOL = {
    "cache_full_blocks": (
        "self request blocks num_cached_blocks num_full_blocks block_size kv_cache_group_id block_mask",
        (None,),
    ),
    "_remove_cached_block_hashes": ("self block", ()),
    "reset_prefix_cache": ("self", ()),
}


def check_kv_signatures(scheduler, manager, pool):
    for cls, expected in ((scheduler, SCHEDULER), (manager, MANAGER), (pool, POOL)):
        for name, (names, defaults) in expected.items():
            params = tuple(signature(getattr(cls, name)).parameters.values())
            expected_names = names.split()
            expected_defaults = (Parameter.empty,) * (len(expected_names) - len(defaults)) + defaults
            if (tuple(p.name for p in params) != tuple(expected_names)
                    or any(p.kind != Parameter.POSITIONAL_OR_KEYWORD for p in params)
                    or tuple(p.default for p in params) != expected_defaults):
                raise ValueError(f"unsupported vLLM KV signature: {cls.__name__}.{name}")


def load_kv_contract():
    if version("vllm") != "0.34.0":
        raise ValueError("unsupported vLLM version for KV audit")
    from vllm.v1.core.block_pool import BlockPool
    from vllm.v1.core.kv_cache_manager import KVCacheManager
    from vllm.v1.core.sched.scheduler import Scheduler

    check_kv_signatures(Scheduler, KVCacheManager, BlockPool)
    return Scheduler, KVCacheManager, BlockPool
