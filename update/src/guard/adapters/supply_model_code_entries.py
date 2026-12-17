"""SUP-09·SUP-11 loader entries of the supply-window case matrix, per engine (adapter data, 2026-12-17).

`dynamic_code_cpu` runs every entry with trust False/True in Python normal/-O/-OO over the owned
harmless custom-config fixture. `autoconfig` is transformers' `AutoConfig.from_pretrained` (engine
neutral); the other entry is the engine's own installed config loader, named for that engine only:

- vLLM `vllm-config`: `vllm.transformers_utils.config.get_config` (the original matrix,
  `dynamic_code_cpu.ENTRIES`, unchanged).
- SGLang `sglang-config`: `sglang.srt.utils.hf_transformers.config.get_config`, the function SGLang's
  `ModelConfig` calls for `--model-path` (2026-12-17 user decision "별도 Pod로 열어": SUP-09·SUP-11 of
  0.5.22·0.5.23 in owned GPU-less window Pods). For a local non-GGUF, non-Mistral path it dispatches to
  the `hf` parser, whose `AutoConfig.from_pretrained(trust_remote_code=...)` is the trust gate the
  matrix observes. The probe drives it only when the installed file matches its candidate tag-source
  pin (`.github/scripts/gpu63/supply_engine_profiles.json`).

An engine without a row keeps the original matrix (None). A record's rows never choose the entries:
the executor asks the provider of the environment's engine.
"""
from __future__ import annotations

ENGINE_ENTRIES = {
    "vllm": ("autoconfig", "vllm-config"),
    "sglang": ("autoconfig", "sglang-config"),
}


def entries(engine):
    """The case-matrix entries of `engine`, or None when this data has no row for it."""
    found = ENGINE_ENTRIES.get(engine)
    return tuple(found) if found is not None else None


__all__ = ["ENGINE_ENTRIES", "entries"]
