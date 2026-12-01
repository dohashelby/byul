"""vLLM 0.34.0 stage hook target resolution (core stages, tool parsers, grammar compile)."""

from __future__ import annotations

import contextvars
import functools
import importlib
import importlib.util
import sys
from typing import Any, Callable


_CORE_VLLM_TARGETS: tuple[tuple[str, str, str, str], ...] = (
    (
        "chat_template_render",
        "vllm.entrypoints.openai.chat_completion.serving",
        "OpenAIServingChat",
        "render_chat_request",
    ),
    ("tokenize", "vllm.renderers.base", "BaseRenderer", "_tokenize_prompt"),
    ("media_fetch", "vllm.multimodal.media.connector", "MediaConnector", "load_from_url_async"),
)


def extract_tool_parser_input(*args: Any, **kwargs: Any) -> object:
    if "model_output" in kwargs:
        return kwargs["model_output"]
    return args[1] if len(args) > 1 else None


def extract_tool_parser_streaming_input(*args: Any, **kwargs: Any) -> object:
    if "delta_text" in kwargs:
        return kwargs["delta_text"]
    if len(args) > 3:
        return args[3]
    if "current_text" in kwargs:
        return kwargs["current_text"]
    return args[2] if len(args) > 2 else None


def extract_grammar_request_id(*args: Any, **kwargs: Any) -> str | None:
    req = kwargs.get("request") if "request" in kwargs else (args[1] if len(args) > 1 else None)
    req_id = getattr(req, "request_id", None) if req is not None else None
    return req_id if isinstance(req_id, str) and req_id else None


def extract_grammar_input(*args: Any, **kwargs: Any) -> object:
    req = kwargs.get("request") if "request" in kwargs else (args[1] if len(args) > 1 else None)
    if req is None:
        return None
    for attr in ("structured_output_params", "structured_output", "params", "sampling_params"):
        val = getattr(req, attr, None)
        if val is not None:
            return val
    return None


def _all_subclasses(cls: type) -> list[type]:
    seen: list[type] = []
    stack = [cls]
    while stack:
        current = stack.pop()
        if current in seen:
            continue
        seen.append(current)
        stack.extend(current.__subclasses__())
    return seen


def _resolve_tool_parser_specs(hook_spec_cls: Any) -> list[Any]:
    try:
        base_mod = importlib.import_module("vllm.tool_parsers.abstract_tool_parser")
    except ImportError:
        return []
    base_cls = getattr(base_mod, "ToolParser", None)
    if not isinstance(base_cls, type):
        return []
    # Also ensure Hermes parser module is imported if installed so its override is hooked.
    hermes_name = "vllm.tool_parsers.hermes_tool_parser"
    if hermes_name not in sys.modules and importlib.util.find_spec(hermes_name) is not None:
        importlib.import_module(hermes_name)
    specs: list[Any] = []
    for cls in _all_subclasses(base_cls):
        if "extract_tool_calls" in cls.__dict__:
            specs.append(
                hook_spec_cls(
                    target=cls,
                    attr_name="extract_tool_calls",
                    stage="tool_parser",
                    input_extractor=extract_tool_parser_input,
                )
            )
        if "extract_tool_calls_streaming" in cls.__dict__:
            specs.append(
                hook_spec_cls(
                    target=cls,
                    attr_name="extract_tool_calls_streaming",
                    stage="tool_parser_streaming",
                    input_extractor=extract_tool_parser_streaming_input,
                )
            )
    return specs


def _resolve_grammar_specs(hook_spec_cls: Any) -> list[Any]:
    try:
        mod = importlib.import_module("vllm.v1.structured_output")
    except ImportError:
        return []
    mgr_cls = getattr(mod, "StructuredOutputManager", None)
    if mgr_cls is None:
        return []
    return [
        hook_spec_cls(
            target=mgr_cls,
            attr_name="_create_grammar",
            stage="grammar_compile",
            input_extractor=extract_grammar_input,
            request_id_extractor=extract_grammar_request_id,
        )
    ]


def _module_available(module_name: str) -> bool:
    if module_name in sys.modules:
        return True
    parts = module_name.split(".")
    for idx in range(1, len(parts)):
        parent = sys.modules.get(".".join(parts[:idx]))
        if parent is not None and not hasattr(parent, "__path__"):
            return False
    return importlib.util.find_spec(module_name) is not None


def _wrap_make_async_on_module(module_name: str) -> bool:
    if not _module_available(module_name):
        return False
    mod = importlib.import_module(module_name)
    original = getattr(mod, "make_async", None)
    if original is None or not callable(original) or getattr(original, "_byul_context_wrapped", False):
        return False

    @functools.wraps(original)
    def make_async_with_context(func: Callable[..., Any], *ma_args: Any, **ma_kwargs: Any) -> Callable[..., Any]:
        def _run_in_context(ctx: contextvars.Context, *call_args: Any, **call_kwargs: Any) -> Any:
            return ctx.run(func, *call_args, **call_kwargs)

        async_runner = original(_run_in_context, *ma_args, **ma_kwargs)

        @functools.wraps(func)
        async def _wrapped_async(*call_args: Any, **call_kwargs: Any) -> Any:
            return await async_runner(contextvars.copy_context(), *call_args, **call_kwargs)

        return _wrapped_async

    make_async_with_context._byul_context_wrapped = True  # type: ignore[attr-defined]
    setattr(mod, "make_async", make_async_with_context)
    return True


def install_make_async_context_propagation() -> list[str]:
    """Patch vLLM's make_async so contextvars (including request_id) propagate into executor threads."""
    patched: list[str] = []
    for mod_name in ("vllm.utils.async_utils", "vllm.renderers.base"):
        if _wrap_make_async_on_module(mod_name):
            patched.append(mod_name)
    return patched


def resolve_vllm_stage_hook_specs(hook_spec_cls: Any, *, fail_closed_startup: bool) -> list[Any]:
    specs: list[Any] = []
    for stage, module_name, class_name, attr_name in _CORE_VLLM_TARGETS:
        try:
            mod = importlib.import_module(module_name)
        except ImportError as exc:
            if fail_closed_startup:
                raise RuntimeError(f"required vLLM module missing for {stage}: {module_name}") from exc
            continue
        target = getattr(mod, class_name, None)
        if target is None:
            if fail_closed_startup:
                raise RuntimeError(f"required vLLM target missing for {stage}: {module_name}.{class_name}")
            continue
        specs.append(hook_spec_cls(target=target, attr_name=attr_name, stage=stage))
    specs.extend(_resolve_tool_parser_specs(hook_spec_cls))
    specs.extend(_resolve_grammar_specs(hook_spec_cls))
    return specs
