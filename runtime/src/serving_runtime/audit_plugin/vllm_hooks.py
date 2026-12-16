"""vLLM 0.34.0 stage hook target resolution (core stages, tool parsers, grammar compile)."""

from __future__ import annotations

import contextvars
import functools
import importlib
import importlib.util
import inspect
import sys
import time
from typing import Any, Callable
import uuid

from serving_runtime.audit_plugin.context import external_request_id, record_worker_cpu_ns, request_context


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


def extract_chat_template_input(*args: Any, **kwargs: Any) -> object:
    request = kwargs.get("request", args[1] if len(args) > 1 else None)
    return getattr(request, "messages", None)


def extract_tokenizer_input(*args: Any, **kwargs: Any) -> object:
    prompt = kwargs.get("prompt", args[1] if len(args) > 1 else None)
    return prompt.get("prompt") if isinstance(prompt, dict) else prompt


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


def extract_grammar_request_id(*args: Any, **kwargs: Any) -> tuple[str | None, str | None] | None:
    req = kwargs.get("request") if "request" in kwargs else (args[1] if len(args) > 1 else None)
    if req is None:
        return None
    req_id = getattr(req, "request_id", None)
    internal = req_id if isinstance(req_id, str) and req_id else None
    explicit_ext = getattr(req, "external_req_id", None)
    ext_id = external_request_id(
        internal,
        explicit_external_id=explicit_ext if isinstance(explicit_ext, str) else None,
    )
    if internal is None and ext_id is None:
        return None
    return internal, ext_id


def extract_grammar_input(*args: Any, **kwargs: Any) -> object:
    req = kwargs.get("request") if "request" in kwargs else (args[1] if len(args) > 1 else None)
    if req is None:
        return None
    structured = getattr(req, "structured_output_request", None)
    if structured is not None:
        return structured.structured_output_key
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


def install_uniproc_batch_attribution(writer=None) -> bool:
    """Scope audit attribution to synchronous work inside vLLM's single-process executor."""
    from serving_runtime.audit_plugin.sys_audit import active_batch_context
    from serving_runtime.audit_plugin.batch_history import batch_window, vllm_members

    module_name = "vllm.v1.executor.uniproc_executor"
    try:
        if not _module_available(module_name):
            return False
        module = importlib.import_module(module_name)
    except ImportError:
        return False
    executor = getattr(module, "UniProcExecutor", None)
    original = getattr(executor, "execute_model", None)
    if not callable(original) or getattr(original, "_byul_batch_wrapped", False):
        return False

    @functools.wraps(original)
    def execute_model(self: Any, scheduler_output: Any, non_block: bool = False) -> Any:
        parallel = getattr(self, "parallel_config", None)
        if (
            type(self) is not executor
            or getattr(parallel, "tensor_parallel_size", None) != 1
            or getattr(parallel, "world_size", None) != 1
        ):
            return original(self, scheduler_output, non_block=non_block)

        if writer is not None:
            with batch_window(writer, "vllm_execute_model", lambda: vllm_members(scheduler_output),
                              dispatched_async=non_block is not False) as ids:
                with active_batch_context(ids):
                    return original(self, scheduler_output, non_block=non_block)
        scheduled = scheduler_output.num_scheduled_tokens
        with active_batch_context(request_id for request_id, tokens in scheduled.items() if tokens > 0):
            return original(self, scheduler_output, non_block=non_block)

    execute_model._byul_batch_wrapped = True  # type: ignore[attr-defined]
    setattr(executor, "execute_model", execute_model)
    return True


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
            def _timed() -> Any:
                t0 = time.thread_time_ns()
                try:
                    return func(*call_args, **call_kwargs)
                finally:
                    record_worker_cpu_ns(max(0, time.thread_time_ns() - t0))

            return ctx.run(_timed)

        async_runner = original(_run_in_context, *ma_args, **ma_kwargs)

        @functools.wraps(func)
        async def _wrapped_async(*call_args: Any, **call_kwargs: Any) -> Any:
            return await async_runner(contextvars.copy_context(), *call_args, **call_kwargs)

        return _wrapped_async

    make_async_with_context._byul_context_wrapped = True  # type: ignore[attr-defined]
    setattr(mod, "make_async", make_async_with_context)
    return True


_ENTRYPOINT_BINDING_TARGETS: tuple[tuple[str, str, str, str], ...] = (
    (
        "vllm.entrypoints.openai.chat_completion.serving",
        "OpenAIServingChat",
        "create_chat_completion",
        "chatcmpl",
    ),
    (
        "vllm.entrypoints.openai.completion.serving",
        "OpenAIServingCompletion",
        "create_completion",
        "cmpl",
    ),
)


def _header_request_id(raw_request: Any) -> str | None:
    if raw_request is None:
        return None
    headers = getattr(raw_request, "headers", None)
    if headers is None:
        return None
    if hasattr(headers, "get"):
        direct = headers.get("x-request-id") or headers.get("X-Request-Id")
        if isinstance(direct, str) and direct.strip():
            return direct.strip()
    if hasattr(headers, "items"):
        for k, v in headers.items():
            if isinstance(k, str) and k.lower() == "x-request-id" and isinstance(v, str) and v.strip():
                return v.strip()
    return None


def _resolve_entrypoint_request_id(prefix: str, args: tuple[Any, ...], kwargs: dict[str, Any]) -> str:
    raw_request = kwargs.get("raw_request")
    if raw_request is None and len(args) > 2:
        raw_request = args[2]
    req_obj = kwargs.get("request")
    if req_obj is None and len(args) > 1:
        req_obj = args[1]

    base = _header_request_id(raw_request)
    if not base and req_obj is not None:
        candidate = getattr(req_obj, "request_id", None)
        if isinstance(candidate, str) and candidate.strip():
            base = candidate.strip()
    if not base and args:
        base_fn = getattr(args[0], "_base_request_id", None)
        if callable(base_fn):
            candidate = base_fn(raw_request)
            if isinstance(candidate, str) and candidate.strip():
                base = candidate.strip()
    if not base:
        base = uuid.uuid4().hex
    pref = f"{prefix}-"
    return base if base.startswith(pref) else f"{pref}{base}"


async def _bind_async_generator(agen: Any, bound_id: str) -> Any:
    try:
        while True:
            with request_context(bound_id):
                try:
                    item = await agen.__anext__()
                except StopAsyncIteration:
                    break
            yield item
    finally:
        aclose = getattr(agen, "aclose", None)
        if callable(aclose):
            with request_context(bound_id):
                await aclose()


def _wrap_entrypoint_binding(module_name: str, class_name: str, attr_name: str, prefix: str) -> bool:
    if not _module_available(module_name):
        return False
    mod = importlib.import_module(module_name)
    cls = getattr(mod, class_name, None)
    if cls is None:
        return False
    original = getattr(cls, attr_name, None)
    if original is None or not callable(original) or getattr(original, "_byul_req_ctx_wrapped", False):
        return False

    if inspect.isasyncgenfunction(original):
        @functools.wraps(original)
        async def wrapped_agen(*args: Any, **kwargs: Any) -> Any:
            bound_id = _resolve_entrypoint_request_id(prefix, args, kwargs)
            agen = original(*args, **kwargs)
            async for item in _bind_async_generator(agen, bound_id):
                yield item

        wrapped: Any = wrapped_agen
    else:
        @functools.wraps(original)
        async def wrapped_coro(*args: Any, **kwargs: Any) -> Any:
            bound_id = _resolve_entrypoint_request_id(prefix, args, kwargs)
            with request_context(bound_id):
                result = await original(*args, **kwargs)
            if inspect.isasyncgen(result) or hasattr(result, "__anext__"):
                return _bind_async_generator(result, bound_id)
            return result

        wrapped = wrapped_coro

    wrapped._byul_req_ctx_wrapped = True
    setattr(cls, attr_name, wrapped)
    return True


def install_request_context_bindings() -> list[str]:
    """Wrap vLLM OpenAI serving entrypoints to bind request_context across sync/async/streaming execution."""
    bound: list[str] = []
    for mod_name, cls_name, attr_name, prefix in _ENTRYPOINT_BINDING_TARGETS:
        if _wrap_entrypoint_binding(mod_name, cls_name, attr_name, prefix):
            bound.append(f"{cls_name}.{attr_name}")
    return bound


def install_make_async_context_propagation() -> list[str]:
    """Patch vLLM's make_async so contextvars (including request_id) propagate into executor threads."""
    patched: list[str] = []
    for mod_name in ("vllm.utils.async_utils", "vllm.renderers.base"):
        if _wrap_make_async_on_module(mod_name):
            patched.append(mod_name)
    return patched


def resolve_vllm_stage_hook_specs(hook_spec_cls: Any, *, fail_closed_startup: bool) -> list[Any]:
    specs: list[Any] = []
    input_extractors = {"chat_template_render": extract_chat_template_input, "tokenize": extract_tokenizer_input}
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
        specs.append(hook_spec_cls(
            target=target,
            attr_name=attr_name,
            stage=stage,
            input_extractor=input_extractors.get(stage),
        ))
    specs.extend(_resolve_tool_parser_specs(hook_spec_cls))
    specs.extend(_resolve_grammar_specs(hook_spec_cls))
    return specs
