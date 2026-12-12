"""Check audit hooks against the published vLLM 0.34.0 wheel without importing it."""

import ast
import asyncio
import hashlib
import json
import os
from pathlib import Path
import sys
from types import ModuleType, SimpleNamespace
from unittest.mock import patch
from zipfile import ZipFile

import pytest

from serving_runtime.audit_plugin import HookSpec, request_context
from lab_wheel_fixture import lab_audit_fixture
from serving_runtime.audit_plugin.context import current_request_id
from serving_runtime.audit_plugin.plugin import AuditSpanWriter, WriterOptions, install_audit_hooks
from serving_runtime.audit_plugin.resource_usage import install_resource_usage_hooks
from serving_runtime.audit_plugin.vllm_hooks import resolve_vllm_stage_hook_specs


WHEEL_SHA256 = "79ca4b3cd74aec08c4bf476bdf0cb15735b605ae5368526a2faae1e30f044ca2"
CHAT = "vllm.entrypoints.openai.chat_completion.serving"
RENDERER = "vllm.renderers.base"
HERMES = "vllm.tool_parsers.hermes_tool_parser"
GRAMMAR = "vllm.v1.structured_output"
SCHEDULER = "vllm.v1.core.sched.scheduler"
KV = "vllm.v1.core.kv_cache_manager"
TARGETS = (
    (CHAT, "OpenAIServingChat", ("render_chat_request",)),
    (RENDERER, "BaseRenderer", ("_tokenize_prompt",)),
    (HERMES, "Hermes2ProToolParser", ("extract_tool_calls", "extract_tool_calls_streaming")),
    (GRAMMAR, "StructuredOutputManager", ("_create_grammar",)),
    (SCHEDULER, "Scheduler", ("_free_request",)),
    (KV, "KVCacheManager", ("allocate_slots",)),
)


def _stub(function):
    # Use only the argument syntax. Never import or execute the wheel's source.
    args = function.args
    for argument in (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg):
        if argument:
            argument.annotation = None
    args.defaults = [ast.Constant(ast.literal_eval(default)) for default in args.defaults]
    args.kw_defaults = [
        None if default is None else ast.Constant(ast.literal_eval(default)) for default in args.kw_defaults
    ]
    signature = ast.unparse(args)
    async_prefix = "async " if isinstance(function, ast.AsyncFunctionDef) else ""
    namespace = {"stub_result": [1, 2, 3] if function.name == "allocate_slots" else None}
    exec(f"{async_prefix}def call({signature}):\n    return stub_result", namespace)
    return namespace["call"]


@pytest.fixture
def wheel_classes(monkeypatch):
    wheel_path = os.environ.get("BYUL_VLLM_034_WHEEL")
    if not wheel_path:
        pytest.skip("set BYUL_VLLM_034_WHEEL to the pinned x86_64 wheel")
    with Path(wheel_path).open("rb") as stream:
        assert hashlib.file_digest(stream, "sha256").hexdigest() == WHEEL_SHA256

    parser_base = type("ToolParser", (), {})
    abstract = ModuleType("vllm.tool_parsers.abstract_tool_parser")
    abstract.ToolParser = parser_base
    monkeypatch.setitem(sys.modules, abstract.__name__, abstract)
    media = ModuleType("vllm.multimodal.media.connector")
    media.MediaConnector = type("MediaConnector", (), {"load_from_url_async": lambda self, url: None})
    monkeypatch.setitem(sys.modules, media.__name__, media)

    classes = {}
    with ZipFile(wheel_path) as wheel:
        for module_name, class_name, methods in TARGETS:
            path = module_name.replace(".", "/")
            filename = path + ("/__init__.py" if module_name == GRAMMAR else ".py")
            source = ast.parse(wheel.read(filename))
            cls = next(node for node in source.body if isinstance(node, ast.ClassDef) and node.name == class_name)
            declarations = {node.name: node for node in cls.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
            bases = (parser_base,) if module_name == HERMES else ()
            target = type(class_name, bases, {name: _stub(declarations[name]) for name in methods})
            module = ModuleType(module_name)
            setattr(module, class_name, target)
            monkeypatch.setitem(sys.modules, module_name, module)
            classes[module_name] = target
    return classes


def test_pinned_wheel_hook_inputs_and_request_ids(wheel_classes, tmp_path):
    log_path = tmp_path / "wheel-audit.jsonl"
    messages = [{"role": "user", "content": [{"type": "text", "text": "예시"}]}]
    api_request = SimpleNamespace(model="fixture", messages=messages, request_id="api-local-id")
    grammar_key = ("json", '{"type":"object"}')
    core_request = SimpleNamespace(
        request_id="chatcmpl-r1-deadbeef", external_req_id="chatcmpl-r1",
        structured_output_request=SimpleNamespace(structured_output_key=grammar_key),
        sampling_params=SimpleNamespace(all_stop_token_ids=[17]),
        num_prompt_tokens=4, num_output_tokens=2,
    )
    with AuditSpanWriter(log_path, options=WriterOptions(async_write=False)) as writer:
        specs = resolve_vllm_stage_hook_specs(HookSpec, fail_closed_startup=True)
        install_audit_hooks(specs, writer=writer)
        install_resource_usage_hooks(writer)
        with request_context("chatcmpl-r1"):
            asyncio.run(wheel_classes[CHAT]().render_chat_request(request=api_request))
            wheel_classes[RENDERER]()._tokenize_prompt({"prompt": "토큰 입력"}, object())
            parser = wheel_classes[HERMES]()
            parser.extract_tool_calls(model_output="tool text", request=api_request)
            parser.extract_tool_calls_streaming("", "delta", "delta", [], [1], [1], api_request)
        wheel_classes[GRAMMAR]()._create_grammar(request=core_request)
        wheel_classes[KV]().allocate_slots(core_request, 4, num_new_computed_tokens=1, reserved_blocks=2)
        wheel_classes[SCHEDULER]()._free_request(core_request, delay_free_blocks=True)

    rows = [json.loads(line) for line in log_path.read_text().splitlines()]
    by_stage = {row["stage"]: row for row in rows if "stage" in row}
    for stage, value in {
        "chat_template_render": messages,
        "tokenize": "토큰 입력",
        "tool_parser": "tool text",
        "tool_parser_streaming": "delta",
        "grammar_compile": grammar_key,
    }.items():
        packed = value if isinstance(value, str) else json.dumps(
            value, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
        )
        raw = packed.encode()
        assert by_stage[stage]["input_bytes"] == len(raw), stage
        assert by_stage[stage]["input_sha256"] == hashlib.sha256(raw).hexdigest(), stage
        assert by_stage[stage]["gateway_request_id"] == "r1", stage
    (resource,) = (row for row in rows if row.get("record_kind") == "request_resource")
    assert resource["request_id"] == core_request.request_id
    assert resource["external_request_id"] == core_request.external_req_id
    assert resource["input_tokens"] == 4 and resource["output_tokens"] == 2
    assert resource["max_kv_blocks"] == 3


def test_pinned_wheel_render_lab_markers_are_switch_gated_and_request_scoped(
    wheel_classes, tmp_path, monkeypatch, lab_audit_fixture,
):
    """Run the real wheel's render_chat_request signature with inert LAB side effects."""
    lab_inject = lab_audit_fixture
    with AuditSpanWriter(tmp_path / "wheel-lab.jsonl", options=WriterOptions(async_write=False)) as writer:
        specs = resolve_vllm_stage_hook_specs(HookSpec, fail_closed_startup=True)
        install_audit_hooks(specs, writer=writer)
        chat = wheel_classes[CHAT]()
        request_17_3 = SimpleNamespace(messages=[{"role": "user", "content": "[BYUL_LAB_INJECT_17_3]"}])
        request_17_2 = SimpleNamespace(messages=[{"role": "user", "content": [
            {"type": "text", "text": "[BYUL_LAB_INJECT_17_2]"}]}])
        actions = []
        with (patch.object(lab_inject, "_default_run_id", side_effect=lambda cmd: actions.append(("id", cmd, current_request_id()))),
              patch.object(lab_inject, "_default_connect", side_effect=lambda addr: actions.append(("connect", addr, current_request_id()))),
              patch.object(lab_inject, "_default_terminate", side_effect=lambda code: actions.append(("exit", code, current_request_id())))):
            monkeypatch.delenv("BYUL_AUDIT_LAB_INJECT", raising=False)
            with request_context("chatcmpl-off-17-3"):
                asyncio.run(chat.render_chat_request(request=request_17_3))
            with request_context("chatcmpl-off-17-2"):
                asyncio.run(chat.render_chat_request(request=request_17_2))
            monkeypatch.setenv("BYUL_AUDIT_LAB_INJECT", "1")
            with request_context("chatcmpl-on-17-3"):
                asyncio.run(chat.render_chat_request(request=request_17_3))
            with request_context("chatcmpl-on-17-2"):
                asyncio.run(chat.render_chat_request(request=request_17_2))
        assert actions == [
            ("id", ["id"], "chatcmpl-on-17-3"),
            ("connect", lab_inject.LAB_DISALLOWED_ADDR, "chatcmpl-on-17-3"),
            ("exit", 137, "chatcmpl-on-17-2"),
        ]
