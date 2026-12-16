"""Unit tests for the vLLM engine audit plugin prototype."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import queue
import statistics
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlparse

from serving_runtime.audit_plugin import (
    AuditSpanWriter,
    HookSpec,
    compute_file_sha256,
    install_audit_hooks,
    request_context,
    verify_plugin_baseline,
)


class _MockEngine:
    """Minimal stand-in for vLLM renderer + tokenizer + media connector."""

    async def render_chat_request(self, messages: list[dict[str, str]]) -> str:
        await asyncio.sleep(0.001)
        return " ".join(m["content"] for m in messages)

    def _tokenize_prompt(self, prompt: str) -> list[int]:
        if prompt == "TRIGGER_ERROR":
            raise ValueError("SECRET_PROMPT_IN_EXCEPTION_MSG")
        return [ord(ch) for ch in prompt[:16]]

    async def load_from_url_async(self, url: str, *, local_port: int = 51000) -> bytes:
        await asyncio.sleep(0.002)
        return b"SECRET_IMAGE_BINARY_PAYLOAD"


def _url_net_key(url: str, *, local_port: int = 51000) -> dict[str, object]:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    return {
        "scheme": parsed.scheme,
        "host_sha256": hashlib.sha256(host.encode("utf-8")).hexdigest(),
        "port": parsed.port or (443 if parsed.scheme == "https" else 80),
        "local_port": local_port,
    }


class EngineAuditPluginTests(unittest.TestCase):
    def _specs(self, engine: _MockEngine) -> list[HookSpec]:
        return [
            HookSpec(engine, "render_chat_request", "chat_template_render", input_extractor=lambda msgs: msgs),
            HookSpec(engine, "_tokenize_prompt", "tokenize", input_extractor=lambda prompt: prompt),
            HookSpec(
                engine,
                "load_from_url_async",
                "media_fetch",
                input_extractor=lambda url, **_kw: urlparse(url).hostname or "",
                net_key_extractor=_url_net_key,
            ),
        ]

    def test_default_digest_identifies_plugin_entrypoint(self) -> None:
        from serving_runtime.audit_plugin import plugin
        with tempfile.TemporaryDirectory() as directory:
            with AuditSpanWriter(Path(directory) / "audit.jsonl") as writer:
                self.assertEqual(writer.plugin_sha256, compute_file_sha256(plugin.__file__))

    def test_stage_recording_privacy_and_idempotency(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "engine_audit.jsonl"
            with AuditSpanWriter(log_path) as writer:
                engine = _MockEngine()
                report1 = install_audit_hooks(self._specs(engine), writer)
                self.assertEqual(report1.hooked_stages, ("chat_template_render", "tokenize", "media_fetch"))
                # Installing a second time must be idempotent
                report2 = install_audit_hooks(self._specs(engine), writer)
                self.assertEqual(report2.hooked_stages, ())
                self.assertEqual(report2.skipped_stages, ("chat_template_render", "tokenize", "media_fetch"))

                async def run_flow() -> None:
                    with request_context("chatcmpl-req-abc-123"):
                        rendered = await engine.render_chat_request([{"role": "user", "content": "SECRET_PROMPT_BODY"}])
                        engine._tokenize_prompt(rendered)
                        await engine.load_from_url_async("https://cdn.example.com/img.png?token=SECRET_URL_TOKEN", local_port=54321)

                asyncio.run(run_flow())
                writer.flush()

            raw = log_path.read_text(encoding="utf-8")
            # Privacy: no prompt body, URL query token, or image bytes in audit log
            for secret in ("SECRET_PROMPT_BODY", "SECRET_URL_TOKEN", "SECRET_IMAGE_BINARY_PAYLOAD", "cdn.example.com"):
                self.assertNotIn(secret, raw)

            rows = [json.loads(line) for line in raw.splitlines()]
            self.assertEqual([r["stage"] for r in rows], ["chat_template_render", "tokenize", "media_fetch"])
            for r in rows:
                self.assertEqual(r["request_id"], "chatcmpl-req-abc-123")
                self.assertEqual(r["gateway_request_id"], "req-abc-123")
                self.assertEqual(r["outcome"], "ok")
                self.assertIsNone(r["error_type"])
                self.assertEqual(r["tid"], threading.get_native_id())
                self.assertLessEqual(r["start_mono_ns"], r["end_mono_ns"])
                self.assertEqual(len(r["input_sha256"]), 64)
            self.assertEqual(rows[2]["net_key"]["local_port"], 54321)
            self.assertEqual(rows[2]["net_key"]["port"], 443)

    def test_exception_recorded_without_leaking_error_message(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "engine_audit.jsonl"
            with AuditSpanWriter(log_path) as writer:
                engine = _MockEngine()
                install_audit_hooks(self._specs(engine), writer)

                with request_context("chatcmpl-err-999"):
                    with self.assertRaises(ValueError):
                        engine._tokenize_prompt("TRIGGER_ERROR")
                writer.flush()

            raw = log_path.read_text(encoding="utf-8")
            self.assertNotIn("SECRET_PROMPT_IN_EXCEPTION_MSG", raw)
            row = json.loads(raw.strip())
            self.assertEqual(row["outcome"], "error")
            self.assertEqual(row["error_type"], "ValueError")
            self.assertEqual(row["gateway_request_id"], "err-999")

    def test_async_interleaving_preserves_per_request_id_and_net_key(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "engine_audit.jsonl"
            with AuditSpanWriter(log_path) as writer:
                engine = _MockEngine()
                install_audit_hooks(self._specs(engine), writer)

                async def worker(req_id: str, port: int) -> None:
                    with request_context(req_id):
                        await engine.load_from_url_async(f"https://host-{port}.example.com/a.png", local_port=port)

                async def run_both() -> None:
                    await asyncio.gather(worker("chatcmpl-A", 50001), worker("chatcmpl-B", 50002))

                asyncio.run(run_both())
                writer.flush()
            rows = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
            by_req = {r["gateway_request_id"]: r["net_key"]["local_port"] for r in rows}
            self.assertEqual(by_req, {"A": 50001, "B": 50002})

    def test_startup_fail_closed_on_missing_hook_target(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            writer = AuditSpanWriter(Path(directory) / "engine_audit.jsonl")
            engine = _MockEngine()
            with self.assertRaises(RuntimeError):
                install_audit_hooks([HookSpec(engine, "nonexistent_method", "broken")], writer, fail_closed_startup=True)

    def test_log_rotation_bounds_file_size(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "engine_audit.jsonl"
            with AuditSpanWriter(log_path, max_bytes=512, backup_count=2) as writer:
                engine = _MockEngine()
                install_audit_hooks([HookSpec(engine, "_tokenize_prompt", "tokenize")], writer)
                with request_context("chatcmpl-rot"):
                    for _ in range(15):
                        engine._tokenize_prompt("hello")
                writer.flush()
                self.assertGreater(writer.health_status()["rotation_count"], 0)
            self.assertTrue(log_path.exists())
            self.assertTrue(Path(f"{log_path}.1").exists())
            self.assertFalse(Path(f"{log_path}.3").exists())

    def test_queue_full_drops_without_blocking(self) -> None:
        import queue as _q

        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "engine_audit.jsonl"
            with AuditSpanWriter(log_path, max_queue_size=1) as writer:
                # Replace queue with a saturated dummy queue to verify non-blocking drop
                saturated: _q.Queue[str | None] = _q.Queue(maxsize=1)
                saturated.put_nowait("occupied")
                orig_q = writer._queue
                writer._queue = saturated
                try:
                    ok = writer.write_span(
                        stage="tokenize",
                        request_id="chatcmpl-drop",
                        start_mono_ns=1,
                        end_mono_ns=2,
                        start_wall="2026-11-29T00:00:00+00:00",
                        end_wall="2026-11-29T00:00:00+00:00",
                        outcome="ok",
                    )
                    self.assertFalse(ok)
                    self.assertEqual(writer.dropped_spans, 1)
                finally:
                    writer._queue = orig_q

    def test_drain_propagates_unhandled_failure_with_shutdown_marker(self) -> None:
        from serving_runtime.audit_plugin.plugin import WriterOptions

        for recoverable in (False, True):
            with self.subTest(recoverable=recoverable), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "engine_audit.jsonl"
                with AuditSpanWriter(path, options=WriterOptions(async_write=False, batch_size=2)) as writer:
                    pending = queue.Queue()
                    pending.put("{}\n")
                    pending.put(None)
                    writer._queue = pending
                    if recoverable:
                        terminal_error = RuntimeError("loss accounting failed")
                        with (
                            patch.object(writer, "_write_lines_locked", side_effect=OSError("write failed")),
                            patch.object(writer, "_note_drops_locked", side_effect=terminal_error),
                            self.assertRaises(RuntimeError) as caught,
                        ):
                            writer._drain_loop()
                    else:
                        terminal_error = SystemExit(7)
                        with (
                            patch.object(writer, "_write_lines_locked", side_effect=terminal_error),
                            self.assertRaises(SystemExit) as caught,
                        ):
                            writer._drain_loop()
                    self.assertIs(caught.exception, terminal_error)
                    self.assertEqual(pending.unfinished_tasks, 0)

    def test_drain_finishes_batch_and_accounts_for_shutdown_marker(self) -> None:
        from serving_runtime.audit_plugin.plugin import WriterOptions

        contents = ('{"request_id":"recorded"}\n',)
        for records, failure in (((), None), (contents, None), (contents, OSError("disk full"))):
            with self.subTest(records=len(records), failure=failure), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "engine_audit.jsonl"
                with AuditSpanWriter(path, options=WriterOptions(async_write=False, batch_size=2)) as writer:
                    pending = queue.Queue()
                    for line in records:
                        pending.put(line)
                    pending.put(None)
                    writer._queue = pending
                    with patch.object(writer, "_write_lines_locked", wraps=writer._write_lines_locked, side_effect=failure):
                        writer._drain_loop()
                    self.assertEqual(pending.unfinished_tasks, 0)
                    self.assertEqual(writer.dropped_spans, len(records) if failure else 0)
                    self.assertEqual(writer.healthy, failure is None)
                self.assertEqual(path.read_text(), "" if failure else "".join(records))

    def test_async_write_failure_latches_unhealthy_and_rejects_subsequent_requests_fail_closed(self) -> None:
        from serving_runtime.audit_plugin.plugin import WriterOptions

        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "engine_audit.jsonl"
            with AuditSpanWriter(
                log_path,
                options=WriterOptions(runtime_fail_closed=True, async_write=True),
            ) as writer:
                engine = _MockEngine()
                calls: list[str] = []
                orig_tok = engine._tokenize_prompt

                def tracked(prompt: str) -> list[int]:
                    calls.append(prompt)
                    return orig_tok(prompt)

                engine._tokenize_prompt = tracked  # type: ignore[method-assign]
                install_audit_hooks([HookSpec(engine, "_tokenize_prompt", "tokenize")], writer)

                # Trigger background write failure in _drain_loop.
                def fail_write(_lines: list[str]) -> None:
                    raise OSError("disk full")

                writer._write_lines_locked = fail_write  # type: ignore[method-assign]
                with request_context("chatcmpl-fail-1"):
                    engine._tokenize_prompt("first")
                writer.flush()

                self.assertFalse(writer.healthy)
                status = writer.health_status()
                self.assertFalse(status["healthy"])
                self.assertIn("disk full", str(status["unhealthy_error"]))
                self.assertGreaterEqual(status["dropped_spans"], 1)

                # Subsequent request must be rejected fail-closed before executing the stage.
                with request_context("chatcmpl-fail-2"):
                    with self.assertRaises(OSError):
                        engine._tokenize_prompt("second")
                self.assertEqual(calls, ["first"])

    def test_fail_open_retries_and_writes_after_transient_disk_error(self) -> None:
        from serving_runtime.audit_plugin.plugin import WriterOptions

        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "engine_audit.jsonl"
            with AuditSpanWriter(
                log_path,
                options=WriterOptions(runtime_fail_closed=False, async_write=True),
            ) as writer:
                real_write = writer._write_lines_locked

                def fail_once(_lines: list[str]) -> None:
                    raise OSError("temporary disk full")

                writer._write_lines_locked = fail_once  # type: ignore[method-assign]
                ok1 = writer.write_span(
                    stage="tokenize",
                    request_id="chatcmpl-transient-1",
                    start_mono_ns=1,
                    end_mono_ns=2,
                    start_wall="2026-12-01T00:00:00+00:00",
                    end_wall="2026-12-01T00:00:00+00:00",
                    outcome="ok",
                )
                self.assertTrue(ok1)
                writer.flush()
                self.assertFalse(writer.healthy)
                self.assertEqual(writer.dropped_spans, 1)

                # Disk recovers: fail-open mode must keep enqueuing and write subsequent spans.
                writer._write_lines_locked = real_write  # type: ignore[method-assign]
                ok2 = writer.write_span(
                    stage="tokenize",
                    request_id="chatcmpl-recovered-2",
                    start_mono_ns=3,
                    end_mono_ns=4,
                    start_wall="2026-12-01T00:00:01+00:00",
                    end_wall="2026-12-01T00:00:01+00:00",
                    outcome="ok",
                )
                self.assertTrue(ok2)
                writer.flush()
                self.assertEqual(writer.written_spans, 1)
                self.assertFalse(writer.healthy)  # latch stays exposed in health_status

            lines = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual(len(lines), 1)
            self.assertEqual(lines[0]["request_id"], "chatcmpl-recovered-2")

    def test_overhead_within_budget(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "engine_audit.jsonl"
            with AuditSpanWriter(log_path) as writer:
                engine = _MockEngine()
                install_audit_hooks([HookSpec(engine, "_tokenize_prompt", "tokenize", input_extractor=lambda p: p)], writer)

                latencies_us: list[float] = []
                with request_context("chatcmpl-bench"):
                    for i in range(500):
                        t0 = time.perf_counter_ns()
                        engine._tokenize_prompt(f"prompt-{i}")
                        latencies_us.append((time.perf_counter_ns() - t0) / 1000.0)
                writer.flush()
            median_us = statistics.median(latencies_us)
            p95_us = sorted(latencies_us)[int(len(latencies_us) * 0.95)]
            # Generous CI-safe ceiling (5 ms) while recording actual microsecond latency
            self.assertLess(median_us, 1000.0, f"median overhead too high: {median_us:.1f} us")
            self.assertLess(p95_us, 5000.0, f"p95 overhead too high: {p95_us:.1f} us")

    def test_baseline_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            plugin_file = Path(directory) / "fake_plugin.py"
            plugin_file.write_text("PLUGIN = 1\n", encoding="utf-8")
            expected = compute_file_sha256(plugin_file)

            ok = verify_plugin_baseline(
                expected_sha256=expected,
                observed_sha256=expected,
                vllm_plugins_env="byul_audit",
            )
            self.assertTrue(ok["ok"])
            self.assertFalse(ok["drift_detected"])

            # Tampered plugin file changes SHA-256
            plugin_file.write_text("PLUGIN = 2 # tampered\n", encoding="utf-8")
            tampered_sha = compute_file_sha256(plugin_file)
            tampered = verify_plugin_baseline(
                expected_sha256=expected,
                observed_sha256=tampered_sha,
                vllm_plugins_env="byul_audit",
            )
            self.assertTrue(tampered["drift_detected"])
            self.assertIn("audit_plugin_sha256_mismatch", tampered["reasons"])

            # Missing VLLM_PLUGINS allowlist detected
            unlisted = verify_plugin_baseline(
                expected_sha256=expected,
                observed_sha256=expected,
                vllm_plugins_env=None,
            )
            self.assertTrue(unlisted["drift_detected"])
            self.assertIn("vllm_plugins_not_allowlisted", unlisted["reasons"])


class VllmPluginRegistrationTests(unittest.TestCase):
    def test_pyproject_declares_vllm_general_plugins_byul_audit_and_importlib_metadata_discovers_it(self) -> None:
        import importlib.metadata
        import subprocess
        import sys
        import tomllib
        import zipfile

        runtime_root = Path(__file__).resolve().parents[1]
        pyproject = tomllib.loads((runtime_root / "pyproject.toml").read_text(encoding="utf-8"))
        entry_points = pyproject.get("project", {}).get("entry-points", {})
        general_plugins = entry_points.get("vllm.general_plugins", {})
        self.assertEqual(
            general_plugins.get("byul_audit"),
            "serving_runtime.audit_plugin.plugin:register",
        )

        # Build a wheel into a temp directory and verify importlib.metadata discovers
        # vllm.general_plugins -> byul_audit without vLLM installed.
        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = Path(tmpdir) / "dist"
            out_dir.mkdir()
            result = subprocess.run(
                ["uv", "build", "--wheel", "--offline", "--out-dir", str(out_dir), str(runtime_root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, f"wheel build failed: {result.stderr}\n{result.stdout}")
            wheels = list(out_dir.glob("serving_runtime-*.whl"))
            self.assertEqual(len(wheels), 1)
            extract_dir = Path(tmpdir) / "unpacked"
            with zipfile.ZipFile(wheels[0]) as zf:
                zf.extractall(extract_dir)
            dist_infos = list(extract_dir.glob("serving_runtime-*.dist-info"))
            self.assertEqual(len(dist_infos), 1)

            dist = importlib.metadata.PathDistribution(dist_infos[0])
            eps = [ep for ep in dist.entry_points if ep.group == "vllm.general_plugins" and ep.name == "byul_audit"]
            self.assertEqual(len(eps), 1)
            self.assertEqual(eps[0].value, "serving_runtime.audit_plugin.plugin:register")

            # Also verify importlib.metadata.entry_points() discovers it when on sys.path
            sys.path.insert(0, str(extract_dir))
            try:
                found = [
                    ep
                    for ep in importlib.metadata.entry_points(group="vllm.general_plugins")
                    if ep.name == "byul_audit"
                ]
                self.assertTrue(found, "byul_audit not found via importlib.metadata.entry_points")
                fn = found[0].load()
                self.assertTrue(callable(fn))
                # Missing BYUL_AUDIT_LOG_PATH must fail closed at startup
                with self.assertRaises(RuntimeError):
                    fn(environ={})
            finally:
                sys.path.remove(str(extract_dir))

    def test_register_installs_hooks_from_env_and_fails_closed_when_config_missing(self) -> None:
        import types
        import sys
        from serving_runtime.audit_plugin import plugin as plugin_mod

        # 1) Missing BYUL_AUDIT_LOG_PATH -> RuntimeError (fail_closed_startup)
        with self.assertRaises(RuntimeError):
            plugin_mod.register(environ={})

        # 2) Valid BYUL_AUDIT_LOG_PATH + stub vLLM modules -> wraps target methods and records spans
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "engine_audit.jsonl"

            @dataclass
            class ChatCompletionRequestFields:
                model: str
                messages: list[dict[str, object]]

            class StubServingChat:
                async def render_chat_request(self, request: ChatCompletionRequestFields) -> str:
                    return request.model

            class StubRenderer:
                def _tokenize_prompt(self, prompt):
                    return [1, 2, 3]

            class StubMediaConnector:
                async def load_from_url_async(self, url):
                    return b"img"

            fake_modules = {
                "vllm": types.ModuleType("vllm"),
                "vllm.entrypoints": types.ModuleType("vllm.entrypoints"),
                "vllm.entrypoints.openai": types.ModuleType("vllm.entrypoints.openai"),
                "vllm.entrypoints.openai.chat_completion": types.ModuleType("vllm.entrypoints.openai.chat_completion"),
                "vllm.entrypoints.openai.chat_completion.serving": types.ModuleType("vllm.entrypoints.openai.chat_completion.serving"),
                "vllm.renderers": types.ModuleType("vllm.renderers"),
                "vllm.renderers.base": types.ModuleType("vllm.renderers.base"),
                "vllm.multimodal": types.ModuleType("vllm.multimodal"),
                "vllm.multimodal.media": types.ModuleType("vllm.multimodal.media"),
                "vllm.multimodal.media.connector": types.ModuleType("vllm.multimodal.media.connector"),
            }
            fake_modules["vllm.entrypoints.openai.chat_completion.serving"].OpenAIServingChat = StubServingChat
            fake_modules["vllm.renderers.base"].BaseRenderer = StubRenderer
            fake_modules["vllm.multimodal.media.connector"].MediaConnector = StubMediaConnector

            saved = {k: sys.modules.get(k) for k in fake_modules}
            sys.modules.update(fake_modules)
            try:
                info = plugin_mod.register(
                    environ={
                        "BYUL_AUDIT_LOG_PATH": str(log_path),
                        "BYUL_AUDIT_RUNTIME_FAIL_CLOSED": "1",
                        "BYUL_AUDIT_ASYNC_WRITE": "0",
                    }
                )
                self.assertEqual(info["plugin"], "byul_audit")
                self.assertEqual(info["status"], "registered")
                self.assertIn("chat_template_render", info["hooked_stages"])
                self.assertIn("tokenize", info["hooked_stages"])
                self.assertIn("media_fetch", info["hooked_stages"])
                self.assertTrue(getattr(StubServingChat.render_chat_request, "_byul_audit_wrapped", False))
                self.assertTrue(getattr(StubRenderer._tokenize_prompt, "_byul_audit_wrapped", False))
                self.assertTrue(getattr(StubMediaConnector.load_from_url_async, "_byul_audit_wrapped", False))

                # Calling wrapped method writes a span to per-process log_path
                with request_context("chatcmpl-r1-test"):
                    StubRenderer()._tokenize_prompt("hello")
                    chat = StubServingChat()
                    text_request = ChatCompletionRequestFields(
                        "test-model", [{"role": "user", "content": "안녕하세요"}],
                    )
                    parts_request = ChatCompletionRequestFields(
                        "test-model", [{"role": "user", "content": [{"type": "text", "text": "두 번째 메시지"}]}],
                    )
                    with (
                        patch.object(plugin_mod, "is_lab_inject_enabled", return_value=True),
                        patch.object(plugin_mod, "maybe_run_lab_17_2_injection") as observe_legacy_input,
                    ):
                        self.assertEqual(asyncio.run(chat.render_chat_request(text_request)), "test-model")
                        self.assertEqual(asyncio.run(chat.render_chat_request(request=parts_request)), "test-model")
                    self.assertIs(observe_legacy_input.call_args_list[0].args[0], text_request)
                    self.assertEqual(observe_legacy_input.call_args_list[1].args[0], {"request": parts_request})
                actual_log_path = Path(info["log_path"])
                self.assertIn(f".pid{os.getpid()}.jsonl", actual_log_path.name)
                rows = [json.loads(line) for line in actual_log_path.read_text(encoding="utf-8").splitlines()]
                self.assertTrue(any(r.get("stage") == "tokenize" and r["gateway_request_id"] == "r1-test" for r in rows))
                render_rows = [r for r in rows if r.get("stage") == "chat_template_render"]
                self.assertEqual(len(render_rows), 2)
                for request, row, raw_text in zip(
                    (text_request, parts_request), render_rows, ("안녕하세요", "두 번째 메시지"), strict=True,
                ):
                    payload = json.dumps(
                        request.messages, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
                    ).encode("utf-8")
                    self.assertEqual(row["input_bytes"], len(payload))
                    self.assertEqual(row["input_sha256"], hashlib.sha256(payload).hexdigest())
                    self.assertNotIn(raw_text, json.dumps(row, ensure_ascii=False))
            finally:
                plugin_mod.reset_registered_plugin()
                for k, v in saved.items():
                    if v is None:
                        sys.modules.pop(k, None)
                    else:
                        sys.modules[k] = v

        # 3) Missing vLLM modules with fail_closed_startup (default) -> RuntimeError
        with tempfile.TemporaryDirectory() as tmpdir:
            with self.assertRaises(RuntimeError):
                plugin_mod.register(environ={"BYUL_AUDIT_LOG_PATH": str(Path(tmpdir) / "a.jsonl")})


class ToolParserAndGrammarStageHookTests(unittest.TestCase):
    def test_tool_parser_and_grammar_compile_hooks_record_duration_input_bytes_and_request_id(self) -> None:
        import sys
        import types
        from serving_runtime.audit_plugin import plugin as plugin_mod

        class StubToolParser:
            def extract_tool_calls(self, model_output: str, request=None):
                return {"tools": []}

            def extract_tool_calls_streaming(self, previous_text: str, current_text: str, delta_text: str, *args, **kwargs):
                return {"delta": delta_text}

        class StubHermesToolParser(StubToolParser):
            def extract_tool_calls(self, model_output: str, request=None):
                return {"hermes": True}

            def extract_tool_calls_streaming(self, previous_text: str, current_text: str, delta_text: str, *args, **kwargs):
                return {"hermes_delta": delta_text}

        class StubStructuredOutputManager:
            def _create_grammar(self, request):
                return {"compiled": True}

        class StubGrammarRequest:
            def __init__(self, request_id: str, schema: dict[str, object]) -> None:
                self.request_id = request_id
                self.structured_output_params = schema

        class StubServingChat:
            async def render_chat_request(self, messages):
                return "rendered"

        class StubRenderer:
            def _tokenize_prompt(self, prompt):
                return [1, 2]

        class StubMediaConnector:
            async def load_from_url_async(self, url):
                return b"img"

        fake_modules = {
            "vllm": types.ModuleType("vllm"),
            "vllm.entrypoints": types.ModuleType("vllm.entrypoints"),
            "vllm.entrypoints.openai": types.ModuleType("vllm.entrypoints.openai"),
            "vllm.entrypoints.openai.chat_completion": types.ModuleType("vllm.entrypoints.openai.chat_completion"),
            "vllm.entrypoints.openai.chat_completion.serving": types.ModuleType("vllm.entrypoints.openai.chat_completion.serving"),
            "vllm.renderers": types.ModuleType("vllm.renderers"),
            "vllm.renderers.base": types.ModuleType("vllm.renderers.base"),
            "vllm.multimodal": types.ModuleType("vllm.multimodal"),
            "vllm.multimodal.media": types.ModuleType("vllm.multimodal.media"),
            "vllm.multimodal.media.connector": types.ModuleType("vllm.multimodal.media.connector"),
            "vllm.tool_parsers": types.ModuleType("vllm.tool_parsers"),
            "vllm.tool_parsers.abstract_tool_parser": types.ModuleType("vllm.tool_parsers.abstract_tool_parser"),
            "vllm.tool_parsers.hermes_tool_parser": types.ModuleType("vllm.tool_parsers.hermes_tool_parser"),
            "vllm.v1": types.ModuleType("vllm.v1"),
            "vllm.v1.structured_output": types.ModuleType("vllm.v1.structured_output"),
        }
        fake_modules["vllm.entrypoints.openai.chat_completion.serving"].OpenAIServingChat = StubServingChat
        fake_modules["vllm.renderers.base"].BaseRenderer = StubRenderer
        fake_modules["vllm.multimodal.media.connector"].MediaConnector = StubMediaConnector
        fake_modules["vllm.tool_parsers.abstract_tool_parser"].ToolParser = StubToolParser
        fake_modules["vllm.tool_parsers.hermes_tool_parser"].Hermes2ProToolParser = StubHermesToolParser
        fake_modules["vllm.v1.structured_output"].StructuredOutputManager = StubStructuredOutputManager

        saved = {k: sys.modules.get(k) for k in fake_modules}
        sys.modules.update(fake_modules)
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                log_path = Path(tmpdir) / "engine_audit.jsonl"
                info = plugin_mod.register(
                    environ={
                        "BYUL_AUDIT_LOG_PATH": str(log_path),
                        "BYUL_AUDIT_ASYNC_WRITE": "0",
                    }
                )
                self.assertIn("tool_parser", info["hooked_stages"])
                self.assertIn("tool_parser_streaming", info["hooked_stages"])
                self.assertIn("grammar_compile", info["hooked_stages"])

                hermes = StubHermesToolParser()
                model_out = '<tool_call>{"name":"get_order","arguments":{"id":"SECRET_ID_1"}}</tool_call>'
                delta_out = '{"id":"SECRET_DELTA"}'
                with request_context("chatcmpl-p1-req-tool"):
                    hermes.extract_tool_calls(model_out)
                    hermes.extract_tool_calls_streaming("", delta_out, delta_out)

                # Grammar compile runs WITHOUT contextvars set; must extract request.request_id!
                schema_obj = {"type": "object", "properties": {"SECRET_PROP": {"type": "string"}}}
                mgr = StubStructuredOutputManager()
                mgr._create_grammar(StubGrammarRequest("chatcmpl-p1-req-grammar", schema_obj))

                raw = Path(info["log_path"]).read_text(encoding="utf-8")
                for secret in ("SECRET_ID_1", "SECRET_DELTA", "SECRET_PROP"):
                    self.assertNotIn(secret, raw)
                rows = [json.loads(line) for line in raw.splitlines()]
                by_stage = {r["stage"]: r for r in rows if "stage" in r}
                self.assertIn("tool_parser", by_stage)
                self.assertEqual(by_stage["tool_parser"]["gateway_request_id"], "p1-req-tool")
                self.assertEqual(by_stage["tool_parser"]["input_bytes"], len(model_out.encode("utf-8")))
                self.assertGreaterEqual(by_stage["tool_parser"]["end_mono_ns"], by_stage["tool_parser"]["start_mono_ns"])

                self.assertIn("tool_parser_streaming", by_stage)
                self.assertEqual(by_stage["tool_parser_streaming"]["gateway_request_id"], "p1-req-tool")
                self.assertEqual(by_stage["tool_parser_streaming"]["input_bytes"], len(delta_out.encode("utf-8")))

                self.assertIn("grammar_compile", by_stage)
                self.assertEqual(by_stage["grammar_compile"]["gateway_request_id"], "p1-req-grammar")
                self.assertGreater(by_stage["grammar_compile"]["input_bytes"], 0)
        finally:
            plugin_mod.reset_registered_plugin()
            for k, v in saved.items():
                if v is None:
                    sys.modules.pop(k, None)
                else:
                    sys.modules[k] = v

    def test_per_process_log_files_avoid_mixing_and_match_g6_g7_allowlist(self) -> None:
        from serving_runtime.audit_plugin.plugin import WriterOptions, resolve_process_log_path
        from serving_runtime.observation.plugin_attribution import load_engine_audit_records
        from tools import node_agent_reader as reader
        from tools import node_observation_relay as relay

        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir) / "engine_audit.jsonl"
            p1 = resolve_process_log_path(base, role="api", pid=10001)
            p2 = resolve_process_log_path(base, role="worker", pid=10002)
            self.assertNotEqual(p1, p2)
            self.assertEqual(p1.parent, Path(tmpdir))
            self.assertEqual(p2.parent, Path(tmpdir))
            for path in (p1, p2):
                self.assertTrue(path.name.endswith(".jsonl"))
                self.assertTrue(reader._allowed(reader.GROUPS["engine_audit"], path.name))
                self.assertIsNone(relay._ROTATED.search(path.name))
                with AuditSpanWriter(path, options=WriterOptions(async_write=False)) as w:
                    w.write_span(
                        stage="tokenize",
                        request_id=f"chatcmpl-req-{path.name}",
                        start_mono_ns=1,
                        end_mono_ns=2,
                        start_wall="2026-12-02T00:00:00+00:00",
                        end_wall="2026-12-02T00:00:01+00:00",
                    )

            listed = reader.list_entries("engine_audit", roots={"engine_audit": tmpdir})
            self.assertEqual(sorted(e["name"] for e in listed["entries"]), sorted([p1.name, p2.name]))
            loaded = load_engine_audit_records(tmpdir)
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(len(loaded), 2)

    def test_tokenize_thread_pool_propagates_request_id_via_make_async_context_copy(self) -> None:
        from concurrent.futures import ThreadPoolExecutor
        import functools
        import sys
        import types
        from serving_runtime.audit_plugin import plugin as plugin_mod

        pool = ThreadPoolExecutor(max_workers=2)
        self.addCleanup(pool.shutdown, wait=True)

        def stub_make_async(func, executor=None):
            async def _async_call(*args, **kwargs):
                loop = asyncio.get_running_loop()
                return await loop.run_in_executor(
                    executor or pool, functools.partial(func, *args, **kwargs)
                )
            return _async_call

        async_utils_mod = types.ModuleType("vllm.utils.async_utils")
        async_utils_mod.make_async = stub_make_async

        class StubServingChat:
            async def render_chat_request(self, messages):
                return "rendered"

        class StubRenderer:
            def _tokenize_prompt(self, prompt: str):
                return [ord(c) for c in prompt]

            async def _tokenize_async(self, prompt: str):
                fn = async_utils_mod.make_async(self._tokenize_prompt, executor=pool)
                return await fn(prompt)

        class StubMediaConnector:
            async def load_from_url_async(self, url):
                return b"img"

        fake_modules = {
            "vllm": types.ModuleType("vllm"),
            "vllm.utils": types.ModuleType("vllm.utils"),
            "vllm.utils.async_utils": async_utils_mod,
            "vllm.entrypoints": types.ModuleType("vllm.entrypoints"),
            "vllm.entrypoints.openai": types.ModuleType("vllm.entrypoints.openai"),
            "vllm.entrypoints.openai.chat_completion": types.ModuleType("vllm.entrypoints.openai.chat_completion"),
            "vllm.entrypoints.openai.chat_completion.serving": types.ModuleType("vllm.entrypoints.openai.chat_completion.serving"),
            "vllm.renderers": types.ModuleType("vllm.renderers"),
            "vllm.renderers.base": types.ModuleType("vllm.renderers.base"),
            "vllm.multimodal": types.ModuleType("vllm.multimodal"),
            "vllm.multimodal.media": types.ModuleType("vllm.multimodal.media"),
            "vllm.multimodal.media.connector": types.ModuleType("vllm.multimodal.media.connector"),
        }
        fake_modules["vllm.entrypoints.openai.chat_completion.serving"].OpenAIServingChat = StubServingChat
        fake_modules["vllm.renderers.base"].BaseRenderer = StubRenderer
        fake_modules["vllm.renderers.base"].make_async = stub_make_async
        fake_modules["vllm.multimodal.media.connector"].MediaConnector = StubMediaConnector

        saved = {k: sys.modules.get(k) for k in fake_modules}
        sys.modules.update(fake_modules)
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                info = plugin_mod.register(
                    environ={
                        "BYUL_AUDIT_LOG_PATH": str(Path(tmpdir) / "engine_audit.jsonl"),
                        "BYUL_AUDIT_ASYNC_WRITE": "0",
                    }
                )
                caller_tid = threading.get_native_id()

                async def run_in_pool() -> None:
                    renderer = StubRenderer()
                    with request_context("chatcmpl-p6-pool-req"):
                        await renderer._tokenize_async("hello pool")

                asyncio.run(run_in_pool())
                rows = [json.loads(line) for line in Path(info["log_path"]).read_text(encoding="utf-8").splitlines()]
                tok_rows = [r for r in rows if r.get("stage") == "tokenize"]
                self.assertEqual(len(tok_rows), 1)
                self.assertNotEqual(tok_rows[0]["tid"], caller_tid)
                self.assertEqual(tok_rows[0]["request_id"], "chatcmpl-p6-pool-req")
                self.assertEqual(tok_rows[0]["gateway_request_id"], "p6-pool-req")
        finally:
            plugin_mod.reset_registered_plugin()
            for k, v in saved.items():
                if v is None:
                    sys.modules.pop(k, None)
                else:
                    sys.modules[k] = v

    def test_entrypoint_binding_propagates_request_id_across_stages_streaming_and_concurrency(self) -> None:
        from concurrent.futures import ThreadPoolExecutor
        import functools
        import sys
        import types
        from serving_runtime.audit_plugin import plugin as plugin_mod

        pool = ThreadPoolExecutor(max_workers=2)
        self.addCleanup(pool.shutdown, wait=True)

        def stub_make_async(func, executor=None):
            async def _async_call(*args, **kwargs):
                loop = asyncio.get_running_loop()
                return await loop.run_in_executor(
                    executor or pool, functools.partial(func, *args, **kwargs)
                )
            return _async_call

        async_utils_mod = types.ModuleType("vllm.utils.async_utils")
        async_utils_mod.make_async = stub_make_async

        class StubToolParser:
            def extract_tool_calls(self, model_output, request):
                return []

            def extract_tool_calls_streaming(self, prev_text, curr_text, delta_text, prev_ids, curr_ids, delta_ids, request):
                return None

        class StubHermesParser(StubToolParser):
            def extract_tool_calls(self, model_output, request):
                return [{"name": "get_order"}]

            def extract_tool_calls_streaming(self, prev_text, curr_text, delta_text, prev_ids, curr_ids, delta_ids, request):
                return {"delta": delta_text}

        class StubRenderer:
            def _tokenize_prompt(self, prompt: str):
                return [ord(c) for c in prompt]

            async def _tokenize_async(self, prompt: str):
                fn = async_utils_mod.make_async(self._tokenize_prompt, executor=pool)
                return await fn(prompt)

        class StubServingChat:
            def __init__(self):
                self.renderer = StubRenderer()
                self.parser = StubHermesParser()

            async def render_chat_request(self, messages):
                await asyncio.sleep(0.01)
                return f"rendered:{messages}"

            async def create_chat_completion(self, request, raw_request=None):
                rendered = await self.render_chat_request(request["messages"])
                await self.renderer._tokenize_async(rendered)
                if request.get("stream"):
                    async def _stream():
                        await asyncio.sleep(0.01)
                        compile("2 + 2", "<string>", "eval")
                        self.parser.extract_tool_calls_streaming("", rendered, rendered, [], [], [], request)
                        yield "data: [DONE]\n\n"
                    return _stream()
                await asyncio.sleep(0.01)
                compile("1 + 1", "<string>", "eval")
                self.parser.extract_tool_calls(rendered, request)
                return {"id": "ok"}

        class StubServingCompletion:
            async def create_completion(self, request, raw_request=None):
                compile("3 + 3", "<string>", "eval")
                return {"id": "cmpl-ok"}

        class StubMediaConnector:
            async def load_from_url_async(self, url):
                return b"img"

        fake_modules = {
            "vllm": types.ModuleType("vllm"),
            "vllm.utils": types.ModuleType("vllm.utils"),
            "vllm.utils.async_utils": async_utils_mod,
            "vllm.entrypoints": types.ModuleType("vllm.entrypoints"),
            "vllm.entrypoints.openai": types.ModuleType("vllm.entrypoints.openai"),
            "vllm.entrypoints.openai.chat_completion": types.ModuleType("vllm.entrypoints.openai.chat_completion"),
            "vllm.entrypoints.openai.chat_completion.serving": types.ModuleType("vllm.entrypoints.openai.chat_completion.serving"),
            "vllm.entrypoints.openai.completion": types.ModuleType("vllm.entrypoints.openai.completion"),
            "vllm.entrypoints.openai.completion.serving": types.ModuleType("vllm.entrypoints.openai.completion.serving"),
            "vllm.renderers": types.ModuleType("vllm.renderers"),
            "vllm.renderers.base": types.ModuleType("vllm.renderers.base"),
            "vllm.multimodal": types.ModuleType("vllm.multimodal"),
            "vllm.multimodal.media": types.ModuleType("vllm.multimodal.media"),
            "vllm.multimodal.media.connector": types.ModuleType("vllm.multimodal.media.connector"),
            "vllm.tool_parsers": types.ModuleType("vllm.tool_parsers"),
            "vllm.tool_parsers.abstract_tool_parser": types.ModuleType("vllm.tool_parsers.abstract_tool_parser"),
            "vllm.tool_parsers.hermes_tool_parser": types.ModuleType("vllm.tool_parsers.hermes_tool_parser"),
        }
        fake_modules["vllm.entrypoints.openai.chat_completion.serving"].OpenAIServingChat = StubServingChat
        fake_modules["vllm.entrypoints.openai.completion.serving"].OpenAIServingCompletion = StubServingCompletion
        fake_modules["vllm.renderers.base"].BaseRenderer = StubRenderer
        fake_modules["vllm.renderers.base"].make_async = stub_make_async
        fake_modules["vllm.multimodal.media.connector"].MediaConnector = StubMediaConnector
        fake_modules["vllm.tool_parsers.abstract_tool_parser"].ToolParser = StubToolParser
        fake_modules["vllm.tool_parsers.hermes_tool_parser"].Hermes2ProToolParser = StubHermesParser

        saved = {k: sys.modules.get(k) for k in fake_modules}
        sys.modules.update(fake_modules)
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                info = plugin_mod.register(
                    environ={
                        "BYUL_AUDIT_LOG_PATH": str(Path(tmpdir) / "engine_audit.jsonl"),
                        "BYUL_AUDIT_ASYNC_WRITE": "0",
                        "BYUL_AUDIT_SYS_HOOK": "1",
                    }
                )
                chat = StubServingChat()
                cmpl = StubServingCompletion()

                async def run_concurrent() -> None:
                    raw_alpha = types.SimpleNamespace(headers={"X-Request-Id": "gw-req-alpha"})
                    raw_beta = types.SimpleNamespace(headers={"x-request-id": "gw-req-beta"})

                    async def call_alpha():
                        await chat.create_chat_completion({"messages": "alpha", "stream": False}, raw_alpha)

                    async def call_beta():
                        gen = await chat.create_chat_completion({"messages": "beta", "stream": True}, raw_beta)
                        chunks = [chunk async for chunk in gen]
                        self.assertEqual(chunks, ["data: [DONE]\n\n"])

                    await asyncio.gather(call_alpha(), call_beta())
                    # Completion without X-Request-Id still gets a generated cmpl-* request_id
                    await cmpl.create_completion({"prompt": "hi"}, types.SimpleNamespace(headers={}))

                asyncio.run(run_concurrent())
                rows = [json.loads(line) for line in Path(info["log_path"]).read_text(encoding="utf-8").splitlines()]
                alpha_stages = {r["stage"] for r in rows if r.get("gateway_request_id") == "gw-req-alpha" and "stage" in r}
                beta_stages = {r["stage"] for r in rows if r.get("gateway_request_id") == "gw-req-beta" and "stage" in r}
                self.assertEqual(alpha_stages, {"chat_template_render", "tokenize", "tool_parser"})
                self.assertEqual(beta_stages, {"chat_template_render", "tokenize", "tool_parser_streaming"})

                alpha_sys = [r for r in rows if r.get("record_kind") == "sys_audit" and r.get("audit_event") == "compile" and r.get("gateway_request_id") == "gw-req-alpha"]
                beta_sys = [r for r in rows if r.get("record_kind") == "sys_audit" and r.get("audit_event") == "compile" and r.get("gateway_request_id") == "gw-req-beta"]
                self.assertTrue(alpha_sys, "expected compile sys_audit event bound to gw-req-alpha")
                self.assertTrue(beta_sys, "expected compile sys_audit event bound to gw-req-beta")
                self.assertEqual(alpha_sys[0]["request_id"], "chatcmpl-gw-req-alpha")
                self.assertEqual(beta_sys[0]["request_id"], "chatcmpl-gw-req-beta")

                cmpl_sys = [
                    r for r in rows
                    if r.get("record_kind") == "sys_audit"
                    and r.get("audit_event") == "compile"
                    and isinstance(r.get("request_id"), str)
                    and r["request_id"].startswith("cmpl-")
                ]
                self.assertTrue(cmpl_sys, "expected fallback cmpl-* request_id for completion without X-Request-Id")
        finally:
            plugin_mod.reset_registered_plugin()
            for k, v in saved.items():
                if v is None:
                    sys.modules.pop(k, None)
                else:
                    sys.modules[k] = v


if __name__ == "__main__":
    unittest.main()


def test_rotation_settings_from_environment(monkeypatch, tmp_path):
    monkeypatch.setenv("BYUL_AUDIT_MAX_BYTES", "1024")
    monkeypatch.setenv("BYUL_AUDIT_BACKUP_COUNT", "1")
    with AuditSpanWriter(tmp_path / "audit.jsonl") as writer:
        assert (writer.max_bytes, writer.backup_count) == (1024, 1)
        assert (writer.health_status()["rotation_max_bytes"], writer.health_status()["rotation_backup_count"]) == (1024, 1)
