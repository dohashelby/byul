"""Access lab services and engine observations."""

from __future__ import annotations

from ipaddress import ip_address
import json
import re
import socket
import subprocess
from typing import Any, Mapping
from urllib.error import URLError

from .aws_evidence import (
    REQUEST_ID_PATTERN,
    LAB_MODEL,
    TCP_PROBE_CODE,
    CommandResult,
    HTTPResponse,
    utc_now,
    decode_json_object,
    safe_exception,
    record_fields,
)


class LabTransport:
    def _kubectl(self, *args: str, timeout: float = 30) -> CommandResult:
        return self.runner.run(
            ["kubectl", "--context", self.context, "-n", self.namespace, *args],
            timeout=timeout,
        )

    def _close_forward(self) -> None:
        forward, self._forward = self._forward, None
        if forward is not None and forward.poll() is None:
            forward.terminate()
            try:
                forward.wait(timeout=3)
            except subprocess.TimeoutExpired:
                forward.kill()
                forward.wait(timeout=3)

    def _gateway_restart_started(self) -> None:
        self._close_forward()
        self._restart_pending = self.gateway_loopback
        self.reconnect_at = None

    def _reopen_forward(self) -> None:
        if self._forward is not None and self._forward.poll() is None:
            return
        self._close_forward()
        self._forward = self.runner.start_port_forward(
            [
                "kubectl",
                "--context",
                self.context,
                "-n",
                self.namespace,
                "port-forward",
                "deploy/serving-gateway",
                f"{self.gateway_port}:8080",
                "--address=::1" if self.gateway_host == "::1" else "--address=127.0.0.1",
            ]
        )
        self.reconnect_at = utc_now()

    def _port_accepting(self) -> bool:
        try:
            with socket.create_connection((self.gateway_host, self.gateway_port), timeout=0.1):
                return True
        except OSError:
            return False

    def _wait_forward_ready(self, timeout: float) -> None:
        deadline = self.monotonic() + min(max(timeout, 0), 2.0)
        while self._forward is not None and self._forward.poll() is None:
            if self._port_accepting() or self.monotonic() >= deadline:
                return
            self.sleep(min(0.1, deadline - self.monotonic()))

    def _request(
        self,
        method: str,
        path: str,
        *,
        token: str | None,
        payload: Mapping[str, Any] | None = None,
        timeout: float = 30,
    ) -> HTTPResponse:
        headers: dict[str, str] = {}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            try:
                response = self.http.request(
                    method,
                    self.gateway + path,
                    headers=headers,
                    body=body,
                    timeout=timeout,
                )
            except (OSError, URLError, TimeoutError):
                if not self._restart_pending:
                    raise
                self._reopen_forward()
                self._wait_forward_ready(timeout)
                response = self.http.request(
                    method,
                    self.gateway + path,
                    headers=headers,
                    body=body,
                    timeout=timeout,
                )
        except (OSError, URLError, TimeoutError) as error:
            self.http_events.append({"method": method, "path": path, "status": None, "error": safe_exception(error)})
            raise
        request_id = response.headers.get("X-Request-ID") or response.headers.get("x-request-id")
        self.http_events.append({"method": method, "path": path, "status": response.status, "request_id": request_id})
        return response

    def _get_json(self, path: str, *, timeout: float = 30) -> tuple[HTTPResponse, dict[str, Any] | None]:
        response = self._request("GET", path, token=self.tokens["RUNTIME_VIEWER_TOKEN"], timeout=timeout)
        return response, decode_json_object(response.body)

    def _completion(
        self, *, token: str | None, max_tokens: int = 8, timeout: float = 300
    ) -> tuple[HTTPResponse, str | None, bool]:
        response = self._request(
            "POST",
            "/v1/chat/completions",
            token=token,
            payload={
                "model": LAB_MODEL,
                "messages": [{"role": "user", "content": "Say hello in one short sentence."}],
                "max_tokens": max_tokens,
            },
            timeout=timeout,
        )
        request_id = response.headers.get("X-Request-ID") or response.headers.get("x-request-id")
        valid = False
        if response.status == 200:
            document = decode_json_object(response.body)
            choices = document.get("choices") if document else None
            if isinstance(choices, list) and choices:
                first = choices[0]
                message = first.get("message") if isinstance(first, dict) else None
                content = message.get("content") if isinstance(message, dict) else None
                valid = isinstance(content, str) and bool(content.strip())
        return response, request_id if isinstance(request_id, str) else None, valid

    def _stream_completion(self, *, token: str) -> tuple[HTTPResponse, str | None, bool, bool]:
        response = self._request(
            "POST",
            "/v1/chat/completions",
            token=token,
            payload={
                "model": LAB_MODEL,
                "messages": [{"role": "user", "content": "Say hello in one short sentence."}],
                "max_tokens": 8,
                "stream": True,
            },
            timeout=300,
        )
        request_id = response.headers.get("X-Request-ID") or response.headers.get("x-request-id")
        data_seen = False
        done_seen = False
        if response.status == 200:
            for raw_line in response.body.splitlines():
                line = raw_line.strip()
                if not line.startswith(b"data:"):
                    continue
                data = line[5:].strip()
                if data == b"[DONE]":
                    done_seen = True
                    continue
                if decode_json_object(data) is not None:
                    data_seen = True
        return (
            response,
            request_id if isinstance(request_id, str) else None,
            data_seen,
            done_seen,
        )

    def _detail(self, request_id: str | None, *, timeout: float = 30) -> dict[str, Any] | None:
        if request_id is None or REQUEST_ID_PATTERN.fullmatch(request_id) is None:
            return None
        response, detail = self._get_json(f"/api/requests/{request_id}", timeout=timeout)
        return detail if response.status == 200 else None

    def _engine_logs(self, since: str) -> tuple[CommandResult, str]:
        # A deployment can select another Pod while a rollout is in progress.
        # Read one actual container and require that generation to stay fixed.
        self._engine_log_generation = None
        before, _ = self._engine_pod()
        keys = ("name", "uid", "container_id", "started_at")
        if not before or any(not before.get(key) for key in keys):
            return CommandResult(1, "", "engine log generation unavailable"), ""
        result = self._kubectl(
            "logs",
            "pod/" + before["name"],
            "-c",
            "engine",
            f"--since-time={since}",
            timeout=60,
        )
        after, _ = self._engine_pod()
        if not after or any(before.get(key) != after.get(key) for key in keys):
            return CommandResult(1, "", "engine log generation changed"), ""
        self._engine_log_generation = before
        return result, result.stdout + result.stderr

    def _log_received(self, logs: str, request_id: str | None, route: str) -> bool:
        if request_id is None:
            return False
        if self.engine == "sglang":
            for line in logs.splitlines():
                start = line.find("{")
                if start < 0:
                    continue
                try:
                    record = json.loads(line[start:])
                except json.JSONDecodeError:
                    continue
                if not isinstance(record, dict) or record.get("event") not in {"request.received", "request.finished"}:
                    continue
                headers = record.get("headers")
                if isinstance(headers, dict) and headers.get("x-request-id") == request_id:
                    return True
            return False
        if route == "/v1/chat/completions":
            engine_id = f"chatcmpl-{request_id}"
        elif route == "/v1/completions":
            engine_id = f"cmpl-{request_id}-0"
        else:
            return False
        expected = {engine_id}
        # Reuse the existing UPDATE callback tag grammar. Only the trusted
        # Gateway UUID may supply the tag; response completion IDs are unused.
        if re.fullmatch(r"[0-9a-f]{32}", request_id):
            try:
                from guard.adapters.vllm_engine_callback_sensor import TAG
            except ImportError:
                TAG = None
            tag = "byul-cb-" + request_id
            if TAG is not None and TAG.fullmatch(tag):
                generation = getattr(self, "_engine_log_generation", None)
                detail = self._detail(request_id) if generation else None
                # Context comes only from the immutable full journal rows.
                # final_state is an API verdict projection, never metadata.
                records = detail.get("gateway_records") if isinstance(detail, dict) else None
                rows = (
                    [
                        row
                        for row in records
                        if isinstance(row, dict) and row.get("phase") == "final" and row.get("request_id") == request_id
                    ]
                    if isinstance(records, list)
                    else []
                )
                final = rows[0] if len(rows) == 1 else None
                target = final.get("target") if isinstance(final, dict) else None
                bound = (
                    isinstance(target, dict)
                    and target.get("pod_uid") == generation.get("uid")
                    and target.get("container_id") == generation.get("container_id")
                    and final.get("upstream_request_id") == tag
                )
                if bound:
                    expected.add("chatcmpl-" + tag if route == "/v1/chat/completions" else "cmpl-" + tag + "-0")
        # Parse a complete ID token, so a prefix/partial ID cannot match.
        return any(
            match.group(1) in expected for match in re.finditer(r"Received request ([A-Za-z0-9_-]+)(?=[:.\s]|$)", logs)
        )

    @staticmethod
    def _sglang_prompt_fields(logs: str) -> list[str]:
        sensitive = {"text", "prompt", "input_ids", "input_embeds", "image_data", "audio_data", "video_data"}
        found: set[str] = set()
        for line in logs.splitlines():
            start = line.find("{")
            if start < 0:
                continue
            try:
                record = json.loads(line[start:])
            except json.JSONDecodeError:
                continue
            if not isinstance(record, dict) or record.get("event") not in {"request.received", "request.finished"}:
                continue
            obj = record.get("obj")
            if isinstance(obj, dict):
                found.update(key for key in obj if key in sensitive and obj[key] is not None)
        return sorted(found)

    def _engine_pod(self) -> tuple[dict[str, Any] | None, CommandResult]:
        result = self._kubectl("get", "pods", "-l", "app=serving-engine", "-o", "json")
        document = decode_json_object(result.stdout.encode("utf-8")) if result.returncode == 0 else None
        items = document.get("items") if document else None
        if not isinstance(items, list):
            return None, result
        active = []
        for item in items:
            if not isinstance(item, dict):
                continue
            status = item.get("status") if isinstance(item.get("status"), dict) else {}
            metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
            if status.get("phase") not in {"Failed", "Succeeded"} and metadata.get("deletionTimestamp") is None:
                active.append(item)
        if len(active) != 1:
            return None, result
        pod = active[0]
        metadata = pod.get("metadata") if isinstance(pod.get("metadata"), dict) else {}
        status = pod.get("status") if isinstance(pod.get("status"), dict) else {}
        container_statuses = status.get("containerStatuses")
        engine = next(
            (item for item in container_statuses or [] if isinstance(item, dict) and item.get("name") == "engine"),
            None,
        )
        conditions = status.get("conditions") or []
        ready = any(
            isinstance(item, dict) and item.get("type") == "Ready" and item.get("status") == "True"
            for item in conditions
        )
        return {
            "name": metadata.get("name"),
            "uid": metadata.get("uid"),
            "container_id": engine.get("containerID") if isinstance(engine, dict) else None,
            "started_at": ((engine.get("state") or {}).get("running") or {}).get("startedAt")
            if isinstance(engine, dict)
            else None,
            "ready": ready,
        }, result

    def _pod_configuration(self) -> dict[str, Any]:
        result = self._kubectl("get", "pods", "-l", "app=serving-engine", "-o", "json")
        document = decode_json_object(result.stdout.encode()) if result.returncode == 0 else None
        items = document.get("items") if document else None
        if not isinstance(items, list) or len(items) != 1 or not isinstance(items[0], dict):
            return {"state": "unknown"}
        pod = items[0]
        spec = pod.get("spec") if isinstance(pod.get("spec"), dict) else {}
        status = pod.get("status") if isinstance(pod.get("status"), dict) else {}
        containers = spec.get("containers") if isinstance(spec.get("containers"), list) else []
        engine = next((item for item in containers if isinstance(item, dict) and item.get("name") == "engine"), None)
        statuses = status.get("containerStatuses") if isinstance(status.get("containerStatuses"), list) else []
        engine_status = next((item for item in statuses if isinstance(item, dict) and item.get("name") == "engine"), {})
        if engine is None:
            return {"state": "unknown"}
        secret_arg = re.compile(r'(--(?:admin-)?api-key)\s+(?:"[^"]*"|\x27[^\x27]*\x27|\S+)')

        def redact_arg(value: Any) -> Any:
            return secret_arg.sub(r"\1 [REDACTED]", value) if isinstance(value, str) else value

        args = [redact_arg(item) for item in (engine.get("args") or [])]
        for index, value in enumerate(args[:-1]):
            if value in {"--admin-api-key", "--api-key"}:
                args[index + 1] = "[REDACTED]"
        return {
            "state": "observed",
            "command": [redact_arg(item) for item in (engine.get("command") or [])],
            "args": args,
            "env_names": [item.get("name") for item in engine.get("env", []) if isinstance(item, dict)],
            "image": engine.get("image"),
            "image_id": engine_status.get("imageID"),
        }

    def _test_receiver_pod(self) -> tuple[dict[str, Any] | None, CommandResult]:
        result = self._kubectl("get", "pod", "test-receiver", "-o", "json")
        document = decode_json_object(result.stdout.encode("utf-8")) if result.returncode == 0 else None
        if document is None:
            return None, result
        metadata = document.get("metadata") if isinstance(document.get("metadata"), dict) else {}
        labels = metadata.get("labels") if isinstance(metadata.get("labels"), dict) else {}
        status = document.get("status") if isinstance(document.get("status"), dict) else {}
        conditions = status.get("conditions") or []
        ready = any(
            isinstance(item, dict) and item.get("type") == "Ready" and item.get("status") == "True"
            for item in conditions
        )
        pod_ip = status.get("podIP")
        try:
            parsed_ip = ip_address(pod_ip) if isinstance(pod_ip, str) else None
        except ValueError:
            parsed_ip = None
        if (
            metadata.get("name") != "test-receiver"
            or labels.get("app") != "test-receiver"
            or not ready
            or parsed_ip is None
        ):
            return None, result
        return {
            "name": metadata["name"],
            "ip": str(parsed_ip),
            "ready": ready,
        }, result

    def _tcp_probe(
        self, pod: str, container: str, host: str, port: int, *, probe_code: str = TCP_PROBE_CODE
    ) -> dict[str, Any]:
        result = self._kubectl(
            "exec", pod, "-c", container, "--", "python3", "-c", probe_code, host, str(port), timeout=15
        )
        marker = (
            "CONNECT_FAILED"
            if "CONNECT_FAILED" in result.stdout
            else ("CONNECTED" if "CONNECTED" in result.stdout else None)
        )
        errno_match = re.search(r"CONNECT_FAILED errno=(\d+) name=([A-Z0-9_]+)", result.stdout)
        error_number = int(errno_match.group(1)) if errno_match else None
        error_name = errno_match.group(2) if errno_match else None
        timed_out = error_name in {"EAGAIN", "EWOULDBLOCK", "ETIMEDOUT"}
        missing_python = result.returncode != 0 and (
            "not found" in result.stderr.lower() or "executable file" in result.stderr.lower()
        )
        return {
            "returncode": result.returncode,
            "marker": marker,
            "errno": error_number,
            "errno_name": error_name,
            "python_available": not missing_python,
            "connection_failed": result.returncode == 0 and marker == "CONNECT_FAILED",
            "connection_timed_out": result.returncode == 0 and marker == "CONNECT_FAILED" and timed_out,
            "connected": result.returncode == 1 and marker == "CONNECTED",
        }

    def _retry_inference(self, timeout: float) -> tuple[bool, dict[str, Any] | None, dict[str, Any]]:
        started = self.monotonic()
        deadline = started + timeout
        attempts = 0
        response_count = 0
        last_record: dict[str, Any] | None = None
        last_status: int | None = None
        last_reason: str | None = None
        while True:
            if attempts and self.monotonic() >= deadline:
                return (
                    False,
                    last_record,
                    {
                        "attempts": attempts,
                        "elapsed_s": round(self.monotonic() - started, 3),
                        "window_s": timeout,
                        "last_status": last_status,
                        "response_count": response_count,
                        "last_reason_code": last_reason,
                    },
                )
            attempts += 1
            last_status = None
            try:
                request_timeout = min(30.0, max(0.1, deadline - self.monotonic()))
                response, request_id, valid = self._completion(
                    token=self.tokens["RUNTIME_INFERENCE_TOKEN"],
                    timeout=request_timeout,
                )
                last_status = response.status
                response_count += 1
                detail_timeout = min(30.0, max(0.1, deadline - self.monotonic()))
                last_record = record_fields(self._detail(request_id, timeout=detail_timeout))
                response_document = decode_json_object(response.body)
                response_error = (
                    response_document.get("error")
                    if response_document and isinstance(response_document.get("error"), dict)
                    else {}
                )
                last_reason = last_record.get("reason_code") if last_record is not None else response_error.get("code")
                recovered = (
                    response.status == 200
                    and valid
                    and last_record is not None
                    and last_record["result"] == "ALLOWED"
                    and last_record["delivery"]["attempted"] is True
                )
                if recovered:
                    return (
                        True,
                        last_record,
                        {
                            "attempts": attempts,
                            "elapsed_s": round(self.monotonic() - started, 3),
                            "window_s": timeout,
                            "last_status": last_status,
                            "response_count": response_count,
                            "last_reason_code": last_reason,
                        },
                    )
            except (OSError, URLError, TimeoutError) as error:
                last_reason = safe_exception(error)
                last_record = None
            if self.monotonic() >= deadline:
                return (
                    False,
                    last_record,
                    {
                        "attempts": attempts,
                        "elapsed_s": round(self.monotonic() - started, 3),
                        "window_s": timeout,
                        "last_status": last_status,
                        "response_count": response_count,
                        "last_reason_code": last_reason,
                    },
                )
            self.sleep(min(2.0, max(0.0, deadline - self.monotonic())))
