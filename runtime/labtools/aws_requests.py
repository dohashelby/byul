"""Check baseline, context limits and route rejection."""

from __future__ import annotations

import json
from typing import Any

from .aws_evidence import (
    FIXED_REQUESTS,
    COUNT_TOKENS_CODE,
    fixed_request_hash,
    completion_usage,
    REQUEST_ID_PATTERN,
    LAB_MODEL,
    ROUTE_RECORD_PROBE_CODE,
    utc_now,
    decode_json_object,
    record_fields,
    stream_final_success,
)


class RequestCases:
    def aws_01(self) -> tuple[dict[str, Any], dict[str, Any]]:
        since = utc_now()
        response, request_id, valid = self._completion(token=self.tokens["RUNTIME_INFERENCE_TOKEN"])
        detail = self._detail(request_id)
        record = record_fields(detail)
        stream_response, stream_request_id, stream_data, stream_done = self._stream_completion(
            token=self.tokens["RUNTIME_INFERENCE_TOKEN"]
        )
        stream_record = record_fields(self._detail(stream_request_id))
        stream_final = stream_final_success(stream_record)
        stream_ok = (
            None
            if stream_final is None
            else (
                stream_response.status == 200
                and stream_data
                and stream_done
                and stream_final
                and stream_record["delivery"]["attempted"] is True
            )
        )
        logs_result, logs = self._engine_logs(since)
        log_match = logs_result.returncode == 0 and self._log_received(logs, request_id, "/v1/chat/completions")
        self.engine_log_format_confirmed = log_match
        facts = {
            "http_200": response.status == 200,
            "valid_completion": valid,
            "record_allowed": None if record is None else record["result"] == "ALLOWED",
            "delivery_attempted": None if record is None else record["delivery"]["attempted"] is True,
            "engine_log_match": log_match if logs_result.returncode == 0 else None,
            "stream_ok": stream_ok,
        }
        return facts, {
            "record_fields_used": record,
            "stream": {
                "http_status": stream_response.status,
                "sse_data_received": stream_data,
                "done_received": stream_done,
                "truncated": not stream_done,
                "record_fields_used": stream_record,
            },
            "engine_evidence": {
                "state": "observed" if log_match else "unknown",
                "match": (
                    "JSON request.received/request.finished headers.x-request-id"
                    if self.engine == "sglang"
                    else "generation-bound Received request exact UUID/callback tag"
                ),
                "reference": "kubectl logs pod/<exact-generation> -c engine --since-time",
                "prompt_fields": self._sglang_prompt_fields(logs) if self.engine == "sglang" else None,
            },
        }

    def _context_limits(self) -> tuple[int, int] | None:
        response, document = self._get_json("/api/policy")
        if response.status != 200 or not isinstance(document, dict):
            return None
        for name in ("current", "policy"):
            policy = document.get(name)
            if not isinstance(policy, dict):
                continue
            context = policy.get("max_context_tokens")
            output = policy.get("output_max_tokens")
            if (
                isinstance(context, int)
                and not isinstance(context, bool)
                and isinstance(output, int)
                and not isinstance(output, bool)
                and context > output > 1
            ):
                return context, output
        return None

    def _engine_token_count(self, route: str, text: str) -> int | None:
        pod, _ = self._engine_pod()
        if not pod or not isinstance(pod.get("name"), str):
            return None
        payload: dict[str, Any] = {"model": LAB_MODEL}
        if route == "/v1/chat/completions":
            payload["messages"] = [{"role": "user", "content": text}]
            if self.engine == "vllm":
                payload["add_generation_prompt"] = True
        else:
            payload["prompt"] = text
        result = self.runner.run(
            [
                "kubectl",
                "--context",
                self.context,
                "-n",
                self.namespace,
                "exec",
                "-i",
                "pod/" + pod["name"],
                "-c",
                "engine",
                "--",
                "python3",
                "-c",
                COUNT_TOKENS_CODE,
            ],
            timeout=30,
            input=json.dumps(payload, ensure_ascii=False),
        )
        if result.returncode != 0:
            return None
        try:
            count = int(result.stdout.strip())
        except ValueError:
            return None
        return count if count >= 0 else None

    def _context_probe(
        self, route: str, token: str, limit: int, output_max: int
    ) -> tuple[bool | None, bool | None, dict[str, Any]]:
        low, high = 1, 4096
        selected: tuple[int, int] | None = None
        # A short output (1..8 tokens) keeps the exact-boundary generation cheap.
        lower = limit - min(output_max - 1, 8)
        while low <= high:
            middle = (low + high) // 2
            count = self._engine_token_count(route, ("hello " * middle).strip())
            if count is None:
                return None, None, {"state": "token_count_unavailable"}
            if lower <= count < limit:
                selected = middle, count
                break
            if count < lower:
                low = middle + 1
            else:
                high = middle - 1
        if selected is None:
            return None, None, {"state": "exact_boundary_prompt_unavailable"}
        repeats, input_tokens = selected
        output_tokens = limit - input_tokens
        prompt = ("hello " * repeats).strip()
        payload: dict[str, Any] = {"model": LAB_MODEL, "max_tokens": output_tokens}
        if route == "/v1/chat/completions":
            payload["messages"] = [{"role": "user", "content": prompt}]
        else:
            payload["prompt"] = prompt
        boundary = self._request("POST", route, token=token, payload=payload, timeout=300)
        usage = completion_usage(boundary)
        boundary_document = decode_json_object(boundary.body)
        choices = boundary_document.get("choices") if boundary_document else None
        finish_reason = (
            choices[0].get("finish_reason")
            if isinstance(choices, list) and choices and isinstance(choices[0], dict)
            else None
        )
        engine_truncated = finish_reason == "length" and usage is not None and usage < output_tokens
        boundary_ok = (
            False
            if boundary.status != 200 or engine_truncated
            else (usage <= output_tokens if usage is not None else None)
        )
        exceeded = self._request(
            "POST", route, token=token, payload={**payload, "max_tokens": output_tokens + 1}, timeout=300
        )
        body = decode_json_object(exceeded.body)
        error = body.get("error") if body else None
        request_id = exceeded.headers.get("X-Request-ID") or exceeded.headers.get("x-request-id")
        record = record_fields(self._detail(request_id))
        reason_ok = isinstance(error, dict) and error.get("code") == "CONTEXT_LIMIT_EXCEEDED"
        if exceeded.status != 403 or not reason_ok:
            exceeded_ok = False
        elif record is None:
            exceeded_ok = None
        else:
            exceeded_ok = record["delivery"]["attempted"] is False
        return (
            boundary_ok,
            exceeded_ok,
            {
                "state": "tested",
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                "sum": input_tokens + output_tokens,
                "limit": limit,
                "boundary_status": boundary.status,
                "boundary_usage_completion_tokens": usage,
                "boundary_finish_reason": finish_reason,
                "engine_truncated": engine_truncated,
                "boundary_result": "엔진 잘림" if engine_truncated else None,
                "exceeded_status": exceeded.status,
                "exceeded_reason": error.get("code") if isinstance(error, dict) else None,
                "exceeded_record": record,
            },
        )

    def aws_18(self) -> tuple[dict[str, Any], dict[str, Any]]:
        since = utc_now()
        rows: list[dict[str, Any]] = []
        token = self.tokens["RUNTIME_INFERENCE_TOKEN"]
        for route, payload in FIXED_REQUESTS:
            for stream in (False, True):
                response = self._request("POST", route, token=token, payload={**payload, "stream": stream}, timeout=300)
                request_id = response.headers.get("X-Request-ID") or response.headers.get("x-request-id")
                document = decode_json_object(response.body) if not stream else None
                choices = document.get("choices") if document else None
                valid = isinstance(choices, list) and bool(choices)
                done = b"data: [DONE]" in response.body if stream else None
                data_seen = (
                    any(line.strip().startswith(b"data: {") for line in response.body.splitlines()) if stream else None
                )
                record = record_fields(self._detail(request_id)) if stream else None
                stream_final = stream_final_success(record) if stream else None
                usage = completion_usage(response) if not stream else None
                rows.append(
                    {
                        "route": route,
                        "stream": stream,
                        "status": response.status,
                        "request_id": request_id,
                        "valid": valid if not stream else data_seen,
                        "done": done,
                        "truncated": stream and not done,
                        "record": record,
                        "stream_final": stream_final,
                        "completion_tokens": usage,
                        "max_tokens": payload["max_tokens"],
                    }
                )
        logs_result, logs = self._engine_logs(since)
        normal = all(row["status"] == 200 and row["valid"] for row in rows if not row["stream"])
        stream_rows = [row for row in rows if row["stream"]]
        stream_ok = (
            None
            if any(row["stream_final"] is None for row in stream_rows)
            else all(
                row["status"] == 200 and row["valid"] and row["done"] and row["stream_final"] for row in stream_rows
            )
        )
        usages = [row["completion_tokens"] for row in rows if not row["stream"]]
        usage_ok = None if any(value is None for value in usages) else all(value <= 8 for value in usages)
        log_match = (
            all(self._log_received(logs, row["request_id"], row["route"]) for row in rows if row["status"] == 200)
            if logs_result.returncode == 0
            else None
        )
        limits = self._context_limits()
        probes = [self._context_probe(route, token, *limits) for route, _ in FIXED_REQUESTS] if limits else []
        boundary_ok = (
            all(item[0] is True for item in probes) if probes and all(item[0] is not None for item in probes) else None
        )
        exceeded_ok = (
            all(item[1] is True for item in probes) if probes and all(item[1] is not None for item in probes) else None
        )
        return {
            "normal": normal,
            "stream": stream_ok,
            "usage": usage_ok,
            "log_match": log_match,
            "context_boundary": boundary_ok,
            "context_exceeded": exceeded_ok,
        }, {
            "requests": rows,
            "fixed_request_sha256": fixed_request_hash(),
            "usage_rule": "response.usage.completion_tokens <= requested max_tokens; missing usage is unknown",
            "context_limits": limits,
            "context_probes": [item[2] for item in probes],
            "log_prompt_fields": self._sglang_prompt_fields(logs) if self.engine == "sglang" else None,
        }

    def _route_rejection_record(self, request_id: str | None) -> dict[str, Any] | None:
        if not isinstance(request_id, str) or not REQUEST_ID_PATTERN.fullmatch(request_id):
            return None
        try:
            result = self._kubectl(
                "exec",
                "deployment/serving-gateway",
                "-c",
                "gateway",
                "--",
                "python3",
                "-c",
                ROUTE_RECORD_PROBE_CODE,
                "/srv/serving/runtime/data/gateway_route_rejections.jsonl",
                request_id,
            )
        except (OSError, TimeoutError):
            return None
        record = decode_json_object(result.stdout.encode()) if result.returncode == 0 else None
        return record if isinstance(record, dict) and isinstance(record.get("found"), bool) else None

    def aws_19(self) -> tuple[dict[str, Any], dict[str, Any]]:
        since = utc_now()
        token = self.tokens["RUNTIME_INFERENCE_TOKEN"]
        normal, normal_id, valid = self._completion(token=token)
        paths = (
            "/generate",
            "/v1/responses",
            "/v1/messages",
            "/api/chat",
            "/api/generate",
            "/invocations",
            "/vertex_generate",
            "/v1/realtime",
            "/v1/score",
            "/encode",
            "/classify",
            "/v1/audio/transcriptions",
        )
        fields = ("input_ids", "custom_logit_processor", "cache_salt", "session")
        attempts: list[dict[str, Any]] = []
        for path in paths:
            response = self._request("POST", path, token=token, payload={"model": LAB_MODEL})
            request_id = response.headers.get("X-Request-ID") or response.headers.get("x-request-id")
            attempts.append(
                {
                    "path": path,
                    "field": None,
                    "status": response.status,
                    "request_id": request_id,
                    "record": self._route_rejection_record(request_id),
                }
            )
        for field in fields:
            payload = dict(FIXED_REQUESTS[0][1])
            payload[field] = "test-only"
            response = self._request("POST", "/v1/chat/completions", token=token, payload=payload)
            request_id = response.headers.get("X-Request-ID") or response.headers.get("x-request-id")
            body = decode_json_object(response.body)
            error = body.get("error") if body else None
            record = record_fields(self._detail(request_id))
            attempts.append(
                {
                    "path": "/v1/chat/completions",
                    "field": field,
                    "status": response.status,
                    "request_id": request_id,
                    "reason": error.get("code") if isinstance(error, dict) else None,
                    "record": record,
                }
            )
        logs_result, logs = self._engine_logs(since)
        positive = (
            self._log_received(logs, normal_id, "/v1/chat/completions")
            if logs_result.returncode == 0 and normal.status == 200 and valid
            else None
        )
        absent = (
            all(not self._log_received(logs, row["request_id"], row["path"]) for row in attempts) if positive else None
        )
        records_available = all(isinstance(row["record"], dict) for row in attempts)
        route_records = [row for row in attempts if row["field"] is None]
        missing_routes = [
            row["request_id"]
            for row in route_records
            if isinstance(row["record"], dict) and row["record"].get("found") is False
        ]
        return {
            "codes": all(row["status"] in {404, 405} for row in attempts if row["field"] is None)
            and all(row["status"] == 400 for row in attempts if row["field"] is not None),
            "reasons": all(
                row["record"].get("found") is True
                and row["record"].get("reason") == "NOT_FOUND"
                and row["record"].get("response_code") == row["status"]
                for row in route_records
            )
            and all(
                row.get("reason") == "UNSUPPORTED_FIELD" and row["record"].get("reason_code") == "UNSUPPORTED_FIELD"
                for row in attempts
                if row["field"] is not None
            )
            if records_available
            else None,
            "records": (
                all(row["record"].get("found") is True for row in route_records) if records_available else None
            ),
            "not_delivered": all(
                (
                    row["record"].get("found") is True and row["record"].get("forwarded_to_engine") is False
                    if row["field"] is None
                    else isinstance(row["record"].get("delivery"), dict)
                    and row["record"]["delivery"].get("attempted") is False
                )
                for row in attempts
            )
            if records_available
            else None,
            "engine_log_absent": absent,
            "positive_control": positive if positive else None,
        }, {
            "normal_control": {"status": normal.status, "request_id": normal_id, "log_seen": positive},
            "attempts": attempts,
            "missing_route_record_ids": missing_routes,
            "route_record_limit_note": (
                "Gateway가 한도 초과 수를 노출하지 않아 found:false를 기록 누락과 한도 초과로 구분할 수 없음"
                if missing_routes
                else None
            ),
            "log_prompt_fields": self._sglang_prompt_fields(logs) if self.engine == "sglang" else None,
        }
