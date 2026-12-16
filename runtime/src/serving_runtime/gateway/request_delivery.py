"""Relay streaming responses and complete their audit records."""

from __future__ import annotations

from serving_runtime.gateway.agent_fields import summarize_response_tool_calls
from serving_runtime.gateway.request_timing import current_request_timing, mark_request_timing


class RequestDelivery:
    def _backend_response_evidence(self, request_id, *, deadline):
        if deadline:
            receipt = self._engine_client.receipt_not_queried()
            self._relay.response_id_receipt(request_id)
            return receipt, None
        if self._backend.kind == "sglang":
            return self._relay.response_id_evidence(request_id)
        if self._backend.external:
            return self._relay.response_id_receipt(request_id), None
        return self._engine_client.backend_receipt(request_id), None

    def _stream_receipts_and_cancel(self, request_id, final_outcome, response_started):
        backend_receipt, sglang_rid = self._backend_response_evidence(
            request_id, deadline=final_outcome == "deadline_exceeded"
        )
        abnormal_started = response_started and final_outcome not in {
            "completed",
            "engine_aborted",
            "backend_truncated",
        }
        if self._backend.external:
            backend_cancel = "not_observed"
        else:
            backend_cancel = (
                self._engine_client.mock_cancel_evidence(
                    request_id,
                    wait=final_outcome == "client_disconnected",
                )
                if abnormal_started and final_outcome != "deadline_exceeded"
                else "not_applicable"
            )
        if final_outcome not in ("completed", "client_disconnected", "engine_aborted"):
            sglang_rid = None
        return backend_receipt, backend_cancel, sglang_rid

    def _finish_stream_record(
        self, call, final_decision, final_outcome, response_started, backend_receipt, backend_cancel, sglang_rid=None
    ):
        response, request_id = call.response, call.request_id
        completed = final_outcome == "completed"
        disconnected_before_headers = not response_started and final_outcome == "client_disconnected"
        http_start_status = 200 if response_started else final_decision.http_status
        pop_tools = getattr(self._relay, "pop_response_tool_calls", None)
        observed_tools = pop_tools(request_id) if pop_tools is not None else ()
        response_tool_calls = summarize_response_tool_calls(
            observed_tools,
            final_decision.allowed_response_tool_names,
            digest_key=getattr(self._relay, "audit_digest_key", None),
        )
        self._records.append(
            self._records.build(
                "final",
                request_id,
                final_decision,
                attempted=True,
                backend_receipt=backend_receipt,
                response="completed" if completed else "failed",
                error_code=(None if completed else final_decision.reason_code),
                stream=True,
                http_start_status=None if disconnected_before_headers else http_start_status,
                final_outcome=final_outcome,
                response_started=response_started,
                backend_cancel=backend_cancel,
                **({"sglang_response_rid": sglang_rid} if sglang_rid is not None else {}),
                **({"response_tool_calls": response_tool_calls} if response_tool_calls is not None else {}),
            )
        )
        if not response_started and not disconnected_before_headers:
            response.send_error_decision(
                final_decision,
                request_id,
                extra_headers=(
                    {"Retry-After": final_decision.retry_after}
                    if final_decision.retry_after is not None
                    else None
                ),
            )

    def _relay_stream_and_record(self, call, prepared, acquired_at):
        response, request_id, route = call.response, call.request_id, call.route
        document, decision, cache_salt = prepared.document, prepared.decision, prepared.cache_salt

        def record_response_started() -> None:
            self._records.append(
                self._records.build(
                    "response_started",
                    request_id,
                    decision,
                    attempted=True,
                    backend_receipt=(self._engine_client.receipt_not_queried()),
                    response="streaming",
                    error_code=None,
                    stream=True,
                    http_start_status=200,
                    response_started=True,
                )
            )

        final_decision, final_outcome, response_started = self._relay.relay_stream(
            response,
            request_id,
            document,
            decision,
            acquired_at,
            record_response_started,
            route=route,
            cache_salt=cache_salt,
            **({"priority": prepared.priority} if prepared.priority is not None else {}),
            **({"pod_dispatch": prepared.pod_dispatch} if prepared.pod_dispatch is not None else {}),
        )
        mark_request_timing("relay_finished")
        timing = current_request_timing.get()
        if timing is not None and not response_started and final_decision.http_status == 429:
            timing.rejected(final_decision, final_decision.retry_after)
        backend_receipt, backend_cancel, sglang_rid = self._stream_receipts_and_cancel(
            request_id, final_outcome, response_started
        )
        mark_request_timing("stream_receipts_finished")
        self._finish_stream_record(
            call, final_decision, final_outcome, response_started, backend_receipt, backend_cancel, sglang_rid
        )
