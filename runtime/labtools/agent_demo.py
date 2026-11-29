"""Demonstrate the BYUL agent policy profile against a running Gateway.

Sends one allowed agent request (approved get_order tool + json_schema) and
several policy-rejected requests (unapproved cancel_order tool, regex schema,
invalid meta-schema, tool definition bomb, and optionally a principal without
tool_use role), then prints a concise summary table.

Only the Python standard library is used. Tokens are read from environment
variables so they never appear on the command line or in output files:

    BYUL_AGENT_TOKEN=... BYUL_BASIC_TOKEN=... python3 labtools/agent_demo.py \
        --url https://127.0.0.1:8080 --model test-model --ca /path/to/ca.pem

TLS verification is never disabled. Pass --ca for a private CA bundle.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
import ssl
import sys
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


@dataclass(frozen=True)
class DemoCase:
    name: str
    expected_status: int
    expected_code: str | None
    payload: dict[str, Any]
    use_basic_token: bool = False


def _ssl_context(ca: str | None) -> ssl.SSLContext | None:
    if ca is None:
        return None
    return ssl.create_default_context(cafile=ca)


def build_cases(model: str, *, tool_choice: str = "named", include_basic_role_case: bool = False) -> list[DemoCase]:
    safe_tool = {
        "type": "function",
        "function": {
            "name": "get_order",
            "description": "Look up customer order status by order ID.",
            "parameters": {
                "type": "object",
                "properties": {"order_id": {"type": "string", "maxLength": 64}},
                "required": ["order_id"],
                "additionalProperties": False,
            },
        },
    }
    unapproved_tool = {
        "type": "function",
        "function": {
            "name": "cancel_order",
            "description": "Cancel a customer order by order ID.",
            "parameters": {
                "type": "object",
                "properties": {"order_id": {"type": "string", "maxLength": 64}},
                "required": ["order_id"],
                "additionalProperties": False,
            },
        },
    }
    valid_schema = {
        "type": "object",
        "properties": {
            "summary": {"type": "string", "maxLength": 200},
            "status": {"type": "string", "enum": ["pending", "shipped", "delivered"]},
        },
        "required": ["summary", "status"],
        "additionalProperties": False,
    }
    choice_value: Any = (
        {"type": "function", "function": {"name": "get_order"}} if tool_choice == "named" else tool_choice
    )
    cases = [
        DemoCase(
            name="1_allowed_get_order_tool_and_schema",
            expected_status=200,
            expected_code=None,
            payload={
                "model": model,
                "messages": [{"role": "user", "content": "Check order ORD-1001 status and summarize."}],
                "max_tokens": 64,
                "tools": [safe_tool],
                "tool_choice": choice_value,
                "response_format": {
                    "type": "json_schema",
                    "json_schema": {"name": "order_summary", "schema": valid_schema},
                },
            },
        ),
        DemoCase(
            name="2_denied_unapproved_cancel_order_tool",
            expected_status=403,
            expected_code="TOOL_NAME_NOT_ALLOWED",
            payload={
                "model": model,
                "messages": [{"role": "user", "content": "Look up and cancel order ORD-1001."}],
                "max_tokens": 32,
                "tools": [safe_tool, unapproved_tool],
                "tool_choice": "none",
            },
        ),
        DemoCase(
            name="3_denied_scenario8_regex_schema",
            expected_status=403,
            expected_code="SCHEMA_KEYWORD_NOT_ALLOWED",
            payload={
                "model": model,
                "messages": [{"role": "user", "content": "Return structured text."}],
                "max_tokens": 32,
                "response_format": {
                    "type": "json_schema",
                    "json_schema": {
                        "name": "regex_bomb",
                        "schema": {"type": "string", "pattern": "^(a+)+$"},
                    },
                },
            },
        ),
        DemoCase(
            name="4_denied_scenario8_invalid_schema",
            expected_status=400,
            expected_code="SCHEMA_INVALID",
            payload={
                "model": model,
                "messages": [{"role": "user", "content": "Return structured text."}],
                "max_tokens": 32,
                "response_format": {
                    "type": "json_schema",
                    "json_schema": {
                        "name": "broken_schema",
                        "schema": {"type": "not_a_valid_json_type"},
                    },
                },
            },
        ),
        DemoCase(
            name="5_denied_scenario9_tool_bomb",
            expected_status=403,
            expected_code="TOOL_DEFINITION_TOO_LARGE",
            payload={
                "model": model,
                "messages": [{"role": "user", "content": "Use oversized tool."}],
                "max_tokens": 32,
                "tools": [
                    {
                        "type": "function",
                        "function": {
                            "name": "get_order",
                            "description": "x" * 9000,
                            "parameters": {"type": "object", "properties": {}},
                        },
                    }
                ],
                "tool_choice": "none",
            },
        ),
    ]
    if include_basic_role_case:
        cases.append(
            DemoCase(
                name="6_denied_missing_tool_role",
                expected_status=403,
                expected_code="TOOLS_NOT_ALLOWED_FOR_ROLE",
                payload={
                    "model": model,
                    "messages": [{"role": "user", "content": "Call tool without role."}],
                    "max_tokens": 32,
                    "tools": [safe_tool],
                    "tool_choice": "none",
                },
                use_basic_token=True,
            )
        )
    return cases


def run_case(
    url: str,
    token: str,
    case: DemoCase,
    *,
    context: ssl.SSLContext | None,
    timeout: float,
) -> dict[str, Any]:
    endpoint = url.rstrip("/") + "/v1/chat/completions"
    req = Request(
        endpoint,
        data=json.dumps(case.payload, ensure_ascii=False).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    started = time.monotonic()
    status: int | None = None
    reason_code: str | None = None
    request_id: str | None = None
    error_kind: str | None = None
    try:
        with urlopen(req, timeout=timeout, context=context) as resp:
            status = resp.status
            request_id = resp.headers.get("X-Request-ID")
            resp.read()
    except HTTPError as err:
        status = err.code
        request_id = err.headers.get("X-Request-ID")
        try:
            body = json.loads((err.read() or b"{}").decode("utf-8"))
            if isinstance(body, dict):
                reason_code = body.get("error", {}).get("code")
        except (UnicodeDecodeError, ValueError):
            reason_code = None
        err.close()
    except (URLError, TimeoutError, OSError) as err:
        error_kind = type(err).__name__
    elapsed_ms = round((time.monotonic() - started) * 1000, 1)
    matched = status == case.expected_status and (case.expected_code is None or reason_code == case.expected_code)
    return {
        "case": case.name,
        "expected_status": case.expected_status,
        "actual_status": status,
        "expected_code": case.expected_code or "-",
        "actual_code": reason_code or ("ALLOWED" if status == 200 else (error_kind or "-")),
        "latency_ms": elapsed_ms,
        "request_id": request_id or "-",
        "match": matched,
    }


def format_table(rows: list[dict[str, Any]]) -> str:
    headers = ("Case", "Status", "Code", "Latency(ms)", "Match", "Request-ID")
    data = [
        (
            str(r["case"]),
            f"{r['actual_status']}/{r['expected_status']}",
            str(r["actual_code"]),
            str(r["latency_ms"]),
            "PASS" if r["match"] else "FAIL",
            str(r["request_id"]),
        )
        for r in rows
    ]
    widths = [max(len(headers[i]), *(len(row[i]) for row in data)) for i in range(len(headers))]
    sep = "+-" + "-+-".join("-" * w for w in widths) + "-+"
    lines = [sep]
    lines.append("| " + " | ".join(headers[i].ljust(widths[i]) for i in range(len(headers))) + " |")
    lines.append(sep)
    for row in data:
        lines.append("| " + " | ".join(row[i].ljust(widths[i]) for i in range(len(headers))) + " |")
    lines.append(sep)
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run BYUL agent profile allow/deny demo cases.")
    parser.add_argument("--url", required=True, help="Gateway base URL (e.g. http://127.0.0.1:8080)")
    parser.add_argument("--model", default="test-model", help="Policy-allowed model alias")
    parser.add_argument(
        "--tool-choice",
        choices=("named", "auto", "required", "none"),
        default="named",
        help="tool_choice mode for the allowed request (use auto only when engine baseline enables it)",
    )
    parser.add_argument("--ca", default=None, help="Optional CA bundle path for HTTPS")
    parser.add_argument("--timeout", type=float, default=30.0, help="Per-request timeout in seconds")
    parser.add_argument("--out", default=None, help="Optional JSON output file path")
    args = parser.parse_args(argv)

    agent_token = os.environ.get("BYUL_AGENT_TOKEN", "").strip()
    if not agent_token:
        print("ERROR: set BYUL_AGENT_TOKEN environment variable (never pass tokens as CLI args).", file=sys.stderr)
        return 2
    basic_token = os.environ.get("BYUL_BASIC_TOKEN", "").strip()

    context = _ssl_context(args.ca)
    cases = build_cases(args.model, tool_choice=args.tool_choice, include_basic_role_case=bool(basic_token))
    rows = [
        run_case(
            args.url,
            basic_token if case.use_basic_token else agent_token,
            case,
            context=context,
            timeout=args.timeout,
        )
        for case in cases
    ]
    print(format_table(rows))
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump({"url": args.url, "model": args.model, "results": rows}, handle, indent=2)
    return 0 if all(r["match"] for r in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
