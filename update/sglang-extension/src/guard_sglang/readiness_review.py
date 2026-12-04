"""Check a saved LIF-07 ordinary readiness transition from pinned CLI bytes."""

from datetime import datetime
import re

from guard.adapters.vllm_file_read_sensor import dependency
from guard.models import sha256_hex
from guard.runtime.bounded import strict_json

from .catalog import RELEASES

_SHA = re.compile(r"[0-9a-f]{64}")
_READY = re.compile(
    rb'(?P<timestamp>\d{4}-\d{2}-\d{2}T[^ ]{9,40}) '
    rb'\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\] INFO:\s+'
    rb'[^ \r\n]{2,128} - "GET /ready HTTP/1\.1" (?P<status>[1-5]\d\d) [^\r\n]{1,96}'
)


def review_readiness(receipt_path, receipt_sha, lines_path, lines_sha):
    if not _SHA.fullmatch(receipt_sha) or not _SHA.fullmatch(lines_sha):
        raise ValueError("SGLANG_READINESS_ARCHIVE_PIN_INVALID")
    receipt = strict_json(dependency(receipt_path, receipt_sha), limit=65536)
    raw = dependency(lines_path, lines_sha)
    if (type(receipt) is not dict or receipt.get("side") not in RELEASES
            or type(receipt.get("cycle_id")) is not str or not re.fullmatch(r"R[1-9][0-9]*", receipt["cycle_id"])
            or receipt.get("stable_engine_binding") is not True
            or type(receipt.get("observed_before")) is not dict or not receipt["observed_before"]
            or receipt.get("observed_before") != receipt.get("observed_after")
            or type(receipt.get("engine")) is not dict or not receipt["engine"].get("container_id")
            or not 0 < len(raw) <= 131072 or not raw.endswith(b"\n")
            or receipt.get("selected_exact_cli_lines_sha256") != sha256_hex(raw)
            or receipt.get("new_inference_requests") is not False):
        raise ValueError("SGLANG_READINESS_ARCHIVE_SCOPE_INVALID")
    lines = raw[:-1].split(b"\n")
    observed = []
    for line in lines:
        if b'"GET /ready HTTP/1.1"' not in line:
            continue
        match = _READY.fullmatch(line)
        if match is None:
            raise ValueError("SGLANG_READINESS_ARCHIVE_LINE_INVALID")
        timestamp = datetime.fromisoformat(match["timestamp"].decode().replace("Z", "+00:00"))
        if timestamp.utcoffset() is None or observed and timestamp < observed[-1][0]:
            raise ValueError("SGLANG_READINESS_ARCHIVE_CLOCK_INVALID")
        observed.append((timestamp, int(match["status"])))
    statuses = [status for _, status in observed]
    if receipt.get("selected_line_count") != len(lines) or receipt.get("readiness_http_statuses") != statuses:
        raise ValueError("SGLANG_READINESS_ARCHIVE_INVENTORY_MISMATCH")
    same_scope_transition = (bool(statuses) and statuses[0] == 503 and 200 in statuses
                             and statuses == sorted(statuses, reverse=True)
                             and set(statuses) == {503, 200})
    return {
        "schema": "guard-sglang-readiness-archive-review/1",
        "check_id": "LIF-07", "version": RELEASES[receipt["side"]], "source_cycle": receipt["cycle_id"],
        "scope": "recorded ordinary /ready transition from HTTP 503 to 200",
        "condition_verdict": "PASS" if same_scope_transition else "UNKNOWN",
        "status_counts": {str(status): statuses.count(status) for status in sorted(set(statuses))},
        "receipt_sha256": receipt_sha, "original_lines_sha256": lines_sha,
        "source_runtime_authenticated": False, "engine_version_from_cycle_side": True,
        "new_live_observation": False, "whole_scope_complete": False,
    }
