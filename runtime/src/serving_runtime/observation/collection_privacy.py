"""Minimize request-journal fields before persistence. Never retain matched text."""

from __future__ import annotations

import re
import threading

from serving_runtime.common.clock import utc_now

# These are the fields emitted by RequestRecords.build. Deeper metadata is
# screened for prohibited keys and credential markers, not arbitrary PII.
_FIELDS = frozenset("""
schema_version phase request_id upstream_request_id route observation_session_id environment run_id
target_id target target_snapshot_stale target_snapshot_last_confirmed_at recorded_at policy policy_bundle
auth decision request delivery stream http_start_status final_outcome response_started backend_cancel
backend_kind data_origin
""".split())
_REQUEST = frozenset("""
model max_tokens n extra_fields cache_isolation context tools images tool_messages
tool_call_markers structured_output priority
""".split())
_FORBIDDEN = frozenset("""
body raw_body request_body response_body headers authorization proxy_authorization cookie set_cookie
token token_sha256 access_token refresh_token api_key x_api_key secret password private_key
prompt messages content input_ids prompt_token_ids arguments image_url
""".split())
_MARKER = re.compile(
    r"\b(?:bearer|basic)\s+\S+|\b(?:password|api[_-]?key|access[_-]?token|secret)\s*[:=]"
    r"|-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----|\bsk-[A-Za-z0-9_-]{16,}", re.IGNORECASE
)


class CollectionPrivacy:
    """Counters belong to a single Gateway store, independent of retained history."""

    def __init__(self):
        self._lock = threading.Lock()
        self._checked = self._filtered = self._sensitive = self._errors = 0
        self._started_at = utc_now()
        self._last = None

    def prepare(self, record):
        filtered = sensitive = False

        def clean(value, allowed=None, depth=0):
            nonlocal filtered, sensitive
            if depth > 32:
                raise ValueError("journal metadata depth exceeded")
            if isinstance(value, dict):
                result = {}
                for key, item in value.items():
                    if not isinstance(key, str):
                        raise ValueError("invalid journal field")
                    if key.lower().replace("-", "_") in _FORBIDDEN or _MARKER.search(key):
                        sensitive = filtered = True
                    elif allowed is not None and key not in allowed:
                        filtered = True
                    else:
                        children = _REQUEST if depth == 0 and key == "request" else None
                        result[key] = clean(item, children, depth + 1)
                return result
            if isinstance(value, (list, tuple)):
                return [clean(item, depth=depth + 1) for item in value]
            if isinstance(value, str) and _MARKER.search(value):
                sensitive = filtered = True
                return "[redacted]"
            return value

        try:
            cleaned = clean(record, _FIELDS)
            return cleaned, filtered, sensitive
        except (ValueError, RecursionError):
            with self._lock:
                self._errors += 1
            raise OSError("request journal metadata screening failed") from None

    def committed(self, prepared):
        with self._lock:
            self._checked += len(prepared)
            self._filtered += sum(filtered for _, filtered, _ in prepared)
            self._sensitive += sum(found for _, _, found in prepared)
            self._last = utc_now()

    def status(self):
        with self._lock:
            return {
                "scope": "gateway_request_journal",
                "state": "alert" if self._errors or self._sensitive else "observed" if self._checked else "unknown",
                "allowed_fields": sorted(_FIELDS) + ["request." + key for key in sorted(_REQUEST)],
                "sensitive_checks": ["forbidden_keys", "authorization_scheme", "credential_assignment",
                                     "private_key_header", "sk_key_pattern"],
                "checked_records": self._checked,
                "filtered_records": self._filtered,
                "sensitive_records": self._sensitive,
                "scan_errors": self._errors,
                "started_at": self._started_at,
                "last_checked_at": self._last,
                "excluded_sources": ["prior_sessions", "engine_logs", "exception_dumps", "debug", "trace",
                                     "profiler", "collector_copies", "kernel_events"],
            }
