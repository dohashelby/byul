"""Serve request lists with role-based record projection."""
from urllib.parse import parse_qs
from serving_runtime.observation.incident_summary import request_view_summary
from serving_runtime.observation.query import QueryError


def serve_requests_list(self, query: str) -> None:
    params = parse_qs(query, keep_blank_values=True)
    if "dashboard" in params:
        if params != {"dashboard": ["1"]}:
            self._send_query_error(400, "INVALID_QUERY", "dashboard must be used alone")
            return
        try:
            page = self.dependencies.queries.dashboard_requests()
        except OSError:
            self._send_query_error(503, "QUERY_UNAVAILABLE", "request journal is unavailable")
            return
        self._send_json(200, page)
        return
    result = params.get("result", [None])[0] or None
    raw_limit = params.get("limit", ["200"])[0]
    try:
        if not raw_limit.isascii() or not raw_limit.isdigit():
            raise ValueError("invalid decimal limit")
        limit = int(raw_limit)
    except ValueError:
        self._send_query_error(400, "INVALID_QUERY", "limit must be an integer")
        return
    raw_records = params.get("include_records", ["0"])
    if len(raw_records) != 1 or raw_records[0] not in {"0", "1"}:
        self._send_query_error(400, "INVALID_QUERY", "include_records must be 0 or 1")
        return
    if raw_records[0] == "1" and limit > 200:
        self._send_query_error(400, "INVALID_QUERY", "include_records limit must not exceed 200")
        return
    include_records = raw_records[0] == "1" and self._can_export()
    try:
        payload = self.dependencies.queries.request_page(
            result=result, limit=limit, include_records=include_records
        )
    except QueryError as error:
        self._send_query_error(400, "INVALID_QUERY", str(error))
        return
    except OSError:
        self._send_query_error(503, "QUERY_UNAVAILABLE", "request journal is unavailable")
        return
    if not include_records:
        payload = {
            "requests": [request_view_summary(row) for row in payload["requests"]],
            "window": payload.get("window"),
            "generated_at": payload.get("generated_at"),
            "detail_level": "summary",
        }
    self._send_json(200, payload)
