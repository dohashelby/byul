"""Validate and serve bounded incident windows."""

from math import isfinite
from urllib.parse import parse_qs

from serving_runtime.observation.incident_summary import incident_summary


def serve_incident_window(self, path, query):
    kind = path.removeprefix("/api/incidents/").removesuffix("/evidence")
    if kind not in {"attribute", "stage-latency"}:
        self._send_query_error(404, "NOT_FOUND", "unknown incident query")
        return
    params = parse_qs(query, keep_blank_values=True)
    allowed = {"start_at", "end_at", "pod"}
    if kind == "stage-latency":
        allowed.add("min_stage_duration_ms")
    if (set(params) - allowed or not {"start_at", "end_at"} <= set(params)
            or any(len(values) != 1 or not values[0] for values in params.values())):
        self._send_query_error(400, "INVALID_QUERY", "start_at and end_at are required; pod is optional")
        return
    incident_query = self.dependencies.incident_query
    if incident_query is None:
        self._send_query_error(503, "QUERY_UNAVAILABLE", "incident query is unavailable")
        return
    try:
        options = {key: values[0] for key, values in params.items()}
        if "min_stage_duration_ms" in options:
            value = float(options["min_stage_duration_ms"])
            if not isfinite(value) or value < 0:
                raise ValueError("min_stage_duration_ms must be finite and non-negative")
            options["min_stage_duration_ms"] = value
        payload = incident_query(kind, **options)
    except ValueError as error:
        self._send_query_error(400, "INVALID_QUERY", str(error))
        return
    except OSError:
        self._send_query_error(503, "QUERY_UNAVAILABLE", "incident journal is unavailable")
        return
    self._send_json(200, payload if path.endswith("/evidence") else incident_summary(payload))
