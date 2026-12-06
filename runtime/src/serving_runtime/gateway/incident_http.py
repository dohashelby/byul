"""Validate and serve bounded incident windows."""

from urllib.parse import parse_qs

from serving_runtime.observation.incident_summary import incident_summary


def serve_incident_window(self, path, query):
    kind = path.removeprefix("/api/incidents/").removesuffix("/evidence")
    if kind not in {"attribute", "stage-latency"}:
        self._send_query_error(404, "NOT_FOUND", "unknown incident query")
        return
    params = parse_qs(query, keep_blank_values=True)
    if (set(params) - {"start_at", "end_at", "pod"} or not {"start_at", "end_at"} <= set(params)
            or any(len(values) != 1 or not values[0] for values in params.values())):
        self._send_query_error(400, "INVALID_QUERY", "start_at and end_at are required; pod is optional")
        return
    incident_query = self.dependencies.incident_query
    if incident_query is None:
        self._send_query_error(503, "QUERY_UNAVAILABLE", "incident query is unavailable")
        return
    try:
        payload = incident_query(kind, **{key: values[0] for key, values in params.items()})
    except ValueError as error:
        self._send_query_error(400, "INVALID_QUERY", str(error))
        return
    except OSError:
        self._send_query_error(503, "QUERY_UNAVAILABLE", "incident journal is unavailable")
        return
    self._send_json(200, payload if path.endswith("/evidence") else incident_summary(payload))
