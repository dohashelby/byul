"""Project vLLM cache hits into counts without exporting block or source identifiers."""

import re
from collections import Counter

from serving_runtime.observation.kv_journal import read_kv_request_records

from serving_runtime.enforcement.attribution import timestamp
from serving_runtime.observation.audit_health import AUDIT_SPAN_LOSS_KIND
from serving_runtime.observation.engine_receipts import REQUEST_ID
from serving_runtime.observation.request_attribution import direct_backend_pod
from serving_runtime.observation.window_reader import read_engine_audit_window


_AUTH_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")


def _group_id(final):
    group = final["auth"].get("group_id")
    return group if isinstance(group, str) and _AUTH_ID.fullmatch(group) else None


def _identity(final):
    # A gateway rejection cannot have sent a request to the cache. A later
    # stream error, however, can occur after successful prefill.
    decision = final.get("decision")
    if not isinstance(decision, dict) or decision.get("result") not in ("ALLOWED", "ERROR"):
        return None
    auth = final.get("auth")
    if not isinstance(auth, dict) or auth.get("state") != "authenticated":
        return None
    pod = direct_backend_pod(final.get("delivery"))
    if not pod or final.get("backend_kind") != "vllm":
        return None
    scope = tuple(final.get(key) for key in ("environment", "run_id", "observation_session_id"))
    principal = auth.get("principal_id")
    if not all(isinstance(value, str) and value.strip() for value in (*scope, principal)):
        return None
    return pod, scope, principal


def _consistent_start(start, final):
    # Older records may lack upstream IDs. Never join conflicting IDs.
    fields = ("request_id", "environment", "run_id", "observation_session_id",
              "backend_kind", "upstream_request_id")
    if any(start.get(key) != final.get(key) for key in fields):
        return False
    auth = start.get("auth")
    if isinstance(auth, dict) and auth.get("state") == "authenticated":
        return auth.get("principal_id") == final["auth"].get("principal_id")
    return True


def _source_principals(rows, target, observed):
    """A producer can still be streaming when another request reuses its prefix."""
    principals = {}
    for rid, records in rows.items():
        finals = [row for row in records if row.get("phase") == "final"]
        starts = [row for row in records if row.get("phase") == "started"]
        if len(finals) != 1 or len(starts) != 1:
            continue
        identity = _identity(finals[0])
        if not identity or identity[:2] != target[:2]:
            continue
        start = starts[0]
        if not _consistent_start(start, finals[0]):
            continue
        began = timestamp(start.get("recorded_at"))
        ended = timestamp(finals[0].get("recorded_at"))
        if began and ended and began <= ended and began <= observed:
            principals[rid] = identity[2]
    return principals


def _unavailable(reason):
    return {"kv_prefix_reuse_reason": reason}


def _counts(path, gateway, records, *, batch=None):
    finals = [row for row in records if row.get("phase") == "final"]
    starts = [row for row in records if row.get("phase") == "started"]
    if len(finals) != 1 or len(starts) != 1:
        return _unavailable("request_records_ambiguous")
    final = finals[0]
    rid = final.get("request_id")
    identity = _identity(final)
    start = timestamp(starts[0].get("recorded_at"))
    end = timestamp(final.get("recorded_at"))
    if not identity or not start or not end or end < start or not isinstance(rid, str) or not REQUEST_ID.fullmatch(rid):
        return _unavailable("request_context_unverified")
    if not _consistent_start(starts[0], final):
        return _unavailable("request_context_unverified")
    # Reuse the indexed, bounded audit reader budget used by incident queries.
    if batch is None:
        rows, coverage = read_engine_audit_window(
            path, start_dt=start, end_dt=end,
            row_filter=lambda row: row.get("record_kind") == AUDIT_SPAN_LOSS_KIND or (
                row.get("record_kind") == "kv_prefix_reuse" and row.get("request_id") == rid
            ),
        )
    else:
        rows, coverage, snapshot = batch
    if any(coverage.get(k) for k in ("truncated", "corrupt_lines", "read_errors", "relay_gap_overlap",
                                    "dropped_span_reports")):
        return _unavailable("audit_window_incomplete")
    rows = [r for r in rows if r.get("record_kind") != AUDIT_SPAN_LOSS_KIND]
    if not rows:
        return _unavailable("audit_record_missing")
    if len(rows) != 1:
        return _unavailable("audit_records_ambiguous")
    row = rows[0]
    if row.get("schema_version") != "engine-audit-kv/1.0" or row.get("pod_uid") != identity[0]["pod_uid"]:
        return _unavailable("audit_context_mismatch")
    observed = timestamp(row.get("wall"))
    if observed is None or not start <= observed <= end:
        return _unavailable("audit_context_mismatch")
    hits = row.get("hits")
    if not isinstance(hits, list) or len(hits) >= 16384:
        return _unavailable("audit_hits_invalid_or_clipped")
    sources = []
    for hit in hits:
        if not isinstance(hit, dict) or not isinstance(hit.get("block_hmac"), str) or not re.fullmatch(
            r"[a-f0-9]{64}", hit["block_hmac"]
        ):
            return _unavailable("audit_hits_invalid_or_clipped")
        # A block fingerprint can occur in more than one KV group. Retain each
        # recorded hit, since group identity is absent from this audit schema.
        source = hit.get("source_request_id")
        sources.append(source if isinstance(source, str) and REQUEST_ID.fullmatch(source) and source != rid else None)
    # Verify the consumer and all producers in one pass, including duplicate
    # finals outside the ordinary request-detail tail.
    ids = (set(sources) - {None}) | {rid}
    grouped = (read_kv_request_records(gateway, ids) if batch is None
               else {key: snapshot[key] for key in ids if key in snapshot})
    if grouped is None:
        return _unavailable("request_window_incomplete")
    consumer = grouped.get(rid, [])
    consumer_starts = [row for row in consumer if row.get("phase") == "started"]
    consumer_finals = [row for row in consumer if row.get("phase") == "final"]
    if len(consumer_starts) != 1 or len(consumer_finals) != 1:
        return _unavailable("request_records_ambiguous")
    verified_final, verified_start = consumer_finals[0], consumer_starts[0]
    if (_identity(verified_final) != identity or timestamp(verified_final.get("recorded_at")) != end
            or timestamp(verified_start.get("recorded_at")) != start
            or verified_final.get("upstream_request_id") != final.get("upstream_request_id")
            or not _consistent_start(verified_start, verified_final)):
        return _unavailable("request_context_unverified")
    principals = _source_principals(grouped, identity, observed)
    same = sum(principals.get(source) == identity[2] for source in sources)
    unknown = sum(principals.get(source) is None for source in sources)
    result = {"kv_prefix_reuse": {
        "same_principal_blocks": same, "cross_principal_blocks": len(hits) - same - unknown,
        "source_unknown_blocks": unknown,
    }}
    if batch is not None:
        groups = {
            key: _group_id(next(item for item in grouped[key] if item["phase"] == "final"))
            for key in principals if principals[key] != identity[2]
        }
        counts = Counter(groups[key] for key in sources if key in groups)
        result["producers"] = [{"group_id": key, "blocks": count} for key, count in counts.items()]
    if unknown:
        result.update(_unavailable("producer_unverified"))
    return result


def kv_reuse_evidence(path, gateway, records, *, gateway_incomplete=False):
    # gateway_incomplete describes the initial tail search. The complete bulk
    # snapshot below independently verifies all consumer and producer records.
    if not path:
        return _unavailable("audit_not_configured")
    try:
        return _counts(path, gateway, records)
    except (OSError, ValueError, OverflowError, RecursionError):
        return _unavailable("audit_read_failed")
