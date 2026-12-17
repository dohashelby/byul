"""Reviewed vLLM native INFO log contract rows (OBS-09) kept as adapter data.

A row in `assets/vllm_native_log_contract_rows.json` is served only when its review record
(bound by SHA-256) verifies: same schema, a named reviewer, the row's own image and version,
every reviewed point judged non-affecting with its observable meaning held, and the record's
row equal to this row. Kept out of `vllm.py`, whose bytes are part of other producer
qualifications.

The served contract is built exactly like a `NATIVE_LOG_RELEASES` answer of
`VllmAdapter.native_log_contract` minus the request logger line: `fixed_native_log_profile`
with the row's logger/formatter digests and sources and no other key. For 0.30.0 that is the
same contract `VllmProvider.native_log_replay_profile` gives saved evidence of this image, so a
live sample's `native_contract_sha256` replays offline. The INFO call line stays in the replay
profile (the executor reads it there when the contract has none). Any malformed file serves
no rows (fail closed).
"""
from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from functools import lru_cache
from pathlib import Path

ASSETS = Path(__file__).with_name("assets")
ROWS = ASSETS / "vllm_native_log_contract_rows.json"
SCHEMA = "guard-vllm-native-log-contract-rows/1"
REVIEW_SCHEMA = "guard-obs09-native-log-review/1"
ROW_STATUS = "reviewed_source_review"
NAME = "native_log_contract"
ROW_FIELDS = ("version", "images", "request_logger_line", "logger_sha256", "formatter_sha256", "sources",
              "contract_sha256")


def contract_sha256(contract):
    """`guard.models.canonical_json` digest (sorted keys, UTF-8, no spaces)."""
    return hashlib.sha256(json.dumps(contract, sort_keys=True, ensure_ascii=False,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()


def _contract(row):
    from .vllm import fixed_native_log_profile
    contract = fixed_native_log_profile("request-info-v1")
    contract.update(logger_sha256=row["logger_sha256"], formatter_sha256=row["formatter_sha256"],
                    sources=deepcopy(row["sources"]))
    return contract


def _record_ok(row):
    name, digest = row.get("review_record"), row.get("review_record_sha256")
    if type(name) is not str or not name.endswith(".json") or "/" in name or "\\" in name or name.startswith("."):
        return False
    path = ASSETS / name
    if path.is_symlink() or not path.is_file():
        return False
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        return False
    record = json.loads(raw)
    points = record.get("points")
    if type(points) is not list or not points:
        return False
    regions = [r for p in points for r in p.get("regions", [])]
    side = record.get("side") or {}
    reviewed = record.get("row") or {}
    return (record.get("schema") == REVIEW_SCHEMA and type(record.get("reviewer")) is str
            and bool(record["reviewer"].strip())
            and side.get("version") == row["version"] and side.get("image") in row["images"]
            and record.get("judgment") == "non_affecting"
            and all(p.get("meaning_holds") is True for p in points)
            and all(r.get("judgment") == "non_affecting" for r in regions)
            and all(reviewed.get(key) == row.get(key) for key in ROW_FIELDS))


@lru_cache(maxsize=1)
def rows():
    """Rows whose review record and contract digest verify; any malformed file serves no rows."""
    try:
        data = json.loads(ROWS.read_bytes())
        if data.get("schema") != SCHEMA or type(data.get("rows")) is not list:
            return ()
        out = []
        for row in data["rows"]:
            if (row.get("engine") == "vllm" and row.get("status") == ROW_STATUS and row.get("name") == NAME
                    and type(row.get("version")) is str and type(row.get("images")) is list
                    and type(row.get("request_logger_line")) is int and type(row.get("sources")) is list
                    and {s.get("path"): s.get("sha256") for s in row["sources"]}.get("vllm/logger.py")
                    == row.get("logger_sha256")
                    and {s.get("path"): s.get("sha256") for s in row["sources"]}.get("vllm/logging_utils/formatter.py")
                    == row.get("formatter_sha256")
                    and _record_ok(row) and contract_sha256(_contract(row)) == row.get("contract_sha256")):
                out.append(row)
        return tuple(out)
    except (OSError, ValueError, AttributeError, TypeError, KeyError):
        return ()


def reviewed_contract(name, *args):
    """The reviewed native log contract for (image_digest, engine_version), or None."""
    if name != NAME or len(args) != 2:
        return None
    image_digest, engine_version = args
    if type(image_digest) is not str or type(engine_version) is not str:
        return None
    for row in rows():
        if row["version"] == engine_version and image_digest in row["images"]:
            return _contract(row)
    return None
