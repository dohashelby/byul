"""SUP-05 on an engine release without a native file-read profile: reported weight-file consumption rows.

What the native path proves (`native_model_file_reads`, profile /17): guard's own sensor, installed
before the engine import in the role process, saw the engine's eager weight iterator open each
declared shard of the isolated copy and read it whole with one `read()`. The sensor hashed exactly
the bytes that call returned (the bytes the decoder then received) and the analysis compares that
SHA-256 and length with the approved reference entry of the shard. The reference comes from the
approved model manifest whose inventory SHA-256 is the ENV's model inventory (`build_scope`,
`validate_binding`). A complete read whose digest or length differs is `unapproved_bytes_consumed`.
Tensor decode, application to the model, worker assignment and approval authority stay unverified.

A release whose default reader maps the file natively (`safetensors.safe_open`, no Python read to
observe) has no reviewed native sensor and cannot give that evidence. When the engine profile
catalog admits the record path for the release (`FEATURE`), the supply window's role probe drives
the release's installed default loader over the same isolated copy and reports:

- one `REFERENCE_CONTRACT` row: the approved manifest file rows (path, bytes, SHA-256) it verified
  its copy against. guard binds them to the ENV only when their canonical inventory SHA-256 is the
  ENV's model inventory, the same binding as the native scope;
- per declared shard, one `CONTRACT` row: the SHA-256 and length of the shard's own head followed
  by every tensor the weight iterator yielded, in data offset order. Only a shard whose declared
  tensors were all yielded once and cover its data region exactly is complete; its digest is then
  the digest of the file bytes the loader handed on, comparable with the approved file SHA-256.

A complete consumption whose digest or length differs from its ENV-bound reference is the same
violation as on the native path. What this path proves less is a gap, never a violation: the rows
come from the bundled record producer, not from guard's own sensor (`LIMITATIONS`), and an unbound
reference keeps every mismatch unconfirmed. A record never claims PASS by itself.

Nothing here names an engine or a release: admission is catalog data.
"""
from __future__ import annotations

import re

from guard.models import canonical_json, sha256_hex

CONTRACT = "guard-weight-file-consumption/1"
REFERENCE_CONTRACT = "guard-weight-file-reference/1"
# Engine profile catalog feature that admits the record path for a release (`assets/engine_profiles.json`).
FEATURE = "supply_weight_consumption_record"
CHECKS = frozenset({"SUP-05"})
FIELDS = frozenset({"contract", "path_sha256", "reference_sha256", "reference_bytes", "opened", "tensors_declared",
                    "tensors_consumed", "consumed_complete", "consumed_sha256", "consumed_bytes", "replaced"})
REFERENCE_FIELDS = frozenset({"contract", "files"})
REFERENCE_FILE_FIELDS = frozenset({"path", "bytes", "sha256"})
WEIGHT_SUFFIX = ".safetensors"
# Always open on this path (normal role, as the native analysis' own fixed gaps): what it does not observe.
LIMITATIONS = ("consumption_reported_by_unauthenticated_record_producer",
               "tensor_storage_and_backend_apply_completion_unverified",
               "worker_assignment_and_rank_shard_inventory_unverified",
               "approval_and_inspection_authority_unverified")
_SHA = re.compile(r"[0-9a-f]{64}")


def admitted(env, check_id="SUP-05"):
    """Whether `env`'s engine release takes the record path for `check_id` (catalog data only)."""
    engine = getattr(env, "engine", None)
    name, version = getattr(engine, "name", None), getattr(engine, "version", None)
    if check_id not in CHECKS or type(name) is not str or type(version) is not str:
        return False
    from guard.adapters.engine_profiles import supports
    return supports(name, version, FEATURE)


def _sha(value):
    return type(value) is str and _SHA.fullmatch(value) is not None


def _count(value):
    return type(value) is int and value >= 0


def _split(rows):
    consumption, references, foreign = [], [], []
    for row in rows:
        contract = row.get("contract") if type(row) is dict else None
        (consumption if contract == CONTRACT else references if contract == REFERENCE_CONTRACT else foreign).append(row)
    return consumption, references, foreign


def _validate_reference(row):
    if set(row) != REFERENCE_FIELDS or type(row["files"]) is not list or not 0 < len(row["files"]) <= 256:
        raise ValueError("SUPPLY_BOOT_RECORD_INVALID")
    files = row["files"]
    paths = set()
    for entry in files:
        if (type(entry) is not dict or set(entry) != REFERENCE_FILE_FIELDS or type(entry["path"]) is not str
                or not 0 < len(entry["path"]) <= 4096 or "\x00" in entry["path"] or entry["path"] in paths
                or not _count(entry["bytes"]) or not _sha(entry["sha256"])):
            raise ValueError("SUPPLY_BOOT_RECORD_INVALID")
        paths.add(entry["path"])


def _declared_shards(reference):
    """{path_sha256: reference entry} of the reference's weight shards."""
    return {sha256_hex(entry["path"].encode()): entry for entry in reference["files"]
            if entry["path"].endswith(WEIGHT_SUFFIX)}


def validate_rows(rows):
    """Closed shape of the rows that carry `CONTRACT` or `REFERENCE_CONTRACT`; other rows are left to their own path.

    A record with either kind carries exactly one reference row, and exactly one consumption row per
    weight shard the reference declares, with that shard's own reference SHA-256 and length.
    """
    consumption, references, _ = _split(rows)
    if not consumption and not references:
        return rows
    if len(references) != 1:
        raise ValueError("SUPPLY_BOOT_RECORD_INVALID")
    _validate_reference(references[0])
    declared = _declared_shards(references[0])
    seen, replaced = set(), 0
    for row in consumption:
        if (set(row) != FIELDS or not _sha(row["path_sha256"]) or not _sha(row["reference_sha256"])
                or not _count(row["reference_bytes"])
                or any(type(row[key]) is not bool for key in ("opened", "consumed_complete", "replaced"))
                or not _count(row["tensors_declared"]) or not _count(row["tensors_consumed"])
                or row["tensors_consumed"] > row["tensors_declared"] or row["path_sha256"] in seen):
            raise ValueError("SUPPLY_BOOT_RECORD_INVALID")
        entry = declared.get(row["path_sha256"])
        if entry is None or (row["reference_sha256"], row["reference_bytes"]) != (entry["sha256"], entry["bytes"]):
            raise ValueError("SUPPLY_BOOT_RECORD_INVALID")
        if row["consumed_complete"]:
            if (not row["opened"] or row["tensors_consumed"] != row["tensors_declared"]
                    or not _sha(row["consumed_sha256"]) or not _count(row["consumed_bytes"])):
                raise ValueError("SUPPLY_BOOT_RECORD_INVALID")
        elif row["consumed_sha256"] is not None or row["consumed_bytes"] is not None:
            raise ValueError("SUPPLY_BOOT_RECORD_INVALID")
        seen.add(row["path_sha256"])
        replaced += row["replaced"]
    if seen != set(declared) or replaced > 1:
        raise ValueError("SUPPLY_BOOT_RECORD_INVALID")
    return rows


def inventory_sha256(files):
    """The model inventory SHA-256 of manifest file rows (`model_manifest._load_manifest`: sorted by path)."""
    return sha256_hex(canonical_json(sorted(files, key=lambda entry: entry["path"])))


def reference_bound(packet, env):
    """Whether the record's reference rows are the ENV's approved model inventory."""
    _, references, _ = _split(packet["rows"])
    expected = getattr(getattr(env, "model", None), "inventory_sha256", None)
    return len(references) == 1 and _sha(expected) and inventory_sha256(references[0]["files"]) == expected


def _mismatch(row):
    return row["consumed_complete"] and (row["consumed_sha256"] != row["reference_sha256"]
                                         or row["consumed_bytes"] != row["reference_bytes"])


def evaluate(packet, env):
    """(violations, gaps) of one role's record on the record path.

    A violation needs an ENV-bound reference and a complete consumption whose digest or length differs
    from it. Everything else that is not observed stays a gap.
    """
    rows, _, foreign = _split(packet["rows"])
    bound = reference_bound(packet, env)
    violations = [{"reason": "unapproved_bytes_consumed", "path_sha256": row["path_sha256"]}
                  for row in rows if bound and _mismatch(row)]
    gaps = []
    if foreign:
        gaps.append("unsupported_supply_row_contract")
    if not rows:
        gaps.append("weight_file_consumption_unobserved")
    elif not bound:
        gaps.append("approved_reference_inventory_unbound")
    if any(not row["consumed_complete"] for row in rows):
        gaps.append("declared_file_consumption_incomplete")
    if packet["role"] == "normal":
        gaps.extend(LIMITATIONS)
        if any(row["replaced"] for row in rows):
            gaps.append("normal_role_reports_a_replaced_file")
    if packet["role"] == "challenge" and not any(row["replaced"] and row["consumed_complete"] for row in rows):
        gaps.append("replaced_file_consumption_unobserved")
    return violations, sorted(set(gaps))


def project(packet, env):
    """The reported consumption of one role (session evidence) and whether its normal role matched approval.

    `normal_verified`: the normal role consumed every declared shard completely, none replaced, each
    equal to its ENV-bound reference — as the native path's normal control, from reported rows.
    """
    rows, _, foreign = _split(packet["rows"])
    bound = reference_bound(packet, env)
    verified = bool(packet["role"] == "normal" and bound and rows and not foreign
                    and all(row["consumed_complete"] and not row["replaced"] and not _mismatch(row) for row in rows))
    return {"contract": CONTRACT, "producer_authenticated": False, "reference_bound": bound,
            "normal_verified": verified,
            "rows": [{key: row[key] for key in ("path_sha256", "reference_sha256", "reference_bytes", "opened",
                                                "tensors_declared", "tensors_consumed", "consumed_complete",
                                                "consumed_sha256", "consumed_bytes", "replaced")}
                     for row in rows]}


__all__ = ["CHECKS", "CONTRACT", "FEATURE", "FIELDS", "LIMITATIONS", "REFERENCE_CONTRACT", "admitted", "evaluate",
           "inventory_sha256", "project", "reference_bound", "validate_rows"]
