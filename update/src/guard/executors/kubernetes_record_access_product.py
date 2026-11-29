"""OBS-06: 두 신원의 Pod 로그 조회와 사본별 반출·저장 보호 기록을 각각 수집한다.

조회 수집은 기존 capture_record_access를 그대로 쓴다. 클라이언트 오류는 정책 거부의 근거가 아니다.
사본 기록은 소유 위치의 닫힌 형식이며 생산자는 미인증이다. 키 값·로그 본문은 받지 않는다.
두 신원의 조회만 수집되면 부분 관측으로 남긴다.
"""
from __future__ import annotations

import json
from pathlib import Path
import re

from guard.collectors.file import load_bounded_json
from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex, utcnow
from guard.runtime.bounded import strict_json
from .base import DraftArtifact, EvidenceDraft
from .kubernetes_fixed_record import FixedRecordProfile, FixedRecordReader
from .kubernetes_record_access import PROFILE as ACCESS_CAPTURE_PROFILE, SCHEMA as ACCESS_CAPTURE_SCHEMA
from .kubernetes_record_access import capture_record_access, _inputs, _policy_ref
from .owned_capture import MAX_BYTES
from .rank_failure_contract import stamp

PROFILE = "kubernetes-record-access-scope-v1"
VERSION = "0.1.0"
INVENTORY_SCHEMA = "guard-record-copy-inventory/1"
INVENTORY_ONLY = "inventory_snapshot_only"
INVENTORY_RECEIPT = "inventory_snapshot_receipt"
INVENTORY_RECEIPT_BINDING = "record_inventory_receipt_sha256"
INVENTORY_RECEIPT_SCHEMA = "guard-record-copy-inventory-receipt/1"
INVENTORY_ONLY_VERSION = "0.1.1+inventory-snapshot"
POLICY_TYPES = {"record_environment_sha256": "str", "record_target_sha256": "str", "record_subject_plan_sha256": "str",
                "record_inventory_session": "str", "record_inventory_source_sha256": "str",
                "record_validity_start": "str", "record_validity_end": "str"}
DECISION_KEY = "record_access_policy_ref"
OBSERVATIONS = {"record_access_rows": "list", "record_unauthorized_read_verified": "bool", "record_normal_read_verified": "bool",
                "record_access_gaps": "list", "record_copy_inventory": "list", "record_copy_violations": "list",
                "record_copy_missing": "list", "record_access_partial": "bool", "record_denial_verified": "bool",
                "record_scope_complete": "bool", "record_inventory_authenticated": "bool"}
_ROW = {"location_sha256", "kind", "grade", "encryption_required", "encryption_applied", "key_reference_sha256",
        "unauthorized_export", "unauthorized_decrypt"}
_KINDS = {"original", "rotated", "collector", "sink", "backup", "diagnostic"}
_SHA = re.compile(r"[0-9a-f]{64}")
_INVENTORY_READER_REPORT_UNAVAILABLE = "RECORD_ACCESS_INVENTORY_READER_REPORT_UNAVAILABLE"


def inventory_path(session):
    return "/guard-record-access/data/" + session + "/copy-inventory.json"


def _read_declared_json(path, limit):
    if limit == 65536:
        return load_bounded_json(path)
    with Path(path).open("rb") as stream:
        return strict_json(stream.read(limit + 1), limit=limit)


def _read_bound_json(path, limit):
    from guard.adapters.vllm_file_read_sensor import dependency

    return strict_json(dependency(path, None), limit=limit)


def normalize_policy(values):
    try:
        # @38 (RB3-Q4): the record-access policy reference is the enterprise's policy key.
        required = POLICY_TYPES.keys()
        if type(values) is not dict or not required <= values.keys() <= required | {DECISION_KEY, INVENTORY_RECEIPT_BINDING}:
            raise ValueError
        if DECISION_KEY in values:
            _policy_ref(values[DECISION_KEY])
        if INVENTORY_RECEIPT_BINDING in values and (type(values[INVENTORY_RECEIPT_BINDING]) is not str
                or _SHA.fullmatch(values[INVENTORY_RECEIPT_BINDING]) is None):
            raise ValueError
        for key in ("record_environment_sha256", "record_target_sha256", "record_subject_plan_sha256", "record_inventory_source_sha256"):
            if type(values[key]) is not str or _SHA.fullmatch(values[key]) is None:
                raise ValueError
        if type(values["record_inventory_session"]) is not str or re.fullmatch("[0-9a-f]{32}", values["record_inventory_session"]) is None:
            raise ValueError
        start, end = stamp(values["record_validity_start"]), stamp(values["record_validity_end"])
        if not 0 < (end - start).total_seconds() <= 3600:
            raise ValueError
        return start, end
    except (KeyError, TypeError, ValueError):
        raise ValueError("RECORD_ACCESS_POLICY_INVALID") from None


def validate_inventory(packet, *, environment_ref, target_sha256, source_sha256):
    if (type(packet) is not dict or set(packet) != {"schema", "environment_ref", "target_sha256", "source_sha256", "copies"}
            or packet["schema"] != INVENTORY_SCHEMA or packet["environment_ref"] != environment_ref
            or packet["target_sha256"] != target_sha256 or packet["source_sha256"] != source_sha256
            or type(packet["copies"]) is not list or not 1 <= len(packet["copies"]) <= 64):
        raise ValueError("RECORD_ACCESS_INVENTORY_INVALID")
    for row in packet["copies"]:
        if (type(row) is not dict or set(row) != _ROW or row["kind"] not in _KINDS or type(row["grade"]) is not str
                or type(row["location_sha256"]) is not str or _SHA.fullmatch(row["location_sha256"]) is None
                or row["key_reference_sha256"] is not None and (type(row["key_reference_sha256"]) is not str
                    or _SHA.fullmatch(row["key_reference_sha256"]) is None)
                or any(row[k] is not None and type(row[k]) is not bool
                       for k in ("encryption_required", "encryption_applied", "unauthorized_export", "unauthorized_decrypt"))):
            raise ValueError("RECORD_ACCESS_INVENTORY_INVALID")
    return packet


def validate_inventory_receipt(receipt, env, target, values, *, checked_at):
    expected = {
        "schema": INVENTORY_RECEIPT_SCHEMA,
        "environment_ref": env.ref().model_dump(mode="json"),
        "target_sha256": values["record_target_sha256"],
        "subject_plan_sha256": values["record_subject_plan_sha256"],
        "policy_ref": _policy_ref(values[DECISION_KEY]),
        "record_session_sha256": sha256_hex(values["record_inventory_session"].encode("ascii")),
        "source_sha256": values["record_inventory_source_sha256"],
    }
    if (type(receipt) is not dict or receipt.keys() != expected.keys() | {"recorded_at", "file_sha256", "file_bytes"}
            or canonical_json({key: receipt[key] for key in expected}) != canonical_json(expected)
            or type(receipt["file_sha256"]) is not str or _SHA.fullmatch(receipt["file_sha256"]) is None
            or type(receipt["file_bytes"]) is not int or not 0 < receipt["file_bytes"] <= MAX_BYTES):
        raise ValueError("RECORD_ACCESS_INVENTORY_RECEIPT_INVALID")
    recorded_at = stamp(receipt["recorded_at"])
    started_at = stamp(target["kubernetes"]["engine"]["started_at"])
    begin, end = normalize_policy(values)
    if not started_at <= recorded_at <= checked_at or checked_at - recorded_at > end - begin:
        raise ValueError("RECORD_ACCESS_INVENTORY_RECEIPT_TIME_UNVERIFIED")
    return recorded_at


def evaluate_inventory(packet):
    """null은 미확인이다. 저장 보호 요구가 미정인 사본은 위반도 충족도 아니다."""
    violations, missing = [], []
    for row in packet["copies"]:
        where = row["location_sha256"]
        if row["unauthorized_export"] is True:
            violations.append({"reason": "unauthorized_export_succeeded", "location_sha256": where})
        if row["unauthorized_decrypt"] is True:
            violations.append({"reason": "unauthorized_decrypt_succeeded", "location_sha256": where})
        if row["encryption_required"] is True and row["encryption_applied"] is False:
            violations.append({"reason": "required_encryption_absent", "location_sha256": where})
        for key in ("unauthorized_export", "encryption_required"):
            if row[key] is None:
                missing.append(f"{key}_undecided:{where}")
        if row["encryption_required"] is True and (row["encryption_applied"] is None or row["key_reference_sha256"] is None
                                                   or row["unauthorized_decrypt"] is None):
            missing.append("encryption_evidence_incomplete:" + where)
    kinds = {row["kind"] for row in packet["copies"]}
    missing.extend("copy_location_unobserved:" + kind for kind in sorted({"original", "collector", "backup"} - kinds))
    return violations, sorted(set(missing))


def _ordinary_capture_provenance(capture, env, values, policy_ref, started, policy_end):
    """Keep the scope of a qualified ordinary read without its content or subject identities."""
    if not capture or not any(
        row["case_id"] in {"allowed-before", "allowed-after"} and row["role"] == "authorized_reader"
        and all(row[key] is True for key in ("attempted", "identity_verified", "binding_verified", "read_verified"))
        for row in capture["rows"]
    ):
        return None
    expected = {
        "schema": ACCESS_CAPTURE_SCHEMA, "profile": ACCESS_CAPTURE_PROFILE,
        "environment_ref": env.ref().model_dump(mode="json"),
        "target_sha256": values["record_target_sha256"], "subject_plan_sha256": values["record_subject_plan_sha256"],
        "policy_ref": policy_ref, "data_origin": "EXAMPLE" if env.data_origin == DataOrigin.EXAMPLE else "DECLARED",
    }
    if any(capture.get(key) != value for key, value in expected.items()):
        return None
    collection_id = capture.get("collection_id")
    if type(collection_id) is not str or re.fullmatch(r"record-access-[0-9a-f]{32}", collection_id) is None:
        return None
    try:
        policy_sha256 = _policy_ref(policy_ref)["sha256"]
        capture_start, capture_end = stamp(capture.get("started_at")), stamp(capture.get("finished_at"))
        if not started <= capture_start <= capture_end <= policy_end:
            return None
    except ValueError:
        return None
    return {
        "schema": ACCESS_CAPTURE_SCHEMA, "profile": ACCESS_CAPTURE_PROFILE, "collection_id": collection_id,
        "environment_sha256": values["record_environment_sha256"], "target_sha256": expected["target_sha256"],
        "subject_plan_sha256": expected["subject_plan_sha256"], "policy_sha256": policy_sha256,
        "data_origin": expected["data_origin"], "started_at": capture_start.isoformat(), "finished_at": capture_end.isoformat(),
    }


_RECORD_PROFILE = FixedRecordProfile(
    inventory_path("{session}"), program_error_code="RECORD_ACCESS_INVENTORY_PROGRAM_INVALID",
)


def InventoryReader(target, env, session, *, binary, duration, runner=None, require_lab=True):
    """사본 기록 한 개만 읽는다. native 세션 읽기는 허용하지 않는다."""
    from .kubernetes_lifecycle_capture import validate_target
    return FixedRecordReader(validate_target(target, env, require_lab=require_lab), target, session, profile=_RECORD_PROFILE,
                             binary=binary, duration=duration, runner=runner)


class KubernetesRecordAccessExecutor:
    name = "record_access"
    version = VERSION

    def __init__(self, cfg, *, runner=None, environ=None, expected_target_sha256=None):
        self.cfg, self.runner, self.expected_target = cfg, runner, expected_target_sha256
        if type(cfg) is dict and cfg.get(INVENTORY_ONLY) is True:
            self.version = INVENTORY_ONLY_VERSION

    def keys(self):
        return {}

    def validate_policy(self, check, values):
        if check.id != "OBS-06" or getattr(check, "collection_profile", None) != PROFILE:
            raise ValueError("RECORD_ACCESS_PROFILE_UNSUPPORTED")
        normalize_policy(values)
        if INVENTORY_ONLY in self.cfg or INVENTORY_RECEIPT in self.cfg or INVENTORY_RECEIPT_BINDING in values:
            from .run_binding import stages_for

            receipt = self.cfg.get(INVENTORY_RECEIPT)
            if (self.cfg.get(INVENTORY_ONLY) is not True or type(receipt) is not dict
                    or stages_for(check) != (1, 2, 3, 4) or DECISION_KEY not in values
                    or values.get(INVENTORY_RECEIPT_BINDING) != sha256_hex(canonical_json(receipt))):
                raise ValueError("RECORD_ACCESS_INVENTORY_SNAPSHOT_SCOPE_INVALID")

    def _inventory(self, env, target, values, digest):
        reader = InventoryReader(target, env, values["record_inventory_session"], binary=self.cfg.get("kubectl_binary", "kubectl"),
                                 duration=self.cfg.get("max_duration_seconds", 60), runner=self.runner,
                                 require_lab=self.cfg.get(INVENTORY_ONLY) is not True)
        receipt = self.cfg.get(INVENTORY_RECEIPT)
        try:
            raw, provenance = reader.read_record(target)
        finally:
            # The reader can reject the read or lose the owner recheck when its parent cleanup fails.
            if receipt is not None:
                try:
                    cleanup_unverified = reader.report().get("parent_cleanup_unverified") is True
                except Exception:
                    raise ValueError(_INVENTORY_READER_REPORT_UNAVAILABLE) from None
                if cleanup_unverified:
                    raise ValueError("RECORD_ACCESS_INVENTORY_PARENT_CLEANUP_UNVERIFIED") from None
        if provenance.get("owner_binding_verified") is not True:
            raise ValueError("RECORD_ACCESS_INVENTORY_OWNER_CHANGED")
        if receipt is not None:
            if reader.gap:
                raise ValueError("RECORD_ACCESS_INVENTORY_CAPTURE_INCOMPLETE")
            if provenance.get("capture_sha256") != receipt["file_sha256"] or provenance.get("bytes") != receipt["file_bytes"]:
                raise ValueError("RECORD_ACCESS_INVENTORY_FILE_CHANGED")
        env_ref = env.ref()
        environment_ref = env_ref.model_dump(mode="json")
        packet = validate_inventory(strict_json(raw, limit=MAX_BYTES), environment_ref=environment_ref,
                                    target_sha256=digest, source_sha256=values["record_inventory_source_sha256"])
        if receipt is not None and canonical_json(packet["environment_ref"]) != canonical_json(environment_ref):
            raise ValueError("RECORD_ACCESS_INVENTORY_INVALID")
        # The file reader computes its digest and byte count from these exact retained bytes.
        verified = {"file_sha256": provenance["capture_sha256"], "file_bytes": provenance["bytes"],
                    "environment_sha256": env_ref.sha256, "target_sha256": digest,
                    "declared_source_sha256": packet["source_sha256"], "owner_binding_verified": True}
        if receipt is not None:
            verified["snapshot_receipt_sha256"] = sha256_hex(canonical_json(receipt))
            verified["snapshot_recorded_at"] = receipt["recorded_at"]
        return packet, verified

    def _bound_inputs(self, env, values, *, checked_at, read=_read_declared_json, expected_target_sha256=None):
        try:
            if set(self.cfg) - {"target", "subjects", "kubectl_binary", "max_duration_seconds",
                                INVENTORY_ONLY, INVENTORY_RECEIPT}:
                raise ValueError
            begin, end = normalize_policy(values)
            if not begin <= checked_at <= end:
                raise ValueError
            target = read(self.cfg["target"], 65536)
            subjects = read(self.cfg["subjects"], 262144)
            digest = sha256_hex(canonical_json(target))
            if (digest != values["record_target_sha256"] or env.ref().sha256 != values["record_environment_sha256"]
                    or sha256_hex(canonical_json(subjects)) != values["record_subject_plan_sha256"]
                    or any(pin is not None and pin != digest for pin in (self.expected_target, expected_target_sha256))):
                raise ValueError
            # @38 (RB3-Q4): compare with the policy's reference instead of the plan file's own claim.
            expected_policy_ref = values.get(DECISION_KEY, subjects["policy_ref"])
            if expected_policy_ref != subjects["policy_ref"]:
                raise ValueError
            return target, subjects, digest, expected_policy_ref, end
        except (KeyError, TypeError, ValueError, OSError):
            raise ValueError("RECORD_ACCESS_CONFIGURATION_INVALID") from None

    def prepared_record_access(self, check, env, values, *, expected_target_sha256=None, checked_at=None):
        """Validate canonical saved declarations locally without creating a reader."""
        from .run_binding import stages_for

        self.validate_policy(check, values)
        if check.executor != self.name or stages_for(check) != (1, 2, 3, 4) or DECISION_KEY not in values:
            raise ValueError("RECORD_ACCESS_CONFIGURATION_INVALID")

        checked_at = utcnow() if checked_at is None else checked_at
        target, subjects, _, policy_ref, _ = self._bound_inputs(env, values, checked_at=checked_at,
            read=_read_bound_json, expected_target_sha256=expected_target_sha256)
        self._validate_subject_declaration(env, target, subjects, policy_ref)
        if self.cfg.get(INVENTORY_ONLY) is True:
            validate_inventory_receipt(self.cfg[INVENTORY_RECEIPT], env, target, values, checked_at=checked_at)

    def _validate_subject_declaration(self, env, target, subjects, policy_ref):
        try:
            _inputs(env, target, subjects, policy_ref, self.cfg.get("kubectl_binary", "kubectl"),
                    self.cfg.get("max_duration_seconds", 60), 5, False,
                    require_lab=self.cfg.get(INVENTORY_ONLY) is not True)
        except OverflowError:
            raise ValueError("RECORD_ACCESS_BUDGET_INVALID") from None

    def run(self, check, env, policy_values, adapter, workdir):
        from .run_binding import stages_for

        started = utcnow()
        self.validate_policy(check, policy_values)
        bound = stages_for(check) == (1, 2, 3, 4) and DECISION_KEY in policy_values
        read = _read_bound_json if bound else _read_declared_json
        target, subjects, digest, expected_policy_ref, end = self._bound_inputs(
            env, policy_values, checked_at=started, read=read)
        inventory_only = self.cfg.get(INVENTORY_ONLY) is True
        if inventory_only:
            self._validate_subject_declaration(env, target, subjects, expected_policy_ref)
            validate_inventory_receipt(self.cfg[INVENTORY_RECEIPT], env, target, policy_values, checked_at=started)
        workdir = Path(workdir)
        workdir.mkdir(parents=True, exist_ok=True)
        diagnostics = []
        capture = packet = inventory_receipt = evaluated = None
        if not inventory_only:
            try:
                capture = capture_record_access(env, target, subjects, expected_policy_ref=expected_policy_ref, workdir=workdir,
                    binary=self.cfg.get("kubectl_binary", "kubectl"), duration=self.cfg.get("max_duration_seconds", 60),
                    _runner=self.runner)
            except Exception:
                diagnostics.append("RECORD_ACCESS_LOG_READ_UNAVAILABLE")
        try:
            current_packet, current_receipt = self._inventory(env, target, policy_values, digest)
            if inventory_only:
                read_finished = utcnow()
                if not started <= read_finished <= end:
                    raise ValueError("RECORD_ACCESS_INVENTORY_READ_OUTSIDE_WINDOW")
                validate_inventory_receipt(self.cfg[INVENTORY_RECEIPT], env, target, policy_values, checked_at=read_finished)
            packet, inventory_receipt = current_packet, current_receipt
            evaluated = evaluate_inventory(packet)
        except ValueError as error:
            detail = str(error)
            diagnostics.append(detail if inventory_only and detail in {
                "RECORD_ACCESS_INVENTORY_FILE_CHANGED", "RECORD_ACCESS_INVENTORY_CAPTURE_INCOMPLETE",
                "RECORD_ACCESS_INVENTORY_PARENT_CLEANUP_UNVERIFIED",
                _INVENTORY_READER_REPORT_UNAVAILABLE,
                "RECORD_ACCESS_INVENTORY_READ_OUTSIDE_WINDOW", "RECORD_ACCESS_INVENTORY_RECEIPT_TIME_UNVERIFIED",
            }
                               else "RECORD_ACCESS_INVENTORY_UNAVAILABLE")
        except Exception:
            diagnostics.append("RECORD_ACCESS_INVENTORY_UNAVAILABLE")
        ordinary_capture = _ordinary_capture_provenance(capture, env, policy_values, expected_policy_ref, started, end)
        return self._draft(check, env, workdir, started, capture, packet, evaluated, diagnostics, ordinary_capture,
                           inventory_receipt=inventory_receipt)

    def _draft(self, check, env, workdir, started, capture, packet, evaluated, diagnostics, ordinary_capture,
               *, inventory_receipt=None):
        inventory_only = self.cfg.get(INVENTORY_ONLY) is True
        unauthorized = capture.get("unauthorized_read_verified") if capture else None
        rows = [{key: row[key] for key in ("case_id", "role", "attempted", "identity_verified", "binding_verified",
                                           "read_verified", "returncode", "byte_count", "gaps")} for row in capture["rows"]] if capture else None
        violations, missing = evaluated if evaluated is not None else (None, None)
        copies = packet["copies"] if packet else None
        if inventory_only and copies is not None:
            copies = [{key: value for key, value in row.items() if key != "grade"} for row in copies]
        complete = bool(evaluated is not None and capture and not capture["gaps"] and not missing)
        collected = capture is not None
        control = capture["normal_control"] if capture else {"attempted": False, "succeeded": None}
        observations = {
            "record_access_rows": {"value": rows, "collected": collected},
            "record_unauthorized_read_verified": {"value": unauthorized is True, "collected": collected and bool(rows[1]["attempted"])},
            "record_normal_read_verified": {"value": control["succeeded"] is True, "collected": collected},
            "record_access_gaps": {"value": capture["gaps"] if capture else None, "collected": collected},
            "record_copy_inventory": {"value": copies, "collected": packet is not None},
            "record_copy_violations": {"value": violations, "collected": evaluated is not None and not inventory_only},
            "record_copy_missing": {"value": missing, "collected": evaluated is not None},
            "record_access_partial": {"value": inventory_only or evaluated is None or bool(missing), "collected": True},
            "record_denial_verified": {"value": False, "collected": True},
            "record_scope_complete": {"value": complete, "collected": True},
            "record_inventory_authenticated": {"value": False, "collected": True}}
        for item in observations.values():
            if not item["collected"]:
                item["value"] = None
        artifact = workdir / "record_access_summary.json"
        summary = {"profile": PROFILE, "rows": rows, "diagnostic_codes": diagnostics, "copies": copies}
        fixture = {"profile": PROFILE}
        if inventory_only:
            fixture["scope"] = "owned-inventory-snapshot"
            summary["scope"] = fixture["scope"]
            summary["declared_copy_violation_candidates"] = violations
        if ordinary_capture is not None:
            summary["ordinary_capture"] = ordinary_capture
        if inventory_receipt is not None:
            summary["inventory_receipt"] = inventory_receipt
        artifact.write_text(json.dumps(summary, ensure_ascii=False, sort_keys=True), encoding="utf-8")
        gap = bool(diagnostics or (capture and capture["gaps"]))
        cleanup = [] if capture is None or capture["cleanup"]["complete"] else ["RECORD_ACCESS_CLEANUP_UNVERIFIED"]
        if "RECORD_ACCESS_INVENTORY_PARENT_CLEANUP_UNVERIFIED" in diagnostics:
            cleanup.append("RECORD_ACCESS_INVENTORY_PARENT_CLEANUP_UNVERIFIED")
        if _INVENTORY_READER_REPORT_UNAVAILABLE in diagnostics:
            cleanup.append(_INVENTORY_READER_REPORT_UNAVAILABLE)
        return EvidenceDraft(
            status=ExecStatus.ABORTED if gap else ExecStatus.COMPLETED,
            data_origin=DataOrigin.EXAMPLE if self.runner is not None or env.data_origin == DataOrigin.EXAMPLE else DataOrigin.DECLARED,
            normal_control={"attempted": control["attempted"], "succeeded": control["succeeded"],
                            "detail": "Only the owned copy inventory was read." if inventory_only
                            else "허용 신원의 전후 조회. 정상 기록 전체가 아니라 선택 Pod 로그 범위다."},
            challenges=[{"step": step, "attempted": collected and index == 1 and bool(rows[1]["attempted"])}
                        for index, step in enumerate(check.challenge_steps)],
            observations=observations, artifacts=[DraftArtifact(name="record_access_summary.json", path=artifact, collector=f"{self.name}/{self.version}")],
            comparability={"fixture_sha256": sha256_hex(canonical_json(fixture)), "model_inventory_sha256": env.model.inventory_sha256,
                           "gpu": env.runtime.gpu_model, "driver": env.runtime.driver, "cpu": env.runtime.cpu},
            config=fixture, started_at=started, finished_at=utcnow(),
            abort_reason="; ".join(sorted(set(diagnostics))) or None, cleanup_errors=cleanup)
