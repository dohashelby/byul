"""update 보고서(RPT JSON) 읽기 → verification-result 변환.

판정·집계는 다시 계산하지 않는다. RPT 값을 계약 모양으로 옮기기만 한다.
RPT에 없는 값은 만들지 않고, 계약이 값을 요구하는데 RPT에 없으면 UNKNOWN/null로 둔다.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Protocol

from ..contracts import canonical_sha256

VR_SCHEMA = "byul-verification-result/0.2"
_SIDES = ("single", "baseline", "candidate")


def _refs(rpt: dict[str, Any], kind: str) -> list[dict[str, Any]]:
    return [r for r in rpt.get("refs", []) if isinstance(r, dict) and r.get("kind") == kind]


def _first(items: list[Any]) -> Any:
    return items[0] if items else None


def _side(side: dict[str, Any]) -> dict[str, Any]:
    out = {
        "result_ref": side.get("result"),
        "security": side.get("security"),
        # RPT에 기능·성능 축 판정이 없으면 null로 둔다(0.2). 0.1은 계약이 판정을 요구해 UNKNOWN으로 채웠다.
        "functional": side.get("functional"),
        "performance": side.get("performance"),
        "verification_level": side.get("verification_level"),
    }
    # 판정 이유(RPT 원문). RPT에 없으면 계약에서도 생략한다. 판본별 의미는 계약 `reasons` 설명(2026-12-09).
    if side.get("reasons"):
        out["reasons"] = list(side["reasons"])
    if "security_failure_tags" in side:
        out["security_failure_tags"] = side["security_failure_tags"]
    # binary-v3 PASS·FAIL 사유 태그(계약 2026-12-09). 비어 있으면 생략한다(사유 없는 PASS).
    if side.get("security_reason_tags"):
        out["security_reason_tags"] = list(side["security_reason_tags"])
    return out


def _axis(summary: Any) -> dict[str, Any]:
    return {
        name: {"security": value.get("security"), "inventory_complete": value.get("inventory_complete")}
        for name, value in (summary or {}).items()
        if isinstance(value, dict)
    }


def _or_none(value: Any, keys: tuple[str, ...]) -> dict[str, Any] | None:
    return {k: value.get(k) for k in keys} if isinstance(value, dict) else None


def _check(row: dict[str, Any], not_selected: dict[str, str]) -> dict[str, Any]:
    sides = {name: _side(row[name]) for name in _SIDES if isinstance(row.get(name), dict)}
    out: dict[str, Any] = {
        "check_id": row.get("check_id"),
        "area": row.get("area"),
        "purpose": row.get("purpose"),
        "question": row.get("question"),
        "review_order": row.get("review_order"),
        "impact": row.get("impact"),
        "applicability": row.get("applicability"),
        "selected": row.get("selected"),
        "tested_while_undetermined": bool(row.get("tested_while_undetermined")),
        "sides": sides,
        "comparison": row.get("comparison"),
        "functional_comparison": row.get("functional_comparison"),
        "comparison_reasons": list(row.get("comparison_reasons") or []),
        "gaps": list(row.get("gaps") or []),
        "evidence_source": row.get("evidence_source"),
        "exception": _or_none(row.get("exception"), ("status", "reason", "expires_at")),
        "replaced": _or_none(row.get("replaced"), ("source", "revision", "executor", "reason")),
        "functional_scope": _or_none(row.get("functional_scope"), ("probed", "of", "label")),
    }
    if str(row.get("check_id")) in not_selected:
        out["not_selected_reason"] = not_selected[str(row.get("check_id"))]
    return out


def rpt_to_verification_result(rpt: dict[str, Any]) -> dict[str, Any]:
    pack = _first([r for r in rpt.get("inputs_manifest", []) if isinstance(r, dict) and r.get("kind") == "PACK"]) or {}
    not_selected_rows = [i for i in rpt.get("not_selected", []) if isinstance(i, dict)]
    not_selected = {str(i.get("check_id")): str(i.get("reason")) for i in not_selected_rows}
    approval = rpt.get("approval")
    result: dict[str, Any] = {
        "schema_version": VR_SCHEMA,
        "report_ref": {
            "kind": "RPT",
            "id": rpt.get("id"),
            "revision": rpt.get("revision"),
            "sha256": rpt.get("content_sha256"),
        },
        "mode": rpt.get("mode"),
        "created_at": rpt.get("created_at"),
        "data_origin": rpt.get("data_origin"),
        "official": rpt.get("official"),
        "policy_status": rpt.get("policy_status"),
        "plan_ref": _first(_refs(rpt, "PLAN")),
        "environment_refs": _refs(rpt, "ENV"),
        "policy_ref": _first(_refs(rpt, "POL")),
        "byul_policy_ref": None,
        "pack": {
            "id": pack.get("id"),
            "revision": pack.get("revision"),
            "review_status": rpt.get("pack_review_status"),
        },
        "change_ref": _first(_refs(rpt, "CHG")),
        "inputs_manifest": [
            {k: i.get(k) for k in ("kind", "id", "revision", "sha256")}
            for i in rpt.get("inputs_manifest", []) if isinstance(i, dict)
        ],
        "summary": {
            "by_area": _axis(rpt.get("by_area")),
            "by_purpose": _axis(rpt.get("by_purpose")),
            "evidence_counts": rpt.get("evidence_counts") or {},
        },
        "checks": [_check(row, not_selected) for row in rpt.get("by_check", []) if isinstance(row, dict)],
        "manual_required": list(rpt.get("manual_required") or []),
        "not_selected": [{"check_id": i.get("check_id"), "reason": i.get("reason")} for i in not_selected_rows],
        "limitations": list(rpt.get("limitations") or []),
        "approval": approval if approval is None else {
            "approved_by": approval.get("approved_by"),
            "approved_at": approval.get("approved_at"),
            "decision": approval.get("decision"),
            "note": approval.get("note", ""),
        },
    }
    if "security_verdict_version" in rpt:
        result["security_verdict_version"] = rpt["security_verdict_version"]
    # 원본 RPT의 guard 판정 판본(계약 2026-12-09). 없으면 이전 판정 문서로 생략한다(값을 추정하지 않는다).
    if rpt.get("verdict_version") is not None:
        result["verdict_version"] = rpt["verdict_version"]
    return result


@dataclass(frozen=True)
class ReportEntry:
    candidate: Any  # verification-result 후보(검증 전)
    raw_checks: dict[str, Any] | None
    path: str | None
    execution_attempt_id: str | None = None
    as_of: str | None = None
    object_store: Path | None = None
    # 원본 RPT의 guard 판정 판본(`binary-v2` 등). 계약 verification-result에도 `verdict_version`으로 옮기며
    # (2026-12-09), 화면 투영은 계약 필드를 읽는다. 여기 값은 원본 RPT 기록으로만 남긴다.
    verdict_version: str | None = None


def report_content_sha256(rpt: dict[str, Any]) -> str:
    """Guard's object hash covers every persisted field except the seal itself."""
    return canonical_sha256({key: value for key, value in rpt.items() if key != "content_sha256"})


def _read_rpt_dir(directory: Path, object_store: Path | None = None) -> Iterator[ReportEntry]:
    """폴더(하위 포함)의 RPT JSON을 읽는다. RPT가 아닌 JSON은 건너뛴다."""
    for path in sorted(directory.rglob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError, RecursionError) as error:
            if path.name.startswith("RPT-") or path.name == "report.json":
                yield ReportEntry({"_report": path.name, "_error": type(error).__name__}, None, str(path))
            continue
        if not isinstance(data, dict) or data.get("kind") != "RPT":
            if path.name.startswith("RPT-") or path.name == "report.json":
                yield ReportEntry({"_report": path.name, "_error": "RPT_KIND_INVALID"}, None, str(path))
            continue
        try:
            if data.get("content_sha256") != report_content_sha256(data):
                yield ReportEntry({"_report": path.name, "_error": "RPT_SHA256_MISMATCH"}, None, str(path))
                continue
            rows = data["by_check"]
            if not isinstance(rows, list) or any(not isinstance(row, dict) or not isinstance(row.get("check_id"), str) for row in rows):
                raise ValueError("invalid RPT check rows")
            raw = {row["check_id"]: row for row in rows}
            if len(raw) != len(rows):
                raise ValueError("duplicate RPT check row")
            projected = rpt_to_verification_result(data)
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
            yield ReportEntry({"_report": path.name, "_error": "RPT_STRUCTURE_INVALID"}, None, str(path))
            continue
        attempt_id, as_of = data.get("execution_attempt_id"), data.get("as_of")
        version = data.get("verdict_version")
        yield ReportEntry(projected, raw, str(path),
                          execution_attempt_id=attempt_id if isinstance(attempt_id, str) else None,
                          as_of=as_of if isinstance(as_of, str) else None,
                          object_store=object_store or directory / "objects" / "store.sqlite",
                          verdict_version=version if isinstance(version, str) else None)


class UpdateSource(Protocol):
    mode: str
    detail: str | None

    def reports(self) -> list[ReportEntry]: ...


class ExampleUpdateSource:
    """예시 모드. 예시 폴더에 update-reports/(RPT 원본, 데모 자료)가 있으면 그것을, 없으면 계약 예시를 읽는다."""

    mode = "example"

    def __init__(self, examples_dir: Path) -> None:
        self.rpt_dir = examples_dir / "update-reports"
        self.path = examples_dir / "verification-result.json"
        self.detail = str(self.rpt_dir if self.rpt_dir.is_dir() else self.path)

    def reports(self) -> list[ReportEntry]:
        if self.rpt_dir.is_dir():
            return list(_read_rpt_dir(self.rpt_dir))
        data = json.loads(self.path.read_text(encoding="utf-8"))
        return [ReportEntry(item, None, None) for item in (data if isinstance(data, list) else [data])]


class ReportDirUpdateSource:
    """UPDATE_REPORTS_DIR 아래(하위 폴더 포함)의 RPT JSON을 읽는다. RPT가 아닌 JSON은 건너뛴다."""

    mode = "live"

    def __init__(self, reports_dir: Path, object_store: Path | None = None) -> None:
        self.dir = reports_dir
        self.object_store = object_store
        self.detail = str(reports_dir)

    def reports(self) -> list[ReportEntry]:
        return list(self.iter_reports())

    def iter_reports(self) -> Iterator[ReportEntry]:
        if self.dir.is_dir():
            yield from _read_rpt_dir(self.dir, self.object_store)


# --- 보고서 화면용 투영 -----------------------------------------------------------
# 계약 verification-result(0.2)만 읽어 보고서 화면 자료를 만든다(RPT 원본 형식은 모른다).
# 판정 값은 계약 그대로이고, 아래 셋만 update HTML 보고서(guard/report/html.py, 2026-10-25 삭제)의
# 표시 규칙을 그대로 옮겼다: 대표 상태(headline), 종합 판정(overall: 영역 판정을 SPEC §4.7 집계 순서로),
# 비공식 사유. 삭제 전 render_html과 24사례 대조로 같음을 확인했다.

_VERDICTS = ("FAIL", "UNKNOWN", "PASS", "NOT_APPLICABLE")

# binary-v2(2026-12-04 사용자 결정, update/DECISIONS.md): 보안 판정은 PASS/FAIL뿐이고 FAIL은 사유 태그로
# 위반 확인과 PASS 미입증을 가른다. 대표 사유는 이 순서에서 처음 나오는 태그다(guard core/failure_reason.py).
VERDICT_V2 = "binary-v2"
# binary-v3(2026-12-09 사용자 결정): 영향도 HIGH 점검의 위반 확인만 FAIL이고 나머지는 PASS다. PASS에도 사유
# 태그(security_reason_tags)가 남는다. 계약 필드(sides.<side>.security_reason_tags, 2026-12-09)에서 읽는다.
VERDICT_V3 = "binary-v3"
SECURITY_ONLY_VERSIONS = (VERDICT_V2, VERDICT_V3)
FAILURE_REASON_ORDER = (
    "CONFIRMED_VIOLATION", "INSUFFICIENT_EVIDENCE", "NO_PASS_RULE", "CONDITIONS_UNMET", "NOT_RUN", "ABORTED",
)
BASIS_CONFIRMED = "CONFIRMED_VIOLATION"
BASIS_UNVERIFIED = "UNVERIFIED"


def _head_side(check: dict[str, Any], update: bool) -> dict[str, Any] | None:
    return check["sides"].get("candidate" if update else "single")


def _headline(check: dict[str, Any], update: bool, v2: bool = False) -> str | None:
    """행의 대표 보안 판정. update 모드는 후보 쪽, audit 모드는 single 쪽(html.py `_headline`).

    이전 보고서는 판정이 없으면 UNKNOWN으로 보였다. binary-v2는 UNKNOWN을 내지 않으므로 값이 없으면 null이다.
    """
    side = _head_side(check, update)
    if v2:
        return (side or {}).get("security")
    return (side or {}).get("security") or "UNKNOWN"


def failure_basis(side: dict[str, Any] | None) -> str | None:
    """보안 FAIL의 근거. 판정을 다시 하지 않고 계약의 태그만 읽는다(guard core/compare.py `failure_basis`).

    `CONFIRMED_VIOLATION`이 있거나 태그가 없는(태그 이전) FAIL은 위반 확인, 그 밖의 FAIL은 PASS 미입증이다.
    """
    if not side or side.get("security") != "FAIL":
        return None
    tags = side.get("security_failure_tags") or []
    return BASIS_CONFIRMED if not tags or BASIS_CONFIRMED in tags else BASIS_UNVERIFIED


def primary_failure_reason(tags: list[str]) -> str | None:
    """대표 사유: 정해진 순서에서 처음 나오는 태그. 태그가 없으면(태그 이전 FAIL) 위반 확인이다."""
    if not tags:
        return BASIS_CONFIRMED
    return next((tag for tag in FAILURE_REASON_ORDER if tag in tags), None)


def _failures(selected: list[dict[str, Any]], update: bool) -> dict[str, Any]:
    """대표 FAIL을 위반 확인과 PASS 미입증(대표 사유별)으로 나눈다."""
    confirmed: list[str] = []
    unverified: list[str] = []
    by_reason: dict[str, list[str]] = {}
    for check in selected:
        side = _head_side(check, update)
        basis = failure_basis(side)
        if basis == BASIS_CONFIRMED:
            confirmed.append(check["check_id"])
        elif basis == BASIS_UNVERIFIED:
            unverified.append(check["check_id"])
            reason = primary_failure_reason(list(side.get("security_failure_tags") or []))
            by_reason.setdefault(reason or "UNRECORDED", []).append(check["check_id"])
    ordered = {r: by_reason[r] for r in (*FAILURE_REASON_ORDER, "UNRECORDED") if r in by_reason}
    return {"confirmed": confirmed, "unverified": unverified, "unverified_by_reason": ordered,
            "pass_with_reasons": {}, "violations_below_high": []}


def _pass_reasons(selected: list[dict[str, Any]], update: bool, failures: dict[str, Any]) -> None:
    """binary-v3: 사유 태그가 있는 대표 PASS를 대표 사유별로, HIGH 아래 위반 확인 PASS를 따로 모은다(계약 필드)."""
    by_reason: dict[str, list[str]] = {}
    below_high: list[str] = []
    for check in selected:
        side = _head_side(check, update)
        tags = list((side or {}).get("security_reason_tags") or [])
        if not side or side.get("security") != "PASS" or not tags:
            continue
        reason = primary_failure_reason(tags) or "UNRECORDED"
        by_reason.setdefault(reason, []).append(check["check_id"])
        if BASIS_CONFIRMED in tags:
            below_high.append(check["check_id"])
    failures["pass_with_reasons"] = {r: by_reason[r] for r in (*FAILURE_REASON_ORDER, "UNRECORDED") if r in by_reason}
    failures["violations_below_high"] = below_high


def _overall(by_area: dict[str, Any]) -> str:
    verdicts = [s.get("security") for s in by_area.values()]
    for v in ("FAIL", "UNKNOWN", "PASS"):
        if v in verdicts:
            return v
    return "NOT_APPLICABLE"


def _unofficial_reasons(vr: dict[str, Any]) -> list[str]:
    if vr["official"]:
        return []
    why = []
    if vr["policy_status"] != "CONFIRMED":
        why.append("POLICY_DRAFT")
    if vr["pack"]["review_status"] != "REVIEWED":
        why.append("PACK_DRAFT")
    if vr["data_origin"] == "EXAMPLE":
        why.append("EXAMPLE_DATA")
    return why or ["CONDITIONS_UNMET"]


def _side_view(side: dict[str, Any] | None, raw: Any, v2: bool = False, v3: bool = False) -> dict[str, Any] | None:
    if side is None:
        return None
    res = side.get("result_ref")
    raw = raw if isinstance(raw, dict) else {}
    status, origin, evidence = raw.get("execution_status"), raw.get("data_origin"), raw.get("evidence_ref")
    return {
        "result_id": res.get("id") if res else None,
        "result_revision": res.get("revision") if res else None,
        "result_sha256": res.get("sha256") if res else None,
        "security": side.get("security"),
        # binary-v2는 기능·성능을 판정하지 않는다(보안 축만 표시).
        "functional": None if v2 else side.get("functional"),
        "performance": None if v2 else side.get("performance"),
        "verification_level": side.get("verification_level"),
        "reasons": list(side.get("reasons") or []),
        "security_failure_tags": list(side.get("security_failure_tags") or []),
        # binary-v3: PASS에도 남는 사유 태그(계약 sides.<side>.security_reason_tags, 2026-12-09).
        "security_reason_tags": list(side.get("security_reason_tags") or []) if v3 else [],
        "execution_status": status if status in ("PENDING", "RUNNING", "COMPLETED", "ABORTED", "NOT_RUN") else None,
        "data_origin": origin if origin in ("MEASURED", "DECLARED", "EXAMPLE") else None,
        "evidence_ref": evidence if (isinstance(evidence, dict) and evidence.get("kind") == "EVD"
                                     and isinstance(evidence.get("id"), str)
                                     and type(evidence.get("revision")) is int
                                     and isinstance(evidence.get("sha256"), str)) else None,
    }


def _marks(check: dict[str, Any]) -> list[dict[str, Any]]:
    """html.py `_marks`와 같은 표시 항목을 구조로 낸다(한국어 문구는 화면에서)."""
    marks: list[dict[str, Any]] = [{"kind": "gap", "value": g} for g in check["gaps"]]
    if check["evidence_source"] == "manual":
        marks.append({"kind": "manual_declared"})
    if check["replaced"]:
        marks.append({"kind": "replaced", **check["replaced"]})
    if check["functional_scope"]:
        marks.append({"kind": "functional_scope", **check["functional_scope"]})
    if check["exception"]:
        marks.append({"kind": "exception", **check["exception"]})
    if check["tested_while_undetermined"]:
        marks.append({"kind": "tested_while_undetermined"})
    return marks


def report_view(vr: dict[str, Any], entry: ReportEntry | None = None) -> dict[str, Any]:
    """계약 검증을 통과한 verification-result(0.2)에서 보고서 화면 자료를 만든다.

    판정 판본은 계약의 `verdict_version`(2026-12-09)으로 정한다. 원본 RPT가 없는 예시 모드도 같다.
    이전 보고서(entry 없음 포함)의 counts·focus·headline은 이전과 같다.
    """
    update = vr["mode"] == "update"
    # binary-v2와 binary-v3는 보안 축만 보인다(headline 기본값·기능 숨김이 같다).
    version = vr.get("verdict_version")
    v2 = version in SECURITY_ONLY_VERSIONS
    v3 = version == VERDICT_V3
    selected = [c for c in vr["checks"] if c["selected"]]
    heads = {c["check_id"]: _headline(c, update, v2) for c in selected}
    failures = _failures(selected, update)
    raw_checks = (entry.raw_checks or {}) if entry else {}
    if v3:
        _pass_reasons(selected, update, failures)
    # binary-v2의 REGRESSED는 후보 쪽 위반 확인만 센다. PASS 미입증 FAIL은 회귀로 세지 않는다.
    regressed = [c["check_id"] for c in selected if update and c["comparison"] == "REGRESSED"
                 and (not v2 or c["check_id"] in failures["confirmed"])]
    if v2:
        focus_fail = [cid for cid in failures["confirmed"] if cid not in regressed]
    else:
        focus_fail = [cid for cid, h in heads.items() if h == "FAIL" and cid not in regressed]
    by_area = vr["summary"]["by_area"]
    by_purpose = vr["summary"]["by_purpose"]
    return {
        "report_id": vr["report_ref"]["id"],
        "revision": vr["report_ref"]["revision"],
        "content_sha256": vr["report_ref"]["sha256"],
        "created_at": vr["created_at"],
        "as_of": entry.as_of if entry else None,
        "execution_attempt_id": entry.execution_attempt_id if entry else None,
        "byul_policy_ref": vr.get("byul_policy_ref"),
        "security_verdict_version": vr.get("security_verdict_version"),
        "mode": vr["mode"],
        "data_origin": vr["data_origin"],
        "official": vr["official"],
        "policy_status": vr["policy_status"],
        "pack_review_status": vr["pack"]["review_status"],
        "unofficial_reasons": _unofficial_reasons(vr),
        "overall": _overall(by_area),
        "counts": {
            "selected": len(selected),
            **{v.lower(): sum(1 for h in heads.values() if h == v) for v in _VERDICTS},
            "manual_required": len(vr["manual_required"]),
            "not_selected": len(vr["not_selected"]),
            "regressed": len(regressed),
        },
        "incomplete_areas": [a for a, s in by_area.items() if not s.get("inventory_complete")],
        "focus": {
            "regressed": regressed,
            # binary-v2: 위반 확인 FAIL만. PASS 미입증 FAIL은 failures.unverified(대표 사유별)에 있다.
            "fail": focus_fail,
            "unknown": [cid for cid, h in heads.items() if h == "UNKNOWN"],
        },
        "failures": failures,
        "verdict_version": version if v2 else None,
        "by_area": [{"name": a, **s} for a, s in by_area.items()],
        "by_purpose": [{"name": a, **s} for a, s in by_purpose.items()],
        "evidence_counts": vr["summary"]["evidence_counts"],
        "limitations": list(vr["limitations"]),
        "manual_required": list(vr["manual_required"]),
        "not_selected": list(vr["not_selected"]),
        "approval": vr["approval"],
        "inputs_manifest": list(vr["inputs_manifest"]),
        "targets": {},
        "checks": [
            {
                "check_id": c["check_id"],
                "area": c["area"],
                "purpose": c["purpose"],
                "question": c["question"],
                "review_order": c["review_order"],
                "impact": c["impact"],
                "applicability": c["applicability"],
                "selected": c["selected"],
                "headline": heads.get(c["check_id"]),
                **{side: _side_view(c["sides"].get(side), raw_checks.get(c["check_id"], {}).get(side), v2, v3)
                   for side in _SIDES},
                "comparison": c["comparison"],
                "functional_comparison": None if v2 else c["functional_comparison"],
                "comparison_reasons": list(c["comparison_reasons"]),
                "evidence_source": c["evidence_source"],
                "marks": _marks(c),
            }
            for c in vr["checks"]
        ],
    }
