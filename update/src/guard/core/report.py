"""report: PLAN + RES → RPT. 새 판정을 하지 않는다. approval은 채우지 않는다(INV-07)."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone

from guard.models import (
    Comparison,
    Applicability,
    DataOrigin,
    Evidence,
    ExceptionStatus,
    ExecStatus,
    Gap,
    Mode,
    NotSelectedReason,
    Pack,
    Plan,
    PolicyStatus,
    Ref,
    Result,
    ReviewStatus,
    SecurityFailureTag,
    Side,
    Verdict,
    new_id,
    utcnow,
    weakest_origin,
)
from guard.models.objects import (
    AxisSummary,
    CheckRow,
    EvidenceCount,
    ExceptionDisplay,
    Replaced,
    FunctionalScope,
    NotSelected,
    Policy,
    Report,
    SideResult,
)
from guard.store import Store
from guard.report.change import summarize_change

from .aggregate import aggregate, aggregate_v2, aggregate_v3
from .compare import (
    BASIS_CONFIRMED,
    EXECUTION_ATTEMPT_INCOMPLETE_OR_DIFFERENT,
    compare_results,
    comparison_differences,
    failure_basis,
    security_comparison_v2,
    security_comparison_v3,
    security_comparison_verdict,
)
from .failure_reason import failure_reason, reason_counts_of, violations_below_high
from .judge import (
    SECURITY_ONLY_MODES,
    VERDICT_LEGACY,
    VERDICT_V1,
    VERDICT_V2,
    VERDICT_V3,
    _policy_exception_statuses,
    default_verdict_mode,
    plan_evidence,
    resolve_verdict_mode,
    result_for_policy,
)

_IMPACT_RANK = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, None: 3}
_REVIEW_ORDER_RANK = {"reference_baseline_first": 0, "implementation_path_first": 1, "conditional_when_selected": 2}


def _exception_display(check_id: str, policy: Policy, as_of: datetime) -> tuple[ExceptionDisplay | None, list[str]]:
    shown, notes = None, []
    for exc, reason in _policy_exception_statuses(check_id, policy, as_of):
        if reason == "unapproved":
            notes.append(f"{check_id}: 정책 예외 미승인 — 표시하지 않음 ({exc.reason})")
        elif reason in {"expired", "no expiry"}:
            notes.append(f"{check_id}: 정책 예외 만료 — 표시하지 않음 ({exc.reason})")
        elif reason is not None:
            notes.append(f"{check_id}: 정책 예외 적용 시점 미확인 ({reason})")
        elif exc.expires_at is not None:
            shown = ExceptionDisplay(status=ExceptionStatus.APPROVED, reason=exc.reason, expires_at=exc.expires_at)
    return shown, notes


_REASON_AXES = ("security", "functional", "performance")
_REASON_VERDICTS = (Verdict.FAIL, Verdict.UNKNOWN)


def _verdict_reasons(res: Result, *, v2: bool = False) -> list[str] | None:
    """FAIL·UNKNOWN 축이 있으면 RES.reasons 원문을 보고서에 옮긴다.

    판정이 남긴 문장을 그대로 쓰고 보고서에서 새로 해석하지 않는다. PASS·NOT_APPLICABLE 축
    이름("security:" 등)으로 시작하는 이유만 빼고, 축 접두어가 없는 이유(실행 중단·정책 맥락 등)는 남긴다.
    binary-v2 보고서는 보안 축만 보이므로 기능·성능 축 이유도 뺀다.
    binary-v3 RES의 PASS에 사유 태그가 있으면(위반 미관측·HIGH 아래 위반) 그 이유도 옮긴다.
    """
    axes = ("security",) if v2 else _REASON_AXES
    verdicts = {axis: getattr(res.verdicts, axis) for axis in axes}
    reasoned = {axis for axis, v in verdicts.items() if v in _REASON_VERDICTS}
    if "security" in verdicts and getattr(res, "security_reason_tags", None):
        reasoned.add("security")
    if not reasoned:
        return None
    settled = tuple(f"{axis}:" for axis in _REASON_AXES if axis not in reasoned)
    kept = [reason for reason in res.reasons if not reason.startswith(settled)]
    return kept or None


def _side(res: Result | None, evidence: Evidence | None = None, *, binary_security: bool = True,
          verdict_mode: str | None = None) -> SideResult:
    mode = resolve_verdict_mode(None if verdict_mode is not None else binary_security, verdict_mode, VERDICT_V1)
    v2 = mode in SECURITY_ONLY_MODES  # security axis only (binary-v2 and binary-v3)
    v3 = mode == VERDICT_V3
    source = {} if evidence is None else {
        "evidence_ref": evidence.ref(), "execution_status": evidence.execution.status, "data_origin": evidence.data_origin,
    }
    if res is None:
        if mode == VERDICT_LEGACY:
            return SideResult(result=None, security=Verdict.UNKNOWN, **source)
        tags = []
        if evidence is not None and evidence.execution.status == ExecStatus.NOT_RUN:
            tags.append(SecurityFailureTag.NOT_RUN)
        if evidence is not None and evidence.execution.status == ExecStatus.ABORTED:
            tags.append(SecurityFailureTag.ABORTED)
        tags.append(SecurityFailureTag.INSUFFICIENT_EVIDENCE)
        reason = ("security: no evidence or result for the selected check" if evidence is None
                  else "security: no result for the selected evidence")
        if v3:
            # binary-v3 (2026-12-09): no confirmed violation, so PASS with its reason tags.
            tags = sorted(tags)
            return SideResult(result=None, security=Verdict.PASS, security_reason_tags=tags,
                              pass_reason=failure_reason(tags),
                              reasons=[f"{reason}; PASS under binary-v3 (no confirmed violation)"], **source)
        shown = {"failure_reason": failure_reason(tags)} if v2 else {}
        return SideResult(result=None, security=Verdict.FAIL, security_failure_tags=tags, reasons=[reason],
                          **shown, **source)
    shown = {}
    if v2 and res.verdicts.security == Verdict.FAIL:
        shown["failure_reason"] = failure_reason(res.security_failure_tags)
    # An older-version RES (carried or previous) keeps its original values and has no reason tags.
    reason_tags = list(res.security_reason_tags) if v3 and res.verdict_version == VERDICT_V3 else []
    if reason_tags:
        shown["security_reason_tags"] = reason_tags
        if res.verdicts.security == Verdict.PASS:
            shown["pass_reason"] = failure_reason(reason_tags)
    return SideResult(
        result=res.ref(),
        security=res.verdicts.security,
        security_failure_tags=res.security_failure_tags,
        # binary-v2 reports show only the security axis, even for older carried or previous results.
        functional=None if v2 else res.verdicts.functional,
        performance=None if v2 else res.verdicts.performance,
        verification_level=res.verification_level,
        reasons=_verdict_reasons(res, v2=v2),
        **shown,
        **source,
    )


def _source(evd: Evidence | None) -> str | None:
    """증거 출처: 사람이 입력(operator 있음) → manual, 실행 완료 → automated, 그 밖 → None(미실행·중단)."""
    if evd is None or evd.execution.status != ExecStatus.COMPLETED:
        return None
    return "manual" if evd.execution.operator is not None else "automated"


def _replaced(store: Store, latest: Evidence | None, src: str | None) -> Replaced | None:
    """최신 증거가 출처가 다른 이전 COMPLETED revision을 대체했는가(append-only 이력에서 찾는다)."""
    if latest is None or src is None:
        return None
    for rev in sorted(store.revisions(latest.id), reverse=True):
        if rev >= latest.revision:
            continue
        old = store.get(latest.id, rev)
        old_src = _source(old)
        if old_src is not None and old_src != src:
            reason = latest.execution.override_reason if src == "manual" else "자동 실행이 수동 증거를 대체(--replace-manual)"
            return Replaced(source=old_src, revision=rev,
                            executor=old.execution.executor.name if old.execution.executor else None, reason=reason)
    return None


def _fill_policy(note: str, values: dict) -> str:
    """점검 한계 문장의 {키}·{len:키}를 정책 값으로 채운다(값이 없으면 '정책 값 없음')."""
    import json as _json
    import re as _re

    def sub(m):
        key = m.group(2)
        if key not in values:
            return "(정책 값 없음)"
        v = values[key]
        return str(len(v)) if m.group(1) else _json.dumps(v, ensure_ascii=False)

    return _re.sub(r"\{(len:)?([A-Za-z_][A-Za-z0-9_]*)\}", sub, note)


def _functional_scope(check, evd: Evidence | None) -> FunctionalScope | None:
    """CheckDef.functional_scope가 가리키는 관측으로 "기능 확인 범위: N / 등록 경로 M (표본)"을 만든다."""
    spec = getattr(check, "functional_scope", None)
    if spec is None or evd is None:
        return None
    probed = evd.observations.get(spec.probed_obs)
    of = evd.observations.get(spec.of_obs)
    n = len(probed.value) if probed and probed.collected and probed.value is not None else 0
    m = len(of.value) if of and of.collected and of.value is not None else None
    return FunctionalScope(probed=n, of=m, label=f"기능 확인 범위: {n} / 등록 경로 {m if m is not None else '?'} (표본)")


def _previous_results(store: Store, plan: Plan) -> tuple[dict[str, Result], list[Evidence]]:
    """이전 PLAN의 참고 판정. 현재 실행·Comparison과 섞지 않는다."""
    previous_ref = getattr(plan.inputs, "previous_plan", None)
    if previous_ref is None or plan.mode != Mode.audit:
        return {}, []
    previous = store.resolve(previous_ref)
    side = Side.single if previous.mode == Mode.audit else Side.candidate
    evidence = {e.check_id: e for e in store.find_latest("EVD", lambda e: e.plan == previous_ref and e.side == side)}
    keys = {(e.id, e.revision, e.content_sha256) for e in evidence.values()}
    results = {r.check_id: r for r in store.find_latest("RES", lambda r:
        (r.evidence.id, r.evidence.revision, r.evidence.sha256) in keys
        and result_for_policy(r, previous.inputs.policy))}
    for item in previous.items:
        carried = getattr(item, "carried_over", None)
        if carried is not None:
            result = store.resolve(carried.result)
            evd = store.resolve(carried.evidence)
            if result.evidence != carried.evidence or result.check_id != item.check_id or evd.check_id != item.check_id:
                raise ValueError("previous carried-over result/evidence references do not match")
            results[item.check_id], evidence[item.check_id] = result, evd
    return results, list(evidence.values())


def _previous_report_inputs(store: Store, plan: Plan, original: Report | None, mode: str = VERDICT_V1) -> tuple[
    dict[str, SideResult], list[Result], list[Evidence],
]:
    if original is None:
        results, evidence = _previous_results(store, plan)
        return {cid: _side(result, verdict_mode=mode) for cid, result in results.items()}, list(results.values()), evidence
    if plan.mode != Mode.audit or plan.inputs.previous_plan is None:
        return {}, [], []
    # The original input manifest can also contain an older carried-over trial.
    # Reuse its exact predecessor evidence and results instead of reading the
    # latest revisions from a store that may since have been rejudged.
    evidence = [store.resolve(ref) for ref in original.inputs_manifest if ref.kind == "EVD"]
    previous = [evd for evd in evidence if evd.plan != plan.ref()]
    previous_refs = {(evd.id, evd.revision, evd.content_sha256) for evd in previous}
    results = [store.resolve(ref) for ref in original.inputs_manifest if ref.kind == "RES"]
    sides = {row.check_id: row.previous_result for row in original.by_check if row.previous_result is not None}
    return sides, [res for res in results if (res.evidence.id, res.evidence.revision, res.evidence.sha256)
                   in previous_refs], previous


def build_report(store: Store, pack: Pack, plan: Plan, as_of: datetime | None, *,
                 attempt_id: str | None = None, evidence: list[Evidence] | None = None,
                 judged: list[Result] | None = None, binary_security: bool | None = None,
                 original_report: Report | None = None, verdict_mode: str | None = None) -> Report:
    mode = resolve_verdict_mode(binary_security, verdict_mode, default_verdict_mode())
    binary_security = mode != VERDICT_LEGACY
    v2 = mode in SECURITY_ONLY_MODES  # security axis only (binary-v2 and binary-v3)
    v3 = mode == VERDICT_V3
    if plan.inputs.pack != pack.ref():
        raise ValueError("plan was made with a different pack revision")
    policy: Policy = store.resolve(plan.inputs.policy)
    envs = [store.resolve(r) for r in plan.inputs.environments]
    plan_ref = plan.ref()

    if evidence is None:
        attempt_id, evidence = plan_evidence(store, plan, attempt_id)
    evds = {(e.check_id, e.side): e for e in evidence}
    if len(evds) != len(evidence):
        raise ValueError("EVIDENCE_SLOT_AMBIGUOUS")
    for e in evidence:
        if e.plan != plan_ref or not plan.item(e.check_id).selected:
            raise ValueError("EVIDENCE_PLAN_SCOPE_MISMATCH")
        store.validate_object(e)
    evd_refs = {(e.id, e.revision, e.content_sha256) for e in evidence}
    results: dict[tuple[str, Side], Result] = {}
    def matches(r):
        return ((r.evidence.id, r.evidence.revision, r.evidence.sha256) in evd_refs
                and result_for_policy(r, plan.inputs.policy)
                and (r.security_verdict_version is not None) == binary_security
                and r.verdict_version == (mode if v2 else None)
                and (as_of is None or r.as_of is None or r.as_of == as_of))

    for r in judged if judged is not None else store.find_latest("RES", matches):
        if not matches(r) or (r.check_id, r.side) not in evds or evds[r.check_id, r.side].ref() != r.evidence:
            raise ValueError("RESULT_EVIDENCE_SCOPE_MISMATCH")
        if (r.check_id, r.side) in results:
            raise ValueError("RESULT_SLOT_AMBIGUOUS")
        store.validate_object(r)
        results[(r.check_id, r.side)] = r
    if v3:
        # binary-v3 shows an unjudged side as PASS only when no judgment is known for its EVD. A RES of an
        # older verdict version (e.g. a sealed binary-v2 FAIL/CONFIRMED_VIOLATION) must be re-judged first,
        # never hidden behind an unjudged PASS (DECISIONS 2026-12-09).
        unjudged_refs = {(e.id, e.revision, e.content_sha256) for key, e in evds.items() if key not in results}
        older = store.find_latest("RES", lambda r: (
            (r.evidence.id, r.evidence.revision, r.evidence.sha256) in unjudged_refs
            and result_for_policy(r, plan.inputs.policy)
            and r.verdict_version != VERDICT_V3)) if unjudged_refs else []
        if older:
            pending = sorted({f"{r.check_id}/{getattr(r.side, 'value', r.side)}" for r in older})
            raise ValueError("RESULT_VERDICT_VERSION_PENDING: re-judge with binary-v3 (" + ", ".join(pending) + ")")
    times = {r.as_of for r in results.values() if r.as_of is not None}
    if as_of is None and len(times) > 1:
        raise ValueError("REPORT_REQUIRES_ONE_JUDGMENT_TIME")
    as_of = as_of or next(iter(times), None) or utcnow()
    if as_of.utcoffset() is None:
        raise ValueError("JUDGMENT_TIMEZONE_REQUIRED")
    as_of = as_of.astimezone(timezone.utc)

    sides = [Side.single] if plan.mode == Mode.audit else [Side.baseline, Side.candidate]
    previous_rows, previous_results, previous_evidence = _previous_report_inputs(store, plan, original_report, mode)
    carried_results: list[Result] = []
    carried_evidence: list[Evidence] = []
    carried_times: list[dict] = []
    limitations: list[str] = []
    rows: list[CheckRow] = []
    not_selected: list[NotSelected] = []
    manual: list[str] = []
    by_purpose: dict[str, list[tuple[Verdict, list[SecurityFailureTag]]]] = defaultdict(list)
    counts: dict[str, dict[str, int]] = defaultdict(lambda: {"manual": 0, "automated": 0, "not_run": 0})
    by_area: dict[str, list[tuple[Verdict, list[SecurityFailureTag]]]] = defaultdict(list)
    area_purposes: dict[str, set[str]] = defaultdict(set)

    for item in plan.items:
        if item.not_selected_reason == NotSelectedReason.RETIRED:
            continue
        check = pack.checks[item.check_id]
        row = dict(
            check_id=check.id, purpose=check.purpose, area=check.area, question=check.question,
            review_order=check.review_order, impact=check.impact, applicability=item.applicability,
            selected=item.selected, gaps=item.gaps,
        )
        if getattr(item, "triggers", None):
            row["triggers"] = item.triggers
        if check.id in previous_rows:
            row["previous_result"] = previous_rows[check.id]
        carried = getattr(item, "carried_over", None)
        if not item.selected:
            not_selected.append(NotSelected(check_id=check.id, reason=item.not_selected_reason.value))
            if carried is not None:
                result = store.resolve(carried.result)
                evidence = store.resolve(carried.evidence)
                store.validate_object(evidence)
                store.validate_object(result)
                if result.evidence != carried.evidence or result.check_id != check.id or evidence.check_id != check.id:
                    raise ValueError("carried-over result/evidence references do not match")
                if result.verdicts.security != Verdict.PASS:
                    raise ValueError("carried-over security result must be PASS")
                row["carried_over"] = carried
                row["single"] = _side(result, evidence, verdict_mode=mode)
                if v2 and result.verdict_version != mode:
                    limitations.append(f"{check.id}: 이월 PASS는 이전 판정 판본으로 낸 결과다(보안 PASS 의미는 같음)")
                carried_results.append(result)
                carried_evidence.append(evidence)
                carried_times.append(dict(check_id=check.id, result=carried.result.model_dump(mode="json"),
                                          evidence=carried.evidence.model_dump(mode="json"),
                                          executed_at=(evidence.execution.finished_at or evidence.execution.started_at
                                                       or evidence.created_at).isoformat(),
                                          judged_at=carried.judged_at.isoformat(),
                                          data_origin=evidence.data_origin.value,
                                          verification_level=result.verification_level.value if result.verification_level else None,
                                          evidence_source=_source(evidence)))
            rows.append(CheckRow(**row))
            if carried is not None:
                verdict = (result.verdicts.security, list((result.security_reason_tags if v3 else ())
                                                          or result.security_failure_tags))
            elif item.not_selected_reason == NotSelectedReason.NOT_APPLICABLE:
                verdict = (Verdict.NOT_APPLICABLE, [])
            else:
                continue  # 정책 범위 밖: 집계하지 않는다
        else:
            row["tested_while_undetermined"] = item.applicability in (Applicability.UNDETERMINED, Applicability.CONFLICT)
            side_results = {s: results.get((check.id, s)) for s in sides}
            for s, res in side_results.items():
                row[s.value] = _side(res, evds.get((check.id, s)), verdict_mode=mode)
                if res and res.judge.name == "declared":
                    limitations.extend(f"{check.id}/{s.value}: {reason}" for reason in res.reasons
                                       if reason.startswith(("POLICY_ITEMS:", "POLICY_CONTEXT:", "AUDIT_COLLECTION:")))
                elif res and res.judge.name == "rule_table":
                    limitations.extend(f"{check.id}/{s.value}: {reason}" for reason in res.reasons
                                       if reason.startswith("POLICY_CONTEXT:"))
            if plan.mode == Mode.update:
                b, c = evds.get((check.id, Side.baseline)), evds.get((check.id, Side.candidate))
                rb, rc = row["baseline"], row["candidate"]
                same_attempt = bool(b and c and b.execution.attempt_id == c.execution.attempt_id and (
                    attempt_id is None or b.execution.attempt_id == attempt_id))
                if v3:
                    # binary-v3 compares by verdict only; PASS reason tags add informational codes.
                    if same_attempt:
                        row["comparison"], row["comparison_reasons"] = security_comparison_v3(
                            rb.security, rb.security_reason_tags, b.comparability,
                            rc.security, rc.security_reason_tags, c.comparability,
                        )
                    else:
                        row["comparison"] = Comparison.NOT_COMPARABLE
                        row["comparison_reasons"] = [EXECUTION_ATTEMPT_INCOMPLETE_OR_DIFFERENT]
                elif v2:
                    # binary-v2 compares the security axis only and never yields Comparison.UNKNOWN.
                    if same_attempt:
                        row["comparison"], row["comparison_reasons"] = security_comparison_v2(
                            rb.security, rb.security_failure_tags, b.comparability,
                            rc.security, rc.security_failure_tags, c.comparability,
                        )
                    else:
                        row["comparison"] = Comparison.NOT_COMPARABLE
                        row["comparison_reasons"] = [EXECUTION_ATTEMPT_INCOMPLETE_OR_DIFFERENT]
                elif same_attempt:
                    row["comparison"] = compare_results(
                        security_comparison_verdict(rb.security, rb.security_failure_tags), b.comparability,
                        security_comparison_verdict(rc.security, rc.security_failure_tags), c.comparability,
                    )
                    row["functional_comparison"] = compare_results(rb.functional or Verdict.UNKNOWN, b.comparability,
                                                                   rc.functional or Verdict.UNKNOWN, c.comparability)
                    row["comparison_reasons"] = comparison_differences(b.comparability, c.comparability)
                elif b or c or binary_security:
                    row["comparison"] = Comparison.NOT_COMPARABLE
                    if b or c:
                        row["functional_comparison"] = Comparison.NOT_COMPARABLE
                    row["comparison_reasons"] = ["EXECUTION_ATTEMPT_INCOMPLETE_OR_DIFFERENT"]
            exc, notes = _exception_display(check.id, policy, as_of)
            row["exception"] = exc
            limitations.extend(notes)
            not_run = any(e.execution.status == ExecStatus.NOT_RUN for (cid, _), e in evds.items() if cid == check.id)
            if Gap.NO_EXECUTOR in item.gaps or not_run:
                manual.append(check.id)
            row["functional_scope"] = _functional_scope(check, evds.get((check.id, sides[-1])))
            latest = evds.get((check.id, sides[-1]))
            src = _source(latest)
            row["evidence_source"] = src
            row["replaced"] = _replaced(store, latest, src)
            counts[check.area][src or "not_run"] += 1
            rows.append(CheckRow(**row))
            # update 모드의 목적·영역 집계는 후보(candidate) 기준
            shown = row[sides[-1].value]
            verdict = (shown.security, list((shown.security_reason_tags if v3 else ())
                                            or shown.security_failure_tags))
        for p in [check.purpose, *check.secondary_purposes]:
            by_purpose[p].append(verdict)
            area_purposes[check.area].add(p)
        by_area[check.area].append(verdict)

    inv = plan.inventory_complete

    def summary(pairs, complete: bool) -> AxisSummary:
        if not v2:
            return AxisSummary(security=aggregate((v for v, _ in pairs), complete), inventory_complete=complete)
        verdict, basis, tags = (aggregate_v3 if v3 else aggregate_v2)(pairs, complete)
        if verdict != Verdict.FAIL:
            return AxisSummary(security=verdict, inventory_complete=complete)
        return AxisSummary(security=verdict, inventory_complete=complete, failure_basis=basis,
                           failure_reason=failure_reason(tags))

    purpose_summary = {p: summary(vs, inv.get(p, False)) for p, vs in sorted(by_purpose.items())}
    area_summary = {}
    for a, vs in sorted(by_area.items()):
        complete = all(inv.get(p, False) for p in area_purposes[a])
        area_summary[a] = summary(vs, complete)

    # 미충족 먼저: 확인된 위반 → impact → review_order → id. 나머지는 PLAN 순서.
    def is_fail(r: CheckRow) -> bool:
        return any(getattr(r, s.value) and getattr(r, s.value).security == Verdict.FAIL for s in sides)

    def failure_order(row: CheckRow) -> tuple[bool, int, int, str]:
        row_sides = (getattr(row, side.value) for side in sides)
        confirmed = any(
            failure_basis(side.security, side.security_failure_tags) == BASIS_CONFIRMED
            for side in row_sides if side is not None
        )
        return (not confirmed, _IMPACT_RANK.get(row.impact, 3),
                _REVIEW_ORDER_RANK.get(row.review_order, 9), row.check_id)

    fails = sorted((r for r in rows if is_fail(r)),
                   key=failure_order)
    if v3:
        # binary-v3: FAIL -> violation below HIGH shown as PASS -> PASS with reason tags -> the rest.
        below_high = set(violations_below_high(rows, [s.value for s in sides]))

        def has_reasons(r: CheckRow) -> bool:
            return any(getattr(r, s.value) is not None and getattr(r, s.value).security_reason_tags
                       for s in sides)

        rest = [r for r in rows if not is_fail(r)]
        rows = (fails + [r for r in rest if r.check_id in below_high]
                + [r for r in rest if r.check_id not in below_high and has_reasons(r)]
                + [r for r in rest if r.check_id not in below_high and not has_reasons(r)])
    else:
        rows = fails + [r for r in rows if not is_fail(r)]

    inputs: list[Ref] = [pack.ref(), *(e.ref() for e in envs), policy.ref(), plan_ref]
    if plan.inputs.change:
        inputs.append(plan.inputs.change)
    inputs += sorted((e.ref() for e in evds.values()), key=lambda r: r.id)
    inputs += sorted((r.ref() for r in results.values()), key=lambda r: r.id)
    previous_ref = getattr(plan.inputs, "previous_plan", None)
    if previous_ref is not None:
        inputs.append(previous_ref)
    inputs += [e.ref() for e in [*carried_evidence, *previous_evidence]]
    inputs += [r.ref() for r in [*carried_results, *previous_results]]
    # 동일 Ref만 합친다. 같은 ID의 다른 revision은 각각 보존한다.
    if previous_ref is not None or carried_results:
        inputs = list({(ref.id, ref.revision, ref.sha256): ref for ref in inputs}.values())

    origins = [e.data_origin for e in envs] + [policy.data_origin, plan.data_origin]
    origins += [e.data_origin for e in evds.values()] + [r.data_origin for r in results.values()]
    origins += [e.data_origin for e in [*carried_evidence, *previous_evidence]]
    origins += [r.data_origin for r in [*carried_results, *previous_results]]
    data_origin = weakest_origin(origins) or DataOrigin.EXAMPLE

    # INV-17 및 한계
    for e in evds.values():
        for error in e.execution.cleanup_errors:
            limitations.append(f"{e.check_id}/{e.side.value}: {error}")
    for e in carried_evidence:
        for error in e.execution.cleanup_errors:
            limitations.append(f"{e.check_id}/carried 원 실행: {error}")
    if policy.status != PolicyStatus.CONFIRMED:
        limitations.insert(0, "정책 DRAFT: 공식 아님")
    if not pack.reviewed:
        limitations.insert(0, "검토 전 팩(DRAFT): 공식 아님")
    if getattr(pack, "source", "dir") == "store":
        limitations.append(f"팩 보존본 사용(revision {pack.manifest.revision}): 현재 팩 폴더와 다른, select 시점의 팩으로 보고서를 만들었다")
    for e in envs:
        if e.runtime.platform:
            limitations.append(f"실행 환경({e.id}): {e.runtime.platform}")
        status = e.engine.source_commit_status
        if status and status != "MATCH":
            label = {"ABBREVIATED_MATCH": "축약 hash만 일치, 전체 commit 미확인", "MISMATCH": "불일치",
                     "UNVERIFIED": "일치 미확인"}[status]
            limitations.append(
                f"엔진 소스 commit({e.id}): {label} — 관측 {e.engine.source_commit or '없음'}, "
                f"고정 {e.engine.expected_source_commit or '미지정'}")
    for r in rows:
        if r.selected or r.carried_over is not None:
            for note in getattr(pack.checks[r.check_id], "limitations", []) or []:
                limitations.append(f"{r.check_id}: {_fill_policy(note, policy.values.get(r.check_id, {}))}")
    if DataOrigin.EXAMPLE in origins:
        limitations.append("EXAMPLE 자료 사용: 공식 판정 근거가 될 수 없음")
    undetermined = [r.check_id for r in rows if r.tested_while_undetermined]
    if undetermined:
        limitations.append(f"적용 미정 상태로 시험함: {len(undetermined)}개 점검")
    if manual:
        limitations.append(f"자동 실행 불가(수동 시험 필요): {len(manual)}개 점검")
    no_level = [k[0] for k, r in results.items() if r.verification_level is None]
    if no_level:
        limitations.append(f"검증 수준 없음(근거 누락): {len(set(no_level))}개 점검")
    incomplete = [p for p, s in purpose_summary.items() if not s.inventory_complete]
    if incomplete:
        limitations.append(f"점검 목록 미완결 보호 목적: {len(incomplete)}개 — "
                           + ("집계 PASS(목록 미완결)" if v3 else "집계 FAIL(PASS 미입증)" if v2
                              else "집계 PASS 불가"))
    reason_counts = confirmed_below_high = None
    if v3:
        reason_counts = reason_counts_of(rows, sides[-1].value)
        confirmed_below_high = violations_below_high(rows, [s.value for s in sides])
        if confirmed_below_high:
            limitations.append(f"영향도 MEDIUM·LOW 위반 확인 {len(confirmed_below_high)}건은 PASS로 표시"
                               f"(2026-12-09 결정): {', '.join(confirmed_below_high)}")
        unverified = [r.check_id for r in rows if r.check_id not in confirmed_below_high and any(
            getattr(r, s.value) is not None and getattr(r, s.value).security == Verdict.PASS
            and getattr(r, s.value).security_reason_tags for s in sides)]
        if unverified:
            limitations.append(f"사유 태그가 있는 PASS(위반 미관측) {len(unverified)}건: {', '.join(unverified)}")
    scope_out = [n for n in not_selected if n.reason == NotSelectedReason.POLICY_SCOPE.value]
    if scope_out:
        limitations.append(f"정책 범위 밖으로 제외: {len(scope_out)}개 점검")

    manual_n = sum(c["manual"] for c in counts.values())
    if manual_n:
        limitations.append(f"수동 증거 {manual_n}건(DECLARED): 수동 입력자는 인증되지 않은 자기 신고다(입력자 이름을 확인하지 않음)")
    replaced_rows = [r.check_id for r in rows if r.replaced is not None]
    if replaced_rows:
        limitations.append(f"출처가 다른 이전 증거를 대체한 점검 {len(replaced_rows)}건: {', '.join(replaced_rows)} (행의 '대체됨' 참고)")
    change_summary = summarize_change(store, pack, plan, evds)
    carry_counts = None
    if change_summary is not None:
        if carried_times:
            change_summary["carried_results"] = carried_times
        carry_counts = {
            "selected": sum(item.selected for item in plan.items),
            "executed": sum(c["automated"] + c["manual"] for c in counts.values()),
            "measured": len({e.check_id for e in evds.values()
                             if e.data_origin == DataOrigin.MEASURED and e.execution.status == ExecStatus.COMPLETED}),
            "carried": len(carried_results),
            "not_run": sum(c["not_run"] for c in counts.values()),
            "manual_required": len(manual),
        }
        if carried_results:
            limitations.append(f"이월 PASS {len(carried_results)}건은 집계에 포함하며 이번 실행·실측으로 세지 않음")
        if any(e.execution.operator is not None for e in carried_evidence):
            limitations.append("이월한 수동 증거는 인증되지 않은 자기 신고(DECLARED)이며 자동 실측이 아님")
        limitations.extend(change_summary["limitations"])
    official = (
        policy.status == PolicyStatus.CONFIRMED and pack.reviewed and DataOrigin.EXAMPLE not in origins
    )
    return Report(
        id=new_id("RPT"),
        data_origin=data_origin,
        refs=[r for r in inputs if r.kind != "PACK"] + [pack.ref()],
        mode=plan.mode,
        official=official,
        inputs_manifest=inputs,
        pack_review_status=ReviewStatus.REVIEWED if pack.reviewed else ReviewStatus.DRAFT,
        policy_status=policy.status,
        by_check=rows,
        by_purpose=purpose_summary,
        by_area=area_summary,
        not_selected=not_selected,
        manual_required=manual,
        limitations=limitations,
        approval=None,
        evidence_counts={a: EvidenceCount(**c) for a, c in sorted(counts.items())},
        change_summary=change_summary,
        carry_counts=carry_counts,
        execution_attempt_id=attempt_id,
        as_of=as_of,
        security_verdict_version=VERDICT_V1 if binary_security else None,
        verdict_version=mode if v2 else None,
        reason_counts=reason_counts,
        confirmed_violation_not_failed=confirmed_below_high,
    ).seal()
