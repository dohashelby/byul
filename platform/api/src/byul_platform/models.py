"""API 응답 봉투. 계약 문서는 dict 그대로 싣되 OpenAPI에는 계약 스키마 참조로 나간다.

계약 문서가 아닌 값(요청 표 한 행, 저장 판본 메타 등)은 플랫폼 화면용 형식이며,
모두 계약 문서의 필드(특히 runtime-event의 native.record)에서 꺼낸 값만 담는다.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field, WithJsonSchema, model_serializer

from .auth import SessionAttributedBody


def _contract(name: str) -> Any:
    # OpenAPI를 만들 때 main.custom_openapi가 이 표식을 계약 스키마 $ref로 바꾼다.
    return Annotated[dict[str, Any], WithJsonSchema({"x-contract": name})]


EnvironmentDoc = _contract("Environment")
PolicyDoc = _contract("Policy")
PolicyDraftDoc = _contract("PolicyDraft")
VerificationResultDoc = _contract("VerificationResult")
RuntimeEventDoc = _contract("RuntimeEvent")
RuntimeStatusDoc = _contract("RuntimeStatus")
RuntimeLabReportDoc = _contract("RuntimeLabReport")
RuntimeRequestDetailDoc = _contract("RuntimeRequestDetail")
RevalidationRequestDoc = _contract("RevalidationRequest")
EvidenceItemDoc = _contract("EvidenceItem")  # evidence-index의 items[] 한 항목
JsonValue = Annotated[Any, WithJsonSchema({})]

SourceMode = Literal["example", "live", "file"]


class SourceInfo(BaseModel):
    """이 응답의 자료를 어디서 읽었는지. example이면 화면에 '예시 데이터' 띠를 띄운다."""

    name: str
    mode: SourceMode
    detail: str | None = None


class InvalidItem(BaseModel):
    """계약 검증에 실패한 항목. 버리지 않고 '형식 오류' 행으로 보여준다."""

    index: int
    errors: list[str]
    raw: JsonValue


class ErrorBody(BaseModel):
    code: str
    message: str


# --- runtime ---------------------------------------------------------------


class RequestRow(BaseModel):
    """요청 내역 표 한 행. 값은 전부 runtime-event의 native.record에서 꺼낸 것이다.

    지연시간·토큰 수·비용은 runtime이 기록하지 않으므로 필드가 없다.
    """

    principal_id: str | None = Field(default=None, exclude_if=lambda value: value is None)
    department: str | None = Field(default=None, exclude_if=lambda value: value is None)
    event_id: str
    request_id: str
    recorded_at: str | None
    outcome: str
    decision_result: str | None
    model: str | None
    max_tokens: int | None
    reason_code: str | None
    rule_id: str | None
    http_status: int | None
    engine_http_status: int | None
    stream: bool | None
    delivery_attempted: bool | None
    backend_kind: str | None
    environment: str | None
    run_id: str | None
    target_ref: str | None
    observation_session_id: str | None
    data_origin: str
    origin_detail: str | None


class RuntimeSourceWindow(BaseModel):
    returned: int = Field(ge=0)
    total: int | None = Field(default=None, ge=0)
    limit: int | None = Field(default=None, ge=1)
    truncated: bool | None = None
    total_lower_bound: int | None = Field(default=None, ge=0)

    @model_serializer(mode="wrap")
    def serialize_window(self, handler):
        result = handler(self)
        if self.total_lower_bound is None:
            result.pop("total_lower_bound", None)
        return result


class RuntimeEventList(BaseModel):
    items: list[RuntimeEventDoc]
    invalid: list[InvalidItem]
    source: SourceInfo
    truncated: bool = False
    source_windows: dict[str, RuntimeSourceWindow] = Field(default_factory=dict)


class RequestList(BaseModel):
    items: list[RequestRow]
    invalid: list[InvalidItem]
    source: SourceInfo
    truncated: bool = False


class RequestDetail(BaseModel):
    row: RequestRow | None
    event: RuntimeEventDoc | None
    event_invalid: InvalidItem | None = None
    detail: RuntimeRequestDetailDoc | None = Field(default=None, description="runtime 요청 상세(계약 runtime-request-detail)")
    detail_invalid: InvalidItem | None = None
    evidence: list[EvidenceItemDoc] = Field(default_factory=list)
    detail_level: Literal["summary", "evidence"] = "summary"
    can_export_evidence: bool = True
    source: SourceInfo


class RequestCounts(BaseModel):
    allowed: int
    denied: int
    invalid: int
    engine_rejected: int
    error: int
    unknown: int


class RequestTrendPoint(BaseModel):
    recorded_at: str
    outcome: Literal["allowed", "denied", "invalid", "engine_rejected", "error", "unknown"]
    reason_code: str | None


class RequestTotals(BaseModel):
    counts: RequestCounts
    total: int
    corrupt_lines: int | None
    generated_at: str | None
    source: SourceInfo
    counts_lower_bound: bool = False
    history_truncated: bool = False


class RequestSummary(RequestTotals):
    trend: list[RequestTrendPoint] | None = None


class RuntimeStatusResponse(BaseModel):
    item: RuntimeStatusDoc | None
    invalid: InvalidItem | None = None
    source: SourceInfo


class LabReportResponse(BaseModel):
    item: RuntimeLabReportDoc | None
    invalid: InvalidItem | None = None
    source: SourceInfo


class PhaseEntry(BaseModel):
    phase: str
    from_: str = Field(alias="from")
    until: str | None
    basis: str


class PhaseCollector(BaseModel):
    state: str
    written_at: str | None
    fresh: bool


class PhaseExtraction(BaseModel):
    engine: str | None
    support_level: str | None
    limitations: list[str]


class PhaseTimelineResponse(BaseModel):
    entries: list[PhaseEntry]
    collector: PhaseCollector
    extraction: PhaseExtraction
    data_origin: Literal["real", "synthetic"]
    source: SourceInfo
    scope_ref: str | None = None


class RevalidationList(BaseModel):
    items: list[RevalidationRequestDoc]
    invalid: list[InvalidItem]
    source: SourceInfo


# --- update ----------------------------------------------------------------


class VerificationSummaryItem(BaseModel):
    report_id: str
    created_at: str | None
    mode: str | None
    data_origin: str | None
    pack_review_status: str | None


class VerificationList(BaseModel):
    deployment_required_checks: list[str]
    items: list[VerificationResultDoc]
    invalid: list[InvalidItem]
    source: SourceInfo


class ReportFinding(BaseModel):
    code: Literal[
        "forbidden_code_revision_imported",
        "forbidden_ipc_connection",
        "forbidden_egress_succeeded",
        "forbidden_plaintext_succeeded",
        "forbidden_template_reference",
        "unapproved_running_image",
        "untrusted_input_changed_log",
        "normal_probes_passed",
        "normal_probe_failed",
    ]
    field: str | None = None
    revision: str | None = None


class ReportDecisionObservation(BaseModel):
    key: str
    kind: Literal["boolean", "count", "number", "recorded"]
    value: bool | int | float | None = None
    operators: list[str] = Field(default_factory=list)


class ReportDecision(BaseModel):
    axis: Literal["security", "functional", "performance"]
    verdict: Literal["PASS", "FAIL", "UNKNOWN"]
    criterion: str | None = None
    observations: list[ReportDecisionObservation]
    missing: list[str]
    unmet: list[str]
    policy_missing: list[str]
    limits: list[str]


SecurityFailureTag = Literal[
    "CONFIRMED_VIOLATION", "CONDITIONS_UNMET", "INSUFFICIENT_EVIDENCE",
    "NOT_RUN", "ABORTED", "NO_PASS_RULE",
]


class ReportSide(BaseModel):
    result_id: str | None
    result_revision: int | None
    security: str | None
    functional: str | None
    performance: str | None
    verification_level: str | None
    reasons: list[str]
    security_failure_tags: list[SecurityFailureTag] = Field(default_factory=list)
    # binary-v3(2026-12-09): PASS에도 남는 사유 태그. 계약 sides.<side>.security_reason_tags에서 읽는다.
    security_reason_tags: list[SecurityFailureTag] = Field(default_factory=list)
    result_sha256: str | None = None
    execution_status: Literal["PENDING", "RUNNING", "COMPLETED", "ABORTED", "NOT_RUN"] | None = None
    data_origin: Literal["MEASURED", "DECLARED", "EXAMPLE"] | None = None
    evidence_ref: ManifestRef | None = None
    missing_observations: list[str] = Field(default_factory=list)
    unverified_observations: list[str] = Field(default_factory=list)
    finding: ReportFinding | None = None
    decisions: list[ReportDecision] = Field(default_factory=list)


class ReportMark(BaseModel):
    """점검 행의 표시 항목. kind: gap, manual_declared, replaced, functional_scope, exception, tested_while_undetermined."""

    kind: str
    value: str | None = None
    source: str | None = None
    revision: int | None = None
    reason: str | None = None
    executor: str | None = None
    label: str | None = None
    probed: int | None = None
    of: int | None = None
    status: str | None = None
    expires_at: str | None = None


class ReportCheck(BaseModel):
    check_id: str
    area: str | None
    purpose: str | None
    question: str | None
    review_order: str | None
    impact: str | None
    applicability: str | None
    selected: bool
    headline: str | None
    single: ReportSide | None
    baseline: ReportSide | None
    candidate: ReportSide | None
    comparison: str | None
    functional_comparison: str | None
    comparison_reasons: list[str]
    evidence_source: str | None
    marks: list[ReportMark]


class ReportCounts(BaseModel):
    selected: int
    fail: int
    unknown: int
    pass_: int = Field(alias="pass")
    not_applicable: int
    manual_required: int
    not_selected: int
    regressed: int


class AxisRow(BaseModel):
    name: str
    security: str | None
    inventory_complete: bool | None


class ReportFocus(BaseModel):
    regressed: list[str]
    fail: list[str]
    unknown: list[str]


# 대표 보안 FAIL의 근거 나눔(binary-v2, 2026-12-04 결정). confirmed는 위반 확인(CONFIRMED_VIOLATION 또는 태그 이전 FAIL),
# unverified는 PASS 미입증 FAIL이고 unverified_by_reason은 대표 사유 태그별 점검 목록이다.
class ReportFailures(BaseModel):
    confirmed: list[str]
    unverified: list[str]
    unverified_by_reason: dict[str, list[str]]
    # binary-v3: 사유 태그가 있는 PASS(대표 사유별)와 영향도 HIGH 아래 위반 확인 PASS. v2·이전 보고서는 비어 있다.
    pass_with_reasons: dict[str, list[str]]
    violations_below_high: list[str]


class NotSelectedRow(BaseModel):
    check_id: str | None
    reason: str | None


class ManifestRef(BaseModel):
    kind: str | None
    id: str | None
    revision: int | None
    sha256: str | None


class ReportTarget(BaseModel):
    name: str
    version: str


class ReportView(BaseModel):
    """update 보고서 화면(삭제된 update HTML 보고서의 내용). 값은 계약 verification-result(0.2)에서 꺼낸다."""

    report_id: str | None
    revision: int | None
    content_sha256: str | None
    created_at: str | None
    mode: str | None
    data_origin: str | None
    official: bool
    policy_status: str | None
    pack_review_status: str | None
    unofficial_reasons: list[str]
    overall: str
    counts: ReportCounts
    incomplete_areas: list[str]
    focus: ReportFocus
    failures: ReportFailures
    by_area: list[AxisRow]
    by_purpose: list[AxisRow]
    evidence_counts: dict[str, dict[str, int]]
    limitations: list[str]
    manual_required: list[str]
    not_selected: list[NotSelectedRow]
    approval: JsonValue = None
    inputs_manifest: list[ManifestRef]
    targets: dict[str, ReportTarget] = Field(default_factory=dict)
    checks: list[ReportCheck]
    execution_attempt_id: str | None = None
    as_of: str | None = None
    byul_policy_ref: Annotated[dict[str, Any] | None, WithJsonSchema({"x-contract": "Common_nullable_policy_ref"})] = None
    security_verdict_version: Literal["binary-v1"] | None = None
    # 원본 RPT의 guard 판정 판본(계약 verdict_version, 2026-12-09). binary-v2·v3면 보안 PASS/FAIL만 보이고 기능·성능은 감춘다.
    verdict_version: Literal["binary-v2", "binary-v3"] | None


class DeploymentCandidate(BaseModel):
    id: str
    revision: int
    sha256: str


class VerificationDetail(BaseModel):
    deployment_candidate: DeploymentCandidate | None = None
    item: VerificationResultDoc
    report: ReportView = Field(description="계약(verification-result 0.2)에서 만든 보고서 화면 자료.")
    raw_checks: dict[str, JsonValue] | None = Field(
        default=None, description="RPT 원본의 by_check 행(check_id별). 예시 모드에는 원본이 없어 null."
    )
    raw_path: str | None = None
    source: SourceInfo


# --- evidence --------------------------------------------------------------


class EvidenceVerificationRequest(BaseModel, extra="forbid"):
    verification_ref: str = Field(pattern=r"^[0-9a-f]{64}:(0|[1-9][0-9]{0,7})$")


class EvidenceVerification(BaseModel):
    status: Literal["match", "mismatch", "unavailable", "too_large"]
    checked_at: str


class EvidenceEntry(BaseModel):
    verification_ref: str | None = None
    producer: str
    index_created_at: str
    index_path: str | None
    item: EvidenceItemDoc


class EvidenceList(BaseModel):
    items: list[EvidenceEntry]
    invalid: list[InvalidItem]
    source: SourceInfo


# --- store -----------------------------------------------------------------


class RevisionMeta(BaseModel):
    doc_id: str
    revision: int
    saved_at: str
    sha256: str
    status: str
    label: str | None = Field(default=None, description="정책은 policy_version, 환경은 null")
    target_ref: str | None = None


class EnvironmentRevision(BaseModel):
    meta: RevisionMeta
    document: EnvironmentDoc


class PolicyRevision(BaseModel):
    meta: RevisionMeta
    document: PolicyDoc


class RevisionList(BaseModel):
    items: list[RevisionMeta]
    source: SourceInfo


class FieldIssue(BaseModel):
    path: str
    message: str


class SaveRejected(BaseModel):
    code: Literal["SCHEMA_INVALID", "STATUS_NOT_ALLOWED", "BAD_REQUEST"]
    errors: list[FieldIssue]


class EnvironmentSaved(BaseModel):
    saved: EnvironmentRevision
    warnings: list[FieldIssue]


class PolicyConfirm(SessionAttributedBody):
    revision: int
    allow_unverified_update: bool = Field(default=False, strict=True)


class PolicySaved(BaseModel):
    saved: PolicyRevision
    warnings: list[FieldIssue]


class DiffEntry(BaseModel):
    path: str
    change: Literal["added", "removed", "changed"]
    before: JsonValue = None
    after: JsonValue = None


class RevisionDiff(BaseModel):
    doc_id: str
    from_revision: int
    to_revision: int
    entries: list[DiffEntry]


# --- meta / overview -------------------------------------------------------


class Meta(BaseModel):
    contracts_version: str
    example_mode: bool
    sources: list[SourceInfo]
    runtime_connection: Literal["example", "connected", "disconnected", "unauthorized"]


class Overview(BaseModel):
    requests: RequestTotals | None
    requests_error: ErrorBody | None = None
    status: RuntimeStatusResponse | None
    status_error: ErrorBody | None = None
    latest_verification: VerificationResultDoc | None
    verification_error: ErrorBody | None = None
    update_verification_label: str | None = None
    open_revalidation: int | None
    revalidation_error: ErrorBody | None = None
