"""선정 점검 범위의 조회 모델."""
from typing import Literal
from pydantic import BaseModel, Field
from .models import SourceInfo, RuntimeSourceWindow


class CheckPackLink(BaseModel):
    id: str
    revision: int
    retired: bool
    executor: str | None
    sha256: str


class CheckEvidenceRef(BaseModel):
    evidence_id: str
    sha256: str | None = None


class UpdateCheckExecution(BaseModel):
    state: Literal["missing", "retired", "blocked", "bound"] = "missing"
    basis: Literal["historical", "current"] | None = None
    finished_at: str | None = None
    recorded_verdict: Literal["PASS", "FAIL", "UNKNOWN", "NOT_APPLICABLE"] | None = None
    reason_codes: list[str] = Field(default_factory=list)
    report_ref: dict | None = None
    result_ref: dict | None = None
    evidence_ref: dict | None = None
    links: dict[str, str | None] = Field(default_factory=lambda: {"report": None, "evidence": None})


class CheckPrivacy(BaseModel):
    scope: Literal["gateway_request_journal"]
    state: Literal["unknown", "observed", "alert"]
    allowed_fields: list[str]
    sensitive_checks: list[str]
    checked_records: int
    filtered_records: int
    sensitive_records: int
    scan_errors: int
    started_at: str | None = None
    last_checked_at: str | None
    excluded_sources: list[str]


class CheckOperation(BaseModel):
    state: Literal["enforced", "monitoring", "issue", "disabled", "unknown", "expired", "mismatch", "restricted"]
    setting: str
    detail: str
    observed_at: str | None
    source: str | None
    privacy: CheckPrivacy | None = None


class RuntimeCheckLink(BaseModel):
    operation: CheckOperation
    framework_id: str
    question: str
    devs: list[str]
    sources: list[str]
    rules: list[str]
    condition: str
    limitation: str
    update: CheckPackLink
    update_execution: UpdateCheckExecution = Field(default_factory=UpdateCheckExecution)
    observed_events: int
    declared_events: int = 0
    related_events: int = 0
    evidence_refs: list[CheckEvidenceRef]
    latest_request_id: str | None = None
    observation_state: Literal["observed", "unobserved", "declared"]


class RuntimeCheckCoverage(BaseModel):
    mapping_version: str
    fixed_sha: str
    pack_revision: int
    selected_count: int
    excluded_count: int
    items: list[RuntimeCheckLink]
    truncated: bool
    source: SourceInfo
    source_windows: dict[str, RuntimeSourceWindow] = Field(default_factory=dict)
    mapping_issues: list[dict] = Field(default_factory=list)

    supporting_evidence: list[dict] = Field(default_factory=list)
