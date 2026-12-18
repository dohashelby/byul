"""환경변수 설정. 비밀값(조회 토큰)은 여기서만 읽고 로그·응답에 내지 않는다."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

try:
    from .lab_profile import ALLOW_SELF_APPROVAL
except ModuleNotFoundError as error:
    if error.name != f"{__package__}.lab_profile":
        raise
    ALLOW_SELF_APPROVAL = False

# platform/api/src/byul_platform/config.py → byul/
REPO_ROOT = Path(__file__).resolve().parents[4]
DEFAULT_CONTRACTS_DIR = REPO_ROOT / "contracts"
DEFAULT_WEB_DIST = REPO_ROOT / "platform" / "web" / "dist"


def _path(name: str) -> Path | None:
    value = os.environ.get(name, "").strip()
    return Path(value).expanduser() if value else None


def _paths(name: str) -> list[Path]:
    value = os.environ.get(name, "").strip()
    return [Path(p).expanduser() for p in value.split(os.pathsep) if p.strip()] if value else []


def _departments() -> dict[str, str]:
    """Map authenticated Gateway group IDs to operator-configured labels."""
    def unique(pairs):
        if len(dict(pairs)) != len(pairs):
            raise ValueError("duplicate department key")
        return dict(pairs)

    try:
        mapping = json.loads(os.environ.get("BYUL_RUNTIME_DEPARTMENTS", "{}"), object_pairs_hook=unique)
        if isinstance(mapping, dict) and all(
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", k)
            and isinstance(v, str) and v.strip() == v and v.isprintable() and 1 <= len(v) <= 80
            for k, v in mapping.items()
        ):
            return mapping
    except ValueError:
        pass
    raise ValueError("invalid BYUL_RUNTIME_DEPARTMENTS")


@dataclass(frozen=True)
class Settings:
    contracts_dir: Path = DEFAULT_CONTRACTS_DIR
    web_dist: Path = DEFAULT_WEB_DIST
    examples_override: Path | None = None
    node_config_file: Path | None = None
    node_restart_hook: Path | None = None
    maintenance_dir: Path | None = None
    notify_dir: Path | None = None
    retention_file: Path | None = None
    runtime_departments: dict[str, str] = field(default_factory=dict, repr=False)
    runtime_auth_file: Path | None = None
    runtime_query_timeout_s: float = 5.0
    runtime_base_url: str | None = None
    runtime_target_ref: str | None = None
    runtime_viewer_token: str | None = field(default=None, repr=False)
    protect_evidence_export: bool = False
    runtime_evidence_export_token: str | None = field(default=None, repr=False)
    update_reports_dir: Path | None = None
    update_dir: Path = REPO_ROOT / "update"
    update_python: Path | None = None
    update_config_file: Path | None = None
    update_required_checks: tuple[str, ...] = ()
    deployment_required_checks: tuple[str, ...] = ()
    mvp_policy_file: Path | None = None
    platform_data_dir: Path | None = None
    evidence_index_paths: tuple[Path, ...] = ()
    bundle_runtime_dir: Path = REPO_ROOT / "runtime"
    bundle_runtime_python: Path | None = None
    operation_tokens: tuple[dict, ...] = field(default=(), repr=False)
    operation_lab_self_approval: bool = False
    operation_lease_seconds: int = 600
    operation_monitor_seconds: int = 86400
    host: str = "127.0.0.1"
    port: int = 8700
    # 로그인. 직접 만든 Settings(시험·라이브러리)는 꺼짐, 실행(from_env)은 기본 켜짐.
    login_enabled: bool = False
    accounts_file: Path | None = None
    require_password_change: bool = False
    session_idle_seconds: int = 7200
    session_max_seconds: int = 43200
    cookie_secure: bool = False
    # 실측 실행 버튼(2026-12-01 사용자 결정): 비용을 보여 주고 확인을 받은 뒤 GitHub 워크플로를 실행한다.
    # 플랫폼에는 AWS 자격 증명이 없다. 토큰은 워크플로 실행 권한만 가진 것을 쓴다.
    measure_repository: str | None = None
    measure_workflow: str = "campaign-measure.yml"
    measure_ref: str = "main"
    measure_token: str | None = field(default=None, repr=False)
    measure_hourly_usd: str | None = None
    measure_expected_hours: str | None = None
    measure_budget_usd: str | None = None
    measure_instance_type: str | None = None

    @property
    def evidence_export_configured(self) -> bool:
        return bool(
            self.login_enabled
            and self.runtime_base_url
            and self.runtime_viewer_token
            and self.runtime_evidence_export_token
            and self.runtime_evidence_export_token != self.runtime_viewer_token
        )

    @property
    def examples_dir(self) -> Path:
        """예시 모드가 읽는 폴더. BYUL_EXAMPLES_DIR로 데모 자료(byul_platform.demo) 폴더를 줄 수 있다."""
        return self.examples_override or self.contracts_dir / "examples"

    def __post_init__(self):
        if type(self.runtime_query_timeout_s) not in (int, float) or not 0 < self.runtime_query_timeout_s <= 120:
            raise ValueError("BYUL_RUNTIME_QUERY_TIMEOUT_S must be positive and at most 120 seconds")
        if self.operation_lab_self_approval and not ALLOW_SELF_APPROVAL:
            raise ValueError("LAB self-approval is unavailable in customer builds")

    @classmethod
    def from_env(cls) -> Settings:
        from .operations import load_tokens

        return cls(
            operation_tokens=load_tokens(os.environ.get("BYUL_OPERATION_TOKENS", "[]")),
            operation_lab_self_approval=os.environ.get("BYUL_OPERATION_LAB_SELF_APPROVAL") == "1",
            operation_monitor_seconds=int(os.environ.get("BYUL_OPERATION_MONITOR_SECONDS", "86400")),
            contracts_dir=_path("BYUL_CONTRACTS_DIR") or DEFAULT_CONTRACTS_DIR,
            examples_override=_path("BYUL_EXAMPLES_DIR"),
            web_dist=_path("BYUL_WEB_DIST") or DEFAULT_WEB_DIST,
            node_config_file=_path("BYUL_NODE_CONFIG_FILE"),
            node_restart_hook=_path("BYUL_NODE_RESTART_HOOK"),
            maintenance_dir=_path("BYUL_MAINTENANCE_DIR"),
            notify_dir=_path("BYUL_NOTIFY_DIR"),
            retention_file=_path("BYUL_RETENTION_FILE"),
            runtime_departments=_departments(),
            runtime_auth_file=_path("BYUL_RUNTIME_AUTH_FILE"),
            runtime_query_timeout_s=float(os.environ.get("BYUL_RUNTIME_QUERY_TIMEOUT_S", "5")),
            runtime_base_url=os.environ.get("RUNTIME_BASE_URL", "").strip() or None,
            runtime_target_ref=os.environ.get("BYUL_RUNTIME_TARGET_REF", "").strip() or None,
            runtime_viewer_token=os.environ.get("RUNTIME_VIEWER_TOKEN", "").strip() or None,
            protect_evidence_export=os.environ.get("BYUL_PROTECT_EVIDENCE_EXPORT") == "1",
            runtime_evidence_export_token=os.environ.get("RUNTIME_EVIDENCE_EXPORT_TOKEN", "").strip() or None,
            update_reports_dir=_path("UPDATE_REPORTS_DIR"),
            update_dir=_path("BYUL_UPDATE_DIR") or REPO_ROOT / "update",
            update_python=_path("BYUL_UPDATE_PYTHON"),
            update_config_file=_path("BYUL_UPDATE_CONFIG"),
            update_required_checks=tuple(dict.fromkeys(check.strip() for check in
                os.environ.get("BYUL_UPDATE_REQUIRED_CHECKS", "").split(",") if check.strip())),
            deployment_required_checks=tuple(dict.fromkeys(check.strip() for check in
                os.environ.get("BYUL_DEPLOYMENT_REQUIRED_CHECKS", "").split(",") if check.strip())),
            mvp_policy_file=_path("BYUL_MVP_POLICY_FILE"),
            platform_data_dir=_path("PLATFORM_DATA_DIR"),
            evidence_index_paths=tuple(_paths("EVIDENCE_INDEX_PATHS")),
            bundle_runtime_dir=_path("BYUL_BUNDLE_RUNTIME_DIR") or REPO_ROOT / "runtime",
            bundle_runtime_python=_path("BYUL_BUNDLE_RUNTIME_PYTHON"),
            host=os.environ.get("BYUL_PLATFORM_HOST", "127.0.0.1").strip() or "127.0.0.1",
            port=int(os.environ.get("BYUL_PLATFORM_PORT", "8700")),
            login_enabled=os.environ.get("BYUL_LOGIN_DISABLED") != "1",
            accounts_file=_path("BYUL_ACCOUNTS_FILE"),
            require_password_change=os.environ.get("BYUL_REQUIRE_PASSWORD_CHANGE") == "1",
            session_idle_seconds=int(os.environ.get("BYUL_SESSION_IDLE_SECONDS", "7200")),
            session_max_seconds=int(os.environ.get("BYUL_SESSION_MAX_SECONDS", "43200")),
            cookie_secure=os.environ.get("BYUL_COOKIE_SECURE") == "1",
            measure_repository=os.environ.get("BYUL_MEASURE_REPOSITORY", "").strip() or None,
            measure_workflow=os.environ.get("BYUL_MEASURE_WORKFLOW", "").strip() or "campaign-measure.yml",
            measure_ref=os.environ.get("BYUL_MEASURE_REF", "").strip() or "main",
            measure_token=os.environ.get("BYUL_MEASURE_GITHUB_TOKEN", "").strip() or None,
            measure_hourly_usd=os.environ.get("BYUL_MEASURE_HOURLY_USD", "").strip() or None,
            measure_expected_hours=os.environ.get("BYUL_MEASURE_EXPECTED_HOURS", "").strip() or None,
            measure_budget_usd=os.environ.get("BYUL_MEASURE_BUDGET_USD", "").strip() or None,
            measure_instance_type=os.environ.get("BYUL_MEASURE_INSTANCE_TYPE", "").strip() or None,
        )
