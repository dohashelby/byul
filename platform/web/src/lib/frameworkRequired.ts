import type { InputField, When } from "./frameworkCatalog";

// --- 프레임워크가 정한 필수 입력 ---------------------------------------------
// 프레임워크에는 칸별 필수 표가 없다. 아래는 그 문서가 입력값으로 직접 지정한 항목만 고른 것이다.
// 조건 카드는 02 '현재 공통 구성·미정 사항'의 [환경값 입력], 보호 요구는 기본 확인·기본+조건부 CHK의 enterprise_decisions가 근거다.
// 조건부 CHK의 값은 그 조건일 때만 필수다. 사용 여부를 모르면 제외하지 않고 필수로 둔다. 선정 구현 CHK에서만 쓰는 값과 수치(미정·측정 후 결정을 허용)는 넣지 않는다.

export const ENV_REQUIRED: Record<string, string[]> = {
  engine: ["dependencies"],
  entry: ["direct_block", "active_routes"],
  users: ["tenancy", "shared_service_account", "ops_owner"],
  supply: ["model_source", "acquisition", "weight_formats", "loader"],
  features: ["offset_params"],
  placement: ["tp_size", "executor", "ipc_transport"],
  host: ["network_zone", "user_network_zone", "host_sharing", "run_as_root", "model_mount_readonly", "credential_delivery", "egress_control", "tls"],
  deploy: ["deploy_tool"],
  load: ["expected_concurrency", "typical_input_tokens", "typical_output_tokens", "load_pattern"],
  observability: ["log_sinks"],
};

export const POLICY_REQUIRED: Record<string, string[]> = {
  "1.2": ["caller_roles", "route_roles", "model_access", "direct_access", "admin_routes", "retired_model"],
  "1.3": ["approval_tool", "separation", "emergency_access", "role_accounts", "deploy_matrix"],
  "1.4": ["run_user", "allowed_resources", "ipc_scope", "allowed_processes", "allowed_uids", "allowed_capabilities", "allowed_mounts", "allowed_devices", "exceptions"],
  "1.5": ["credential_scope", "worker_credentials", "fallback_credential"],
  "1.6": ["egress_default", "on_policy_expiry"],
  "1.7": ["in_flight", "cleanup_owner"],
  "2.1": ["acquisition_mode", "identification", "approved_image_digests", "approved_model_revisions", "approved_sources", "approved_files", "approved_packages", "approved_tp_size", "approved_settings"],
  "2.2": ["integrity_controls", "modifiers"],
  "2.3": ["cache_publish", "cache_invalidation"],
  "3.1": ["template_override", "offset_params"],
  "3.2": ["remote_code", "plugins"],
  "3.3": ["formats", "format_change"],
  "4.1": ["result_reader", "late_output", "auto_retry"],
  "4.4": ["force_kill"],
  "5.1": ["allowed_return", "error_detail"],
  "5.2": ["body_logging", "allowed_log_fields", "forbidden_log_fields", "diagnostics"],
  "5.3": ["usage_stats"],
  "5.4": ["encryption", "decrypt_roles"],
  "5.5": ["api_tls", "internal_ipc", "peer_auth", "trusted_ca"],
  "5.7": ["deletion_check", "include_backups"],
  "6.1": ["overflow", "acquisition_retry"],
  "6.3": ["alert_channels", "failure_owner"],
  "7.1": ["required_checks", "exception_approver"],
  "7.2": ["readiness", "resume_approver", "normal_test_input"],
  "7.3": ["strategy"],
  "7.4": ["restore_target", "gitops_reconcile"],
  "8.1": ["events", "linkage"],
  "8.2": ["integrity", "log_writers", "log_readers", "log_admins", "on_failure"],
};

/** 사실이 '사용 안 함'으로 정해지지 않은 동안. */
const unlessFalse = (key: string): When => ({ cond: "facts", key, is: [true, null, undefined] });
/** prefix cache나 공유 cache를 쓰는 환경에서만 적용되는 조건부 CHK(REQ-015·016·017)의 결정값. */
const WHEN_PREFIX_CACHE: When[] = [unlessFalse("prefix_cache"), unlessFalse("prefix_cache_or_shared_cache")];
export const POLICY_REQUIRED_WHEN: Record<string, Record<string, When | When[]>> = {
  "1.2": { caller_models: { key: "model_access", is: ["per_role", "per_user", null, undefined] } },
  "1.6": { egress_rules: { key: "egress_default", is: ["deny_allowlist", null, undefined] } },
  "3.2": { code_revision: unlessFalse("request_code_revision_selection") },
  "5.4": { key_management: { key: "encryption", is: ["all", "sensitive", null, undefined] } },
  "4.2": { sharing_unit: WHEN_PREFIX_CACHE, public_prefix: WHEN_PREFIX_CACHE, salt_issuer: WHEN_PREFIX_CACHE, shared_account_measure: WHEN_PREFIX_CACHE },
  "4.3": { cache_key_context: WHEN_PREFIX_CACHE },
  "5.6": { acceptance: WHEN_PREFIX_CACHE },
  // LIF-005: live·rolling·canary를 고르면 허용 세대 혼용을 별도로 정한다.
  "7.3": { mixed_generation: { key: "strategy", is: ["rolling", "canary", "blue_green", "live_update"] } },
};

export const mark = (fields: InputField[], keys: string[] = [], when: Record<string, When | When[]> = {}) => {
  for (const f of fields) {
    if (keys.includes(f.key)) f.required = true;
    if (when[f.key]) f.required = when[f.key];
  }
};
