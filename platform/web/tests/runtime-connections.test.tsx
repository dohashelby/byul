import { screen } from "@testing-library/react";
import { expect, it } from "vitest";
import type { RuntimeStatus } from "../src/api/types";
import { RuntimePolicyPage } from "../src/pages/runtime/RuntimePolicyPage";
import { RuntimeEnforcePage } from "../src/pages/runtime/RuntimeEnforcePage";
import { SOURCE, mockApi, renderAt } from "./helpers";

const STATUS = Object.values(
  import.meta.glob("../../../contracts/examples/runtime-status.json", { eager: true, import: "default" }),
)[0] as RuntimeStatus;

it.each([
  ["not_connected", "미연결"],
  ["error", "상태 읽기 오류"],
  ["unknown", "현재 상태 미확인"],
  ["enforce", "집행 모드 (차단 실측과 별도)"],
  ["monitor", "감시 모드"],
  ["monitor_only", "감시 전용 모드"],
  ["mixed", "혼합 모드 (정책별 확인)"],
  ["future_mode", "현재 상태 미확인"],
])("외부 Tetragon 상태 %s를 한국어로 표시한다", async (value, text) => {
  const status = structuredClone(STATUS);
  status.policy.external_enforcement = value;
  mockApi({ "/api/runtime/status": { item: status, source: SOURCE } });
  renderAt("/runtime/policy", "/runtime/policy", <RuntimePolicyPage />);
  expect(await screen.findByText(`외부 집행 (Tetragon): ${text}`)).toBeTruthy();
  expect(screen.queryByText(/차단 중/)).toBeNull();
});

it("연결한 Lab 폴더가 비어 있으면 파일 없음으로 표시한다", async () => {
  mockApi({ "/api/runtime/lab-report": { item: { state: "missing", report: null,
    configured_path: "/srv/serving/observation/lab-reports" }, source: SOURCE } });
  renderAt("/runtime/enforce/lab", "/runtime/enforce/:sub", <RuntimeEnforcePage />);
  expect(await screen.findByText("lab 보고서 파일을 찾지 못했습니다.")).toBeTruthy();
  expect(screen.queryByText(/Lab 보고서 미설정/)).toBeNull();
});

it("과거 Lab 결과의 회차·환경·시작/완료 시각과 현재 상태와의 구분을 표시한다", async () => {
  mockApi({ "/api/runtime/lab-report": { item: { state: "ok", report: {
    run_id: "old-lab-run", context: "lab-context", namespace: "test-target",
    started_at: "2020-01-01T00:00:00Z", finished_at: "2020-01-01T00:01:00Z",
    overall: "partial", cases: [],
  } }, source: SOURCE } });
  renderAt("/runtime/enforce/lab", "/runtime/enforce/:sub", <RuntimeEnforcePage />);
  expect(await screen.findByText("lab-context · test-target")).toBeTruthy();
  expect(screen.getByText("old-lab-run")).toBeTruthy();
  expect(screen.getByText("시작")).toBeTruthy();
  expect(screen.getByText("완료")).toBeTruthy();
  expect(screen.getAllByText(/2020/).length).toBe(2);
  expect(screen.getByText(/시험 당시의 결과입니다. 현재 차단 여부는 별도로 확인하세요/)).toBeTruthy();
});

it.each(["within", "within configured period"])("정책 기간 결과 %s를 한글로 표시한다", async result => {
  const status = structuredClone(STATUS);
  status.policy.validity_items = [{ item: "period", state: "valid", result }];
  mockApi({ "/api/runtime/status": { item: status, source: SOURCE } });
  renderAt("/runtime/policy", "/runtime/policy", <RuntimePolicyPage />);
  expect(await screen.findByText("유효기간 내")).toBeTruthy();
});

it.each([
  ["not_revoked", "ok", "폐기 목록 확인됨 · 해당 정책 폐기 없음"],
  ["REVOCATIONS_NOT_FOUND", "unknown", "폐기 목록 파일 없음"],
  ["REVOCATIONS_READ_ERROR", "unknown", "폐기 목록 읽기 오류"],
])("폐기 목록 결과 %s를 구분한다", async (result, state, text) => {
  const status = structuredClone(STATUS);
  status.policy.validity_items = [{ item: "revocation", state, result }];
  mockApi({ "/api/runtime/status": { item: status, source: SOURCE } });
  renderAt("/runtime/policy", "/runtime/policy", <RuntimePolicyPage />);
  expect(await screen.findByText(text)).toBeTruthy();
});


it("AWS Lab 사례 ID와 미확인 판정을 해당 회차 환경·시각과 함께 표시한다", async () => {
  mockApi({ "/api/runtime/lab-report": { item: { state: "ok", report: {
    run_id: "aws-acceptance-20200101T000000Z-1", context: "byul-aws-lab", namespace: "serving-lab",
    started_at: "2020-01-01T00:00:00Z", finished_at: "2020-01-01T00:01:00Z", overall: "unknown",
    cases: [{ id: "AWS-20", title: "보호 파일 읽기 차단", status: "unknown", summary: "근거 부족·미확인", evidence: [],
      limitation: null, note: "AWS · vllm · 선택 사례의 해당 회차 결과만 표시" }],
  } }, source: SOURCE } });
  renderAt("/runtime/enforce/lab", "/runtime/enforce/:sub", <RuntimeEnforcePage />);
  expect(await screen.findByText("AWS-20 · 보호 파일 읽기 차단")).toBeTruthy();
  expect(screen.getByText("byul-aws-lab · serving-lab")).toBeTruthy();
  expect(screen.getByText("근거 부족·미확인")).toBeTruthy();
  expect(screen.getAllByText(/2020/).length).toBeGreaterThanOrEqual(2);
  expect(screen.getByText(/시험 당시의 결과입니다. 현재 차단 여부는 별도로 확인하세요/)).toBeTruthy();
});

it.each([[0, "0"], [undefined, "미수집"], [3, "3"]])(
  "감사 수집 카운터에서 vLLM의 %s와 KV 카운터를 구별한다", async (errors, display) => {
  const { RuntimeObservePage } = await import("../src/pages/runtime/RuntimeObservePage");
  const status = structuredClone(STATUS);
  status.collectors = [{
    ...status.collectors[0], source: "engine_audit_health",
    detail: { kind: "engine_audit_health", dropped_spans: 7, active_writers: 1,
      kv_prefix_omitted: 0, kv_resource_omitted: 3, kv_hook_errors: 2, vllm_hook_errors: errors, sglang_hook_errors: errors },
  }];
  mockApi({ "/api/runtime/status": { item: status, source: SOURCE } });
  renderAt("/runtime/observe/collectors", "/runtime/observe/:sub", <RuntimeObservePage />);
  expect(await screen.findByText(/KV 출처 표 누락 0 · 자원 누락 3/)).toBeTruthy();
  expect(screen.getByText(/KV 훅 오류 2 · 설치 오류 미수집/)).toBeTruthy();
  expect(screen.getByText(`vLLM 감사 훅 오류 ${display}`)).toBeTruthy();
  expect(screen.getByText(`SGLang 감사 훅 오류 ${errors ?? "미수집"}`)).toBeTruthy();
  expect(screen.getByText("engine_audit_health").closest("tr")?.textContent).toContain("누락된 감사 구간 7 · 보고 중인 작성자 1");
});

it("수집 상태를 번역하고 오류 원문은 반출 역할만 펼칠 수 있다", async () => {
  const { __setAuthForTest } = await import("../src/api/auth");
  const { RuntimeObservePage } = await import("../src/pages/runtime/RuntimeObservePage");
  const status = structuredClone(STATUS);
  status.collectors = [
    { ...status.collectors[0], detail: null, source: "engine_health", state: "ok", last_error: null },
    { ...status.collectors[0], detail: null, source: "engine_info", state: "stale", last_error: "synthetic diagnostic" },
  ];
  __setAuthForTest({ status: "signed_in", user: { id: "fixture", role: "viewer", must_change: false,
    default_password: false, password_change_required: false } });
  try {
    mockApi({ "/api/runtime/status": { item: status, source: SOURCE } });
    renderAt("/runtime/observe/collectors", "/runtime/observe/:sub", <RuntimeObservePage />);
    expect(await screen.findByText("엔진 상태")).toBeTruthy();
    expect(screen.getByText("정상", { selector: "span[title=ok]" })).toBeTruthy();
    expect(screen.getByText("오래됨", { selector: "span[title=stale]" })).toBeTruthy();
    expect(screen.getByText("최근 수집 기록이 오래됐습니다.")).toBeTruthy();
    expect(screen.queryByText("synthetic diagnostic")).toBeNull();
  } finally {
    __setAuthForTest({ status: "loading" });
  }
});


it("감사 사용량과 저널 보관 설정을 수집 상태에 표시한다", async () => {
  const { RuntimeObservePage } = await import("../src/pages/runtime/RuntimeObservePage");
  const status = structuredClone(STATUS);
  status.collectors = [
    { ...status.collectors[0], source: "engine_audit_health", detail: {
      kind: "engine_audit_health", dropped_spans: 0, active_writers: 1,
      audit_storage_bytes: 1048576, rotation_profiles: [{ max_bytes: 33554432, backup_count: 3 }],
    } },
    { ...status.collectors[0], source: "record_retention", detail: {
      kind: "record_retention", mode: "enforce", max_age_days: 7, max_bytes: 5368709120,
      current_bytes: 2048, total_bytes: 4096, over_size_limit: false, removable_lines: 0,
      holds_state: "ok", holds_error: null, errors: [], last_deletion: null,
    } },
  ];
  mockApi({ "/api/runtime/status": { item: status, source: SOURCE } });
  renderAt("/runtime/observe/collectors", "/runtime/observe/:sub", <RuntimeObservePage />);
  expect(await screen.findByText(/감사 폴더 사용량 1.0 MiB · 회전 32.0 MiB · 보관본 3개/)).toBeTruthy();
  expect(screen.getByText(/삭제 적용 · 7일\/5.00 GiB · 저널 사용량 2.0 KiB/)).toBeTruthy();
});


it("viewer 응답에서 상세 배열이 생략돼도 수집 상태를 연다", async () => {
  const { __setAuthForTest } = await import("../src/api/auth");
  const { RuntimeObservePage } = await import("../src/pages/runtime/RuntimeObservePage");
  const status = structuredClone(STATUS);
  status.collectors = [
    { ...status.collectors[0], source: "record_retention", detail: {
      kind: "record_retention", mode: "enforce", last_deletion: null, max_age_days: 7,
      max_bytes: 5368709120, total_bytes: 2048, removable_lines: 0,
    } as RuntimeStatus["collectors"][number]["detail"] },
    { ...status.collectors[0], source: "observation_feed_tetragon", detail: {
      kind: "observation_feed", rejected: 1, corrupt_lines_total: 1,
    } as RuntimeStatus["collectors"][number]["detail"] },
  ];
  __setAuthForTest({ status: "signed_in", user: { id: "fixture", role: "viewer", must_change: false,
    default_password: false, password_change_required: false } });
  try {
    mockApi({ "/api/runtime/status": { item: status, source: SOURCE } });
    renderAt("/runtime/observe/collectors", "/runtime/observe/:sub", <RuntimeObservePage />);
    expect(await screen.findByText("기록 보존", { exact: true })).toBeTruthy();
    expect(screen.getByText("Tetragon 행위 관측", { exact: true })).toBeTruthy();
  } finally {
    __setAuthForTest({ status: "loading" });
  }
});

it("감사 상세 응답이 없으면 오류 없음과 구분한다", async () => {
  const { RuntimeObservePage } = await import("../src/pages/runtime/RuntimeObservePage");
  const status = structuredClone(STATUS);
  status.collectors = [{ ...status.collectors[0], source: "engine_audit_health", detail: null }];
  mockApi({ "/api/runtime/status": { item: status, source: SOURCE } });
  renderAt("/runtime/observe/collectors", "/runtime/observe/:sub", <RuntimeObservePage />);
  const row = (await screen.findByText("engine_audit_health")).closest("tr")!;
  expect(screen.getByText("엔진 감사 상세 미수집").closest("details")).toBeNull();
  expect(row.textContent).not.toContain("관측 없음");
});

it("이력 저장소 정보와 해시를 제외한 조회용 응답도 정책 화면에서 표시한다", async () => {
  const viewer = Object.values(import.meta.glob("./fixtures/runtime-viewer-api.json", {
    eager: true, import: "default",
  }))[0] as Record<string, unknown>;
  mockApi(viewer);
  renderAt("/runtime/policy", "/runtime/policy", <RuntimePolicyPage />);
  expect(await screen.findByText("저장 상태 미제공")).toBeTruthy();
  expect(screen.getByText("읽기 완료")).toBeTruthy();
  expect(screen.queryByText("저장 정상")).toBeNull();
});

it("shows the bundle and reported features independently of live deployment validation", async () => {
  const status = structuredClone(STATUS);
  Object.assign(status.policy, { bundle_id: "bundle-id-19", tested_combination: false,
    feature_switches: { tools: true, structured_output: false, multimodal: false } });
  mockApi({ "/api/runtime/status": { item: status, source: SOURCE } });
  renderAt("/runtime/policy", "/runtime/policy", <RuntimePolicyPage />);
  expect(await screen.findByText("bundle-id-19")).toBeTruthy();
  expect(screen.getByText("사전 시험 대상 밖")).toBeTruthy();
  expect(screen.getByText("허용")).toBeTruthy();
  expect(screen.getAllByText("금지")).toHaveLength(2);
});

it.each([
  [false, "무결성 확인 필요"],
  [null, "무결성 미확인"],
  [true, "무결성 일치"],
] as const)("수집 성공과 별도로 파일 검사 결과 %s를 펼치지 않아도 표시한다", async (intact, label) => {
  const { RuntimeObservePage } = await import("../src/pages/runtime/RuntimeObservePage");
  const status = structuredClone(STATUS);
  status.collectors = [{
    ...status.collectors[0], source: "asset_integrity", state: "ok",
    detail: {
      kind: "asset_integrity", intact, total: 1, match: intact ? 1 : 0,
      changed: intact === false ? 1 : 0, missing: 0, unreadable: 0, symlink: 0,
      extra_files: null, extra_symlinks: null, walk_errors: null, limit: null,
    },
  }];
  mockApi({ "/api/runtime/status": { item: status, source: SOURCE } });
  renderAt("/runtime/observe/collectors", "/runtime/observe/:sub", <RuntimeObservePage />);
  expect(await screen.findByText(label)).toBeTruthy();
  expect(screen.getByText("수집 상태", { selector: "th" })).toBeTruthy();
});

it("Hubble 드롭만으로 정책 차단이나 Lab 통과를 표시하지 않는다", async () => {
  const status = structuredClone(STATUS);
  status.observations.real_hubble_dropped = 3;
  mockApi({
    "/api/runtime/status": { item: status, source: SOURCE },
    "/api/runtime/lab-report": { item: { state: "not_configured", report: null }, source: SOURCE },
  });
  renderAt("/runtime/enforce/cilium", "/runtime/enforce/:sub", <RuntimeEnforcePage />);
  expect(await screen.findByText("Hubble 드롭 3건 (모든 원인)")).toBeTruthy();
  expect(screen.queryByText(/차단 근거 있음|L-02 통과/)).toBeNull();
});
