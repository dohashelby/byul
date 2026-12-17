import { fireEvent, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { mockApi, renderAt } from "./helpers";
import { FullReport, markText, primaryFailureReason, primaryPassReason } from "../src/pages/ReportView";
import { ReportConsole } from "../src/components/spatial/UpdateConsole";
import { unfinishedBadge, v3Category, v3PassReason } from "../src/lib/reportCategory";
import type { ReportCheck, ReportView } from "../src/api/types";

const side = (security: string) => ({ result_id: "RES-01M598RQXY78K2P5F8YDVJB902", result_revision: 1, security, functional: "PASS", performance: "UNKNOWN", verification_level: "EXAMPLE", reasons: [] as string[] });
const SUP_REASON = "security: FAIL because code_selection_confirmed_violations nonempty (observed code_selection_confirmed_violations=[{'field': 'mm_processor_kwargs.code_revision'}])";

const check = (id: string, over: Partial<ReportCheck>): ReportCheck => ({
  check_id: id,
  area: "REQ",
  purpose: "요청·대상 접근 권한",
  question: `${id} 질문 <b>굵게</b>?`,
  review_order: "reference_baseline_first",
  impact: null,
  applicability: "APPLICABLE",
  selected: true,
  headline: "PASS",
  single: null,
  baseline: side("PASS"),
  candidate: side("PASS"),
  comparison: "NO_CHANGE",
  functional_comparison: "NO_CHANGE",
  comparison_reasons: [],
  evidence_source: "automated",
  marks: [],
  ...over,
});

const report: ReportView = {
  report_id: "RPT-01M598RR3HPSJNHA1MENFA6P75",
  revision: 1,
  content_sha256: "a".repeat(64),
  created_at: "2026-10-25T00:00:00Z",
  mode: "update",
  data_origin: "EXAMPLE",
  official: false,
  policy_status: "DRAFT",
  pack_review_status: "DRAFT",
  unofficial_reasons: ["POLICY_DRAFT", "PACK_DRAFT", "EXAMPLE_DATA"],
  overall: "FAIL",
  counts: { selected: 3, fail: 2, unknown: 1, pass: 0, not_applicable: 0, manual_required: 1, not_selected: 0, regressed: 1 },
  incomplete_areas: ["OBS"],
  focus: { regressed: ["REQ-01"], fail: ["REQ-02"], unknown: ["REQ-03"] },
  failures: { confirmed: ["REQ-01", "REQ-02"], unverified: [], unverified_by_reason: {}, pass_with_reasons: {}, violations_below_high: [] },
  verdict_version: null,
  by_area: [{ name: "REQ", security: "FAIL", inventory_complete: true }],
  by_purpose: [{ name: "요청·대상 접근 권한", security: "FAIL", inventory_complete: true }],
  evidence_counts: { REQ: { manual: 1, automated: 2, not_run: 0 } },
  limitations: ["정책 DRAFT: 공식 아님", "관측 수집 중단으로 일부 점검 미확인"],
  manual_required: ["REQ-03"],
  not_selected: [],
  approval: null,
  inputs_manifest: [],
  checks: [
    check("REQ-01", { headline: "FAIL", candidate: { ...side("FAIL"), reasons: [SUP_REASON] }, comparison: "REGRESSED", marks: [{ kind: "exception", status: "EXPIRED", reason: "임시", expires_at: "2026-10-01T00:00:00Z" }] }),
    check("REQ-02", { headline: "FAIL", baseline: side("FAIL"), candidate: side("FAIL"), comparison: "STILL_FAILING", marks: [{ kind: "manual_declared" }] }),
    check("REQ-03", { headline: "UNKNOWN", baseline: side("UNKNOWN"), candidate: side("UNKNOWN"), comparison: "UNKNOWN", evidence_source: null, marks: [{ kind: "gap", value: "NO_EXECUTOR" }, { kind: "tested_while_undetermined" }] }),
  ],
};

describe("검증 보고서 화면", () => {
  it("종합 판정 다음에 우선 확인할 점검을 두고 근거를 연결한다", () => {
    const selected: string[] = [];
    const { container } = renderAt("/update/results", "/update/results", <FullReport report={report} rawChecks={null} selected={null} onSelect={(id) => { if (id) selected.push(id); }} />);
    const text = container.textContent!;
    expect(text.indexOf("종합 보안 판정")).toBeLessThan(text.indexOf("먼저 확인할 점검"));
    expect(text.indexOf("먼저 확인할 점검")).toBeLessThan(text.indexOf("주요 결과"));
    fireEvent.click(screen.getByRole("button", { name: /^REQ-01 · 기준 충족 → 후보 미충족/ }));
    expect(selected).toEqual(["REQ-01"]);
  });

  it("상단 배지 없이 원본 한계와 자동 실행 건수를 표시한다", async () => {
    mockApi({});
    const { container } = renderAt("/update/results", "/update/results", <FullReport report={report} rawChecks={null} selected="REQ-01" onSelect={() => {}} />);
    expect(screen.queryByLabelText("보고서 자료 등급과 공식 상태")).toBeNull();
    expect(screen.queryByText("비공식 보고서")).toBeNull();
    expect(screen.getByText("정책 DRAFT: 공식 아님")).toBeTruthy();
    expect(container.textContent).toContain("자동 실행 2");
    expect(container.textContent).not.toContain("자동 측정");
    expect(screen.getByText("위험 1건")).toBeTruthy();
    expect(screen.getByText("관측 수집 중단으로 일부 점검 미확인")).toBeTruthy();
    expect(screen.getByText("미충족 1건")).toBeTruthy();
    expect(screen.getByText("미확인 1건")).toBeTruthy();
    expect(screen.getByText("점검 목록 미완결: OBS")).toBeTruthy();
    // 이전(v1) 보고서는 binary-v2 나눔 문구 없이 이전처럼 보인다
    expect(container.textContent).not.toContain("PASS 미입증");
    expect(container.textContent).toContain("PASS 충족 · FAIL 미충족 · UNKNOWN 미확인");
    // 질문은 텍스트로만 들어간다
    expect(document.querySelector("b")).toBeNull();
    expect(screen.getAllByText("REQ-01 질문 <b>굵게</b>?").length).toBeGreaterThan(0);
  });

  it("혼합 자료의 측별 완료·중단과 실측을 구분한다", () => {
    mockApi({});
    const checks = [...report.checks];
    checks[0] = { ...checks[0], baseline: { ...side("PASS"), execution_status: "COMPLETED", data_origin: "MEASURED",
      evidence_ref: { kind: "EVD", id: "EVD-fixture", revision: 1, sha256: "c".repeat(64) } },
      candidate: { ...side("FAIL"), execution_status: "ABORTED", data_origin: "DECLARED" } };
    renderAt("/update/results", "/update/results", <FullReport report={{ ...report, checks }} rawChecks={null}
      selected="REQ-01" onSelect={() => {}} />);
    const baseline = screen.getByRole("article", { name: "비교 기준 환경" });
    const candidate = screen.getByRole("article", { name: "업데이트 후보 환경" });
    expect(baseline.textContent).toContain("실측 완료 1건");
    expect(candidate.textContent).toContain("실측 완료 0건");
    expect(candidate.textContent).toContain("중단 1");
  });

  it("과거 판정은 유지하고 근거 부족을 안내하며 기술 사유와 원본 행을 열 수 있다", () => {
    mockApi({});
    renderAt("/update/results", "/update/results", <FullReport report={report} rawChecks={{ "REQ-01": { original: "raw-value" } }} selected="REQ-01" onSelect={() => {}} />);
    const drawer = within(screen.getByLabelText("상세"));
    expect(drawer.getByText("업데이트 후보의 세부 판정 근거를 설명할 수 있는 관측 기록이 없습니다.")).toBeTruthy();
    const details = drawer.getByText("상세 근거").closest("details")!;
    expect(details.open).toBe(false);
    fireEvent.click(drawer.getByText("상세 근거"));
    expect(details.textContent).toContain(SUP_REASON);
    fireEvent.click(drawer.getByRole("tab", { name: "RPT 원본 행" }));
    expect(drawer.getByRole("tabpanel").textContent).toContain("raw-value");
  });

  it.each(["REGRESSED", "NOT_COMPARABLE"] as const)("SUP-08의 로드 근거와 비교 상태를 표시한다 (%s)", (comparison) => {
    mockApi({});
    const row = check("SUP-08", {
      headline: "FAIL", comparison,
      candidate: { ...side("FAIL"), data_origin: "MEASURED", finding: {
        code: "forbidden_code_revision_imported", field: "mm_processor_kwargs.code_revision", revision: "recorded-revision",
      } },
    });
    const update = { ...report, checks: [row], targets: {
      baseline: { name: "vllm", version: "0.7.0" },
      candidate: { name: "vllm", version: "0.30.0" },
    } };
    renderAt("/update/results", "/update/results", <FullReport report={update} rawChecks={null} selected="SUP-08" onSelect={() => {}} />);
    const drawer = within(screen.getByLabelText("상세"));
    expect(within(drawer.getByText("비교 기준 · vLLM 0.7.0").parentElement!).getByText("보안 충족")).toBeTruthy();
    expect(within(drawer.getByText("업데이트 후보 · vLLM 0.30.0").parentElement!).getByText("보안 미충족")).toBeTruthy();
    const heading = comparison === "REGRESSED"
      ? "기준 판정은 보안 충족, 후보 실측에서 요청에 지정한 코드가 로드됨"
      : "업데이트 후보 vLLM 0.30.0 · 요청에 지정한 코드가 실제로 로드됨";
    expect(drawer.getByRole("heading", { name: heading })).toBeTruthy();
    if (comparison === "NOT_COMPARABLE") expect(drawer.getByText(/비교 조건을 충족하지 못했으며/)).toBeTruthy();
    const details = drawer.getByText("상세 근거").closest("details")!;
    expect(details.open).toBe(false);
    expect(details.textContent).toContain("recorded-revision");
    expect(drawer.getByText(/기준 vLLM 0.7.0은 보안 충족으로 기록됐습니다/)).toBeTruthy();
    expect(screen.getByText(`보안 비교에서 변화가 확인된 점검 ${comparison === "REGRESSED" ? 1 : 0}건`)).toBeTruthy();
    expect(drawer.getByText(/로드 기록과 저장된 모듈의 해시가 일치했습니다/)).toBeTruthy();
  });

  it("단일 보고서에서도 누락과 미확인 관측을 표시한다", () => {
    mockApi({});
    const row = check("SUP-03", {
      headline: "UNKNOWN", baseline: null, candidate: null,
      single: { ...side("UNKNOWN"), functional: "UNKNOWN", missing_observations: ["selected_template_sha256"],
        unverified_observations: ["template_consumer_verified"], decisions: (["security", "functional"] as const).map((axis) => ({
          axis, verdict: "UNKNOWN", observations: [], unmet: [],
          missing: ["selected_template_sha256"], policy_missing: ["internal_policy_key"], limits: ["no_pass_rule"],
        })) },
    });
    const audit = { ...report, mode: "audit", checks: [row], targets: { single: { name: "sglang", version: "0.5.1" } } };
    renderAt("/update/results", "/update/results", <FullReport report={audit} rawChecks={null} selected="SUP-03" onSelect={() => {}} />);
    const drawer = within(screen.getByLabelText("상세"));
    expect(drawer.getByText("검증 대상 · SGLang 0.5.1")).toBeTruthy();
    expect(drawer.getByText("보안 미확인")).toBeTruthy();
    expect(drawer.getByText(/수집 기록이 빠진 관측은 선택된 템플릿의 해시입니다/)).toBeTruthy();
    expect(drawer.getByText(/템플릿의 실제 소비 확인입니다/)).toBeTruthy();
    expect(drawer.getAllByText(/선택된 템플릿의 해시입니다/)).toHaveLength(1);
    expect(drawer.getAllByText(/보안·기능 — 이 축의 충족을 확인할 판정 규칙이 없습니다/)).toHaveLength(1);
    expect(drawer.getByText(/필요한 정책 설정값 1개/)).toBeTruthy();
    expect(drawer.getByText("상세 근거").closest("details")?.textContent).toContain("internal_policy_key");
  });

  it("평문 API 요청의 관측과 미확인 범위를 함께 표시한다", () => {
    mockApi({});
    const row = check("PLT-08", {
      headline: "FAIL", baseline: null, candidate: null,
      single: { ...side("FAIL"), data_origin: "MEASURED", finding: { code: "forbidden_plaintext_succeeded" },
        unverified_observations: ["api_transport_scope_complete"] },
    });
    const audit = { ...report, mode: "audit", checks: [row] };
    renderAt("/update/results", "/update/results", <FullReport report={audit} rawChecks={null} selected="PLT-08" onSelect={() => {}} />);
    const drawer = within(screen.getByLabelText("상세"));
    expect(drawer.getByRole("heading", { name: "평문 연결이 금지된 구간에서 API 요청이 성공함" })).toBeTruthy();
    expect(drawer.getByText(/평문 HTTP 요청을 보냈고, API가 정상 응답했습니다/)).toBeTruthy();
    expect(drawer.getByText(/대상 API 전송 구간 전체의 관측입니다/)).toBeTruthy();
  });

  it("예시 측의 판정은 표시하고 실측 확인 문구는 표시하지 않는다", () => {
    mockApi({});
    const row = check("PLT-08", { headline: "FAIL",
      baseline: { ...side("PASS"), data_origin: "MEASURED" },
      candidate: { ...side("FAIL"), data_origin: "EXAMPLE", finding: { code: "forbidden_plaintext_succeeded" } },
    });
    renderAt("/update/results", "/update/results", <FullReport report={{ ...report, checks: [row] }}
      rawChecks={null} selected="PLT-08" onSelect={() => {}} />);
    const drawer = within(screen.getByLabelText("상세"));
    const summary = within(drawer.getByRole("heading", { name: "판정 요약" }).closest("section")!);
    expect(summary.getByTitle("MEASURED")).toBeTruthy();
    expect(summary.getByText("예시")).toBeTruthy();
    expect(drawer.getByText("보안 미충족")).toBeTruthy();
    expect(drawer.queryByRole("heading", { name: /평문 연결이 금지된 구간에서 API 요청이 성공함/ })).toBeNull();
  });

  it("기존 전용 문구가 없는 점검도 축별 관측과 미확인 조건을 표시한다", () => {
    mockApi({});
    const row = check("REQ-01", {
      baseline: null, candidate: null, single: { ...side("PASS"), decisions: [
        { axis: "security", verdict: "PASS", criterion: "시험 대상에 보호 정책이 적용된다.",
          observations: [{ key: "routes_tested", kind: "count", value: 2, operators: ["nonempty"] },
            { key: "unknown_technical_key", kind: "recorded" }],
          missing: [], unmet: [], policy_missing: [], limits: [] },
        { axis: "performance", verdict: "UNKNOWN", observations: [], missing: [], unmet: [],
          policy_missing: [], limits: ["cpu_performance_unverified"] },
      ] },
    });
    renderAt("/update/results", "/update/results", <FullReport report={{ ...report, mode: "audit", checks: [row] }} rawChecks={null} selected="REQ-01" onSelect={() => {}} />);
    const drawer = within(screen.getByLabelText("상세"));
    expect(drawer.getByRole("heading", { name: "검증 대상 · 보안 충족 근거" })).toBeTruthy();
    expect(drawer.getByText(/실제로 시험한 요청 경로 · 2건 기록 · 항목이 기록됨/)).toBeTruthy();
    expect(drawer.getByText("성능 — 이 CPU 비교에서는 성능을 검증하지 않았습니다.")).toBeTruthy();
    const details = drawer.getByText("상세 근거").closest("details")!;
    expect(details.open).toBe(false);
    expect(details.textContent).toContain("unknown_technical_key");
    expect(Array.from(drawer.getByText(/실제로 시험한 요청 경로/).closest("ul")!.children)
      .every((item) => !item.textContent?.includes("unknown_technical_key"))).toBe(true);
  });

  it.each([
    ["REQ-03", "nonadmin_outcomes", "관리자 권한이 없는 사용자로 작업을 요청한 결과", "PASS"],
    ["PLT-06", "worker_isolation_violations", "작업 프로세스 사이에서 확인된 격리 위반", "FAIL"],
    ["OBS-06", "record_copy_inventory", "확인 대상 기록 복사본 목록", "UNKNOWN"],
  ] as const)("새 한국어 관측명을 기본 화면에 표시하고 키는 상세 근거에 둔다 (%s)", (id, key, name, verdict) => {
    mockApi({});
    const row = check(id, {
      headline: verdict, baseline: null, candidate: null,
      single: { ...side(verdict), decisions: [{
        axis: "security", verdict, observations: verdict === "UNKNOWN" ? [] : [{ key, kind: "count", value: 1 }],
        missing: verdict === "UNKNOWN" ? [key] : [], unmet: [], policy_missing: [], limits: [],
      }] },
    });
    renderAt("/update/results", "/update/results", <FullReport report={{ ...report, mode: "audit", checks: [row] }} rawChecks={null} selected={id} onSelect={() => {}} />);
    const drawer = within(screen.getByLabelText("상세"));
    const basic = drawer.getByText(name, { exact: false, selector: "li" });
    expect(basic.textContent).not.toContain(key);
    const details = drawer.getByText("상세 근거").closest("details")!;
    expect(details.open).toBe(false);
    expect(details.textContent).toContain(key);
  });

  it("미확인 점검을 충족처럼 보이게 하지 않는다", () => {
    mockApi({});
    renderAt("/update/results", "/update/results", <FullReport report={report} rawChecks={null} selected={null} onSelect={() => {}} />);
    const unknownGroup = screen.getByText("미확인 1건").closest("section")!;
    expect(within(unknownGroup).queryByText("보안 충족")).toBeNull();
    expect(within(unknownGroup).getAllByText("보안 미확인").length).toBe(2); // 기준·후보
    expect(within(unknownGroup).queryByText("증거 부족")).toBeNull();
  });

  it("양쪽 미충족의 원인과 위반 확인을 각 버전에서 표시한다", () => {
    mockApi({});
    const notRun = check("REQ-01", {
      headline: "FAIL", comparison: "UNKNOWN",
      baseline: { ...side("FAIL"), security_failure_tags: ["NOT_RUN", "INSUFFICIENT_EVIDENCE"] },
      candidate: { ...side("FAIL"), security_failure_tags: ["ABORTED", "CONDITIONS_UNMET", "NO_PASS_RULE"] },
    });
    const violation = check("REQ-02", {
      headline: "FAIL", comparison: "NOT_COMPARABLE",
      candidate: { ...side("FAIL"), security_failure_tags: ["CONFIRMED_VIOLATION"] },
    });
    renderAt("/update/results", "/update/results", <FullReport report={{
      ...report, security_verdict_version: "binary-v1", checks: [notRun, violation],
      counts: { ...report.counts, selected: 2, fail: 2, unknown: 0, regressed: 0 },
      focus: { regressed: [], fail: ["REQ-01", "REQ-02"], unknown: [] },
    }} rawChecks={null} selected="REQ-01" onSelect={() => {}} />);

    const baseline = within(screen.getByRole("article", { name: "비교 기준 환경" }));
    const candidate = within(screen.getByRole("article", { name: "업데이트 후보 환경" }));
    expect(baseline.getByText(/보안 미충족 사유별 집계/).textContent).toContain("미실행 1건");
    expect(baseline.queryByText(/위반 확인/)).toBeNull();
    expect(candidate.getByText(/보안 미충족 사유별 집계/).textContent).toContain("위반 확인 1건");

    const drawer = within(screen.getByLabelText("상세"));
    const baselineCard = within(drawer.getByText("비교 기준 · 엔진 정보 없음").parentElement!);
    const candidateCard = within(drawer.getByText("업데이트 후보 · 엔진 정보 없음").parentElement!);
    expect(baselineCard.getByText("보안 미충족")).toBeTruthy();
    expect(baselineCard.getByText("증거 부족")).toBeTruthy();
    expect(baselineCard.getByText("미실행")).toBeTruthy();
    expect(candidateCard.getByText("실행 중단")).toBeTruthy();
    expect(candidateCard.getByText("조건 미충족")).toBeTruthy();
    expect(candidateCard.getByText("PASS 규칙 미정의")).toBeTruthy();
    expect(candidateCard.queryByText("위반 확인")).toBeNull();
    expect(screen.getByText("보안 비교에서 변화가 확인된 점검 0건")).toBeTruthy();
  });

  // binary-v2(2026-12-04 결정): 보안 PASS/FAIL만, FAIL은 위반 확인과 PASS 미입증(대표 사유)으로 나눈다.
  const v2Side = (security: string, tags: NonNullable<ReportCheck["candidate"]>["security_failure_tags"] = []) =>
    ({ ...side(security), security_failure_tags: tags });
  const v2Report: ReportView = {
    ...report,
    verdict_version: "binary-v2",
    security_verdict_version: "binary-v1",
    counts: { selected: 4, fail: 3, unknown: 0, pass: 1, not_applicable: 0, manual_required: 0, not_selected: 0, regressed: 1 },
    focus: { regressed: ["REQ-01"], fail: ["REQ-02"], unknown: [] },
    failures: { confirmed: ["REQ-01", "REQ-02"], unverified: ["REQ-03"], unverified_by_reason: { INSUFFICIENT_EVIDENCE: ["REQ-03"] }, pass_with_reasons: {}, violations_below_high: [] },
    manual_required: [],
    checks: [
      check("REQ-01", { headline: "FAIL", baseline: v2Side("PASS"), candidate: v2Side("FAIL", ["CONFIRMED_VIOLATION"]),
        comparison: "REGRESSED", functional_comparison: null }),
      check("REQ-02", { headline: "FAIL", baseline: v2Side("FAIL", ["CONFIRMED_VIOLATION"]),
        candidate: v2Side("FAIL", ["CONFIRMED_VIOLATION"]), comparison: "STILL_FAILING", functional_comparison: null }),
      // 화면은 기능·성능 값이 남아 있어도(서버가 지웠어야 함) 보이지 않는다.
      check("REQ-03", { headline: "FAIL", baseline: v2Side("PASS"), candidate: v2Side("FAIL", ["INSUFFICIENT_EVIDENCE", "NOT_RUN"]),
        comparison: "NOT_COMPARABLE", comparison_reasons: ["CANDIDATE_SECURITY_UNVERIFIED"], functional_comparison: "NO_CHANGE" }),
      check("REQ-04", { headline: "PASS", baseline: v2Side("PASS"), candidate: v2Side("PASS"), functional_comparison: null }),
    ],
  };

  it("종합 판정에서 미입증·위반 확인을 각각 필터링하고 변화별 근거를 연다", () => {
    let selected: string | null = null;
    renderAt("/update/results", "/update/results", <FullReport report={v2Report} rawChecks={null} selected={null} onSelect={id => {selected = id;}} />);
    fireEvent.click(screen.getByRole("button", {name:"PASS 미입증 1건 점검 보기"}));
    expect(screen.getByRole("heading",{name:"점검별 판정 1 / 4건"})).toBeTruthy();
    expect(screen.getByRole("button",{name:/^REQ-03 · PASS 미입증 ·/})).toBeTruthy();
    fireEvent.click(screen.getByRole("button", {name:"위반 확인 2건 점검 보기"}));
    expect(screen.getByRole("heading",{name:"점검별 판정 2 / 4건"})).toBeTruthy();
    expect(screen.queryByRole("button",{name:/^REQ-03 · PASS 미입증 ·/})).toBeNull();
    fireEvent.click(screen.getByRole("button", {name:"충족 → 미충족 1건"}));
    fireEvent.click(screen.getByRole("button", {name:/^REQ-01 · 위반 확인 ·/}));
    expect(selected).toBe("REQ-01");
    fireEvent.change(screen.getByRole("searchbox",{name:"점검 검색"}),{target:{value:"REQ-03"}});
    expect(screen.getByText("조건에 맞는 점검이 없습니다.")).toBeTruthy();
    fireEvent.click(screen.getByRole("button",{name:"필터 지우기"}));
    expect(screen.getByRole("heading",{name:"점검별 판정 4 / 4건"})).toBeTruthy();
  });

  it("binary-v2 대표 사유는 정해진 순서의 첫 태그이고, 태그 없는 FAIL은 위반 확인이다", () => {
    expect(primaryFailureReason(v2Side("FAIL", ["ABORTED", "CONDITIONS_UNMET", "NO_PASS_RULE"]))).toBe("NO_PASS_RULE");
    expect(primaryFailureReason(v2Side("FAIL", ["NOT_RUN", "INSUFFICIENT_EVIDENCE"]))).toBe("INSUFFICIENT_EVIDENCE");
    expect(primaryFailureReason(v2Side("FAIL", ["ABORTED", "CONFIRMED_VIOLATION"]))).toBe("CONFIRMED_VIOLATION");
    expect(primaryFailureReason(v2Side("FAIL"))).toBe("CONFIRMED_VIOLATION");
    expect(primaryFailureReason(v2Side("PASS"))).toBeNull();
    expect(primaryFailureReason(null)).toBeNull();
  });

  it("binary-v2 보고서는 FAIL을 위반 확인과 PASS 미입증(대표 사유별)으로 나누고 미확인 칸을 두지 않는다", () => {
    mockApi({});
    const { container } = renderAt("/update/results", "/update/results", <FullReport report={v2Report} rawChecks={null} selected={null} onSelect={() => {}} />);
    expect(screen.getByText("위험 1건")).toBeTruthy();
    expect(screen.getByText("위반 확인 1건")).toBeTruthy();
    expect(screen.queryByText("미충족 1건")).toBeNull();
    expect(screen.queryByText(/^미확인 \d+건/)).toBeNull();
    const unverified = screen.getByText("PASS 미입증 · 증거 부족 1건").closest("section")!;
    expect(within(unverified).getByText("REQ-03")).toBeTruthy();
    expect(within(unverified).getByText("PASS 미입증 · 대표 사유 증거 부족")).toBeTruthy();
    expect(within(unverified).getByText("위반 확인 아님", { exact: false })).toBeTruthy();
    // 기능·성능 축은 보이지 않는다
    expect(container.textContent).not.toContain("기능 충족");
    expect(container.textContent).not.toContain("성능 미확인");
    expect(container.textContent).toContain("PASS 미입증 대표 사유 · 증거 부족 1건");
    expect(container.textContent).toContain("기준 충족 → 후보 위반 확인");
    expect(container.textContent).not.toContain("UNKNOWN 미확인");
    const candidate = screen.getByRole("article", { name: "업데이트 후보 환경" });
    expect(candidate.textContent).toContain("위반 확인 2 · PASS 미입증 1");
    expect(candidate.textContent).not.toContain("미확인 0");
    expect(candidate.textContent).toContain("보안 FAIL 사유 태그별 집계");
  });

  it("binary-v2 상세는 기능 비교를 감추고 PASS 미입증 비교 사유를 보인다", () => {
    mockApi({});
    renderAt("/update/results", "/update/results", <FullReport report={v2Report} rawChecks={null} selected="REQ-03" onSelect={() => {}} />);
    const drawer = within(screen.getByLabelText("상세"));
    expect(drawer.getByText(/후보 버전의 보안 FAIL이 PASS 미입증\(위반 확인 아님\)이라 비교 결론을 내지 않았습니다/)).toBeTruthy();
    const candidateCard = within(drawer.getByText("업데이트 후보 · 엔진 정보 없음").parentElement!);
    expect(candidateCard.getByText("PASS 미입증 · 대표 사유 증거 부족")).toBeTruthy();
    expect(candidateCard.getByText("증거 부족")).toBeTruthy();
    expect(candidateCard.getByText("미실행")).toBeTruthy();
    expect(candidateCard.queryByText(/^기능/)).toBeNull();
    const details = drawer.getByText("상세 근거").closest("details")!;
    expect(details.textContent).toContain("보안 비교");
    expect(details.textContent).not.toContain("기능 비교");
  });

  // binary-v3(2026-12-09 결정): 영향도 HIGH 위반 확인만 FAIL이고, PASS에도 사유 태그가 남는다.
  type Tags = NonNullable<ReportCheck["candidate"]>["security_failure_tags"];
  const v3Side = (security: string, failure: Tags = [], reasons: Tags = []) =>
    ({ ...side(security), security_failure_tags: failure, security_reason_tags: reasons });
  // 원본 pass_with_reasons(서버)는 증거 부족도 그대로 담는다. 화면만 대표 사유가 증거 부족인 PASS를 PASS로 센다.
  const v3Report: ReportView = {
    ...v2Report,
    verdict_version: "binary-v3",
    overall: "FAIL",
    counts: { selected: 6, fail: 1, unknown: 0, pass: 5, not_applicable: 0, manual_required: 0, not_selected: 0, regressed: 1 },
    focus: { regressed: ["REQ-01"], fail: [], unknown: [] },
    failures: { confirmed: ["REQ-01"], unverified: [], unverified_by_reason: {},
      pass_with_reasons: { CONFIRMED_VIOLATION: ["REQ-02"], INSUFFICIENT_EVIDENCE: ["REQ-03", "REQ-06"], CONDITIONS_UNMET: ["REQ-05"] },
      violations_below_high: ["REQ-02"] },
    checks: [
      check("REQ-01", { headline: "FAIL", baseline: v3Side("PASS"),
        candidate: v3Side("FAIL", ["CONFIRMED_VIOLATION"], ["CONFIRMED_VIOLATION"]), comparison: "REGRESSED", functional_comparison: null }),
      check("REQ-02", { headline: "PASS", baseline: v3Side("PASS"), candidate: v3Side("PASS", [], ["CONFIRMED_VIOLATION"]),
        comparison: "NO_CHANGE", comparison_reasons: ["CANDIDATE_VIOLATION_BELOW_HIGH"], functional_comparison: null }),
      // 대표 사유가 증거 부족이면 조건 미충족이 같이 붙어 있어도 그냥 PASS다(2026-12-13 사용자 결정).
      check("REQ-03", { headline: "PASS", baseline: v3Side("PASS"), candidate: v3Side("PASS", [], ["INSUFFICIENT_EVIDENCE", "CONDITIONS_UNMET"]),
        comparison: "NO_CHANGE", comparison_reasons: ["CANDIDATE_PASS_UNVERIFIED"], functional_comparison: null }),
      check("REQ-04", { headline: "PASS", baseline: v3Side("PASS"), candidate: v3Side("PASS"), functional_comparison: null }),
      // 사유 있는 PASS(대표 사유 조건 미충족). 후보는 미실행이라 실행 상태 배지가 같이 보인다.
      check("REQ-05", { headline: "PASS", baseline: v3Side("PASS"),
        candidate: { ...v3Side("PASS", [], ["NOT_RUN", "CONDITIONS_UNMET"]), execution_status: "NOT_RUN" },
        comparison: "NO_CHANGE", comparison_reasons: ["CANDIDATE_PASS_UNVERIFIED"], functional_comparison: null }),
      // 증거 부족 PASS지만 실행이 중단됐다. 분류는 PASS, 실행 중단은 따로 보인다.
      check("REQ-06", { headline: "PASS", baseline: v3Side("PASS"),
        candidate: { ...v3Side("PASS", [], ["INSUFFICIENT_EVIDENCE", "ABORTED"]), execution_status: "ABORTED" },
        comparison: "NO_CHANGE", comparison_reasons: ["CANDIDATE_PASS_UNVERIFIED"], functional_comparison: null }),
    ],
  };

  it("binary-v3 PASS 사유는 사유 태그의 대표 사유이고, 태그 없는 PASS는 사유가 없다", () => {
    expect(primaryPassReason(v3Side("PASS", [], ["NOT_RUN", "INSUFFICIENT_EVIDENCE"]))).toBe("INSUFFICIENT_EVIDENCE");
    expect(primaryPassReason(v3Side("PASS", [], ["CONFIRMED_VIOLATION"]))).toBe("CONFIRMED_VIOLATION");
    expect(primaryPassReason(v3Side("PASS"))).toBeNull();
    expect(primaryPassReason(v3Side("FAIL", ["CONFIRMED_VIOLATION"], ["CONFIRMED_VIOLATION"]))).toBeNull();
  });

  it("binary-v3 분류: FAIL·영향 낮은 위반·사유 있는 PASS·PASS, 대표 사유가 증거 부족이면 PASS", () => {
    expect(v3Category(v3Side("FAIL", ["CONFIRMED_VIOLATION"], ["CONFIRMED_VIOLATION"]))).toBe("FAIL");
    expect(v3Category(v3Side("PASS", [], ["CONFIRMED_VIOLATION", "INSUFFICIENT_EVIDENCE"]))).toBe("BELOW_HIGH");
    expect(v3Category(v3Side("PASS", [], ["CONDITIONS_UNMET", "NOT_RUN"]))).toBe("PASS_WITH_REASON");
    expect(v3Category(v3Side("PASS", [], ["NO_PASS_RULE"]))).toBe("PASS_WITH_REASON");
    expect(v3Category(v3Side("PASS", [], ["ABORTED"]))).toBe("PASS_WITH_REASON");
    // 태그 하나만 빼는 방식이 아니다: 대표 사유가 증거 부족이면 뒤의 사유와 상관없이 PASS다.
    expect(v3Category(v3Side("PASS", [], ["INSUFFICIENT_EVIDENCE", "CONDITIONS_UNMET"]))).toBe("PASS");
    expect(v3Category(v3Side("PASS", [], ["NO_PASS_RULE", "INSUFFICIENT_EVIDENCE"]))).toBe("PASS");
    expect(v3Category(v3Side("PASS"))).toBe("PASS");
    expect(v3Category(v3Side("NOT_APPLICABLE"))).toBe("NOT_APPLICABLE");
    expect(v3Category(null)).toBeNull();
    expect(v3PassReason(v3Side("PASS", [], ["NOT_RUN", "CONDITIONS_UNMET"]))).toBe("CONDITIONS_UNMET");
    expect(v3PassReason(v3Side("PASS", [], ["INSUFFICIENT_EVIDENCE", "CONDITIONS_UNMET"]))).toBeNull();
    expect(v3PassReason(v3Side("PASS", [], ["CONFIRMED_VIOLATION"]))).toBeNull();
    // 원본 태그는 그대로다: 대표 사유 자체는 여전히 증거 부족으로 읽힌다.
    expect(primaryPassReason(v3Side("PASS", [], ["INSUFFICIENT_EVIDENCE", "CONDITIONS_UNMET"]))).toBe("INSUFFICIENT_EVIDENCE");
    // 실행 중단·미실행은 PASS여도 따로 보이고, 대표 사유와 같은 상태면 겹쳐 보이지 않는다.
    expect(unfinishedBadge({ ...v3Side("PASS", [], ["INSUFFICIENT_EVIDENCE", "ABORTED"]), execution_status: "ABORTED" })).toBe("실행 중단");
    expect(unfinishedBadge({ ...v3Side("PASS"), execution_status: "NOT_RUN" })).toBe("미실행");
    expect(unfinishedBadge({ ...v3Side("PASS", [], ["NOT_RUN"]), execution_status: "NOT_RUN" })).toBeNull();
    expect(unfinishedBadge({ ...v3Side("PASS"), execution_status: "COMPLETED" })).toBeNull();
  });

  it("binary-v3 보고서는 네 분류로 세고 증거 부족 PASS는 사유 있음에 넣지 않는다", () => {
    mockApi({});
    const { container } = renderAt("/update/results", "/update/results", <FullReport report={v3Report} rawChecks={null} selected={null} onSelect={() => {}} />);
    // 종합 막대: 후보 기준 FAIL 1 · 영향 낮은 위반 1 · 사유 있는 PASS 1 · PASS 3(증거 부족 2건 포함)
    for (const [name, count] of [["FAIL", 1], ["영향 낮은 위반", 1], ["사유 있는 PASS", 1], ["PASS", 3]] as const) {
      expect(screen.getByRole("button", { name: `${name} ${count}건 점검 보기` })).toBeTruthy();
    }
    expect(container.textContent).toContain("사유 있는 PASS 대표 사유 · 조건 미충족 1건");
    expect(container.textContent).not.toContain("PASS 중 사유 있음");
    expect(screen.queryByText(/사유 있는 PASS · 증거 부족/)).toBeNull();
    // 기준·후보 카드
    const candidate = within(screen.getByLabelText("업데이트 후보 판정 분류"));
    expect(candidate.getByText("FAIL 1")).toBeTruthy();
    expect(candidate.getByText("영향 낮은 위반 1")).toBeTruthy();
    expect(candidate.getByText("사유 있는 PASS 1")).toBeTruthy();
    expect(candidate.getByText("PASS 3")).toBeTruthy();
    expect(within(screen.getByLabelText("비교 기준 판정 분류")).getByText("PASS 6")).toBeTruthy();
    // 주요 결과: 위험·영향 낮은 위반·사유 있는 PASS(대표 사유별)만, 증거 부족 PASS는 없다
    expect(screen.getByText("위험 1건")).toBeTruthy();
    expect(within(screen.getByText("영향 낮은 위반 1건").closest("section")!).getByText("REQ-02")).toBeTruthy();
    const withReason = within(screen.getByText("사유 있는 PASS · 조건 미충족 1건").closest("section")!);
    expect(withReason.getByText("REQ-05")).toBeTruthy();
    expect(withReason.getByText("PASS · 조건 미충족")).toBeTruthy();
    expect(withReason.getByText("미실행")).toBeTruthy();
    for (const id of ["REQ-03", "REQ-06"]) expect(screen.queryByText(id, { selector: "span.mono" })).toBeNull();
    // 먼저 확인할 점검: 위험 다음 영향 낮은 위반
    const review = within(screen.getByRole("heading", { name: "먼저 확인할 점검" }).closest("section")!);
    expect(review.getByRole("button", { name: /^REQ-02 · 영향 낮은 위반/ })).toBeTruthy();
    expect(container.textContent).not.toContain("PASS 미입증 대표 사유");
    expect(container.textContent).not.toContain("UNKNOWN 미확인");
    expect(container.textContent).not.toContain("기능 충족");
    expect(container.textContent).toContain("기준 PASS → 후보 FAIL");
  });

  it("binary-v3 분류 막대·필터로 점검을 거르고 실행 중단 PASS는 상태를 같이 보인다", () => {
    mockApi({});
    renderAt("/update/results", "/update/results", <FullReport report={v3Report} rawChecks={null} selected={null} onSelect={() => {}} />);
    const checks = () => within(document.getElementById("report-checks")!);
    const options = within(screen.getByRole("combobox", { name: "판정 필터" })).getAllByRole("option").map((o) => o.textContent);
    expect(options).toEqual(["전체 판정", "FAIL", "영향 낮은 위반", "사유 있는 PASS", "PASS"]);
    fireEvent.click(screen.getByRole("button", { name: "영향 낮은 위반 1건 점검 보기" }));
    expect(screen.getByRole("heading", { name: "점검별 판정 1 / 6건" })).toBeTruthy();
    expect(checks().getByRole("button", { name: /^REQ-02 · 영향 낮은 위반 ·/ })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "사유 있는 PASS 1건 점검 보기" }));
    expect(screen.getByRole("heading", { name: "점검별 판정 1 / 6건" })).toBeTruthy();
    expect(checks().getByRole("button", { name: /^REQ-05 · 사유 있는 PASS\(조건 미충족\) · 미실행 ·/ })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "PASS 3건 점검 보기" }));
    expect(screen.getByRole("heading", { name: "점검별 판정 3 / 6건" })).toBeTruthy();
    expect(checks().getByRole("button", { name: /^REQ-03 · PASS · REQ-03/ })).toBeTruthy();
    expect(checks().getByRole("button", { name: /^REQ-06 · PASS · 실행 중단 ·/ })).toBeTruthy();
    expect(checks().queryByRole("button", { name: /^REQ-05 ·/ })).toBeNull();
    // 기준·후보 비교 막대도 같은 분류로 거른다
    fireEvent.click(screen.getByRole("button", { name: "후보 사유 있는 PASS 1건 필터" }));
    expect(screen.getByRole("heading", { name: "점검별 판정 1 / 6건" })).toBeTruthy();
    // 목록 보기에서도 같은 배지를 쓴다
    fireEvent.click(screen.getByRole("button", { name: "필터 지우기" }));
    fireEvent.click(screen.getByRole("button", { name: "목록" }));
    const row = within(screen.getAllByRole("row").find((r) => r.textContent?.includes("REQ-06"))!);
    expect(row.getAllByText("PASS").length).toBeGreaterThan(0);
    expect(row.getAllByText("실행 중단").length).toBeGreaterThan(0);
    expect(row.queryByText(/증거 부족/)).toBeNull();
  });

  it("binary-v3 상세는 영향 낮은 위반 배지와 비교 정보 코드를 보인다", () => {
    mockApi({});
    renderAt("/update/results", "/update/results", <FullReport report={v3Report} rawChecks={null} selected="REQ-02" onSelect={() => {}} />);
    const drawer = within(screen.getByLabelText("상세"));
    expect(drawer.getAllByText("영향 낮은 위반").length).toBeGreaterThan(0);
    expect(drawer.getByText("두 버전 모두 PASS입니다. (후보에서 영향도 HIGH 아래 위반 확인(FAIL 아님))")).toBeTruthy();
  });

  it("binary-v3 상세는 증거 부족 PASS에 '사유 있음' 비교 정보를 붙이지 않는다", () => {
    mockApi({});
    renderAt("/update/results", "/update/results", <FullReport report={v3Report} rawChecks={null} selected="REQ-03" onSelect={() => {}} />);
    const drawer = within(screen.getByLabelText("상세"));
    expect(drawer.getByText("두 버전 모두 PASS입니다.")).toBeTruthy();
    expect(drawer.queryByText(/위반 미관측\(사유 있음\)/)).toBeNull();
    expect(within(drawer.getByText("업데이트 후보 · 엔진 정보 없음").parentElement!).getByText("PASS")).toBeTruthy();
  });

  it("binary-v3 상세는 사유 있는 PASS에 대표 사유와 실행 상태를 보인다", () => {
    mockApi({});
    renderAt("/update/results", "/update/results", <FullReport report={v3Report} rawChecks={null} selected="REQ-05" onSelect={() => {}} />);
    const drawer = within(screen.getByLabelText("상세"));
    const candidateCard = within(drawer.getByText("업데이트 후보 · 엔진 정보 없음").parentElement!);
    expect(candidateCard.getByText("PASS · 조건 미충족")).toBeTruthy();
    expect(candidateCard.getByText("미실행")).toBeTruthy();
    expect(drawer.getByText("두 버전 모두 PASS입니다. (후보 PASS는 위반 미관측(사유 있음))")).toBeTruthy();
  });

  it("binary-v3 관제 화면도 증거 부족 PASS에 사유를 붙이지 않는다", () => {
    renderAt("/", "/", <ReportConsole report={v3Report} area="REQ" setArea={() => {}} onSelect={() => {}} />);
    const rail = within(screen.getByLabelText("영역별 점검 상세"));
    expect(rail.getByRole("button", { name: /^REQ-02 · .*영향 낮은 위반/ })).toBeTruthy();
    expect(rail.getByRole("button", { name: /^REQ-05 · .*사유 있는 PASS · 조건 미충족/ })).toBeTruthy();
    for (const id of ["REQ-03", "REQ-06"]) {
      const button = rail.getByRole("button", { name: new RegExp(`^${id} · `) });
      expect(button.textContent).not.toMatch(/증거 부족|사유 있음|사유 있는 PASS/);
    }
  });

  it("이전(v1) 보고서 상세는 기능 비교를 그대로 보인다", () => {
    mockApi({});
    renderAt("/update/results", "/update/results", <FullReport report={report} rawChecks={null} selected="REQ-02" onSelect={() => {}} />);
    const details = within(screen.getByLabelText("상세")).getByText("상세 근거").closest("details")!;
    expect(details.textContent).toContain("기능 비교");
  });

  it("표시 항목 문구 — 예외는 상태대로(만료를 승인됨으로 쓰지 않음)", () => {
    expect(markText({ kind: "exception", status: "EXPIRED", reason: "임시", expires_at: "2026-10-01T00:00:00Z" })).toBe("예외 만료 (만료 2026-10-01T00:00:00Z, 임시)");
    expect(markText({ kind: "exception", status: "APPROVED", reason: "운영", expires_at: null })).toBe("예외 승인됨 (만료 –, 운영)");
    expect(markText({ kind: "manual_declared" })).toBe("수동 입력(DECLARED, 자기 신고)");
    expect(markText({ kind: "gap", value: "NO_EXECUTOR" })).toBe("실행기 없음");
    expect(markText({ kind: "replaced", source: "manual", revision: 2, reason: "자동 실행으로 대체" })).toBe("대체됨: 이전 수동 증거(rev 2) — 자동 실행으로 대체");
    expect(markText({ kind: "tested_while_undetermined" })).toBe("적용 미정 상태로 시험함");
  });
});
