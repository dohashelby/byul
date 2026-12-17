import { afterEach, describe, expect, it } from "vitest";
import { screen, within } from "@testing-library/react";
import { __setAuthForTest } from "../src/api/auth";
import type { RuntimeRequestDetail } from "../src/api/types";
import { RequestDrawer } from "../src/pages/runtime/RequestDrawer";
import { SOURCE, mockApi, renderAt } from "./helpers";

const sample = Object.values(
  import.meta.glob("../../../contracts/examples/runtime-request-detail.json", { eager: true, import: "default" }),
)[0] as RuntimeRequestDetail;
const counts = { same_principal_blocks: 0, cross_principal_blocks: 14, source_unknown_blocks: 2 };

function renderDetail(reuse?: typeof counts, canExport = true, auth = true, reason?: RuntimeRequestDetail["request"]["kv_prefix_reuse_reason"]) {
  __setAuthForTest({ status: "signed_in", user: {
    id: "test", role: "evidence_exporter", default_password: false, must_change: false, password_change_required: false,
  } });
  const detail = { ...sample, backend_kind: "vllm",
    auth: { state: auth ? "authenticated" : "unavailable", principal_id: auth ? "req-owner" : null, roles: ["inference"] }, request: { ...sample.request, kv_prefix_reuse: reuse, kv_prefix_reuse_reason: reason } };
  mockApi({ [`/api/runtime/requests/${detail.request_id}`]: {
    row: null, event: null, detail, can_export_evidence: canExport, evidence: [], source: SOURCE,
  } });
  renderAt("/", "*", <RequestDrawer id={detail.request_id} onClose={() => undefined} />);
}

afterEach(() => __setAuthForTest({ status: "loading" }));

describe("요청별 KV 출처", () => {
  it("0과 출처 미확인 수를 구분한다", async () => {
    renderDetail(counts);
    const section = await screen.findByRole("region", { name: "vLLM KV 출처 계측" });
    for (const value of ["req-owner", "0블록", "14블록", "2블록"]) expect(section.textContent).toContain(value);
  });
  it("잘린 감사의 사유를 표시하고 0으로 대체하지 않는다", async () => {
    renderDetail(undefined, true, true, "audit_window_incomplete");
    const region = await screen.findByRole("region", { name: "vLLM KV 출처 계측" });
    expect(within(region).getByRole("status").textContent).toContain("KV 감사 조회가 잘렸거나");
    expect(screen.queryByText("0블록")).toBeNull();
  });
  it("일부 출처 미확인과 확인된 블록 수를 함께 표시한다", async () => {
    renderDetail(counts, true, true, "producer_unverified");
    const region = await screen.findByRole("region", { name: "vLLM KV 출처 계측" });
    expect(within(region).getByRole("status").textContent).toContain("일부 블록의 생산 요청");
    expect(screen.getByText("2블록")).toBeTruthy();
  });
  it("원본이 없으면 0을 표시하지 않는다", async () => {
    renderDetail();
    expect(await screen.findByText(/재사용 블록 수는 확인되지/)).toBeTruthy();
    expect(screen.queryByText("0블록")).toBeNull();
  });
  it("확인된 요청 인증 계정 없이 전달된 수량은 표시하지 않는다", async () => {
    renderDetail(counts, true, false);
    expect(await screen.findByText("인증 계정 미확인")).toBeTruthy();
    expect(screen.queryByText("14블록")).toBeNull();
  });
  it("반출 권한이 없으면 계측을 표시하지 않는다", async () => {
    renderDetail(counts, false);
    await screen.findByText("캐시 분리");
    expect(screen.queryByText("vLLM KV 출처 계측")).toBeNull();
    expect(screen.queryByText(/req-owner/)).toBeNull();
  });
});
