import { __setAuthForTest } from "../src/api/auth";
import { screen, fireEvent, waitFor } from "@testing-library/react";
import { expect, it, beforeEach } from "vitest";
import { RouteAuditPanel } from "../src/pages/runtime/RouteAuditPanel";
import { mockApi, renderAt } from "./helpers";

function login(role: "viewer" | "evidence_exporter") {
  __setAuthForTest({ status: "signed_in", user: { id: "audit", role, default_password: false,
    must_change: false, password_change_required: false } });
}
beforeEach(() => login("evidence_exporter"));

it("경로 감사 손실과 파일 조회 범위를 추론 건수와 구분해 표시한다", async () => {
  const calls = mockApi({ "/api/runtime/route-audit": { state: "ok", item: {
    status: { state: "error", attempted_count: 12, recorded_count: 8, overflow_count: 3, write_failure_count: 1, last_write_error_class: "OSError", last_write_failure_at: "2026-11-06T01:00:00Z" },
    window: { returned: 1, truncated: true, corrupt_lines: 2, read_error_class: null, scanned_bytes: 1000, max_bytes: 1048576 },
    items: [{ event_id: "a".repeat(32), request_id: "b".repeat(32), recorded_at: "2026-11-06T01:00:00Z", method: "POST", path: "/generate", response_code: 404, reason: "NOT_FOUND", scope: { environment: "lab", run_id: "r1", target_id: "t1" }, actor: { state: "unattributed" } }],
  } } });
  renderAt("/audit", "/audit", <RouteAuditPanel />);
  expect(await screen.findByText("POST /generate")).toBeTruthy();
  expect(screen.getByText(/기록 한도 초과 3 · 저장 실패 1/)).toBeTruthy();
  expect(screen.getByText(/조회 범위 잘림/)).toBeTruthy();
  expect(screen.getByText(/주체 미귀속/)).toBeTruthy();
  expect(calls[0].url).toBe("/api/runtime/route-audit");
  fireEvent.change(screen.getByLabelText("경로 감사 조회 건수"), { target: { value: "200" } });
  await waitFor(() => expect(calls.at(-1)?.url).toBe("/api/runtime/route-audit?limit=200"));
  expect(calls.every((call) => call.method === "GET")).toBe(true);
  expect(calls.some((call) => call.url.includes("requests"))).toBe(false);
});

it("실제 연결이 없으면 0건 성공으로 표시하지 않는다", async () => {
  mockApi({ "/api/runtime/route-audit": { state: "not_configured", item: null } });
  renderAt("/audit", "/audit", <RouteAuditPanel />);
  const notice = await screen.findByText("지원하지 않는 경로의 접근 감사 · 서버 감사 연결이 설정되지 않았습니다.");
  expect(notice.tagName).toBe("P");
  expect(screen.queryByRole("table")).toBeNull();
  expect(screen.queryByText(/저장된 경로 거부 기록이 없습니다/)).toBeNull();
});

it("기록이 없을 때 한 줄로 표시하고 감사 장애와 읽기 한도는 확인할 수 있다", async () => {
  mockApi({ "/api/runtime/route-audit": { state: "ok", item: {
    status: { state: "error", attempted_count: 1, recorded_count: 0, overflow_count: 0, write_failure_count: 1 },
    window: { returned: 0, truncated: true, corrupt_lines: 0, scanned_bytes: 32, max_bytes: 32 },
    items: [],
  } } });
  renderAt("/audit", "/audit", <RouteAuditPanel />);
  const notice = await screen.findByText("지원하지 않는 경로의 접근 감사 · 최근 읽은 범위에 기록이 없습니다.");
  expect(notice.closest("details")).toHaveProperty("open", false);
  expect(notice.closest("details")?.textContent).toContain("저장 실패 1");
  expect(notice.closest("details")?.textContent).toContain("조회 범위 잘림");
  expect(screen.queryByRole("table")).toBeNull();
});

it("조회 권한이 제한된 경로 감사를 기록 없음으로 표시하지 않는다", async () => {
  login("viewer");
  mockApi({ "/api/runtime/route-audit": { state: "ok", item: {
    status: { attempted_count: 4, recorded_count: 4, overflow_count: 0, write_failure_count: 0 },
    window: { returned: 0, truncated: false, corrupt_lines: 0, scanned_bytes: 128, max_bytes: 256 },
    items: [],
  } } });
  renderAt("/audit", "/audit", <RouteAuditPanel />);
  const summary = await screen.findByText(/집계만 조회/);
  expect(summary.closest("details")?.textContent).toContain("저장 4");
  expect(screen.queryByText(/기록이 없습니다/)).toBeNull();
  expect(screen.queryByLabelText("경로 감사 조회 건수")).toBeNull();
});

it("점검에서 선택한 감사 ID만 열고 전체 기록으로 복귀한다", async () => {
  const entry = (id: string) => ({ event_id: id.repeat(32), request_id: "b".repeat(32),
    recorded_at: "2026-11-06T01:00:00Z", method: "POST", path: "/" + id,
    response_code: 404, reason: "NOT_FOUND", scope: {}, actor: { state: "unattributed" } });
  mockApi({ "/api/runtime/route-audit": { state: "ok", item: {
    status: { state: "ok", attempted_count: 2, recorded_count: 2, overflow_count: 0, write_failure_count: 0 },
    window: { returned: 2, truncated: false }, items: [entry("a"), entry("c")],
  } } });
  renderAt("/audit?audit_event=" + "a".repeat(32), "/audit", <RouteAuditPanel />);
  expect(await screen.findByText("POST /a")).toBeTruthy();
  expect(screen.queryByText("POST /c")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "전체 기록" }));
  expect(await screen.findByText("POST /c")).toBeTruthy();
});
