import { MemoryRouter } from "react-router-dom";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { RiskReview } from "../src/pages/RiskReview";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

it("shows the recorded outcome and evidence without allowing exceptions on an external report", async () => {
  const fetcher = vi.fn(async () => Response.json({
    report_id: "test-run", report_revision: 2, report_sha256: "a".repeat(64), findings: [
      { check_id: "REQ-07", security: "PASS", question: "입력 길이", observations: [] },
      { check_id: "PLT-08", security: "FAIL", question: "통신 보호", observations: [], verification_level: "MEASURED" },
    ], pending_checks: { NOT_RUN: ["SUP-02"] },
  }));
  vi.stubGlobal("fetch", fetcher);
  const { container } = render(<MemoryRouter><RiskReview policyId="security" revision={2} disabled={false} /></MemoryRouter>);
  const dialog = container.querySelector("dialog")!;
  dialog.showModal = () => { dialog.open = true; };
  fireEvent.click(screen.getByRole("button", { name: "위험 검토" }));
  await screen.findByText("검증 조건 일치 · 열람 전용");
  expect(screen.getByText("실측")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: /REQ-07/ }));
  expect(screen.getByText("통과 · 위반 기록 있음")).toBeTruthy();
  expect(screen.queryByText("위험 수용 승인")).toBeNull();
  expect(screen.queryByText("정책 조건부 승인")).toBeNull();
  expect(screen.getByText("확인 필요 1건")).toBeTruthy();
  expect(screen.getByText("검증 보고서 열기").getAttribute("href")).toBe(
    "/update/results?report=test-run&revision=2&sha256=" + "a".repeat(64));
  expect(fetcher).toHaveBeenCalledTimes(1);
});


it("does not show an old report when the policy no longer matches", async () => {
  const fetcher = vi.fn().mockResolvedValue(Response.json({
    detail: { code: "UPDATE_POLICY_MISMATCH", message: "조건 불일치" },
  }, { status: 409 }));
  vi.stubGlobal("fetch", fetcher);
  const { container } = render(<MemoryRouter><RiskReview policyId="security" revision={3} disabled={false} /></MemoryRouter>);
  const dialog = container.querySelector("dialog")!;
  dialog.showModal = () => { dialog.open = true; };
  fireEvent.click(screen.getByRole("button", { name: "위험 검토" }));
  expect((await screen.findByRole("alert")).textContent).toContain("검증 조건");
  expect(screen.queryByRole("link")).toBeNull();
  expect(fetcher.mock.calls[0][0]).toContain("/policies/security/revisions/3/risk-review");
});
