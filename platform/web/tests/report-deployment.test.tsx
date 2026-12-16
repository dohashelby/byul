import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { __setAuthForTest } from "../src/api/auth";
import type { VerificationResult } from "../src/api/types";
import { ReportDeployment, deploymentBlock } from "../src/pages/ReportDeployment";
import { RuntimeOperationsPage } from "../src/pages/RuntimeOperations";
import { mockApi, renderAt } from "./helpers";

const ref = { id: "report-1", kind: "RPT", revision: 3, sha256: "b".repeat(64) };
const policy = { policy_id: "policy-a", policy_version: "1", sha256: "a".repeat(64) };
const env = { id: "env-a", revision: 2, sha256: "c".repeat(64) };
const latest = { doc_id: "policy-a", status: "CONFIRMED", revision: 4, sha256: policy.sha256 };
const report = { report_ref: ref, mode: "audit", official: true, policy_status: "CONFIRMED", byul_policy_ref: policy,
  data_origin: "MEASURED", summary: { by_area: {}, by_purpose: {} },
  checks: [{ check_id: "REQ-01", selected: true, gaps: [], sides: { single: { security: "PASS", result_ref: { id: "result" } } } }],
} as unknown as VerificationResult;
function identity(role: "approver" | "runtime_operator" | "viewer") {
  __setAuthForTest({ status: "signed_in", user: { id: role, role, default_password: false,
    must_change: false, password_change_required: false } });
}
afterEach(() => vi.unstubAllGlobals());
function show(role: "approver" | "runtime_operator" | "viewer", input = report, candidate?: typeof env) {
  identity(role);
  const routes: Record<string, unknown> = {
    "/api/update/results": { deployment_required_checks: ["REQ-01"], items: [input] },
    "/api/policies/policy-a/revisions": { items: [latest] },
    "/api/policies/policy-a/revisions/4": { meta: latest, document: { ...policy, approval: { approved_by: "approver" }, environment_ref: env } },
    "/api/environments": { items: [{ doc_id: env.id }] },
    "/api/environments/env-a/revisions": { items: [env] },
    "/api/environments/env-a/revisions/2": { document: { deployment: {} } },
    "/api/runtime/operations": { agents: [
      { server: "stale", at: "2001-01-01", current: { bundle_id: "old" } },
      { server: "live", at: new Date().toISOString(), current: { bundle_id: "active", approval: "verified" } },
    ] },
  };
  const sent: unknown[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit) => {
    if (init.method === "POST") {
      sent.push([url, JSON.parse(String(init.body))]);
      if (url.endsWith("/bundle")) return new Response("bytes", { headers: { "X-Byul-Bundle-Metadata": btoa(JSON.stringify({
        bundle_id: "approved", bundle_sha256: ref.sha256, policy_sha256: policy.sha256, files: [], server_values_source: "environment_revision",
      })) } });
      return Response.json({ id: "op-1" });
    }
    return Response.json(routes[url] ?? {});
  }));
  renderAt("/update/results?apply=approved", "/update/results", <ReportDeployment report={input} candidate={candidate} />);
  return sent;
}

it("pins report, policy and target environment and generates a role handoff link", async () => {
  vi.stubGlobal("URL", { ...URL, createObjectURL: () => "blob:test", revokeObjectURL: () => {} });
  const sent = show("approver");
  const button = await screen.findByText("배포 승인 및 묶음 발급");
  await waitFor(() => expect((button as HTMLButtonElement).disabled).toBe(false));
  expect((screen.getByLabelText("배포 승인 보고서") as HTMLSelectElement).disabled).toBe(true);
  expect(screen.queryByText("적용 요청")).toBeNull();
  fireEvent.click(button);
  const link = await screen.findByLabelText("운영 요청자 인계 링크") as HTMLInputElement;
  expect(link.value).toContain("/update/results?report=report-1&revision=3&sha256=" + ref.sha256 + "&apply=approved");
  expect(sent).toEqual([["/api/policies/policy-a/revisions/4/bundle",
    { approved_update_report: ref, environment_id: env.id, environment_revision: 2 }]]);
});
it("an operator must explicitly select a freshly reported server before requesting deployment", async () => {
  const sent = show("runtime_operator");
  fireEvent.click(await screen.findByText("운영 서버 조회"));
  expect((await screen.findByText(/stale · old/) as HTMLOptionElement).disabled).toBe(true);
  expect(sent).toEqual([]);
  fireEvent.change(screen.getByLabelText("대상 서버"), { target: { value: "live" } });
  fireEvent.click(screen.getByText("적용 요청"));
  await screen.findByText(/적용 요청 등록/);
  expect(screen.getByText("운영 요청 목록").getAttribute("href")).toBe("/runtime/operations?operation=op-1");
  expect(sent).toEqual([["/api/runtime/operations", {
    kind: "bundle.apply", server: "live", bundle_id: "approved", approved_update_report: ref,
    policy_id: policy.policy_id, policy_revision: 4, environment_id: env.id, environment_revision: 2,
    expected: { bundle_id: "active", approval: "verified" },
  }]]);
});
it("opens the exact operation for review without automatic approval", async () => {
  identity("approver");
  const calls = mockApi({ "/api/runtime/operations": { actor: { id: "approver", role: "approver" },
    agents: [], items: [{ id: "op-1", server: "live", kind: "bundle.apply", requested_by: "operator",
      approval_required: true, state: "requested", approvals: [] }] } });
  renderAt("/runtime/operations?operation=op-1", "/runtime/operations", <RuntimeOperationsPage />);
  expect(await screen.findByText("요청 상세 · op-1")).toBeTruthy();
  expect(calls.every(call => call.method === "GET")).toBe(true);
});
it("hides approval controls from viewers and rejects weak or failed checks", () => {
  show("viewer");
  expect(screen.queryByText("배포 승인·적용 요청")).toBeNull();
  const failed = structuredClone(report);
  failed.checks[0].sides.single.security = "FAIL";
  expect(deploymentBlock(failed, ["REQ-01"])).toContain("실패");
  failed.checks[0].sides.single.security = "PASS";
  failed.checks[0].sides.single.security_reason_tags = ["INSUFFICIENT_EVIDENCE"];
  expect(deploymentBlock(failed, ["REQ-01"])).toContain("REQ-01");
  expect(deploymentBlock(report, ["REQ-02"])).toContain("REQ-02");
  expect(deploymentBlock({ ...report, mode: "update" }, ["REQ-01"])).toContain("REQ-01");
});

function comparison() {
  const update = structuredClone(report);
  update.mode = "update";
  update.checks[0].sides = { candidate: update.checks[0].sides.single };
  return update;
}
it("requires the server-checked candidate and matching policy environment hash", async () => {
  expect(deploymentBlock(comparison(), ["REQ-01"])).toContain("후보 정책");
  show("approver", comparison(), { ...env, sha256: "d".repeat(64) });
  expect(await screen.findByText(/서버가 확인한 후보와/)).toBeTruthy();
  expect(screen.queryByText("배포 승인 및 묶음 발급")).toBeNull();
});
it("permits the pinned candidate comparison only after the server evidence check", async () => {
  show("approver", comparison(), env);
  const button = await screen.findByText("배포 승인 및 묶음 발급");
  await waitFor(() => expect((button as HTMLButtonElement).disabled).toBe(false));
  expect((screen.getByLabelText("배포 승인 보고서") as HTMLSelectElement).value).toContain("report-1");
});
