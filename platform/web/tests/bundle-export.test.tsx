import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { BundleExport } from "../src/pages/BundleExport";
import type { RevisionMeta } from "../src/api/types";
import { renderAt } from "./helpers";

const meta = (status: "DRAFT" | "CONFIRMED", revision: number): RevisionMeta => ({
  doc_id: "test-policy", revision, status, saved_at: "2026-11-05T00:00:00Z", sha256: "a".repeat(64),
  label: "1", target_ref: "test-target",
});
const env = { environment_id: "test-env", deployment: { kubernetes_context: "test-context", namespace: "test-namespace" } };
const routes: Record<string, unknown> = {
  "/api/update/results": { items: [], deployment_required_checks: [] },
  "/api/environments": { items: [{ ...meta("DRAFT", 1), doc_id: "test-env" }] },
  "/api/environments/test-env/revisions": { items: [{ ...meta("DRAFT", 1), doc_id: "test-env" }] },
  "/api/environments/test-env/revisions/1": { meta: { ...meta("DRAFT", 1), doc_id: "test-env" }, document: env },
  "/api/policies/test-policy/revisions/1": { meta: meta("DRAFT", 1), document: { status: "DRAFT", environment_ref: null } },
  "/api/policies/test-policy/revisions/2": { meta: meta("CONFIRMED", 2), document: { status: "CONFIRMED", environment_ref: null } },
};

it("DRAFT는 내보내기를 막고 사유를 보여준다", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: string) => new Response(JSON.stringify(routes[url]), { status: 200 })));
  renderAt("/", "/", <BundleExport canIssue policyId="test-policy" revisions={[meta("DRAFT", 1)]} />);
  expect(await screen.findByText("정책 버전을 승인하면 묶음을 내보낼 수 있습니다.")).toBeTruthy();
  expect((screen.getByRole("button", { name: "정책 묶음 내보내기" }) as HTMLButtonElement).disabled).toBe(true);
});

it("CONFIRMED에서 누락 칸 경로를 안내한다", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    if (init?.method === "POST") return new Response(JSON.stringify({ code: "BUNDLE_FIELDS_MISSING", errors: [
      { path: "/deployment/engine_container", message: "묶음 생성에 필요한 값이 없습니다" },
    ] }), { status: 422 });
    return new Response(JSON.stringify(routes[url]), { status: 200 });
  }));
  renderAt("/", "/", <BundleExport canIssue policyId="test-policy" revisions={[meta("CONFIRMED", 2)]} />);
  const button = await screen.findByRole("button", { name: "정책 묶음 내보내기" });
  await waitFor(() => expect((button as HTMLButtonElement).disabled).toBe(false));
  fireEvent.click(button);
  expect((await screen.findByRole("alert")).textContent).toContain("/deployment/engine_container");
});

it("성공하면 묶음 ID와 해시 및 적용 명령을 보여준다", async () => {
  const metadata = { bundle_id: "bundle-test", bundle_sha256: "b".repeat(64), policy_sha256: "c".repeat(64),
    files: [{ role: "target", sha256: "d".repeat(64), bytes: 100 }], server_values_source: "environment_revision", human_input_paths: [] };
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    if (init?.method === "POST") return new Response("archive", { status: 200,
      headers: { "X-Byul-Bundle-Metadata": btoa(JSON.stringify(metadata)) } });
    return new Response(JSON.stringify(routes[url]), { status: 200 });
  }));
  vi.stubGlobal("URL", { ...URL, createObjectURL: () => "blob:test", revokeObjectURL: () => {} });
  renderAt("/", "/", <BundleExport canIssue policyId="test-policy" revisions={[meta("CONFIRMED", 2)]} />);
  const button = await screen.findByRole("button", { name: "정책 묶음 내보내기" });
  await waitFor(() => expect((button as HTMLButtonElement).disabled).toBe(false));
  fireEvent.click(button);
  expect((await screen.findByRole("status")).textContent).toContain("bundle-test");
  const writeText = vi.fn().mockResolvedValue(undefined);
  vi.stubGlobal("navigator", Object.assign(Object.create(navigator), { clipboard: { writeText } }));
  const result = within(screen.getByRole("status"));
  expect(result.getByText("b".repeat(14) + "…")).toBeTruthy();
  expect(screen.getByRole("status").textContent).not.toContain("b".repeat(64));
  fireEvent.click(result.getByRole("button", { name: "묶음 목록 해시 복사" }));
  expect(writeText).toHaveBeenCalledWith("b".repeat(64));
  await result.findByText("복사됨");
  vi.unstubAllGlobals();
  expect(screen.getByRole("status").textContent).toContain("--dry-run");
  const command = screen.getByRole("status").querySelector("pre")?.textContent ?? "";
  expect(command).toContain("serving_runtime bundle deploy");
  expect(command).toContain("--deployment-guard");
  expect(command).toContain("--token-env-file");
  expect(command).toContain("--context 'test-context' --namespace 'test-namespace'");
  expect(command).not.toContain("\\n+");
});

it("묶음의 정책 참조 판본을 환경 목록 첫 행에 잘못 적용하지 않는다", async () => {
  const pinned = { ...meta("CONFIRMED", 2), doc_id: "pinned" };
  const responses: Record<string, unknown> = {
    ...routes,
    "/api/environments": { items: [{ ...meta("DRAFT", 1), doc_id: "test-env" }, pinned] },
    "/api/environments/pinned/revisions": { items: [pinned] },
    "/api/environments/pinned/revisions/2": { meta: pinned, document: { ...env, environment_id: "pinned" } },
    "/api/policies/test-policy/revisions/2": {
      meta: meta("CONFIRMED", 2),
      document: { status: "CONFIRMED", environment_ref: { id: "pinned", revision: 2, sha256: pinned.sha256 } },
    },
  };
  const get = vi.fn(async (url: string) => Response.json(responses[url] ?? {}));
  vi.stubGlobal("fetch", get);
  renderAt("/", "/", <BundleExport canIssue policyId="test-policy" revisions={[meta("CONFIRMED", 2)]} />);
  const value = (label: string) => (screen.getByLabelText(label) as HTMLSelectElement).value;
  await waitFor(() => expect(value("묶음 환경 버전")).toBe("2"));
  expect(value("묶음 환경")).toBe("pinned");
  expect(get.mock.calls.map(([url]) => url)).toContain("/api/environments/pinned/revisions/2");
  fireEvent.change(screen.getByLabelText("묶음 환경"), { target: { value: "test-env" } });
  await waitFor(() => expect(value("묶음 환경 버전")).toBe("1"));
  expect(get.mock.calls.map(([url]) => url)).not.toContain("/api/environments/test-env/revisions/2");
});

it("필수 배포 점검은 같은 승인 정책의 보고서를 직접 선택한 뒤에만 내보낸다", async () => {
  const ref = { kind: "RPT", id: "RPT-reviewed", revision: 3, sha256: "b".repeat(64) };
  const candidate = {
    byul_policy_ref: { policy_id: "test-policy", policy_version: "1", sha256: "a".repeat(64) },
    report_ref: ref, mode: "audit", official: true, data_origin: "MEASURED", policy_status: "CONFIRMED",
  };
  const responses: Record<string, unknown> = {
    ...routes,
    "/api/policies/test-policy/revisions/2": { meta: meta("CONFIRMED", 2), document: { policy_version: "1" } },
    "/api/update/results": { deployment_required_checks: ["REQ-01"], items: [
      candidate,
      { ...candidate, report_ref: { ...ref, id: "RPT-other" }, byul_policy_ref: { ...candidate.byul_policy_ref, sha256: "c".repeat(64) } },
      { ...candidate, report_ref: { ...ref, id: "RPT-example" }, data_origin: "EXAMPLE" },
    ] },
  };
  const sent: unknown[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    if (init?.method === "POST") {
      sent.push(JSON.parse(String(init.body)));
      return Response.json({ detail: { message: "운영 세대 변경" } }, { status: 409 });
    }
    return Response.json(responses[url] ?? {});
  }));
  renderAt("/", "/", <BundleExport canIssue policyId="test-policy" revisions={[meta("DRAFT", 1), meta("CONFIRMED", 2)]} />);
  const select = await screen.findByLabelText("배포 승인 보고서") as HTMLSelectElement;
  await waitFor(() => expect(select.options.length).toBe(2));
  const submit = screen.getByRole("button", { name: "정책 묶음 내보내기" }) as HTMLButtonElement;
  expect(submit.disabled).toBe(true);
  fireEvent.change(select, { target: { value: select.options[1].value } });
  await waitFor(() => expect(submit.disabled).toBe(false));
  fireEvent.click(submit);
  await waitFor(() => expect(sent).toEqual([expect.objectContaining({ approved_update_report: ref })]));
  expect((await screen.findByRole("alert")).textContent).toContain("운영 세대 변경");
  fireEvent.change(screen.getByLabelText("묶음 정책 버전"), { target: { value: "1" } });
  expect(submit.disabled).toBe(true);
});

it("적용 담당자는 현재 묶음과 승인받은 새 묶음을 분리해 보낸다", async () => {
  const sent: unknown[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    if (init?.method === "POST") {
      sent.push(JSON.parse(String(init.body)));
      return Response.json({ id: "op-1" });
    }
    return Response.json(url === "/api/update/results" ? { deployment_required_checks: ["REQ-03"], items: [] } : routes[url] ?? {});
  }));
  renderAt("/", "/", <BundleExport canIssue={false} policyId="test-policy" revisions={[meta("CONFIRMED", 2)]} />);
  const field = await screen.findByLabelText("승인받은 새 묶음 ID");
  const fill = (label: string, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });
  if (screen.queryByLabelText("운영 토큰")) {
    fill("운영 토큰", "test-token");
    fireEvent.click(screen.getByText("토큰 저장"));
  }
  fill("서버 ID", "node");
  fill("현재 적용 묶음 ID", "current");
  const submit = screen.getByRole("button", {name:"적용 요청"}) as HTMLButtonElement;
  expect(submit.disabled).toBe(true);
  fireEvent.change(field, {target:{value:"approved"}});
  await waitFor(() => expect(submit.disabled).toBe(false));
  fireEvent.click(submit);
  await waitFor(() => expect(sent).toEqual([expect.objectContaining({
    bundle_id:"approved", expected:{bundle_id:"current", approval:"verified"}
  })]));
});
