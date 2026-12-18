import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { __setAuthForTest } from "../src/api/auth";
import { change } from "../src/pages/runtime/access";
import RuntimeAccessPage from "../src/pages/runtime/RuntimeAccessPage";
import { renderAt } from "./helpers";

const group = { group_id: "support", roles: ["agent"], allowed_models: ["model-a"], allowed_tools: ["search"] };
const member = { principal_id: "alice", group_id: "support", disabled: false, revoked: false,
  effective: { roles: group.roles, allowed_models: group.allowed_models, allowed_tools: group.allowed_tools } };
const data = { revision: "r1", status: "applied", checked_at: "2026-12-16T13:00:00Z", users: [member], groups: [group] };
function show(role: "admin" | "viewer" = "admin", status = "applied") {
  __setAuthForTest({ status: "signed_in", user: { id: "test", role, default_password: false,
    must_change: false, password_change_required: false } });
  const fetch = vi.fn(async (_: string, init: RequestInit) => Response.json({ ...data,
    status: init.method === "PUT" ? "pending" : status }));
  vi.stubGlobal("fetch", fetch);
  renderAt("/runtime/access", "/runtime/access", <RuntimeAccessPage />);
  return fetch;
}
afterEach(() => vi.unstubAllGlobals());
const click = (name: string) => fireEvent.click(screen.getByRole("button", { name }));
const fill = (name: string, value: string) => fireEvent.change(screen.getByLabelText(name), { target: { value } });

it("keeps inference credentials unavailable to a viewer", () => {
  expect(show("viewer")).not.toHaveBeenCalled();
  expect(screen.queryByText("저장")).toBeNull();
});
it("disables editing without a connected file", async () => {
  show("admin", "not_configured");
  expect(await screen.findByText("인증 파일 미연결")).toBeTruthy();
  expect(screen.queryByText("저장")).toBeNull();
});
it("preserves inheritance, writes a complete rate override and waits for Gateway confirmation", async () => {
  const fetch = show();
  expect(await screen.findByText("Gateway 인증 적용값")).toBeTruthy();
  fill("분당 요청 수", "30"); fill("순간 요청 수", "3"); fill("동시 요청 수", "2");
  fill("분당 토큰 수", "100"); fill("순간 토큰 수", "20"); fill("최대 출력 토큰", "15");
  fireEvent.click(screen.getByLabelText("도구 모두 금지"));
  click("저장");
  expect(await screen.findByText("저장 완료 · 반영 중")).toBeTruthy();
  expect(screen.queryByText("Gateway 인증 적용값")).toBeNull();
  const [url, init] = fetch.mock.calls[1];
  expect([url, init.method]).toEqual(["/api/runtime/access", "PUT"]);
  const body = JSON.parse(String(init.body));
  expect(body.revision).toBe("r1");
  expect(body.users).toEqual([{ principal_id: "alice", disabled: false, group_id: "support", roles: null,
    allowed_models: null, allowed_tools: [], max_output_tokens: 15, service_class: null, rate_limit: {
      requests_per_minute: 30, burst: 3, max_concurrent: 2, tokens_per_minute: 100, token_burst: 20 } }]);
  click("다시 조회");
  expect(await screen.findByText("Gateway 인증 적용값")).toBeTruthy();
});
it("shows affected members and updates only group defaults", async () => {
  const fetch = show();
  await screen.findByText("alice");
  click("그룹 1");
  expect(screen.getByText("구성원 1명 · alice")).toBeTruthy();
  expect((screen.getByText("삭제") as HTMLButtonElement).disabled).toBe(true);
  fill("허용 모델", "model-b, model-c"); fill("허용 도구", "lookup");
  click("저장");
  await screen.findByText("저장 완료 · 반영 중");
  const body = JSON.parse(String(fetch.mock.calls[1][1].body));
  expect(body.groups[0]).toMatchObject({ allowed_models: ["model-b", "model-c"], allowed_tools: ["lookup"] });
  expect(body.users).toEqual([{ principal_id: "alice", group_id: "support", disabled: false }]);
});
it("clears credentials after registering a member and never sends secrets in the URL", async () => {
  const fetch = show();
  await screen.findByText("alice");
  click("사용자 추가");
  fill("사용자 ID", "bob"); fill("소속 그룹", "support"); fill("인증 키", "test-test-test-test");
  click("저장");
  await screen.findByText("저장 완료 · 반영 중");
  expect(fetch.mock.calls[1][0]).toBe("/api/runtime/access");
  expect(JSON.parse(String(fetch.mock.calls[1][1].body)).users[1]).toMatchObject({
    principal_id: "bob", group_id: "support", token: "test-test-test-test" });
  expect(screen.queryByDisplayValue("test-test-test-test")).toBeNull();
});
it("rejects incomplete rates and displays revision conflicts without claiming application", async () => {
  const fetch = show();
  await screen.findByText("alice");
  fill("분당 요청 수", "5");
  click("저장");
  expect((await screen.findByRole("alert")).textContent).toContain("순간 요청 수");
  expect(fetch).toHaveBeenCalledTimes(1);
  fill("순간 요청 수", "3");
  fetch.mockResolvedValueOnce(Response.json({}, { status: 409 }));
  click("저장");
  await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("다시 조회"));
  expect(screen.queryByText("적용됨")).toBeNull();
});

it("keeps per-user defaults and the shared group budget independent", async () => {
  const fetch = show();
  await screen.findByText("alice");
  expect(screen.queryByLabelText("그룹 분당 요청 수")).toBeNull();
  click("그룹 1");
  fill("분당 요청 수", "5"); fill("순간 요청 수", "2");
  expect(screen.getByText(/개인 토큰 잔액이 1개 미만/)).toBeTruthy();
  expect(screen.getByText(/그룹 토큰 잔액이 입력과 최대 출력/)).toBeTruthy();
  fill("그룹 분당 요청 수", "50"); fill("그룹 순간 요청 수", "8");
  fill("그룹 동시 요청 수", "4"); fill("그룹 분당 토큰 수", "1000"); fill("그룹 순간 토큰 수", "100");
  click("저장");
  await screen.findByText("저장 완료 · 반영 중");
  const body = JSON.parse(String(fetch.mock.calls[1][1].body));
  expect(body.groups[0].rate_limit).toEqual({ requests_per_minute: 5, burst: 2 });
  expect(body.groups[0].shared_rate_limit).toEqual({
    requests_per_minute: 50, burst: 8, max_concurrent: 4, tokens_per_minute: 1000, token_burst: 100,
  });
  expect(body.users[0]).not.toHaveProperty("shared_rate_limit");
});

it("previews without publishing and discards the projection on the next edit", async () => {
  const fetch = show();
  await screen.findByText("alice");
  fetch.mockResolvedValueOnce(Response.json({
    revision: "r1", added: [], removed: [], changed: ["alice"], unchanged: 0,
  }));
  fill("최대 출력 토큰", "7"); click("변경 영향 미리보기");
  expect(await screen.findByText("변경 대상 alice")).toBeTruthy();
  expect(fetch.mock.calls[1][0]).toBe("/api/runtime/access/preview");
  expect(fetch.mock.calls[1][1].method).toBe("POST");
  expect(JSON.parse(String(fetch.mock.calls[1][1].body)).users[0].max_output_tokens).toBe(7);
  fill("최대 출력 토큰", "8");
  expect(screen.queryByText("변경 대상 alice")).toBeNull();
  fetch.mockResolvedValueOnce(Response.json({
    revision: "r1", added: [], removed: ["alice"], changed: [], unchanged: 0,
  }));
  click("삭제 영향 미리보기");
  expect(await screen.findByText("삭제 대상 alice")).toBeTruthy();
  expect(JSON.parse(String(fetch.mock.calls[2][1].body)).users).toEqual([]);
  expect(fetch.mock.calls.some(([, options]) => options.method === "PUT")).toBe(false);
});

it("preserves comma-bearing model IDs when changing an unrelated field", async () => {
  const previous = group.allowed_models;
  group.allowed_models = ["model,a", "b"];
  try {
    const fetch = show();
    await screen.findByText("alice");
    click("그룹 1");
    expect((screen.getByLabelText("허용 모델") as HTMLInputElement).value).toEqual('["model,a","b"]');
    fill("최대 출력 토큰", "5");
    click("저장");
    await screen.findByText("저장 완료 · 반영 중");
    expect(JSON.parse(String(fetch.mock.calls[1][1].body)).groups[0].allowed_models).toEqual(group.allowed_models);
  } finally { group.allowed_models = previous; }
});

it("기존 파일의 그룹 합산 한도를 편집해도 개인 역할을 그룹 기본값으로 복제하지 않는다", () => {
  const form = new FormData();
  form.set("id", "support");
  form.set("shared_requests_per_minute", "30");
  form.set("shared_burst", "3");
  const imported = { ...data, status: "applied" as const, groups: [{ group_id: "support", roles: [] }],
    users: [{ ...member, roles: ["agent"] }] };
  const body = change(imported, form, true, false);
  expect(body.groups[0].roles).toEqual([]);
  expect(body.groups[0].shared_rate_limit?.burst).toBe(3);
  expect(body.users[0].roles).toEqual(["agent"]);
  form.set("id", "new");
  expect(() => change(imported, form, true, false)).toThrow("그룹 역할");
});

it("saves the department label only on the selected group", async () => {
  const fetch = show();
  await screen.findByText("alice");
  click("그룹 1");
  fill("부서명", "  고객상담부  ");
  click("저장");
  await screen.findByText("저장 완료 · 반영 중");
  const body = JSON.parse(String(fetch.mock.calls[1][1].body));
  expect(body.groups[0]).toMatchObject({ ...group, department: "고객상담부" });
  expect(body.users[0]).not.toHaveProperty("department");
});
