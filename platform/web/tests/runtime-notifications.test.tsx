import { fireEvent, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { __setAuthForTest } from "../src/api/auth";
import { AlertsPage } from "../src/pages/runtime/AlertsPage";
import { NotificationSettings } from "../src/pages/runtime/NotificationSettings";
import { renderAt, mockApi } from "./helpers";

const path = "/api/runtime/notifications";
const snapshot = { failure_threshold: 2, revision: "r1", channels: ["ops", "dev"], channel: "ops", current: "ops",
  checked_at: "2026-12-16T00:00:00Z", mode: "preview", status: "applied" };

afterEach(() => vi.unstubAllGlobals());
it("does not request channel configuration for a viewer", () => {
  __setAuthForTest({ status: "signed_in", user: { id: "fixture", role: "viewer", default_password: false,
    must_change: false, password_change_required: false } });
  const calls = mockApi({});
  renderAt("/runtime/alerts", "/runtime/alerts", <AlertsPage />);
  expect(calls.some(c => c.url === path)).toBe(false);
  expect(screen.queryByText("알림 채널")).toBeNull();
});
it("writes only registered channel name and revision and shows the last confirmed preview", async () => {
  const fetch = vi.fn(async (_: string, init: RequestInit) => Response.json(init.method === "PUT" ?
    { ...snapshot, status: "pending", channel: "dev" } : snapshot));
  vi.stubGlobal("fetch", fetch);
  renderAt("/", "/", <NotificationSettings admin="admin" />);
  expect(await screen.findByText("채널 적용됨")).toBeTruthy();
  fireEvent.change(screen.getByLabelText("등록 채널"), { target: { value: "dev" } });
  fireEvent.click(screen.getByText("채널 저장"));
  await screen.findByText("저장 완료 · 반영 대기");
  expect(screen.getByText(/저장 채널 dev.*확인 채널 ops.*미리보기/)).toBeTruthy();
  const [url, init] = fetch.mock.calls[1];
  expect([url, init.method, JSON.parse(String(init.body))]).toEqual([path, "PUT", { channel: "dev", revision: "r1" }]);
});
it("labels send mode independently of delivery and never renders a malformed destination", async () => {
  const hidden = "https://example.invalid/private";
  mockApi({ [path]: { ...snapshot, mode: "send", channels: ["ops", hidden], current: hidden, status: "failed" } });
  renderAt("/", "/", <NotificationSettings admin="admin" />);
  expect(await screen.findByText(/발송 모드/)).toBeTruthy();
  expect(screen.getByText("반영 확인 실패")).toBeTruthy();
  expect(document.body.innerHTML).not.toContain(hidden);
  expect(screen.queryByText(/발송 완료/)).toBeNull();
});
it("keeps server error bodies out of the screen and requires a refresh on conflict", async () => {
  vi.stubGlobal("fetch", vi.fn(async (_: string, init: RequestInit) => init.method === "PUT"
    ? Response.json({ detail: "secret-detail" }, { status: 409 }) : Response.json(snapshot)));
  renderAt("/", "/", <NotificationSettings admin="admin" />);
  fireEvent.change(await screen.findByLabelText("등록 채널"), { target: { value: "dev" } });
  fireEvent.click(screen.getByText("채널 저장"));
  expect((await screen.findByRole("alert")).textContent).toContain("다시 조회");
  expect(document.body.innerHTML).not.toContain("secret-detail");
  expect((screen.getByText("채널 저장") as HTMLButtonElement).disabled).toBe(true);
});

it("retains the operator threshold when switching channels", async () => {
  const fetch = vi.fn(async (_: string, init: RequestInit) => Response.json(init.method === "PUT" ?
    { ...snapshot, status: "pending", channel: "dev", failure_threshold: 4 } : snapshot));
  vi.stubGlobal("fetch", fetch);
  renderAt("/", "/", <NotificationSettings admin="admin" />);
  fireEvent.change(await screen.findByRole("spinbutton"), { target: { value: "4" } });
  fireEvent.change(screen.getByLabelText("등록 채널"), { target: { value: "dev" } });
  fireEvent.click(screen.getByText("채널 저장"));
  await screen.findByText("저장 완료 · 반영 대기");
  expect(JSON.parse(String(fetch.mock.calls[1][1].body))).toEqual({ channel: "dev", revision: "r1", failure_threshold: 4 });
});
