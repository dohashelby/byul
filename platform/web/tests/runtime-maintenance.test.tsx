import { fireEvent, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { MaintenanceSettings } from "../src/pages/runtime/MaintenanceSettings";
import { renderAt } from "./helpers";

const state = { configured: true, current: "v1", previous: null, releases: ["v1", "v2"], backups: ["snapshot"],
  restores: [], credential_ready: false, credential_expires_at: null, revision: "a".repeat(64) };
function setup() {
  const fetch = vi.fn(async (_url: string, init: RequestInit) => Response.json(init.method === "POST" ?
    { ...state, current: "v2", previous: "v1", revision: "b".repeat(64) } : state));
  vi.stubGlobal("fetch", fetch);
  renderAt("/", "/", <MaintenanceSettings admin="admin" />);
  return fetch;
}
afterEach(() => vi.unstubAllGlobals());

it("sends only a registered release and the server revision after confirmation", async () => {
  const fetch = setup();
  const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
  expect((await screen.findByText("이전 판본 복귀") as HTMLButtonElement).disabled).toBe(true);
  expect((screen.getByText("설치 자격 교체") as HTMLButtonElement).disabled).toBe(true);
  fireEvent.change(screen.getByLabelText("전환할 설치 판본"), { target: { value: "v2" } });
  fireEvent.click(screen.getByText("설치 판본 전환"));
  expect(fetch).toHaveBeenCalledTimes(1);
  confirm.mockReturnValue(true);
  fireEvent.click(screen.getByText("설치 판본 전환"));
  expect(await screen.findByText("현재 연결 v2 · 이전 연결 v1")).toBeTruthy();
  const [url, init] = fetch.mock.calls[1];
  expect([url, init.method, JSON.parse(String(init.body))]).toEqual(["/api/runtime/maintenance", "POST",
    { action: "upgrade", target: "v2", revision: state.revision }]);
  expect((screen.getByText("이전 판본 복귀") as HTMLButtonElement).disabled).toBe(false);
});
it("requires refresh after a revision conflict and keeps the confirmed state", async () => {
  const fetch = setup();
  vi.spyOn(window, "confirm").mockReturnValue(true);
  await screen.findByText("저널 백업");
  fetch.mockResolvedValueOnce(Response.json({ detail: "버전 확인 필요" }, { status: 409 }));
  fireEvent.click(screen.getByText("저널 백업"));
  expect((await screen.findByRole("alert")).textContent).toContain("버전 확인 필요");
  expect(screen.queryByText("저널 백업 완료")).toBeNull();
  expect(screen.getByText("현재 연결 v1 · 이전 연결 기록 없음")).toBeTruthy();
});
