import { fireEvent, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { NodeSettings } from "../src/pages/runtime/NodeSettings";
import { renderAt } from "./helpers";

const path = "/api/runtime/node";
const current = { backend: "vllm", gateway_port: 8100, engine_port: 8101, max_concurrent_requests: 5,
  backend_overrides: ["relay_timeout_s"], relay_timeout_s: 9, stream_idle_timeout_s: 30,
  request_header_timeout_s: 4, request_body_timeout_s: 8, fair_queue_wait_s: 0, fair_queue_max_waiting: 11,
  retention_interval_s: 3600, max_connections: 12, request_deadline_s: 120, collector_interval_s: 10, collector_stale_after_s: 50, asset_interval_s: 60 };
const revision = "a".repeat(64);
const backup = "b".repeat(64);
function show(restart = false) {
  const data = { revision, current, settings: current, status: "applied", restart_available: restart, backups: [backup] };
  const fetch = vi.fn(async (_: string, init: RequestInit) => Response.json(init.method === "PUT" ?
    { ...data, status: "pending", settings: JSON.parse(String(init.body)).settings } : data));
  vi.stubGlobal("fetch", fetch);
  renderAt("/", "/", <NodeSettings admin="operator" />);
  return fetch;
}
afterEach(() => vi.unstubAllGlobals());
it("separates saved limits from Gateway values and locks deployment-controlled fields", async () => {
  const fetch = show();
  await screen.findByText("적용됨");
  for (const key of ["엔진 포트", "Gateway 포트", "엔진 연결 제한 시간 (초)"]) expect((screen.getByLabelText(key) as HTMLInputElement).disabled).toBe(true);
  expect((screen.getByText("Gateway 재시작") as HTMLButtonElement).disabled).toBe(true);
  fireEvent.change(screen.getByLabelText("동시 요청 수"), { target: { value: "18" } });
  fireEvent.change(screen.getByLabelText("수집 주기 (초)"), { target: { value: "52" } });
  fireEvent.click(screen.getByText("서버 설정 저장"));
  expect((await screen.findByRole("alert")).textContent).toContain("수집 주기 이상");
  expect(fetch).toHaveBeenCalledTimes(1);
  fireEvent.change(screen.getByLabelText("수집 주기 (초)"), { target: { value: "12" } });
  fireEvent.click(screen.getByText("서버 설정 저장"));
  expect(await screen.findByText("설정 저장 완료 · 적용 대기")).toBeTruthy();
  expect(screen.getByText("마지막 적용값 5")).toBeTruthy();
  expect(JSON.parse(String(fetch.mock.calls[1][1].body))).toEqual({ revision,
    settings: { ...current, max_concurrent_requests: 18, collector_interval_s: 12 } });
});
it("pins backup, restore and restart operations to the saved revision with explicit confirmation", async () => {
  const fetch = show(true);
  const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
  fireEvent.click(await screen.findByText("저장된 설정 백업"));
  await screen.findByText("백업 완료 · 적용됨");
  fireEvent.change(screen.getByLabelText("복원할 서버 설정"), { target: { value: backup } });
  fireEvent.click(screen.getByText("선택한 백업 복원"));
  fireEvent.click(screen.getByText("Gateway 재시작"));
  expect(fetch).toHaveBeenCalledTimes(2);
  confirm.mockReturnValue(true);
  fireEvent.click(screen.getByText("선택한 백업 복원"));
  await screen.findByText("설정 파일 복원 완료 · 적용됨");
  fireEvent.click(screen.getByText("Gateway 재시작"));
  await screen.findByText("재시작 요청 처리 완료 · 적용됨");
  expect(fetch.mock.calls.slice(1).map(([url, init]) => [url, init.method, JSON.parse(String(init.body))])).toEqual([
    [path + "/backup", "POST", { revision }], [path + "/restore", "POST", { revision, backup }],
    [path + "/restart", "POST", { revision, confirmation: "GATEWAY_RESTART" }],
  ]);
});
