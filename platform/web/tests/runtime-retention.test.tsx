import { fireEvent, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { RetentionSettings } from "../src/pages/runtime/RetentionSettings";
import { renderAt } from "./helpers";

const path = "/api/runtime/retention";
const old = { max_age_days: 14, max_bytes: 1048576 };
const active = { ...old, enforce: true, managed: true, error: false };
const snapshot = { revision: "x", status: "applied", checked_at: null, ...old, current: active };
function show(status = "applied") {
  const fetch = vi.fn(async (_: string, init: RequestInit) => Response.json(init.method === "PUT"
    ? { ...snapshot, max_age_days: 5, max_bytes: 500000, revision: "y", status: "pending" } : { ...snapshot, status }));
  vi.stubGlobal("fetch", fetch);
  renderAt("/", "/", <RetentionSettings admin="test" />);
  expect(screen.getByRole("link", { name: /OBS-12/ }).getAttribute("href")).toBe("/runtime/observe/checks?check=OBS-12");
  return fetch;
}
afterEach(() => vi.unstubAllGlobals());

it("keeps the live limits visible and never writes the deletion mode", async () => {
  const fetch = show();
  expect(await screen.findByText(/14일 \/ 1,048,576바이트/)).toBeTruthy();
  expect(screen.getByText(/자동 삭제 모드에서/)).toBeTruthy();
  expect(screen.queryByRole("checkbox")).toBeNull();
  fireEvent.change(screen.getByLabelText("보존 기간 (일)"), { target: { value: "5" } });
  fireEvent.change(screen.getByLabelText("전체 용량 (바이트)"), { target: { value: "500000" } });
  fireEvent.click(screen.getByText("보존 설정 저장"));
  expect(await screen.findByText("저장 완료 · 반영 중")).toBeTruthy();
  const [url, init] = fetch.mock.calls[1];
  expect([url, init.method, JSON.parse(String(init.body))]).toEqual([path, "PUT", {
    revision: "x", max_age_days: 5, max_bytes: 500000,
  }]);
  expect(screen.getByText(/14일 \/ 1,048,576바이트/)).toBeTruthy();
});
it("prevents edits to an unconnected file and shows the Gateway mode", async () => {
  show("not_configured");
  expect(await screen.findByText(/조회 전용.*자동 삭제/)).toBeTruthy();
  expect(screen.queryByText("보존 설정 저장")).toBeNull();
});
it("shows a revision conflict without a success message", async () => {
  const fetch = show();
  fetch.mockResolvedValueOnce(Response.json({}, { status: 409 }));
  fireEvent.click(await screen.findByText("보존 설정 저장"));
  expect((await screen.findByRole("alert")).textContent).toContain("다시 조회");
  expect(screen.queryByText("적용됨")).toBeNull();
});
it("compares edited limits with observed storage without writing or claiming deletion counts", async () => {
  const fetch = vi.fn(async () => Response.json(snapshot));
  vi.stubGlobal("fetch", fetch);
  renderAt("/", "/", <RetentionSettings admin="operator" report={{kind:"record_retention", mode:"enforce",
    max_age_days:14,max_bytes:1048576,current_bytes:800000,total_bytes:900000,removable_lines:2,
    over_size_limit:false,last_deletion:null}} />);
  fireEvent.change(await screen.findByLabelText("전체 용량 (바이트)"), {target:{value:"500000"}});
  expect(screen.getByText(/당시 정리 대상 2줄/)).toBeTruthy();
  expect(screen.getByText(/용량 축소.*300,000바이트.*삭제될 수/)).toBeTruthy();
  expect(fetch).toHaveBeenCalledTimes(1);
});
