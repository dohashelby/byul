import { expect, it } from "vitest";
import { fireEvent, screen } from "@testing-library/react";
import { EventsPage } from "../src/pages/EventsPage";
import capture from "./fixtures/runtime-viewer-api.json";
import { mockApi, renderAt } from "./helpers";

const id = "feed:" + "2".repeat(64);
const stamp = "2026-12-14T13:00:00.000Z";
const url = "/runtime/events?period=custom&source=tetragon&from=" + stamp + "&to=" + stamp + "&event_id=" + id;
const feed = capture["/api/runtime/events"];

it("reserves the requested incident in the list without opening its drawer", async () => {
  const row = { ...feed.items.find(e => e.source === "tetragon")!, event_id: id, related_checks: ["OBS-01", "REQ-04"], recorded_at: stamp, occurred_at: stamp };
  const calls = mockApi({ ...capture, "/api/runtime/events": { ...feed, items: [row, { ...row, event_id: "other" }] } });
  renderAt(url, "/runtime/events", <EventsPage />);
  await screen.findByText("사건 목록");
  const query = new URL(calls.find(c => c.url.startsWith("/api/runtime/events?"))!.url, "http://localhost").searchParams;
  expect(Object.fromEntries(query)).toEqual({ from: stamp, to: stamp, source: "tetragon", event_id: id });
  expect(screen.queryByRole("region", { name: "사건 판정" })).toBeNull();
  expect(screen.getAllByRole("row")).toHaveLength(2);
  expect(screen.getByRole("button", { name: "사건 ID 필터 해제" })).toBeTruthy();
  fireEvent.click(screen.getAllByRole("row").at(-1)!);
  expect(await screen.findByRole("region", { name: "사건 판정" })).toBeTruthy();
  for (const check of ["OBS-01", "REQ-04"]) {
    expect(screen.getByRole("link", { name: check }).getAttribute("href")).toBe("/runtime/observe/checks?check=" + check);
  }
});

it("reports a missing pinned row even when no drawer was requested", async () => {
  mockApi({ ...capture, "/api/runtime/events": { ...feed, items: [], truncated: true } });
  renderAt(url, "/runtime/events", <EventsPage />);
  expect(await screen.findByText(/선택한 사건을 현재 조회 결과에서 찾지 못했습니다/)).toBeTruthy();
});
