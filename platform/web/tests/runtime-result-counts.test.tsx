import { renderAt, mockApi, SOURCE } from "./helpers";
import { fireEvent, screen, within } from "@testing-library/react";
import { expect, it } from "vitest";
import { DashboardPage } from "../src/pages/DashboardPage";
import { EventsPage } from "../src/pages/EventsPage";
import type { RuntimeEvent } from "../src/api/types";
import { eventResult } from "../src/pages/runtime/ui/eventDisplay";

const fixtures = Object.values(import.meta.glob("../../../contracts/examples/runtime-events.jsonl", { query: "?raw", import: "default", eager: true }))[0] as string;
const rows = fixtures.trim().split("\n").map((line) => JSON.parse(line) as RuntimeEvent);
const gateway = rows.find((row) => row.source === "gateway")!;
const hubble = rows.find((row) => row.source === "hubble")!;
const tetragon = rows.find((row) => row.source === "tetragon")!;

it("classifies all outcomes without mistaking a generic drop or control attempt for a denial", () => {
  for (const outcome of ["allowed", "denied", "engine_rejected", "invalid", "detected", "error", "unknown"] as const) {
    expect(eventResult({ ...gateway, outcome })).toBe(outcome);
  }
  expect(eventResult({ ...hubble, observation: { ...hubble.observation!, verdict: "DROPPED", reason: "POLICY_DENIED" } })).toBe("network");
  expect(eventResult({ ...hubble, outcome: "observed", observation: { ...hubble.observation!, verdict: "DROPPED", reason: "OTHER" } })).toBe("observed");
  expect(eventResult({ ...tetragon, outcome: "enforce_attempted" })).toBe("enforce_attempted");
});

it("uses the same scoped incident counts in both legends and separates request totals and input errors", async () => {
  const at = new Date().toISOString();
  const stale = new Date(Date.now() - 90 * 60_000).toISOString();
  const target_ref = "engine-1";
  const outcomes = (["allowed", "denied", "engine_rejected", "invalid", "detected", "error", "unknown"] as const)
    .map((outcome, ix) => ({ ...gateway, event_id: `gateway-${ix}`, outcome, target_ref, recorded_at: at, occurred_at: at }));
  const network = { ...hubble, target_ref, recorded_at: at, occurred_at: at, observation: { ...hubble.observation!, verdict: "DROPPED", reason: "POLICY_DENIED" } };
  const attribution = { ...tetragon, event_id: "matched", outcome: "detected", target_ref, recorded_at: at, occurred_at: at, native: { record: { attribution_state: "sole", coverage: { state: "ok" } } } };
  const otherAttribution = Array.from({ length: 6 }, (_, index) => ({
    ...attribution, event_id: `not-a-detection-${index}`,
    outcome: index % 2 === 0 ? "observed" : "enforce_attempted",
  }));
  const filter = "?env=demo&period=1h";
  mockApi({
    "/api/environments": { items: [{ doc_id: "demo", target_ref }], source: SOURCE },
    "/api/runtime/events": { items: [...outcomes, network, attribution, ...otherAttribution,
      { ...outcomes[1], event_id: "other-target", target_ref: "engine-2" },
      { ...outcomes[1], event_id: "outside-window", recorded_at: stale }], invalid: [], source: SOURCE },
    "/api/runtime/requests": { items: [{ request_id: "sample", outcome: "allowed", recorded_at: at, target_ref }], source: SOURCE },
    "/api/overview": { status: null, requests: null, open_revalidation: 0, latest_verification: null },
  });
  const legend = async () => {
    const node = await screen.findByRole("list", { name: "추이 범례" });
    return Object.fromEntries(within(node).getAllByRole("listitem").map((row) =>
      [row.querySelectorAll("span")[1]?.textContent, Number(row.querySelector("strong")?.textContent)]));
  };
  const dashboard = renderAt("/dashboard" + filter, "/dashboard", <DashboardPage />);
  const totals = await legend();
  expect(totals).toEqual({ 허용: 1, 차단: 3, 오류: 2, 탐지: 2 });
  expect(screen.getByText(/그래프 외 기록/).textContent).toContain("통제 적용 시도 3");
  fireEvent.click(screen.getByText("세부 분류별 건수"));
  const details = screen.getByRole("list", { name: "세부 분류별 건수" });
  const breakdown = Object.fromEntries(within(details).getAllByRole("listitem").map(row =>
    [row.querySelector("span")?.textContent, Number(row.querySelector("strong")?.textContent)]));
  expect(breakdown).toMatchObject({ 허용: 1, "정책 거부": 1, "엔진 거부": 1, "입력 오류": 1, "네트워크 정책 차단": 1, 탐지: 2, "통제 적용 시도": 3, "기타 관측": 3, 오류: 1, 미기록: 1 });
  expect(screen.getByRole("link", { name: "요청 목록 보기" }).textContent).toContain("합계 1허용 1 · 오류 0");
  const blockLink = screen.getByRole("link", { name: "차단 사건 목록 보기" });
  expect(blockLink.getAttribute("href")).toContain("set=blocks");
  expect(screen.getByRole("link", {name: /엔진 미전달 요청/}).getAttribute("href")).toContain("section=requests");
  expect(blockLink.textContent).toContain("합계 3정책 1 · 엔진 1 · 네트워크 1");
  expect(screen.getByRole("link", { name: "입력 오류 목록 보기" }).textContent).toContain("사건 1");
  const attributionCard = screen.getByRole("link", { name: "요청 귀속 목록 보기" });
  const counts = attributionCard.textContent?.match(/단독 (\d+).*탐지 (\d+)건 중 · 후보 (\d+) · 모름 (\d+)/);
  expect(counts?.slice(1).map(Number)).toEqual([1, 2, 0, 0]);
  const [, sole, detections, candidates, unknown] = counts!;
  expect(Number(sole) + Number(candidates) + Number(unknown)).toBeLessThanOrEqual(Number(detections));
  const toolbar = within(screen.getByLabelText("런타임 조회 범위"));
  expect(toolbar.getAllByRole("combobox")).toHaveLength(4);
  expect(screen.getByLabelText("자동 갱신")).toBeTruthy();
  fireEvent.change(toolbar.getByRole("combobox", { name: "결과" }), { target: { value: "network" } });
  expect(await legend()).toEqual({ 차단: 1 });
  expect(screen.getByRole("list", {name:"세부 분류별 건수"}).textContent).toContain("네트워크 정책 차단 1");
  expect(within(toolbar.getByRole("combobox", { name: "결과" })).getByRole("option", { name: "오류" })).toBeTruthy();
  dashboard.unmount();
  renderAt("/runtime/events" + filter, "/runtime/events", <EventsPage />);
  expect(await legend()).toEqual(totals);
});
