import { screen, within } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { DashboardPage } from "../src/pages/DashboardPage";
import { mockApi, renderAt, SOURCE } from "./helpers";

vi.mock("../src/pages/runtime/ui/SeriesPanel", async (importOriginal) => {
  const original = await importOriginal<typeof import("../src/pages/runtime/ui/SeriesPanel")>();
  const Plot = (props: { size: number; buckets: unknown[] }) => <output data-testid="time-buckets">{JSON.stringify(props)}</output>;
  return { ...original, SeriesPlot: Plot };
});

it("한 시간 안의 요청을 별도 막대에 표시한다", async () => {
  const now = Date.now();
  vi.spyOn(Date, "now").mockReturnValue(now);
  mockApi({
    "/api/overview": { status: null, requests: null, latest_verification: null, open_revalidation: 0 },
    "/api/runtime/requests": { source: SOURCE, invalid: [], items: [
      { recorded_at: new Date(now - 45 * 60_000).toISOString(), outcome: "allowed", target_ref: null },
      { recorded_at: new Date(now - 5 * 60_000).toISOString(), outcome: "denied", reason_code: "MODEL_NOT_ALLOWED", target_ref: null },
    ] },
    "/api/runtime/events": { items: [
      { source: "gateway", recorded_at: new Date(now - 45 * 60_000).toISOString(), outcome: "allowed" },
      { source: "gateway", recorded_at: new Date(now - 5 * 60_000).toISOString(), outcome: "denied" },
    ], invalid: [], source: SOURCE },
  });
  renderAt("/runtime/overview?period=1h", "/runtime/overview", <DashboardPage />);
  const chart = (await screen.findByRole("heading", { name: "결과별 추이" })).closest("article")!;
  const plotted = JSON.parse(within(chart).getByTestId("time-buckets").textContent!) as {
    size: number; buckets: { start: number; allowed: number; denied: number }[];
  };
  expect(plotted.size).toBeLessThan(3_600_000);
  expect(plotted.buckets.filter((bucket) => bucket.allowed || bucket.denied)).toHaveLength(2);
  expect(plotted.buckets.reduce((sum, bucket) => sum + bucket.allowed + bucket.denied, 0)).toBe(2);
});

it("수집된 이벤트 전체를 탐지 건수로 표시하지 않는다", async () => {
  const at = new Date().toISOString();
  mockApi({
    "/api/overview": { status: null, requests: null, latest_verification: null, open_revalidation: 0 },
    "/api/runtime/requests": { items: [], source: SOURCE, invalid: [] },
    "/api/runtime/events": { items: [
      { source: "tetragon", recorded_at: at, outcome: "detected", observation: { kind: "process_exec" } },
      { source: "tetragon", recorded_at: at, outcome: "observed", observation: { kind: "process_exec" } },
    ], invalid: [], source: SOURCE },
  });
  renderAt("/runtime/overview", "/runtime/overview", <DashboardPage />);
  const stat = await screen.findByRole("link", { name: "탐지 목록 보기" });
  expect(stat.textContent).toBe("탐지합계 1프로세스 1 · 파일 0 · 기타 0조회된 사건 · 선택 기간·대상·사건 필터");
});
