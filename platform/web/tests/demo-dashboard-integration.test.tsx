import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { createMemoryRouter, RouterProvider } from "react-router-dom";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { __setAuthForTest as setFixtureRole } from "../src/api/auth";
import type { Overview } from "../src/api/types";
import { routes } from "../src/app/App";
// Compile the real route modules during test collection. Vitest's cold TSX
// transform must not consume the DOM queries' budget on a busy CI worker.
import "../src/pages/DashboardPage";
import "../src/pages/RequestsPage";
import "../src/pages/EventsPage";
import "../src/pages/runtime/RuntimeObservePage";
import fixture from "./fixtures/demo-dashboard-api.json";
import { mockApi } from "./helpers";

const requestA = "a".repeat(32);
const requestB = "b".repeat(32);
const range = "period=custom&from=2026-12-11T00:00:00Z&to=2026-12-11T00:01:00Z";
const eventPath = "/api/runtime/events";
const overviewPath = "/api/overview";
const overview = fixture.api[overviewPath] as Overview;

function mount(path: string, responses: Record<string, unknown> = fixture.api) {
  const calls = mockApi(responses);
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } } });
  const router = createMemoryRouter(routes, { initialEntries: [path] });
  render(<QueryClientProvider client={queryClient}><RouterProvider router={router} /></QueryClientProvider>);
  return { calls, queryClient, router };
}

beforeEach(() => setFixtureRole({ status: "signed_in", user: {
  id: "fixture-exporter", role: "evidence_exporter", default_password: false,
  must_change: false, password_change_required: false,
} }));
afterEach(() => {
  vi.useRealTimers();
  setFixtureRole({ status: "loading" });
});

it("counts API requests and events, retains the observation-scope notice, and opens event evidence", async () => {
  const { router } = mount(`/runtime/overview?${range}`);
  const status = within(await screen.findByRole("region", { name: "통제·관측 현황" }));
  expect(await status.findByText("정상", { exact: true })).toBeTruthy();
  expect(await status.findByText("조회 범위 안내")).toBeTruthy();
  expect(status.queryByText("통제 장애")).toBeNull();
  const requests = await screen.findByRole("link", { name: "요청 목록 보기" });
  expect(requests.textContent).toContain("합계 2");
  expect(requests.textContent).toContain("조회된 요청 · 선택 기간·대상");
  const attribution = screen.getByRole("link", { name: "요청 귀속 목록 보기" });
  expect(attribution.textContent).toContain("단독 1");
  expect(attribution.textContent).toContain("탐지 4건 중 · 후보 2 · 모름 1");
  expect(attribution.textContent).toContain("조회된 사건 · 선택 기간·대상·사건 필터");
  const recent = within(screen.getByRole("table", { name: "최근 중요 사건" }));
  const matched = recent.getByText("단독").closest("tr")!;
  fireEvent.click(within(matched).getByRole("button"));
  const verdict = within(await screen.findByRole("region", { name: "사건 판정" }));
  expect(verdict.getByText("단독")).toBeTruthy();
  fireEvent.click(within(verdict.getByRole("list", { name: "귀속 요청" })).getByRole("link", { name: requestA }));
  expect(router.state.location.pathname).toBe("/runtime/requests");
  expect(new URLSearchParams(router.state.location.search).get("sel")).toBe(requestA);
  // The route changes before the request detail query finishes on busy CI workers.
  const detail = await screen.findByLabelText("Tetragon 요청 귀속", { selector: "section" }, { timeout: 3000 });
  expect(screen.getByRole("region", { name: "Tetragon 요청 귀속" })).toBe(detail);
});

it("renders the four actual tiers in RequestDrawer and follows its event link", async () => {
  mount(`/runtime/requests?sel=${requestA}&${range}`);
  const section = within(await screen.findByRole("region", { name: "Tetragon 요청 귀속" }));
  const row = (key: string) => {
    const link = section.getAllByRole("link", { name: "사건 기록" }).find((a) =>
      a.getAttribute("href")?.includes(encodeURIComponent(`feed:${key.repeat(64)}`)));
    expect(link).toBeTruthy();
    return within(link!.closest("li")!);
  };
  expect(row("1").getByText("모름")).toBeTruthy();
  expect(row("2").getByText("단독")).toBeTruthy();
  expect(row("3").getByText("후보")).toBeTruthy();
  expect(row("3").getByText(/후보 2건/)).toBeTruthy();
  expect(row("4").getByText(/시간창만 비교/)).toBeTruthy();
  fireEvent.click(row("4").getByRole("link", { name: "사건 기록" }));
  const verdict = within(await screen.findByRole("region", { name: "사건 판정" }));
  expect(verdict.getByText("후보")).toBeTruthy();
  expect(verdict.getByText("시간창만 비교")).toBeTruthy();
});

it("identifies a sole audit match to a different request", async () => {
  mount(`/runtime/requests?sel=${requestB}&${range}`);
  const section = within(await screen.findByRole("region", { name: "Tetragon 요청 귀속" }));
  expect(section.getByText("다른 요청 귀속")).toBeTruthy();
});

it("links the dashboard collector summary to the API-backed collector rows", { timeout: 10000 }, async () => {
  const { router } = mount(`/runtime/overview?${range}`);
  const status = within(await screen.findByRole("region", { name: "통제·관측 현황" }));
  await status.findByText("2/2 정상");
  fireEvent.click(status.getByRole("link", { name: "수집 상태 보기" }));
  // The lazy route and its status request can outlast the default one-second DOM wait.
  const collector = (await screen.findByText("Tetragon 행위 관측", {}, { timeout: 5000 })).closest("tr")!;
  expect(router.state.location.pathname).toBe("/runtime/observe/collectors");
  expect(within(collector).getByText("정상")).toBeTruthy();
  expect(screen.getByText("엔진 지표")).toBeTruthy();
});

it("shows the validated single KV gauge and fresh GPU sample", async () => {
  mount(`/runtime/overview?${range}`);
  const serving = within(await screen.findByLabelText("서빙 상태"));
  expect(await serving.findByText("42%")).toBeTruthy();
  expect(serving.getByText("NVIDIA L4")).toBeTruthy();
  expect(serving.getByText("37%")).toBeTruthy();
  expect(serving.getByText("18120 / 23034 MiB")).toBeTruthy();
});

it.each([
  ["multiple", "gauge 표본 여러 개"], ["untyped", "지표 TYPE 미선언"],
] as const)("withholds a combined KV number for %s", async (mode, notice) => {
  const response = structuredClone(overview);
  const collector = response.status!.item!.collectors.find((c) => c.source === "metrics")!;
  collector.detail = fixture.viewer_metrics[mode] as typeof collector.detail;
  mount(`/runtime/overview?${range}`, { ...fixture.api, [overviewPath]: response });
  const serving = within(await screen.findByLabelText("서빙 상태"));
  const message = await serving.findByText(notice, { exact: false });
  expect(message.parentElement?.textContent).toContain("미수집");
  expect(serving.queryByText("42%")).toBeNull();
  expect(serving.queryByText("52%")).toBeNull();
  expect(serving.getByText("37%")).toBeTruthy();
});

it("keeps control failures and scope notices independently accessible", async () => {
  const response = structuredClone(overview);
  response.status!.item!.policy.gateway_active = false;
  mount(`/runtime/overview?${range}`, { ...fixture.api, [overviewPath]: response });
  const status = within(await screen.findByRole("region", { name: "통제·관측 현황" }));
  expect(await status.findByText("통제 장애")).toBeTruthy();
  expect(status.getByText("통제 장애 1")).toBeTruthy();
  expect(status.getByText("요청 통제 꺼짐")).toBeTruthy();
  expect(await status.findByText("조회 범위 안내")).toBeTruthy();
});

it("warns when the overview API reports an unavailable status inside HTTP 200", async () => {
  mount(`/runtime/overview?${range}`, { ...fixture.api, [overviewPath]: {
    ...overview, status: null,
    status_error: { code: "RUNTIME_UNREACHABLE", message: "runtime에 연결하지 못했습니다" },
  } });
  const status = within(await screen.findByRole("region", { name: "통제·관측 현황" }));
  expect(await status.findByText("보호 상태 조회 확인")).toBeTruthy();
  expect(status.queryByText("통제 장애")).toBeNull();
});

it("respects the 10-second default and off switch through the routed shell", async () => {
  vi.useFakeTimers();
  const { calls } = mount(`/runtime/overview?${range}`);
  const count = () => calls.filter(({ url }) => url === eventPath).length;
  const advance = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
  await advance(100);
  const refresh = screen.getByRole<HTMLSelectElement>("combobox", { name: "자동 갱신" });
  expect(refresh.value).toBe("10000");
  expect(count()).toBe(1);
  await advance(9_800);
  expect(count()).toBe(1);
  await advance(200);
  expect(count()).toBe(2);
  fireEvent.change(refresh, { target: { value: "0" } });
  expect(refresh.value).toBe("0");
  await advance(12_000);
  expect(count()).toBe(2);
});
