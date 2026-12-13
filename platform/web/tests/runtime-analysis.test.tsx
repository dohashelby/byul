import { useParams } from "../src/lib/url";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { MemoryRouter, Link, useNavigate, useLocation } from "react-router-dom";
import { expect, it, vi } from "vitest";
import type { RequestRow, RuntimeEvent } from "../src/api/types";
import { useSpatialMode } from "../src/components/spatial/Stage";
import { DashboardPage } from "../src/pages/DashboardPage";
import { filterRequests } from "../src/pages/RequestsPage";
import { reasonScope, requestBreakdown } from "../src/pages/runtime/requestStats";
import { eventMatches, eventFilterValues } from "../src/pages/runtime/ui/EventFilters";
import { inRange, sliceRange } from "../src/lib/time";
import { mockApi, renderAt, SOURCE } from "./helpers";

function Switches({ area = "runtime" }: { area?: "runtime" | "update" }) {
  const mode = useSpatialMode(area);
  const navigate = useNavigate();
  const [, patch] = useParams();
  const location = useLocation();
  return (
    <>
      {mode.toggle}
      <button onClick={() => patch({ period: "24h" })}>기간 변경</button>
      <button onClick={() => navigate(-1)}>뒤로</button>
      <Link to="/runtime/overview" replace={false}>
        런타임
      </Link>
      <output>{location.search}</output>
    </>
  );
}
const pressed = (name: string) => screen.getByRole("button", { name }).getAttribute("aria-pressed");
const click = (name: string) => fireEvent.click(screen.getByRole("button", { name }));

it("Runtime opens analysis before WebGL even with a previous 3D preference", async () => {
  localStorage.setItem("byul.view.runtime", "spatial");
  const calls = mockApi({
    "/api/overview": { status: null, requests: null, open_revalidation: 0 },
    "/api/runtime/requests": { items: [], source: SOURCE, invalid: [] },
    "/api/runtime/events": { items: [], source: SOURCE, invalid: [] },
    "/api/runtime/gpu-status": { item: null, source: SOURCE },
  });
  const canvas = vi.spyOn(HTMLCanvasElement.prototype, "getContext");
  const page = renderAt(
    "/runtime/overview?period=24h&target=engine-a&refresh=0",
    "/runtime/overview",
    <DashboardPage />,
  );
  const group = await screen.findByRole("group", { name: "보기 방식" });
  expect(
    within(group)
      .getAllByRole("button")
      .map((b) => b.textContent),
  ).toEqual(["상세 분석", "3D 관제"]);
  await screen.findByText("선택한 기간에 요청이 없습니다.");
  expect(pressed("상세 분석")).toBe("true");
  expect(page.container.querySelector("canvas")).toBeNull();
  expect(canvas.mock.calls.some(([kind]) => String(kind).startsWith("webgl"))).toBe(false);
  expect(screen.getByRole("link", { name: "정책 거부 요청 보기" }).getAttribute("href")).toBe(
    "/runtime/requests?period=24h&target=engine-a&outcome=denied",
  );
  click("3D 관제");
  expect(pressed("3D 관제")).toBe("true");
  click("상세 분석");
  expect(calls.filter((c) => c.url.startsWith("/api/runtime/requests"))).toHaveLength(1);
  localStorage.removeItem("byul.view.runtime");
});

it("keeps 3D across filters, resets on navigation, restores history and isolates Update", () => {
  localStorage.setItem("byul.view.update", "analysis");
  const page = render(
    <MemoryRouter initialEntries={["/runtime/overview"]}>
      <Switches />
    </MemoryRouter>,
  );
  click("3D 관제");
  click("기간 변경");
  expect(pressed("3D 관제")).toBe("true");
  fireEvent.click(screen.getByRole("link", { name: "런타임" }));
  expect(pressed("상세 분석")).toBe("true");
  click("뒤로");
  expect(screen.getByText("?period=24h")).toBeTruthy();
  expect(pressed("3D 관제")).toBe("true");
  expect(localStorage.getItem("byul.view.update")).toBe("analysis");
  page.unmount();
  render(
    <MemoryRouter>
      <Switches area="update" />
    </MemoryRouter>,
  );
  expect(pressed("상세 분석")).toBe("true");
  click("3D 관제");
  expect(localStorage.getItem("byul.view.update")).toBe("spatial");
  localStorage.removeItem("byul.view.update");
});

it("keeps defaults when storage is blocked", () => {
  vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
    throw Error("unavailable");
  });
  render(
    <MemoryRouter>
      <Switches />
    </MemoryRouter>,
  );
  expect(pressed("상세 분석")).toBe("true");
});

it("matches combined incident counts without including an enforcement attempt", () => {
  const rows = ["denied", "engine_rejected", "invalid", "enforce_attempted", "detected"].map(
    (outcome) => ({ outcome, source: "gateway" }) as RuntimeEvent,
  );
  expect(rows.filter((row) => eventMatches(row, { set: "blocks" }))).toEqual(rows.slice(0, 2));
  expect(rows.filter((row) => eventMatches(row, { set: "blocks", result: "denied" }))).toEqual(rows.slice(0, 1));
  expect(rows.filter((row) => eventMatches(row, { set: "blocks", source: "hubble" }))).toHaveLength(0);
});

it("preserves both reason and failure scope for a shared reason", () => {
  const rows = ["allowed", "invalid", "denied", "engine_rejected", "unknown"].map(
    (outcome) => ({ outcome, reason_code: "X", delivery_attempted: false }) as RequestRow,
  );
  const stats = requestBreakdown(rows);
  expect(stats.top).toEqual([["X", 3]]);
  expect(stats.stopped).toBe(2);
  expect(stats.total("unknown")).toBe(1);
  expect(filterRequests(rows, reasonScope(rows, "X"))).toEqual(rows.slice(1, 4));
});

it("maps the exact request interval to the list and restores the previous range", async () => {
  const t = Date.parse("2026-01-02T10:00:00Z");
  const range = { from: t, to: t + 3600000 };
  const segment = sliceRange(range, t, t + 60000);
  expect(
    inRange(new Date(t + 60000).toISOString(), { from: Date.parse(segment.from), to: Date.parse(segment.to) }),
  ).toBe(false);
  const items = [0, 59999, 60000].map((ms, i) => ({
    request_id: String(i),
    recorded_at: new Date(t + ms).toISOString(),
    outcome: "allowed",
    target_ref: "x",
  }));
  mockApi({
    "/api/overview": { status: null, requests: null, open_revalidation: 0 },
    "/api/runtime/requests": { items, source: SOURCE, invalid: [] },
    "/api/runtime/events": { items: [], source: SOURCE, invalid: [] },
    "/api/runtime/gpu-status": { item: null, source: SOURCE },
  });
  renderAt(
    "/runtime/overview?period=custom&from=2026-01-02T10:00:00Z&to=2026-01-02T11:00:00Z&target=x&refresh=0",
    "/runtime/overview",
    <DashboardPage />,
  );
  const a = await screen.findByRole("link", { name: "요청 2건 보기 →" });
  const p = new URL(a.getAttribute("href")!, "http://localhost").searchParams;
  expect(p.get("from")).toBe(segment.from);
  expect(p.get("to")).toBe(segment.to);
  expect(p.get("target")).toBe("x");
  click("구간 확대");
  expect(screen.getByRole("link", { name: "요청 목록 보기" }).textContent).toContain("합계 2");
  click("선택 구간 해제");
  expect(screen.getByRole("link", { name: "요청 목록 보기" }).textContent).toContain("합계 3");
});

it("keeps source, result and recording kind when drilling into an observation total", () => {
  const rows = [
    { source: "tetragon", observation: { kind: "process_exec" }, outcome: "detected" },
    { source: "tetragon", observation: { kind: "process_exit" }, outcome: "observed" },
    { source: "tetragon", observation: { kind: "file_access" }, outcome: "detected" },
    { source: "hubble", observation: { kind: "network_flow", verdict: "dropped" }, outcome: "observed" },
  ] as RuntimeEvent[];
  const select = (query: string) =>
    rows.filter((e) => eventMatches(e, eventFilterValues(new URLSearchParams(query))));
  expect(select("observation=process")).toEqual(rows.slice(0, 2));
  expect(select("observation=file&source=tetragon")).toEqual([rows[2]]);
  expect(select("observation=drop")).toEqual([rows[3]]);
  expect(select("observation=drop&source=tetragon")).toEqual([]);
  expect(select("observation=process&outcome=detected")).toEqual([rows[0]]);
});
