import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import { __setAuthForTest } from "../src/api/auth";
import { EvidenceBadge, Fold, Measured, Stat } from "../src/pages/runtime/ui/Panels";
import { renderAt } from "./helpers";

afterEach(() => __setAuthForTest({ status: "loading" }));

it("uses filled badges and an extra cue for uncollected values", () => {
  render(<><EvidenceBadge variant="policy">정책 거부</EvidenceBadge><EvidenceBadge variant="unknown">모름</EvidenceBadge></>);
  expect(screen.getByText("정책 거부").dataset.variant).toBe("policy");
  expect(screen.getByText("모름").dataset.variant).toBe("unknown");
});

it("links a numeric stat to its list, and separates missing values from zero", () => {
  renderAt("/", "*", <><Stat title="요청" value={0} to="/runtime/requests" /><Measured value={null} /><Measured value={0} suffix="%" /></>);
  expect(screen.getByRole("link", { name: "요청 목록 보기" }).getAttribute("href")).toBe("/runtime/requests");
  expect(screen.getByText("0")).toBeTruthy();
  expect(screen.getByText("미수집")).toBeTruthy();
  expect(screen.getByText("0%")).toBeTruthy();
});

it("keeps the fold summary visible and expands on click", () => {
  render(<Fold title="적용 정책" summary="운영 정책 확인됨"><p>활성 정책</p></Fold>);
  const summary = screen.getByText("운영 정책 확인됨").closest("summary")!;
  expect(summary.parentElement?.hasAttribute("open")).toBe(false);
  fireEvent.click(summary);
  expect(summary.parentElement?.hasAttribute("open")).toBe(true);
});

const fixtures = import.meta.glob(
  "../../../contracts/examples/{runtime-events.jsonl,runtime-status.json}", { eager: true, query: "?raw", import: "default" },
);
const events = (Object.entries(fixtures).find(([key]) => key.endsWith(".jsonl"))?.[1] as string).trim().split("\n")
  .map((row) => ({ ...JSON.parse(row), recorded_at: new Date().toISOString() }));
const status = JSON.parse(Object.entries(fixtures).find(([key]) => key.endsWith("-status.json"))?.[1] as string);
const [{ event_id: eventId } = {}] = events.filter((e) => e.source === "tetragon" && e.outcome === "detected");

async function setup() {
  const { mockApi, SOURCE } = await import("./helpers");
  __setAuthForTest({ status: "signed_in", user: {
    id: "sample", role: "viewer", must_change: false, default_password: false, password_change_required: false,
  } });
  const now = new Date().toISOString();
  const runtimeStatus = { ...status, collectors: [...status.collectors, { ...status.collectors[0], source: "engine_health", state: "ok", detail: null }] };
  return mockApi({
    "/api/environments": { items: [], source: SOURCE },
    "/api/runtime/events": { items: events, source: SOURCE, invalid: [] },
    "/api/runtime/requests": {
      items: ["BACKEND_TIMEOUT", "ENGINE_AUTH_FAILED", "ENGINE_REJECTED"].map((reason, index) => ({
        request_id: String(index).padStart(32, "a"), recorded_at: now, target_ref: null, outcome: "engine_rejected",
        delivery_attempted: true, reason_code: reason, data_origin: "EXAMPLE", origin_detail: "synthetic",
      })), source: SOURCE, invalid: [],
    },
    "/api/runtime/route-audit": { item: null, state: "not_configured" },
    "/api/runtime/status": { item: runtimeStatus, source: SOURCE },
    "/api/runtime/gpu-status": { item: { state: "not_configured", fresh: false }, source: SOURCE },
    "/api/overview": { status: { item: status, source: SOURCE }, open_revalidation: 0, latest_verification: null },
  });
}

function visibleViolations(root: HTMLElement) {
  const exclusion = "[data-identifier], details:not([open]) > :not(summary), [hidden], [aria-hidden='true']";
  const banned = /TODO|FIXME|\bdebug\b|\bplaceholder\b|\$\.|#\d{3}\b|is missing|\bstale\b|not_collected|\b[a-z]+_[a-z_]+\b/i;
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  const result = new Set<string>();
  while (walker.nextNode()) {
    const text = walker.currentNode.textContent?.trim() ?? "";
    if (text && !walker.currentNode.parentElement?.closest(exclusion) && banned.test(text)) result.add(text);
  }
  return [...result];
}

it("opens the shared verdict drawer from a dashboard row without navigating", async () => {
  const { DashboardPage } = await import("../src/pages/DashboardPage");
  const { within } = await import("@testing-library/react");
  await setup();
  renderAt("/dashboard", "/dashboard", <DashboardPage />);
  const table = await screen.findByRole("table", { name: "최근 중요 사건" });
  fireEvent.click(within(table).getAllByRole("button")[0]);
  const drawer = await screen.findByRole("complementary", { name: "상세" });
  expect(within(drawer).getByRole("region", { name: "사건 판정" })).toBeTruthy();
  expect(within(drawer).queryByRole("tab", { name: "원본" })).toBeNull();
  expect(screen.getByRole("region", { name: "현황" })).toBeTruthy();
  fireEvent.click(within(drawer).getByRole("button", { name: "상세 닫기" }));
  expect(screen.queryByRole("complementary", { name: "상세" })).toBeNull();
});

it.each(["현황", "사건 로그", "요청 내역", "차단 내역", "수집 상태"])("%s 화면의 보이는 문구를 검사한다", async (name) => {
  const { DashboardPage } = await import("../src/pages/DashboardPage");
  const { EventsPage } = await import("../src/pages/EventsPage");
  const { RequestsPage } = await import("../src/pages/RequestsPage");
  const { BlockedPage } = await import("../src/pages/BlockedPage");
  const { RuntimeObservePage } = await import("../src/pages/runtime/RuntimeObservePage");
  await setup();
  const entry = {
    "현황": ["/dashboard", <DashboardPage />, () => screen.findByRole("table", { name: "최근 중요 사건" })],
    "사건 로그": [`/runtime/events?sel=${eventId}`, <EventsPage />, () => screen.findByRole("region", { name: "사건 판정" })],
    "요청 내역": ["/runtime/requests", <RequestsPage />, () => screen.findByRole("table")],
    "차단 내역": ["/runtime/blocked?section=network", <BlockedPage />, () => screen.findByRole("region", { name: "네트워크 차단" })],
    "수집 상태": ["/runtime/observe/collectors", <RuntimeObservePage />, () => screen.findByText("엔진 상태", { exact: true })],
  } as const;
  const [path, element, ready] = entry[name as keyof typeof entry];
  const view = renderAt(path, name === "수집 상태" ? "/runtime/observe/:sub" : "*", element);
  await ready();
  const violations = visibleViolations(view.container);
  if (name === "현황" || name === "사건 로그") {
    expect(violations).toEqual([]);
    for (const body of view.container.querySelectorAll("[data-panel-body]")) {
      expect(body.textContent?.trim()).not.toMatch(/^[-–—]?$/);
    }
  } else if (import.meta.env.VITE_RUNTIME_HYGIENE_STRICT === "1") {
    expect(violations).toEqual([]);
  } else if (name === "수집 상태") {
    // This unchanged screen still displays internal collector keys. Keep the known debt visible.
    expect(violations).toContain("engine_health");
  } else if (name === "차단 내역") {
    expect(violations).toEqual(["정책 차단 · POLICY_DENIED", "Hubble이 POLICY_DENIED로 기록한 행만 정책 차단으로 셉니다."]);
  } else {
    expect(violations.sort()).toEqual(["BACKEND_TIMEOUT", "ENGINE_AUTH_FAILED", "ENGINE_REJECTED"]);
  }
});
