import { screen } from "@testing-library/react";
import { expect, it } from "vitest";
import capture from "./fixtures/runtime-viewer-api.json";
import { mockApi, renderAt } from "./helpers";
import { DashboardPage } from "../src/pages/DashboardPage";
import { BlockedPage } from "../src/pages/BlockedPage";
import { EventsPage } from "../src/pages/EventsPage";
import { RuntimeObservePage } from "../src/pages/runtime/RuntimeObservePage";
import { RuntimeTargetPage } from "../src/pages/runtime/RuntimeTargetPage";

// Platform TestClient responses in a viewer session. The live runtime adapter
// replays the saved GET responses from platform/api/tests/fixtures/runtime/capture.json.
const observation = capture["/api/runtime/events"].items.find((row) => row.source === "tetragon")!;

it.each([
  ["/runtime/overview?period=all", "/runtime/overview", <DashboardPage />, "결과별 추이"],
  ["/runtime/blocked?period=all&section=network", "/runtime/blocked", <BlockedPage />, /네트워크 차단 기록/],
  ["/runtime/events?period=all", "/runtime/events", <EventsPage />, "사건 목록"],
  ["/runtime/observe/collectors", "/runtime/observe/:sub", <RuntimeObservePage />, "엔진 상태"],
  ["/runtime/target", "/runtime/target", <RuntimeTargetPage />, /대상 등록/],
] as const)("renders the captured API shape on %s", async (url, route, page, marker) => {
  mockApi(capture);
  renderAt(url, route, page);
  expect((await screen.findAllByText(marker)).length).toBeGreaterThan(0);
});

it("opens an incident from the captured viewer response", async () => {
  mockApi(capture);
  renderAt(`/runtime/events?period=all&sel=${encodeURIComponent(observation.event_id)}`, "/runtime/events", <EventsPage />);
  expect(await screen.findByRole("region", { name: "사건 판정" })).toBeTruthy();
  expect(screen.queryByRole("tab", { name: /^원본/ })).toBeNull();
});
