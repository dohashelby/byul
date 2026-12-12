import { screen, within } from "@testing-library/react";
import { afterEach, expect, test } from "vitest";
import { __setAuthForTest } from "../src/api/auth";
import type { RuntimeEvent } from "../src/api/types";
import { EventsPage } from "../src/pages/EventsPage";
import { mockApi, renderAt, SOURCE } from "./helpers";

const source = Object.values(import.meta.glob(
  "../../../contracts/examples/runtime-events.jsonl", { eager: true, query: "?raw", import: "default" },
))[0] as string;
const sample = source.trim().split("\n").map((line) => JSON.parse(line) as RuntimeEvent)
  .find((event) => event.source === "tetragon")!;
const requestId = "a".repeat(32);
afterEach(() => __setAuthForTest({ status: "loading" }));

const cases = (["viewer", "evidence_exporter"] as const).flatMap((role) =>
  ([["sole", "단독"], ["candidate", "후보"], ["unknown", "모름"]] as const)
    .map(([state, label]) => ({ role, state, label })),
);
test.each(cases)("$role shows $state with the correct evidence boundary", async ({ role, state, label }) => {
  __setAuthForTest({ status: "signed_in", user: { id: "fixture", role, must_change: false,
    default_password: false, password_change_required: false } });
  const event = { ...sample, recorded_at: new Date().toISOString(), native: { record: {
    attribution_state: state, coverage: { state: "degraded" },
    request_attribution: { request: { candidates: [{ request_id: requestId }] } },
  } } };
  mockApi({ "/api/runtime/events": { items: [event], invalid: [], source: SOURCE } });
  renderAt(`/runtime/events?sel=${encodeURIComponent(event.event_id)}`, "/runtime/events", <EventsPage />);
  const panel = within(await screen.findByRole("complementary", { name: "상세" }));
  const verdict = within(await panel.findByRole("region", { name: "사건 판정" }));
  expect(verdict.getByText(label, { selector: "strong" })).toBeTruthy();
  expect(panel.queryByText("대상 인스턴스")).toBeNull();
  expect(panel.getByText("조회 범위: 일부만 확인")).toBeTruthy();
  expect(Boolean(panel.queryByRole("tab", { name: "원본" }))).toBe(role === "evidence_exporter");
  expect(Boolean(panel.queryByRole("link", { name: requestId }))).toBe(role === "evidence_exporter" && state !== "unknown");
});
