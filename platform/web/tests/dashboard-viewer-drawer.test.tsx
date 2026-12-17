import { screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { __setAuthForTest } from "../src/api/auth";
import type { RuntimeRequestDetail } from "../src/api/types";
import { formatTime } from "../src/pages/runtime/parts";
import { RequestDrawer } from "../src/pages/runtime/RequestDrawer";
import { mockApi, renderAt, SOURCE } from "./helpers";

const details = Object.values(
  import.meta.glob("../../../contracts/examples/runtime-request-detail.json", { eager: true, import: "default" }),
)[0] as RuntimeRequestDetail;

test("viewer sees the export guidance and no missing-evidence cards", async () => {
  __setAuthForTest({ status: "signed_in", user: {
    id: "fixture-viewer", role: "viewer", default_password: false, must_change: false, password_change_required: false,
  } });
  const timestamp = "2026-12-07T08:42:00Z";
  mockApi({ [`/api/runtime/requests/${details.request_id}`]: {
    detail: { ...details, timeline: [] }, row: { recorded_at: timestamp }, source: SOURCE, can_export_evidence: false,
  } });
  renderAt("/", "*", <RequestDrawer id={details.request_id} onClose={() => {}} />);
  expect(await screen.findByText(/반출 역할에서 확인/)).toBeTruthy();
  expect(screen.getByText(formatTime(timestamp))).toBeTruthy();
  expect(screen.queryByText("엔진 수신 증거·수집 상태")).toBeNull();
  expect(screen.queryByRole("tab", { name: "원본 기록" })).toBeNull();
});
