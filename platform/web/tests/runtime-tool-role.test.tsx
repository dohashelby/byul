import { fireEvent, screen, within } from "@testing-library/react";
import { expect, it } from "vitest";
import { __setAuthForTest } from "../src/api/auth";
import type { RuntimeRequestDetail } from "../src/api/types";
import { RequestDrawer } from "../src/pages/runtime/RequestDrawer";
import { ruleText } from "../src/pages/runtime/ui/eventDisplay";
import { GATEWAY_REASON } from "../src/lib/labels";
import { mockApi, renderAt, SOURCE } from "./helpers";

// Actual API projection of recorded authenticated localhost Gateway final records.
// Upstream was a mock engine; this replay verifies presentation only.
const replay = Object.values(import.meta.glob("./fixtures/job07-denied.json", {
  eager: true, import: "default",
}))[0] as { details: RuntimeRequestDetail[] };
const details = replay.details;
function show(detail: RuntimeRequestDetail, exporter = true, selected = detail.request_id) {
  __setAuthForTest({ status: "signed_in", user: {
    id: "fixture-role-reader", role: exporter ? "evidence_exporter" : "viewer",
    default_password: false, must_change: false, password_change_required: false,
  } });
  mockApi({ [`/api/runtime/requests/${selected}`]: {
    detail, source: SOURCE, can_export_evidence: exporter,
  } });
  renderAt("/", "*", <RequestDrawer id={selected} onClose={() => undefined} />);
}

it("names the tool role failure and keeps the shared rule separate", () => {
  expect(GATEWAY_REASON.TOOL_ROLE_REQUIRED).toBe("직무별 도구 권한 부족 (엔진 미전달)");
  expect(ruleText("TOOL_ROLE_REQUIRED")).toBe("직무별 도구 권한 부족");
  expect(ruleText("field_opening.tools.required_role")).toBe("도구 사용·직무 권한");
  expect(ruleText("unregistered_rule")).toBe("규칙 적용");
});

it.each(details)("shows recorded 403 identity and code for $request_id", async (detail) => {
  expect(detail.decision.http_status).toBe(403);
  expect(detail.delivery.attempted).toBe(false);
  expect(detail.engine_receipts.count).toBe(0);
  show(detail);
  const summary = within(await screen.findByRole("region", { name: "요청 판정 요약" }));
  expect(summary.getByText("직무별 도구 권한 부족")).toBeTruthy();
  expect(summary.getByText("403")).toBeTruthy();
  expect(summary.getByText("전달 안 함")).toBeTruthy();
  fireEvent.click(summary.getByText("기술 정보"));
  expect(summary.getByText("TOOL_ROLE_REQUIRED", { selector: "code" })).toBeTruthy();
  expect(screen.getByText(detail.request_id, { exact: true })).toBeTruthy();
  fireEvent.click(screen.getByText("요청·정책 참고"));
  expect(screen.getByText((text) => text.includes(detail.auth.principal_id!) && detail.auth.roles.every(role => text.includes(role)))).toBeTruthy();
  expect(screen.getByText("field_opening.tools.required_role", { exact: true })).toBeTruthy();
});

it("keeps authenticated identity hidden from a viewer", async () => {
  const detail = details[0];
  show(detail, false);
  expect(await screen.findByText("직무별 도구 권한 부족")).toBeTruthy();
  expect(screen.queryByText((text) => text.includes(detail.auth.principal_id!))).toBeNull();
  expect(screen.queryByRole("tab", { name: "원본 기록" })).toBeNull();
});

it("does not render another request's decision or authenticated account", async () => {
  const detail = details[0];
  show(detail, true, "f".repeat(32));
  expect(await screen.findByText("요청 상세")).toBeTruthy();
  expect(screen.queryByText("직무별 도구 권한 부족")).toBeNull();
  expect(screen.queryByText((text) => text.includes(detail.auth.principal_id!))).toBeNull();
});
