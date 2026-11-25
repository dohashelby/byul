import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { RuntimeRequestDetail } from "../src/api/types";
import { RequestDrawer } from "../src/pages/runtime/RequestDrawer";
import { SOURCE, mockApi, renderAt } from "./helpers";

const sample = Object.values(
  import.meta.glob("../../../contracts/examples/runtime-request-detail.json", { eager: true, import: "default" }),
)[0] as RuntimeRequestDetail;

function renderRequest(detail: RuntimeRequestDetail) {
  mockApi({
    [`/api/runtime/requests/${detail.request_id}`]: {
      row: null, event: null, event_invalid: null, detail, detail_invalid: null, evidence: [], source: SOURCE,
    },
  });
  renderAt("/", "*", <RequestDrawer id={detail.request_id} onClose={() => undefined} />);
}

describe("요청의 실제 처리 Pod와 관측 근거", () => {
  it("shows exact Pod UID and node and keeps temporal attribution at candidate", async () => {
    const detail = structuredClone(sample);
    detail.delivery.backend_pod = {
      namespace: "serving", pod_name: "engine-7f4", pod_uid: "76dbac79-be86-4a60-9739-066be9dd4cdc",
      node: "worker-2", source: "direct_pod",
    };
    const eventId = "feed:" + "a".repeat(64);
    const observedAt = "2026-11-25T07:33:21Z";
    detail.tetragon_attribution = {
      state: "candidate", gateway_window: "read", observation_window: "read", truncated: false,
      entries: [{
        event_id: eventId, observed_at: observedAt, actor_state: "confirmed", request_state: "candidate",
        basis: "same_pod_node_and_gateway_interval", candidate_count: 2,
        clock: {
          state: "bounded", evidence_sha256: "b".repeat(64), gateway_earliest_at: observedAt,
          gateway_latest_at: observedAt, gateway_observation_session_id: "c".repeat(32),
        },
      }],
    };
    renderRequest(detail);
    expect(await screen.findByText("serving/engine-7f4")).toBeTruthy();
    expect(screen.getByText("76dbac79-be86-4a60-9739-066be9dd4cdc")).toBeTruthy();
    expect(screen.getByText("worker-2")).toBeTruthy();
    const section = within(screen.getByRole("region", { name: "Tetragon 요청 귀속" }));
    expect(section.getByText("후보 사건 1건")).toBeTruthy();
    expect(section.getByText(/요청 후보 2건/)).toBeTruthy();
    expect(section.getByRole("link", { name: "사건 기록" }).getAttribute("href")).toBe(
      `/runtime/events?sel=${encodeURIComponent(eventId)}`,
    );
  });

  it("shows Gateway disconnect even with no native receipt", async () => {
    const detail = structuredClone(sample);
    detail.backend_kind = "sglang";
    detail.native.engine_receipts = [];
    detail.termination_observation = {
      gateway_outcome: "client_disconnected", client_disconnect: "observed", engine_termination: "unconfirmed",
      worker_gpu_release: "unconfirmed", evidence_kind: null, projection_sha256: null,
    };
    renderRequest(detail);
    const section = within(await screen.findByRole("region", { name: "연결 종료와 엔진 관측" }));
    expect(section.getByText("클라이언트 연결 종료").parentElement?.textContent).toContain("관측");
    expect(section.getByText("엔진 작업 종료").parentElement?.textContent).toContain("미확인");
    expect(section.getByText("worker GPU 자원 회수").parentElement?.textContent).toContain("미확인");
    expect(screen.queryByRole("region", { name: "요청별 native 종결" })).toBeNull();
  });
});
