import { fireEvent, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { mockApi, renderAt, SOURCE } from "./helpers";
import { RuntimeCheckScope } from "../src/pages/runtime/RuntimeCheckScope";
import type { RuntimeCheckCoverage } from "../src/api/types";
const data: RuntimeCheckCoverage = { mapping_version:"runtime-selected-37/1",fixed_sha:"a".repeat(40),pack_revision:38,selected_count:37,excluded_count:40,truncated:true,source:{...SOURCE,mode:"example"},items:[{framework_id:"CHK-OBS-012",question:"원본과 사본 보존",devs:["DEV12"],sources:["retention"],rules:[],condition:"선택한 보존 정책",limitation:"관리 원본과 사본별 확인",observation_state:"observed",observed_events:1,declared_events:0,related_events:1,evidence_refs:[{evidence_id:"synthetic-evidence",sha256:"b".repeat(64)}],update:{id:"OBS-12",revision:5,retired:true,executor:null,sha256:"a".repeat(64)}}]};
describe("선정 점검과 실행 근거",()=>{
 it("선정 개수·통과 판정 구분과 펼치지 않은 조회 잘림",async()=>{
  mockApi({"/api/runtime/checks":data});renderAt("/runtime/observe/checks","/runtime/observe/checks",<RuntimeCheckScope/>);
  await screen.findByText("CHK-OBS-012");expect(screen.getByLabelText("점검과 근거 안내").textContent).toContain("필수 근거와 대상·판본·적용 조건");
  expect(screen.getByText("일부 기록만 표시합니다.").closest("details")).toBeNull();expect(screen.queryByText(/37개 통과/)).toBeNull();
 });
 it("비활성 실행기와 증거 표시·API 수집 범위의 사건 링크",async()=>{
  mockApi({"/api/runtime/checks":data});renderAt("/runtime/observe/checks?period=custom&from=2026-12-16T00:00:00Z&to=2026-12-16T01:00:00Z","/runtime/observe/checks",<RuntimeCheckScope/>);
  const row=(await screen.findByText("CHK-OBS-012")).closest("tr")!;fireEvent.click(within(row).getByRole("button",{name:"지원 범위"}));expect(screen.getByText("UPDATE 실행기").nextElementSibling?.textContent).toBe("비활성");
  expect(within(row).getByRole("link",{name:"관련 사건 1건"}).getAttribute("href")).toBe("/runtime/events?period=all&check=OBS-12");expect(within(row).getByRole("link",{name:"synthetic-evidence"}).getAttribute("href")).toContain("sha256="+"b".repeat(64));
 });
 it("선언만 있는 사건을 미관측으로 합치지 않고 연결 보류를 표시한다",async()=>{
  const value=structuredClone(data);Object.assign(value.items[0],{observation_state:"declared",observed_events:0,declared_events:2,related_events:2});value.mapping_issues=[{event_id:"synthetic-other-engine",reason:"engine_scope_unavailable"}];
  mockApi({"/api/runtime/checks":value});renderAt("/runtime/observe/checks","/runtime/observe/checks",<RuntimeCheckScope/>);await screen.findByText("선언만 연결");expect(screen.getByText("선언 2건")).toBeTruthy();expect(screen.getByRole("link",{name:"관련 사건 2건"})).toBeTruthy();expect(screen.getByText(/점검 연결 보류 1건/)).toBeTruthy();expect(screen.queryByText("미관측")).toBeNull();
 });
 it("관측과 선언의 중복을 더하지 않고 API의 고유 관련 건수로 이동한다",async()=>{
  const value=structuredClone(data);Object.assign(value.items[0],{observed_events:2,declared_events:2,related_events:3});
  mockApi({"/api/runtime/checks":value});renderAt("/runtime/observe/checks","/runtime/observe/checks",<RuntimeCheckScope/>);await screen.findByText("관측 2건");expect(screen.getByRole("link",{name:"관련 사건 3건"})).toBeTruthy();expect(screen.queryByRole("link",{name:"관련 사건 4건"})).toBeNull();
 });
});

it("점검 2페이지를 유지하고 규칙 검색과 관측 필터를 함께 적용한다", async () => {
  const items = Array.from({ length: 37 }, (_, i) => ({
    ...data.items[0], framework_id: "CHK-OBS-" + String(i + 1).padStart(3, "0"),
    rules: i === 36 ? ["audit_gap"] : [],
    update: { ...data.items[0].update, id: "OBS-" + (i + 1) },
  }));
  mockApi({ "/api/runtime/checks": { ...data, items } });
  renderAt("/runtime/observe/checks", "/runtime/observe/checks", <RuntimeCheckScope />);
  fireEvent.click(await screen.findByRole("button", { name: "2페이지" }));
  expect(screen.getByText("CHK-OBS-037")).toBeTruthy();
  const search = screen.getByRole("searchbox", { name: "점검 검색" });
  fireEvent.change(search, { target: { value: "AUDIT_gap" } });
  expect(screen.getByText("CHK-OBS-037")).toBeTruthy();
  expect(screen.queryByText("CHK-OBS-036")).toBeNull();
  fireEvent.change(screen.getByRole("combobox", { name: /관측 상태/ }), { target: { value: "declared" } });
  expect(screen.queryByText("CHK-OBS-037")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "필터 초기화" }));
  expect(screen.getByText("CHK-OBS-001")).toBeTruthy();
  expect(screen.queryByText("CHK-OBS-037")).toBeNull();
});
