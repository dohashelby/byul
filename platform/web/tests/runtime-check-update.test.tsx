import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Routes, Route } from "react-router-dom";
import { __setAuthForTest } from "../src/api/auth";
import { RuntimeCheckScope } from "../src/pages/runtime/RuntimeCheckScope";
import { ResultsPage } from "../src/pages/ResultsPage";
import { executionLink, executionView } from "../src/pages/runtime/RuntimeCheckExecution";
import { renderAt, mockApi } from "./helpers";
const id="CHK-SUP-004",sha="b".repeat(64),ref={kind:"RPT",id:"RPT-fixture",revision:2,sha256:sha};
const value={state:"bound",recorded_verdict:"PASS",reason_codes:[],report_ref:ref,result_ref:{...ref,kind:"RES",id:"RES-fixture"},evidence_ref:{...ref,kind:"EVD",id:"EVD-fixture"},links:{report:`/update/results?report=RPT-fixture&revision=2&sha256=${sha}`,evidence:`/api/runtime/checks/${id}/update-evidence?report_id=RPT-fixture&revision=2&sha256=${sha}`}};
const coverage=(execution:unknown)=>({mapping_version:"test",fixed_sha:"a".repeat(40),pack_revision:38,selected_count:37,excluded_count:40,truncated:false,source:{name:"runtime",mode:"live"},items:[{framework_id:id,question:"설치 의존성 승인",devs:[],sources:[],rules:[],condition:"같은 구성",limitation:"배포 인수",observed_events:0,declared_events:0,related_events:0,observation_state:"unobserved",evidence_refs:[],update:{id:"SUP-04",revision:5,retired:false,executor:"container_config",sha256:"a".repeat(64)},update_execution:execution}]});
const role=(r:"viewer"|"evidence_exporter")=>__setAuthForTest({status:"signed_in",user:{id:"synthetic",role:r,must_change:false,password_change_required:false,default_password:false}});
beforeEach(()=>role("evidence_exporter"));afterEach(()=>__setAuthForTest({status:"anonymous"}));
function show(execution:unknown){mockApi({"/api/runtime/checks":coverage(execution)});renderAt("/runtime/observe/checks","/runtime/observe/checks",<RuntimeCheckScope/>);return screen.findByRole("region",{name:`${id} UPDATE 실행 결과`});}
describe("UPDATE 실행과 관측의 분리",()=>{
 it("미관측에서도 동일 구성 실행 판정·정확한 보고서·원증거를 별도로 제공한다",async()=>{const region=await show(value);expect(screen.getByText("미관측")).toBeTruthy();expect(within(region).getByText("기록 판정: 통과")).toBeTruthy();expect(within(region).getByRole("link",{name:"실행 보고서"}).getAttribute("href")).toBe(value.links.report);expect(within(region).getByRole("link",{name:"UPDATE 원증거"}).getAttribute("href")).toBe(value.links.evidence);});
 it.each(["STALE","TARGET_MISMATCH","EVIDENCE_REPLACED","REPORT_NOT_FOUND"])("blocked PASS는 현재 통과로 표시하지 않음: %s",async(reason)=>{const region=await show({...value,state:"blocked",reason_codes:[reason]});expect(within(region).getByText("현재 판정 보류")).toBeTruthy();expect(within(region).queryByText(/통과/)).toBeNull();});
 it("viewer에게 잘못 온 참조·링크·판정도 화면에서 내보내지 않는다",async()=>{role("viewer");const region=await show(value);expect(within(region).queryByRole("link")).toBeNull();expect(within(region).queryByText(/기록 판정:/)).toBeNull();});
 it.each(["missing","retired"])("%s 상태는 가짜 PASS·링크를 만들지 않는다",async(state)=>{const region=await show({...value,state});expect(within(region).queryByText(/통과/)).toBeNull();expect(within(region).queryByRole("link")).toBeNull();});
 it("구 API·잘못된 상태에서 통과를 합성하지 않는다",async()=>{expect(executionView(undefined)).toBeNull();expect(executionView({state:"PASS"})).toBeNull();await show({...value,state:"bound",recorded_verdict:"PASS_BY_OBSERVATION"});expect(screen.queryByText(/기록 판정:/)).toBeNull();});
 it.each(["https://external.invalid/x","//external.invalid/x",value.links.report.replace(sha,"c".repeat(64)),value.links.report+"&revision=3",value.links.report.replace("revision=2","revision=1")])("다른 호스트·해시·판본·중복 매개변수 링크 거부: %s",link=>{expect(executionLink({...value,links:{...value.links,report:link}},id,"report")).toBeNull();});
 it("다른 점검 원증거 endpoint로 이동하지 않는다",()=>{expect(executionLink({...value,links:{...value.links,evidence:value.links.evidence.replace(id,"CHK-SUP-015")}},id,"evidence")).toBeNull();});
});

const report={report_id:ref.id,revision:2,content_sha256:sha,created_at:"2026-12-16T00:00:00Z",mode:"validate",data_origin:"EXAMPLE",official:false,policy_status:"DRAFT",pack_review_status:"DRAFT",unofficial_reasons:[],overall:"UNKNOWN",counts:{selected:0,fail:0,unknown:0,pass:0,not_applicable:0,manual_required:0,not_selected:0,regressed:0},incomplete_areas:[],focus:{regressed:[],fail:[],unknown:[]},failures:{confirmed:[],unverified:[],unverified_by_reason:{},pass_with_reasons:{},violations_below_high:[]},verdict_version:null,by_area:[],by_purpose:[],evidence_counts:{},limitations:[],manual_required:[],not_selected:[],approval:null,inputs_manifest:[],checks:[]};
function reportApi(){
 const calls:URL[]=[];vi.stubGlobal("fetch",vi.fn(async(input:RequestInfo|URL)=>{
  const u=new URL(String(input),"http://fixture.invalid");calls.push(u);
  let body:unknown={},status=200;
  if(u.pathname==="/api/runtime/checks")body=coverage(value);
  else if(u.pathname==="/api/update/results")body={items:[{report_ref:{...ref,revision:1,sha256:"a".repeat(64)},created_at:report.created_at,mode:"validate"},{report_ref:ref,created_at:report.created_at,mode:"validate"}],invalid:[],source:{name:"update",mode:"example"}};
  else if(u.pathname===`/api/update/results/${ref.id}`){
   if(u.searchParams.get("revision")==="2"&&u.searchParams.get("sha256")===sha)body={report,raw_checks:null,item:{report_ref:ref}};
   else {status=404;body={detail:{code:"NOT_FOUND",message:"동일 판본 근거 없음"}};}
  }else body={items:[]};
  return new Response(JSON.stringify(body),{status});
 }));return calls;
}
describe("실제 보고서 페이지의 정확한 참조 선택",()=>{
 it("체크리스트 링크 클릭으로 같은 ID의 두 판본 중 정확한 판본·해시를 연다",async()=>{
  localStorage.setItem("byul.view.update","analysis");const calls=reportApi();
  renderAt("/runtime/observe/checks","*",<Routes><Route path="/runtime/observe/checks" element={<RuntimeCheckScope/>}/><Route path="/update/results" element={<ResultsPage/>}/></Routes>);
  fireEvent.click(await screen.findByRole("link",{name:"실행 보고서"}));
  await screen.findByText(/격리 검증 결과/);
  await waitFor(()=>expect(calls.some(u=>u.pathname===`/api/update/results/${ref.id}`&&u.searchParams.get("revision")==="2"&&u.searchParams.get("sha256")===sha)).toBe(true));
  const selector=screen.getAllByRole("combobox").find(el=>el.querySelector(`option[value*="revision=2"]`)) as HTMLSelectElement;
  expect(selector.value).toBe(`?report=${ref.id}&revision=2&sha256=${sha}`);
  expect(calls.filter(u=>u.pathname===`/api/update/results/${ref.id}`).every(u=>u.searchParams.get("sha256")===sha)).toBe(true);
 });
 it("교체된 해시·없는 판본은 최신 보고서로 대체하지 않는다",async()=>{
  localStorage.setItem("byul.view.update","analysis");const calls=reportApi();renderAt(`/update/results?report=${ref.id}&revision=2&sha256=${"c".repeat(64)}`,"/update/results",<ResultsPage/>);
  await screen.findByText("선택한 보고서 없음");await screen.findByText("동일 판본 근거 없음");
  expect(calls.filter(u=>u.pathname===`/api/update/results/${ref.id}`).every(u=>u.searchParams.get("sha256")==="c".repeat(64))).toBe(true);
 });
});

describe("별도 운영 근거는 사건·판정으로 바꾸지 않음",()=>{
 it("REQ-02 경로 거부와 OBS-11의 상태/조회 불가를 각각 연결한다",async()=>{
  const data=coverage(undefined);data.items=Array.from(["REQ-02","OBS-11"],check=>({...data.items[0],framework_id:"CHK-"+check.replace(/-(\d+)$/,"-0$1"),update:{...data.items[0].update,id:check}}));
  Object.assign(data,{supporting_evidence:[{check_id:"REQ-02",kind:"route_rejection",state:"denied",observed_at:"2026-12-16T01:00:00Z",truncated:true},{check_id:"OBS-11",kind:"collector_status",source:"observation_feed_hubble",state:"error",historical:true,metrics:{lost_events_total:3,storage_errors_total:0}},{check_id:"OBS-11",kind:"availability",state:"unavailable"},{check_id:"REQ-09",kind:"route_rejection",state:"denied"}]});
  mockApi({"/api/runtime/checks":data});renderAt("/runtime/observe/checks","/runtime/observe/checks",<RuntimeCheckScope/>);
  const route=await screen.findByRole("region",{name:"REQ-02 운영 보조 근거"}),collector=screen.getByRole("region",{name:"OBS-11 운영 보조 근거"});expect(route.textContent).toContain("보조 근거 1건");expect(collector.textContent).toContain("보조 근거 2건");expect(collector.textContent).toContain("수집 오류");expect(collector.textContent).toContain("손실 사건 3건");expect(collector.textContent).toContain("Hubble");expect(collector.textContent).not.toContain("저장 오류 0건");expect(collector.textContent).toContain("과거 자료 포함");expect(collector.textContent).toContain("조회 불가");
  expect(screen.getAllByText("미관측")).toHaveLength(2);expect(screen.queryByRole("link",{name:/관련 사건/})).toBeNull();expect(screen.queryByText(/기록 판정: 통과/)).toBeNull();expect(within(route).getByRole("link").getAttribute("href")).toBe("/runtime/observe/collectors?period=all");
 });
});

describe("보류 원증거와 비통과 판정 보존",()=>{
 it("현 배포 일치가 보류여도 승인 보고서와 원증거 링크는 유지한다",async()=>{
  const region=await show({...value,state:"blocked",reason_codes:["CURRENT_INSTANCE_MISMATCH"]});expect(within(region).getByRole("link",{name:"실행 보고서"}).getAttribute("href")).toBe(value.links.report);expect(within(region).getByRole("link",{name:"UPDATE 원증거"}).getAttribute("href")).toBe(value.links.evidence);expect(within(region).queryByText(/통과/)).toBeNull();
 });
 it.each([["FAIL","실패"],["UNKNOWN","미확인"],["NOT_APPLICABLE","해당 없음"]])("bound의 %s를 원래 판정으로 표시한다",async(verdict,text)=>{const region=await show({...value,recorded_verdict:verdict});expect(within(region).getByText(`기록 판정: ${text}`)).toBeTruthy();expect(within(region).queryByText("기록 판정: 통과")).toBeNull();});
});

it.each([
  ["CURRENT_VERIFICATION_MISSING", "승인 정책에 UPDATE 검증 정보가 없습니다."],
  ["CURRENT_REPORT_NOT_FOUND", "승인한 보고서 판본을 저장소에서 찾지 못했습니다."],
  ["CURRENT_REPORT_AMBIGUOUS", "승인한 판본과 일치하는 보고서가 여러 개입니다."],
])("연결 보류 사유를 바로 표시한다 %s", async (reason, text) => {
  const region = await show({ state: "blocked", reason_codes: [reason] });
  expect(within(region).getByText(text)).toBeTruthy();
  expect(within(region).queryByRole("link")).toBeNull();
});
