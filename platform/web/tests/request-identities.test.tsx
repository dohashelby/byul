import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { useLocation } from "react-router-dom";
import { expect, it } from "vitest";
import { __setAuthForTest } from "../src/api/auth";
import { RequestsPage } from "../src/pages/RequestsPage";
import recorded from "./fixtures/runtime-viewer-api.json";
import { mockApi, renderAt } from "./helpers";

function login(role: "viewer" | "evidence_exporter") {
  __setAuthForTest({status:"signed_in",user:{role,id:"observer",default_password:false,must_change:false,password_change_required:false}});
}
function Location(){return <span data-testid="url">{useLocation().search}</span>}

it("filters visible identities in memory and drops them when privileges change", async () => {
  login("evidence_exporter");
  const path = "/api/runtime/requests", source = recorded[path];
  const items = [
    {...source.items[0], principal_id:"staff-1",department:"영업부"},
    {...source.items[0], request_id:"c".repeat(32),principal_id:"staff-2",department:"심사부"},
  ];
  const calls = mockApi({...recorded,[path]:{...source,items}});
  renderAt("/", "*", <><Location/><RequestsPage/></>);
  const field = await screen.findByLabelText("사용자 ID 또는 부서 검색");
  expect(calls.some(c => c.url === path + "?identities=true")).toBe(true);
  const table = within(screen.getByRole("table"));
  expect(table.getByText("staff-1")).toBeTruthy();
  fireEvent.change(field,{target:{value:"심사"}});
  expect(table.queryByText("staff-1")).toBeNull();
  expect(table.getByText("staff-2")).toBeTruthy();
  fireEvent.change(field,{target:{value:"STAFF-1"}});
  expect(table.getByText("영업부")).toBeTruthy();
  expect(table.queryByText("심사부")).toBeNull();
  expect(screen.getByTestId("url").textContent).toBe("");
  await act(async()=>login("viewer"));
  await waitFor(()=>expect(screen.getByRole("table")).toBeTruthy());
  expect(screen.queryByLabelText("사용자 ID 또는 부서 검색")).toBeNull();
  expect(screen.queryByText("staff-1")).toBeNull();
  expect(screen.queryByText("영업부")).toBeNull();
});
