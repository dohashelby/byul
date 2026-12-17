import { useState } from "react";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import { deleteIn, setIn, type Doc } from "../src/components/Form";
import { GatewayFeatures } from "../src/pages/GatewayFeatures";

afterEach(cleanup);

function setup(profile = "default") {
  let latest: Doc = {};
  function Editor() {
    const [doc, set] = useState<Doc>({ runtime: { gateway: { profile, allowed_models: ["demo"] } } });
    latest = doc;
    return <GatewayFeatures ctx={{ doc, issues: [], warnings: [], set: (path, v) => set(v === undefined ? deleteIn(doc, path) : setIn(doc, path, v)) }} />;
  }
  render(<Editor />);
  return () => (latest.runtime as Doc).gateway;
}

it("requires explicit switches, retains models and never offers the lab profile", () => {
  const gateway = setup();
  const select = screen.getByLabelText("집행 프로필");
  expect(select.textContent).not.toContain("lab");
  fireEvent.change(select, { target: { value: "agent" } });
  expect(gateway()).toEqual({ profile: "agent", allowed_models: ["demo"], field_opening: { tools: { enabled: false }, structured_output: { enabled: false } } });
  fireEvent.click(screen.getByLabelText("도구 호출 허용"));
  expect(screen.getByText(/미검증 상태/)).toBeTruthy();
  fireEvent.change(screen.getByLabelText(/허용 도구 이름/), {target: { value: "search" }});
  fireEvent.click(screen.getByLabelText("도구별 추가 역할 지정"));
  fireEvent.change(screen.getByLabelText(/search 추가 역할/), {target: {value:"staff, admin"}});
  expect(gateway()).toMatchObject({field_opening:{tools:{allowed_tool_names:["search"],tool_roles:{search:["staff","admin"]}}}});
  fireEvent.click(screen.getByLabelText("구조화 출력 허용"));
  expect(screen.queryByText(/미검증 상태/)).toBeNull();
  const mode = screen.getByLabelText("스키마 검증 방식");
  fireEvent.change(mode, {target:{value:"registered"}});
  fireEvent.change(screen.getByLabelText(/등록 스키마 SHA/), {target:{value:"a".repeat(64)}});
  expect(gateway()).toMatchObject({field_opening:{structured_output:{registered_sha256:["a".repeat(64)]}}});
  fireEvent.change(mode,{target:{value:"limits"}});
  expect(JSON.stringify(gateway())).not.toContain("registered_sha256");
  fireEvent.click(screen.getByLabelText("도구 호출 허용"));
  expect(JSON.stringify(gateway())).not.toContain("search");
});
it("keeps a legacy lab document read-only for feature changes", () => {
  setup("zeroday-lab");
  expect(screen.queryAllByRole("checkbox")).toHaveLength(0);
});

it("clears the 1.3 section only after both switches are off and returns to the default profile", () => {
  const gateway = setup();
  fireEvent.change(screen.getByLabelText("집행 프로필"), { target: { value: "agent" } });
  fireEvent.click(screen.getByLabelText("도구 호출 허용"));
  expect(screen.queryByText(/기본 프로필로 복귀/)).toBeNull();
  fireEvent.click(screen.getByLabelText("도구 호출 허용"));
  fireEvent.click(screen.getByText(/기본 프로필로 복귀/));
  expect(gateway()).toEqual({allowed_models:["demo"]});
});
