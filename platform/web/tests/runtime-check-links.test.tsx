import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { createMemoryRouter, RouterProvider } from "react-router-dom";
import { afterEach, expect, it } from "vitest";
import { __setAuthForTest } from "../src/api/auth";
import { routes } from "../src/app/App";
import { checkFeature, RuntimeCheckLinks } from "../src/pages/runtime/RuntimeCheckLinks";
import fixture from "./fixtures/demo-dashboard-api.json";
import { mockApi, renderAt } from "./helpers";

const pages: Record<string, string[]> = {
  "enforce/cilium": ["REQ-01", "PLT-07"],
  "enforce/tetragon": ["PLT-04"],
  "observe/collectors": ["REQ-02", "LIF-08", "SUP-03", "SUP-05", "SUP-07", "OBS-03", "OBS-09", "OBS-11", "OBS-12"],
  "observe/phases": ["LIF-09", "OBS-02"],
  settings: ["REQ-03", "REQ-04", "OBS-06"],
  blocked: ["REQ-05", "REQ-07", "REQ-08", "REQ-09", "LIF-03", "SUP-08"],
  policy: ["REQ-10", "REQ-15"],
  requests: ["REQ-11", "REQ-12", "REQ-13", "LIF-04", "LIF-10", "OBS-01"],
  target: ["LIF-07", "SUP-04", "SUP-15", "PLT-01"],
  operations: ["LIF-15", "SUP-14"],
};

afterEach(() => __setAuthForTest({ status: "loading" }));

it("선정한 37개 점검만 조회용 화면으로 연결한다", () => {
  const ids = Object.values(pages).flat();
  expect(new Set(ids).size).toBe(37);
  for (const [path, group] of Object.entries(pages)) {
    for (const id of group) {
      const feature = checkFeature(id);
      expect(feature?.to).toBe(`/runtime/${path}?feature_check=${id}`);
      expect(checkFeature("CHK-" + id.replace("-", "-0"))).toEqual(feature);
    }
  }
  for (const id of ["REQ-06", "constructor", "__proto__", "PLT-07&target=other"]) {
    expect(checkFeature(id)).toBeUndefined();
  }
});

it.each(Object.entries(pages))("%s 화면에서 점검으로 이동하고 다른 역할의 설정은 요청하지 않는다", async (path, ids) => {
  __setAuthForTest({ status: "signed_in", user: {
    id: "reader", role: "viewer", default_password: false, must_change: false, password_change_required: false,
  } });
  const calls = mockApi(fixture.api);
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const selected = ids.at(-1)!;
  const router = createMemoryRouter(routes, { initialEntries: [checkFeature(selected)!.to] });
  render(<QueryClientProvider client={client}><RouterProvider router={router} /></QueryClientProvider>);
  expect(router.state.location.pathname).toBe("/runtime/" + path);
  const nav = await screen.findByRole("navigation", { name: "관련 점검" }, { timeout: 5000 });
  const link = within(nav).getByRole("link", { name: new RegExp(selected) });
  expect(link.closest("details")).toBeNull();
  expect(Array.from(nav.querySelectorAll("a"), a => a.getAttribute("href")).sort())
    .toEqual(ids.map(id => "/runtime/observe/checks?check=" + id).sort());
  expect(calls.some(c => /^\/api\/runtime\/(access|node|maintenance|retention|account-activity)/.test(c.url))).toBe(false);
  fireEvent.click(link);
  expect(router.state.location.pathname + router.state.location.search).toBe("/runtime/observe/checks?check=" + selected);
});

it("다른 화면에서 복사한 점검 ID로 이동 경로를 바꾸지 않는다", () => {
  renderAt("/runtime/policy?feature_check=PLT-04", "*", <RuntimeCheckLinks />);
  expect(screen.queryByText("PLT-04")).toBeNull();
  expect(screen.getByText("REQ-15")).toBeTruthy();
});
