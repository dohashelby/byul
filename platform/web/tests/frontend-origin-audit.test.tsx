import { expect, it } from "vitest";
import { screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createMemoryRouter, RouterProvider } from "react-router-dom";
import { render } from "@testing-library/react";
import { routes } from "../src/app/App";
import "../src/pages/runtime/RuntimeTargetPage";
import demo from "./fixtures/demo-dashboard-api.json";
import { mockApi, SOURCE } from "./helpers";

it("shows the example source on a direct Runtime target link", async () => {
  mockApi({ ...demo.api,
    "/api/meta": { contracts_version: "0.1", example_mode: true, runtime_connection: "example", sources: [SOURCE] },
    "/api/environments": { items: [] },
    "/api/runtime/revalidation": { items: [] },
    "/api/runtime/lab-report": { item: null, source: SOURCE },
  });
  const router = createMemoryRouter(routes, { initialEntries: ["/runtime/target"] });
  render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><RouterProvider router={router} /></QueryClientProvider>);
  await screen.findByText("등록값");
  const banner = await screen.findByText("예시 화면", { exact: true });
  const hidden = banner.closest("details:not([open])");
  expect(hidden).toBeNull();
});
