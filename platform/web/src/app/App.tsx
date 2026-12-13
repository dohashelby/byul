import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Navigate, RouterProvider, createBrowserRouter, createMemoryRouter, type RouteObject } from "react-router-dom";
import { RuntimeOperationsPage } from "../pages/RuntimeOperations";
import { DashboardPage } from "../pages/DashboardPage";
import { EventsPage } from "../pages/EventsPage";
import { EvidencePage } from "../pages/EvidencePage";
import { LandingPage } from "../pages/LandingPage";
import { RequestsPage } from "../pages/RequestsPage";
import { BlockedPage } from "../pages/BlockedPage";
import { RevalidationPage } from "../pages/RevalidationPage";
import { RuntimeEnforcePage } from "../pages/runtime/RuntimeEnforcePage";
import { TetragonPolicyPage } from "../pages/runtime/TetragonPolicyPage";
import { RuntimeObservePage } from "../pages/runtime/RuntimeObservePage";
import { AlertsPage } from "../pages/runtime/AlertsPage";
import { PhaseTimelinePage } from "../pages/runtime/PhaseTimelinePage";
import { RuntimePolicyPage } from "../pages/runtime/RuntimePolicyPage";
import { RuntimeSettingsPage } from "../pages/runtime/RuntimeSettingsPage";
import { RuntimeTargetPage } from "../pages/runtime/RuntimeTargetPage";
import { StateView } from "../components/Misc";
import { lazy, useEffect, type ReactNode } from "react";
import { loadMe, useAuth } from "../api/auth";
import { AccountPage } from "../pages/AccountPage";
import { ForcedPasswordPage, LoginPage } from "../pages/LoginPage";
import { Layout } from "./Layout";

const DocListPage = lazy(() => import("../pages/DocumentsPage").then((m) => ({ default: m.DocListPage })));
const EnvironmentEditorPage = lazy(() => import("../pages/DocumentsPage").then((m) => ({ default: m.EnvironmentEditorPage })));
const PolicyEditorPage = lazy(() => import("../pages/DocumentsPage").then((m) => ({ default: m.PolicyEditorPage })));
const ResultsPage = lazy(() => import("../pages/ResultsPage").then((m) => ({ default: m.ResultsPage })));
const UpdateExecutionPage = lazy(() => import("../pages/UpdateExecutionPage").then((m) => ({ default: m.UpdateExecutionPage })));

export const routes: RouteObject[] = [
  // 첫 화면은 사이드바 없이 따로 띄운다.
  { path: "/", element: <LandingPage /> },
  {
    element: <Layout />,
    children: [
      { path: "dashboard", element: <DashboardPage /> },
      { path: "environments", element: <DocListPage kind="environments" /> },
      { path: "environments/new", element: <EnvironmentEditorPage key="new" /> },
      { path: "environments/:id", element: <EnvironmentEditorPage /> },
      { path: "policies", element: <DocListPage key="policies" kind="policies" /> },
      { path: "policies/new", element: <PolicyEditorPage key="new" /> },
      { path: "policies/:id", element: <PolicyEditorPage /> },
      { path: "update/results", element: <ResultsPage /> },
      { path: "update/execute", element: <UpdateExecutionPage /> },
      { path: "runtime/overview", element: <DashboardPage /> },
      { path: "runtime/alerts", element: <AlertsPage /> },
      { path: "runtime/observe/phases", element: <PhaseTimelinePage /> },
      { path: "runtime/operations", element: <RuntimeOperationsPage /> },
      { path: "runtime/requests", element: <RequestsPage /> },
      { path: "runtime/blocked", element: <BlockedPage /> },
      { path: "runtime/policy", element: <RuntimePolicyPage /> },
      { path: "runtime/target", element: <RuntimeTargetPage /> },
      { path: "runtime/observe", element: <Navigate to="/runtime/observe/collectors" replace /> },
      { path: "runtime/observe/:sub", element: <RuntimeObservePage /> },
      { path: "runtime/enforce", element: <Navigate to="/runtime/enforce/cilium" replace /> },
      { path: "runtime/enforce/tetragon", element: <TetragonPolicyPage /> },
      { path: "runtime/enforce/:sub", element: <RuntimeEnforcePage /> },
      { path: "runtime/events", element: <EventsPage /> },
      { path: "runtime/settings", element: <RuntimeSettingsPage /> },
      { path: "runtime/revalidation", element: <RevalidationPage /> },
      // 이전 주소 호환
      { path: "runtime/status", element: <Navigate to="/runtime/overview" replace /> },
      { path: "update/revalidation", element: <Navigate to="/runtime/revalidation" replace /> },
      { path: "evidence", element: <EvidencePage /> },
      { path: "account/password", element: <AccountPage /> },
      { path: "*", element: <StateView kind="not_found" detail="없는 화면입니다." /> },
    ],
  },
];

export function makeQueryClient() {
  return new QueryClient({
    defaultOptions: { queries: { staleTime: 5_000, retry: 1, refetchOnWindowFocus: false } },
  });
}

const client = makeQueryClient();
const router = typeof window !== "undefined" ? createBrowserRouter(routes) : createMemoryRouter(routes);

/** 로그인이 켜진 플랫폼이면 세션을 확인한 뒤에만 화면을 띄운다. 최종 권한 판단은 서버가 한다. */
export function AuthGate({ children }: { children: ReactNode }) {
  const auth = useAuth();
  useEffect(() => {
    void loadMe();
  }, []);
  useEffect(() => {
    if (auth.status === "anonymous") client.clear(); // 다른 계정의 조회 결과를 남기지 않는다
  }, [auth.status]);
  if (auth.status === "loading") return <StateView kind="loading" />;
  if (auth.status === "anonymous") return <LoginPage message={auth.message} />;
  if (auth.status === "signed_in" && auth.user.password_change_required) return <ForcedPasswordPage user={auth.user} />;
  return <>{children}</>;
}

export function App() {
  return (
    <QueryClientProvider client={client}>
      <AuthGate>
        <RouterProvider router={router} />
      </AuthGate>
    </QueryClientProvider>
  );
}
