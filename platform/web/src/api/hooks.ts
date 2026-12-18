import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { getJson, postJson } from "./client";
import type {
  EnvironmentDoc,
  InputCatalog,
  PolicyInputPreview,
  EnvironmentRevision,
  EnvironmentSaved,
  EvidenceList,
  Meta,
  Overview,
  PolicyDoc,
  PolicyRevision,
  PolicySaved,
  RequestDetail,
  RequestList,
  RequestSummary,
  RevalidationList,
  RevisionDiff,
  RevisionList,
  LabReportResponse,
  TetragonStatusResponse,
  GpuStatusResponse,
  RuntimeEventList,
  RuntimeCheckCoverage,
  RuntimeStatusResponse,
  PhaseTimelineResponse,
  VerificationDetail,
  VerificationList,
} from "./types";

const enc = encodeURIComponent;

export const useInputCatalog = () => useQuery({ queryKey: ["inputs", "catalog"], queryFn: () => getJson<InputCatalog>("/api/inputs/catalog") });

export const usePolicyInputPreview = (document: PolicyDoc, enabled = true) => useQuery({
  enabled,
  queryKey: ["inputs", "policy-preview", document],
  queryFn: () => postJson<PolicyInputPreview>("/api/inputs/policy-preview", { document }),
  placeholderData: undefined,
});

export const useMeta = () => useQuery({ queryKey: ["meta"], queryFn: () => getJson<Meta>("/api/meta"), refetchInterval: 30_000 });
export const useOverview = (environment?: string | null, enabled = true) => useQuery({ enabled, queryKey: ["overview", environment], queryFn: () => getJson<Overview>(environment ? `/api/overview?environment_id=${enc(environment)}` : "/api/overview") });
// runtime 화면은 원래 runtime 대시보드처럼 3초마다 갱신한다.
export const RUNTIME_REFRESH_MS = 3_000;
const live = { refetchInterval: RUNTIME_REFRESH_MS, refetchIntervalInBackground: false };

export type EventScope = {
  source: "tetragon" | "hubble";
  from?: string | null;
  to?: string | null;
  event_id?: string | null;
  verdict?: string | null;
};

export function useRuntimeEvents(enabled = true, scope?: EventScope, refresh: number | false = RUNTIME_REFRESH_MS) {
  const params = new URLSearchParams();
  if (scope) {
    params.set("source", scope.source);
    if (scope.from) params.set("from", scope.from);
    if (scope.to) params.set("to", scope.to);
    if (scope.event_id && /^feed:[a-f0-9]{64}$/.test(scope.event_id)) params.set("event_id", scope.event_id);
    if (scope.verdict) params.set("verdict", scope.verdict);
  }
  const path = "/api/runtime/events" + (scope ? "?" + params.toString() : "");
  return useQuery({ queryKey: scope ? ["runtime", "events", path] : ["runtime", "events"],
    queryFn: () => getJson<RuntimeEventList>(path), ...live, refetchInterval: refresh, enabled });
}
export const useRuntimeChecks = () =>
  useQuery({ queryKey: ["runtime", "checks"], queryFn: () => getJson<RuntimeCheckCoverage>("/api/runtime/checks"), ...live });
export const useRequests = (enabled = true, observer: string | null = null) =>
  useQuery({ enabled, queryKey: observer === null ? ["runtime", "requests"] : ["runtime", "requests", observer], gcTime: observer === null ? undefined : 0, queryFn: () => getJson<RequestList>(observer === null ? "/api/runtime/requests" : "/api/runtime/requests?identities=true"), ...live });
export const useLabReport = () =>
  useQuery({ queryKey: ["runtime", "lab-report"], queryFn: () => getJson<LabReportResponse>("/api/runtime/lab-report"), ...live });
// 고객 Gateway는 항상 not_configured를 반환한다. 보고서가 아직 없거나 읽히지
// 않아도 live Lab 소스가 설정되어 있으면 확인할 메뉴가 필요하다.
export function hasLabReportSource(data: LabReportResponse | undefined): boolean {
  const state = data?.item?.state;
  return data?.source.mode === "live" && (state === "ok" || state === "missing" || state === "error");
}

export const useTetragonStatus = () =>
  useQuery({ queryKey: ["runtime", "tetragon-status"], queryFn: () => getJson<TetragonStatusResponse>("/api/runtime/tetragon-status"), ...live });
export const useGpuStatus = () =>
  useQuery({ queryKey: ["runtime", "gpu-status"], queryFn: () => getJson<GpuStatusResponse>("/api/runtime/gpu-status"), ...live });
export const useRequestDetail = (id: string | null) =>
  useQuery({
    queryKey: ["runtime", "request", id],
    queryFn: () => getJson<RequestDetail>(`/api/runtime/requests/${enc(id!)}`),
    enabled: !!id,
    ...live,
  });
export const useRequestSummary = () =>
  useQuery({ queryKey: ["runtime", "summary"], queryFn: () => getJson<RequestSummary>("/api/runtime/summary"), ...live });
export const useRuntimeStatus = () =>
  useQuery({ queryKey: ["runtime", "status"], queryFn: () => getJson<RuntimeStatusResponse>("/api/runtime/status"), ...live });
export const usePhaseTimeline = () =>
  useQuery({ queryKey: ["runtime", "phase-timeline"], queryFn: () => getJson<PhaseTimelineResponse>("/api/runtime/phase-timeline"), ...live });
export const useResults = (refresh = false) =>
  useQuery({ queryKey: ["update", "results"], queryFn: () => getJson<VerificationList>("/api/update/results"), refetchInterval: refresh ? 30_000 : false });
export const useResult = (id: string | null, revision: string | null, sha256: string | null) =>
  useQuery({
    queryKey: ["update", "result", id, revision, sha256],
    queryFn: () => {
      const params = new URLSearchParams();
      if (revision !== null) params.set("revision", revision);
      if (sha256 !== null) params.set("sha256", sha256);
      return getJson<VerificationDetail>(`/api/update/results/${enc(id!)}${params.size ? `?${params}` : ""}`);
    },
    enabled: !!id,
  });
export const useRevalidation = () =>
  useQuery({ queryKey: ["update", "revalidation"], queryFn: () => getJson<RevalidationList>("/api/update/revalidation"), ...live });
export const useEvidence = () => useQuery({ queryKey: ["evidence"], queryFn: () => getJson<EvidenceList>("/api/evidence") });

export type DocKind = "environments" | "policies";

export const useDocList = (kind: DocKind) =>
  useQuery({ queryKey: [kind, "list"], queryFn: () => getJson<RevisionList>(`/api/${kind}`) });
export const useDocRevisions = (kind: DocKind, id: string | null) =>
  useQuery({
    queryKey: [kind, "revisions", id],
    queryFn: () => getJson<RevisionList>(`/api/${kind}/${enc(id!)}/revisions`),
    enabled: !!id,
  });
export const useEnvironmentRevision = (id: string | null, rev: number | null) =>
  useQuery({
    queryKey: ["environments", "revision", id, rev],
    queryFn: () => getJson<EnvironmentRevision>(`/api/environments/${enc(id!)}/revisions/${rev}`),
    enabled: !!id && rev != null,
  });
export const usePolicyRevision = (id: string | null, rev: number | null) =>
  useQuery({
    queryKey: ["policies", "revision", id, rev],
    queryFn: () => getJson<PolicyRevision>(`/api/policies/${enc(id!)}/revisions/${rev}`),
    enabled: !!id && rev != null,
  });
export const useDocDiff = (kind: DocKind, id: string | null, from: number | null, to: number | null) =>
  useQuery({
    queryKey: [kind, "diff", id, from, to],
    queryFn: () => getJson<RevisionDiff>(`/api/${kind}/${enc(id!)}/diff?from_revision=${from}&to_revision=${to}`),
    enabled: !!id && from != null && to != null && from !== to,
  });

export function useSaveEnvironment() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (doc: EnvironmentDoc) => postJson<EnvironmentSaved>("/api/environments", doc),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["environments"] }),
  });
}

export function useSavePolicy() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ approval: _approval, ...draft }: PolicyDoc) =>
      postJson<PolicySaved>("/api/policies", draft),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["policies"] }),
  });
}

export function useConfirmPolicy(id: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: { revision: number; allow_unverified_update: boolean }) => postJson<PolicySaved>(`/api/policies/${enc(id)}/confirm`, body),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["policies"] }),
  });
}
