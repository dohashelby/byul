import { reportSearch } from "../../../lib/reportRef";
import { Link } from "react-router-dom";
import type { RuntimeStatus, Overview, GpuStatusResponse } from "../../../api/types";
import { OriginBadge, VerdictBadge } from "./RuntimeIndicator";
import { MetricCard } from "../../../components/Misc";
import { AREA } from "../../../lib/labels";
import { EvidenceBadge, Measured } from "./Panels";
import s from "./runtime-ui.module.css";

const AREAS = ["SUP", "REQ", "PLT", "LIF", "OBS"] as const;
export function engineText(status?: RuntimeStatus | null) {
  if (!status) return "미수집";
  const observed = status.comparisons.target.rows;
  const kind = observed.find((slot) => slot.field === "engine.kind")?.observed;
  const version = observed.find((slot) => slot.field === "engine.version")?.observed;
  const name = ({ vllm: "vLLM", sglang: "SGLang", mock: "예시 엔진", "tensorrt-llm": "TensorRT-LLM" } as Record<string, string>)[String(kind ?? status.backend.kind)] ?? "엔진";
  return typeof version === "string" ? `${name} ${version}` : name;
}

export function healthText(status?: RuntimeStatus | null) {
  if (status?.backend.healthy === true) return "준비됨";
  if (status?.backend.healthy === false) return "준비 안 됨";
  return "미수집";
}

function Usage({ value }: { value?: number | null }) {
  return value != null && Number.isFinite(value)
    ? <meter aria-hidden="true" min={0} max={100} value={value} /> : null;
}

export function ServingStatus({ status, gpu, to }: { status?: RuntimeStatus | null; gpu?: GpuStatusResponse; to: string }) {
  const current = gpu?.item?.state === "ok" && gpu.item.fresh ? gpu.item.gpus ?? [] : [];
  const metric = status?.collectors.find((collector) => collector.source === "metrics" && collector.state === "ok")?.detail;
  const kvCacheUsage = metric?.kind === "metrics" ? metric.kv_cache_usage_percent : null;
  const kvUnavailable = metric?.kind === "metrics" ? metric.kv_cache_usage_unavailable : undefined;
  const kvNotice = kvUnavailable === "type_not_declared" ? "지표 TYPE 미선언"
    : kvUnavailable === "multiple_samples" ? "gauge 표본 여러 개" : undefined;
  return <div aria-label="서빙 상태">
    <dl className={s.serving}>
      <dt>엔진 준비</dt><dd>{healthText(status)}</dd>
      <dt>동시 요청</dt><dd><Measured value={status?.concurrency.in_flight} /></dd>
      <dt>KV 캐시 사용률</dt><dd><Usage value={kvCacheUsage} /><Measured value={kvCacheUsage} suffix="%" />
        {kvNotice && kvCacheUsage == null && <small className={s.muted}> · {kvNotice}</small>}</dd>
      {current.length === 0 ? <><dt>GPU 사용률</dt><dd><Measured value={null} /></dd><dt>GPU 메모리</dt><dd><Measured value={null} /></dd></>
        : current.map((device) => <div key={device.index} className={s.gpuMetrics}>
          <dt>{device.name || "GPU"}{current.length > 1 ? ` · ${device.index + 1}` : ""}{gpu?.source?.mode === "example" && <> <EvidenceBadge variant="example">예시</EvidenceBadge></>}</dt><dd><Usage value={device.utilization_percent} /><Measured value={device.utilization_percent} suffix="%" /></dd>
          <dt>GPU 메모리</dt><dd>{device.memory_used_mib != null && device.memory_total_mib != null
            ? <>{device.memory_total_mib > 0 && <Usage value={100 * device.memory_used_mib / device.memory_total_mib} />}{device.memory_used_mib} / {device.memory_total_mib} MiB</> : <Measured value={null} />}</dd>
        </div>)}
    </dl>
    <Link to={to}>수집 설정 보기</Link>
  </div>;
}

export function Verification({ overview, link }: { overview: Overview; link: (path: string) => string }) {
  const verification = overview.latest_verification;
  return <>
    {overview.verification_error && <p role="status">{overview.verification_error.message}</p>}
    {overview.update_verification_label && <p role="status">{overview.update_verification_label}</p>}
    {verification && <MetricCard title="최신 검증 결과" dot="ok" label="업데이트 검증 결과 보기">
      <Link to={verification.report_ref ? "/update/results"+reportSearch(verification.report_ref) : link("/update/results")}>{AREAS.map((a) => <div key={a}>{AREA[a]} <VerdictBadge verdict={verification.summary.by_area[a]?.security ?? null} /></div>)}</Link>
      <OriginBadge origin={verification.data_origin} />
    </MetricCard>}
    <Link to={link("/runtime/revalidation")}>재검증 요청 보기</Link>
  </>;
}
