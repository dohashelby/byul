import { useState } from "react";
import { useMeasurementSettings, useStartMeasurement } from "../api/measurement";
import { Time } from "../components/Value";
import s from "./UpdateExecutionPage.module.css";

/** 실측 실행: 비용을 보여 주고 확인을 받은 뒤 AWS 실측 워크플로를 실행한다(2026-12-01 사용자 결정). */
export function MeasurementPanel() {
  const settings = useMeasurementSettings();
  const start = useStartMeasurement();
  const [confirming, setConfirming] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const config = settings.data;
  if (!config) return null;
  const allowed = config.available && config.can_execute && !start.isPending;

  async function confirm() {
    if (!config?.estimated_usd) return;
    setMessage(null);
    try {
      const dispatched = await start.mutateAsync(config.estimated_usd);
      setMessage(`실측을 요청했습니다(${dispatched.request_id}). 진행 상황은 GitHub Actions의 실측 워크플로에서 확인하세요.`);
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "실측을 요청하지 못했습니다");
    } finally {
      setConfirming(false);
    }
  }

  return <section className="card card-pad stack" aria-label="AWS 실측 실행">
    <div className={s.sectionTitle}><h3>AWS 실측 실행</h3></div>
    <p className="small">GPU 인스턴스를 켜고 두 판본을 한 번의 일괄 검증으로 실측한 뒤 인스턴스를 정지합니다. 비용이 발생합니다.</p>
    {!config.available && <div className={s.notice}>{config.unavailable_reason}</div>}
    {config.available && !config.can_execute && <div className={s.notice}>관리자 계정으로 실측을 실행할 수 있습니다.</div>}
    {config.available && <p className="small muted">
      {config.instance_type ?? "GPU 인스턴스"} · 시간당 ${config.hourly_usd} × 예상 {config.expected_hours}시간 · 추정 ${config.estimated_usd} (예산 ${config.budget_usd})
    </p>}
    {confirming ? <div className={s.notice} role="alertdialog" aria-label="실측 비용 확인">
      <p>추정 비용 <strong>${config.estimated_usd}</strong>이 발생합니다. 실제 청구액은 실행 시간에 따라 달라집니다. 실측을 시작할까요?</p>
      <div className="row wrap">
        <button type="button" className="btn btn-primary" onClick={() => void confirm()} disabled={!allowed}>비용 확인, 실측 시작</button>
        <button type="button" className="btn" onClick={() => setConfirming(false)}>취소</button>
      </div>
    </div> : <div className="row wrap">
      <button type="button" className="btn btn-primary" onClick={() => setConfirming(true)} disabled={!allowed}>실측 실행</button>
      {config.last_dispatch && <span className="small muted">최근 요청 <Time iso={config.last_dispatch.requested_at} /> · 추정 ${config.last_dispatch.estimated_usd}</span>}
    </div>}
    {message && <div className="small" role="status">{message}</div>}
    <p className="small muted">요청 후 결과 보고서는 실측이 끝나면 별도로 가져옵니다. 실측 완료는 보안 PASS가 아닙니다.</p>
  </section>;
}
