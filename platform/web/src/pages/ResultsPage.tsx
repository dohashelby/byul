import { ReportDeployment } from "./ReportDeployment";
import { formatLocal } from "../lib/time";
import { useState } from "react";
import { ReportConsole } from "../components/spatial/UpdateConsole";
import { useSpatialMode } from "../components/spatial/Stage";
import { useOverview, useResult, useResults } from "../api/hooks";
import type { VerificationResult } from "../api/types";
import { InvalidRows, PageHead, Query, StateView } from "../components/Misc";
import { MODE, label } from "../lib/labels";
import { reportSearch } from "../lib/reportRef";
import { useParams } from "../lib/url";
import { FullReport } from "./ReportView";

/** 공식 결과 여부는 update가 판정한 값(계약 `official`)을 그대로 쓴다. */
export function isUnofficial(r: VerificationResult): boolean {
  return !r.official;
}

export function ResultsPage() {
  const mode = useSpatialMode("update");
  const list = useResults();
  const [params, patch] = useParams();
  return (
    <div className="page" style={{ "--panel-w": "min(96vw, clamp(660px, 43vw, 860px))" } as React.CSSProperties}>
      <Query q={list}>
        {(data) => {
          if (data.items.length === 0)
            return (
              <>
                <PageHead title="보안 검증 결과" />
                <div className="card">
                  <StateView kind={data.invalid.length ? "invalid" : "empty"} detail="검증 보고서가 없습니다." />
                </div>
                <InvalidRows items={data.invalid} what="검증 결과" />
              </>
            );
          const requestedId = params.get("report");
          const revision = params.get("revision");
          const sha256 = params.get("sha256");
          const current = requestedId === null ? data.items[0] : data.items.find(({ report_ref: ref }) =>
            ref.id === requestedId && (revision === null && sha256 === null ||
              String(ref.revision) === revision && ref.sha256 === sha256));
          const reportId = requestedId ?? current?.report_ref.id ?? null;
          return (
            <>
              <PageHead title="보안 검증 결과">
                {mode.toggle}
                <label className="row small">
                  <span className="muted">보고서</span>
                  <select className="select" title={current && `${current.report_ref.id} · SHA-256 ${current.report_ref.sha256}`} value={current ? reportSearch(current.report_ref) : ""} onChange={(e) => {
                    const chosen = new URLSearchParams(e.target.value);
                    patch({ report: chosen.get("report"), revision: chosen.get("revision"), sha256: chosen.get("sha256"), sel: null, apply: null });
                  }}>
                    {!current && <option value="" disabled>선택한 보고서 없음</option>}
                    {data.items.map((r) => (
                      <option title={r.report_ref.id} key={reportSearch(r.report_ref)} value={reportSearch(r.report_ref)}>
                        {label(MODE, r.mode)} · {formatLocal(r.created_at)} · Rev. {r.report_ref.revision} · {r.report_ref.id.slice(-8)}
                      </option>
                    ))}
                  </select>
                </label>
              </PageHead>
              <Report spatial={mode.enabled} key={reportId + "@" + revision + sha256} id={reportId} revision={current ? String(current.report_ref.revision) : revision}
                sha256={current?.report_ref.sha256 ?? sha256} selected={params.get("sel")} onSelect={(id) => patch({ sel: id })} />
              <InvalidRows items={data.invalid} what="검증 결과" />
            </>
          );
        }}
      </Query>
    </div>
  );
}

function Report({ id, revision, sha256, selected, onSelect, spatial }: { spatial: boolean; id: string | null; revision: string | null;
  sha256: string | null; selected: string | null; onSelect: (id: string | null) => void }) {
  const [area,setArea] = useState("");
  const q = useResult(id, revision, sha256);
  const overview = useOverview(null, spatial);
  return <Query q={q}>{(d) => <>
    {spatial && <ReportConsole overview={overview.data} overviewError={overview.isError} reference={d.item?.report_ref} report={d.report} area={area} setArea={setArea} onSelect={onSelect} />}
    {d.item && <ReportDeployment report={d.item} candidate={d.deployment_candidate} />}
    <FullReport report={d.report} rawChecks={d.raw_checks} selected={selected} onSelect={onSelect} />
  </>}</Query>;
}
