import { AuditEvidenceLinks } from "./AuditEvidenceLinks";
import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useMutation } from "@tanstack/react-query";
import { postJson } from "../api/client";
import type { components } from "../api/schema";
import type { InvalidItem } from "../api/types";
import { useEvidence } from "../api/hooks";
import { OriginBadge } from "../components/Badges";
import { DetailPanel, KeyValue } from "../components/DetailPanel";
import { JsonView } from "../components/JsonView";
import { Ranking, counts } from "../components/Insights";
import { DataTable } from "../components/DataTable";
import { InvalidRows, PageHead, Query, SearchField, StateView } from "../components/Misc";
import { CopyValue, Time, Value } from "../components/Value";
import { carry } from "../lib/url";

function isFileError(item: InvalidItem) {
  return item.errors.some((error) => error.startsWith("EVIDENCE_"));
}

type Verification = components["schemas"]["EvidenceVerification"];
const labels = {
  match: "크기·SHA-256 일치",
  mismatch: "원본 크기 또는 SHA-256 불일치",
  unavailable: "목록이 바뀌었거나 파일을 읽을 수 없습니다. 목록을 다시 조회하세요.",
  too_large: "온라인 검증 크기 초과. 오프라인 검증기를 사용하세요.",
} satisfies Record<Verification["status"], string>;

function VerifyFile({ reference }: { reference: string }) {
  const check = useMutation({
    mutationFn: () => postJson<Verification>("/api/evidence/verify", { verification_ref: reference }),
    retry: false,
  });
  return <div className="stack">
    <button className="btn btn-small" type="button" disabled={check.isPending} onClick={() => check.mutate()}>
      {check.isPending ? "대조 중" : "원본 대조"}
    </button>
    {check.isError && <span role="alert">원본 대조 실패. 권한과 연결을 확인하세요.</span>}
    {check.data && <span role={check.data.status === "match" ? "status" : "alert"}>
      {labels[check.data.status]} · <Time iso={check.data.checked_at} />
    </span>}
  </div>;
}

export function EvidencePage() {
  const q = useEvidence();
  const [params] = useSearchParams();
  const evidenceId = params.get("evidence_id");
  const sha256 = params.get("sha256");
  const ref = params.get("ref");
  const [search, setSearch] = useState("");
  const keyword = search.trim().toLowerCase();
  const matches = (q.data?.items ?? []).filter(({ item, producer }) =>
    (!evidenceId || item.evidence_id === evidenceId) && (!sha256 || item.sha256 === sha256) && (!ref || item.refs?.includes(ref))
    && (!keyword || [item.evidence_id, item.source, producer, item.collector.name, item.sha256].some((value) => value?.toLowerCase().includes(keyword))),
  );
  const [source, setSource] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const keyOf = (e: typeof matches[number]) => e.verification_ref ?? JSON.stringify([e.index_path, e.item.evidence_id, e.item.sha256]);
  const rows = matches.filter(e => !source || e.item.source === source);
  const current = q.data?.items.find(e => keyOf(e) === selected);
  return (
    <div className="page">
      <PageHead title="증거 목록" />
      <AuditEvidenceLinks />
      <Query q={q}>
        {(data) => (
          <>
            {(evidenceId || sha256 || ref) && <p className="small muted">증거 참조 {evidenceId ?? ref}{sha256 ? ` · SHA-256 ${sha256}` : ""} · <Link to="/evidence" onClick={() => { setSearch(""); setSource(""); }}>전체 보기</Link></p>}
            {!!matches.length && <section className="card card-pad stack">
              <div className="row wrap"><h3 className="grow">출처별 증거 <span className="small muted">{matches.length}건</span></h3>
                <span className="small muted">목록에 기록된 SHA-256</span>
              </div>
              <Ranking data={counts(matches,e => e.item.source).map(([label,value]) => ({label,value,active:label === source,select:() => setSource(source === label ? "" : label)}))} />
            </section>}
            <DataTable
              toolbar={<>
                <SearchField label="증거 검색" placeholder="증거 ID, 출처, 수집기 또는 해시 검색" value={search} onChange={setSearch} />
                {source && <button type="button" className="btn btn-small" onClick={() => setSource("")}>{source} 해제 ×</button>}
                <span className="small muted" role="status">{rows.length}건</span>
              </>}
              columns={[
                { id: "collected_at", header: "수집 시각", cell: (e) => <Time iso={e.item.collected_at} />, sort: (e) => e.item.collected_at },
                { id: "evidence_id", header: "증거 ID", cell: (e) => <CopyValue value={e.item.evidence_id} label="증거 ID" />, sort: (e) => e.item.evidence_id },
                { id: "producer", header: "생산", cell: (e) => e.producer, sort: (e) => e.producer },
                { id: "source", header: "출처", cell: (e) => e.item.source, sort: (e) => e.item.source },
                { id: "path", header: "경로", cell: (e) => <span className="mono">{e.item.path}</span> },
                { id: "media", header: "형식", cell: (e) => e.item.media_type },
                { id: "bytes", header: "크기(B)", numeric: true, cell: (e) => e.item.bytes, sort: (e) => e.item.bytes },
                { id: "sha", header: "SHA-256", cell: (e) => <CopyValue value={e.item.sha256} label="SHA-256" n={12}/> },
                { id: "collector", header: "수집기", cell: (e) => <span className="mono">{`${e.item.collector.name} ${e.item.collector.version ?? "–"}`}</span> },
                {
                  id: "window",
                  header: "구간",
                  cell: (e) =>
                    e.item.window ? (
                      <span>
                        <Time iso={e.item.window.from} /> ~ <Time iso={e.item.window.until} />
                      </span>
                    ) : (
                      <Value v={null} />
                    ),
                },
                {
                  id: "refs",
                  header: "참조",
                  cell: (e) =>
                    e.item.refs?.length ? (
                      <span className="row wrap" style={{ gap: 6 }}>
                        {e.item.refs.map((r) =>
                          r.startsWith("req:") ? (
                            <Link key={r} to={`/runtime/requests${carry(params, { sel: r.slice(4) })}`} className="mono">
                              {r.slice(0, 16)}…
                            </Link>
                          ) : (
                            <span key={r} className="mono">
                              {r}
                            </span>
                          ),
                        )}
                      </span>
                    ) : (
                      <Value v={null} />
                    ),
                },
                { id: "origin", header: "자료 등급", cell: (e) => <OriginBadge origin={e.item.data_origin} /> },
                { id: "index", header: "목록 파일", cell: (e) => <Value v={e.index_path} mono />, hidden: true },
              ]}
              rows={rows}
              rowKey={keyOf} selectedKey={selected} onRowClick={e => setSelected(keyOf(e))}
              initialSort={{ id: "collected_at", dir: "desc" }}
              storageKey="evidence"
              empty={<StateView kind="empty" detail={keyword ? "검색 결과가 없습니다. 다른 ID나 출처를 입력하세요." : "증거 목록이 비어 있습니다."} />}
            />
            {current && <DetailPanel title="증거 상세" subtitle={<CopyValue value={current.item.evidence_id} label="증거 ID"/>} onClose={() => setSelected(null)}
              tabs={[
                {id:"about",label:"수집 정보",content:<KeyValue items={[
                  ["출처", current.item.source], ["생산", current.producer], ["수집기", current.item.collector.name],
                  ["수집 시각", <Time iso={current.item.collected_at} />], ["형식",current.item.media_type],
                  ["목록 SHA-256", <CopyValue value={current.item.sha256} label="SHA-256" />],
                  ["원본 파일", current.verification_ref
                    ? <VerifyFile key={current.verification_ref} reference={current.verification_ref} />
                    : "원본 대조 미지원"],
                  ["경로", <span className="mono">{current.item.path}</span>],
                  ["참조", current.item.refs?.length ? <div className="stack">{current.item.refs.map(ref => ref.startsWith("req:")
                    ? <Link key={ref} to={"/runtime/requests" + carry(params,{sel:ref.slice(4)})}>{ref}</Link>
                    : <span key={ref} className="mono">{ref}</span>)}</div> : "기록 없음"],
                ]} />},
                {id:"raw",label:"원본 메타데이터",content:<JsonView value={current} />},
              ]} />}
            <InvalidRows items={data.invalid?.filter(isFileError)} what="증거 파일" fileError />
            <InvalidRows items={data.invalid?.filter((item) => !isFileError(item))} what="증거 목록 항목" />
            <p className="small muted">원본 대조는 선택한 파일과 목록의 값이 일치하는지 확인합니다. 목록의 출처는 별도로 확인하세요.</p>
          </>
        )}
      </Query>
    </div>
  );
}
