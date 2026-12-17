import { Link, useLocation, useSearchParams } from "react-router-dom";
import s from "./RuntimeCheckLinks.module.css";

// Links point to review surfaces, never to a mutation or a privileged API.
// Keep feature_check separate from the event table's check filter.
const features = {
  "REQ-01": ["enforce/cilium", "Cilium 수신 정책"],
  "REQ-02": ["observe/collectors", "경로 거부 감사"],
  "REQ-03": ["settings", "조회 API 보호 경로"],
  "REQ-04": ["settings", "추론 요청 인증"],
  "REQ-05": ["blocked", "모델 접근 거부"],
  "REQ-07": ["blocked", "문맥 한도 초과"],
  "REQ-08": ["blocked", "토큰 ID 직접 입력"],
  "REQ-09": ["blocked", "입력 형식 오류"],
  "REQ-10": ["policy", "생성 옵션과 도구 호출"],
  "REQ-11": ["requests", "요청별 응답 연결"],
  "REQ-12": ["requests", "시간 초과 후 응답"],
  "REQ-13": ["requests", "응답 메타데이터 처리"],
  "REQ-15": ["policy", "사용자별 KV 캐시 격리"],
  "LIF-03": ["blocked", "동시 요청 제한"],
  "LIF-04": ["requests", "응답 전송 기한"],
  "LIF-07": ["target", "대상 등록과 준비 상태"],
  "LIF-08": ["observe/collectors", "엔진 상태 수집"],
  "LIF-09": ["observe/phases", "워커 초기화 단계"],
  "LIF-10": ["requests", "연결 종료와 처리 취소"],
  "LIF-15": ["operations", "정책 묶음 복귀"],
  "SUP-03": ["observe/collectors", "모델 파일 검사"],
  "SUP-04": ["target", "엔진 의존성 비교"],
  "SUP-05": ["observe/collectors", "모델 자산 무결성"],
  "SUP-07": ["observe/collectors", "캐시 무결성"],
  "SUP-08": ["blocked", "코드 선택 필드 거부"],
  "SUP-14": ["operations", "정책 적용 승인"],
  "SUP-15": ["target", "캐시 세대 기준 비교"],
  "PLT-01": ["target", "엔진 Pod 실행 설정"],
  "PLT-04": ["enforce/tetragon", "Tetragon 비밀 파일 접근 정책"],
  "PLT-07": ["enforce/cilium", "Cilium 송신 정책"],
  "OBS-01": ["requests", "요청별 사건 귀속"],
  "OBS-02": ["observe/phases", "엔진 실행 단계"],
  "OBS-03": ["observe/collectors", "엔진 수신증과 기록 정제"],
  "OBS-06": ["settings", "증거 조회와 반출 권한"],
  "OBS-09": ["observe/collectors", "관리 경로 접근 기록"],
  "OBS-11": ["observe/collectors", "수집 공백과 손실"],
  "OBS-12": ["observe/collectors", "기록 보존 상태"],
} as const;

type Id = keyof typeof features;
const ids = Object.keys(features) as Id[];
function updateId(id: string) {
  const key = id.replace(/^CHK-([A-Z]{3})-0(\d\d)$/, "$1-$2");
  return Object.hasOwn(features, key) ? key as Id : undefined;
}

export function checkFeature(id: string): { to: string; label: string } | undefined {
  const key = updateId(id);
  if (!key) return;
  const [path, label] = features[key];
  return { to: `/runtime/${path}?feature_check=${key}`, label };
}

export function RuntimeCheckTag({ id }: { id: string }) {
  const key = updateId(id);
  if (!key) return null;
  return <Link className={s.check} to={`/runtime/observe/checks?check=${key}`}>
    <strong>{key}</strong> {features[key][1]}
  </Link>;
}

export function RuntimeCheckLinks() {
  const { pathname } = useLocation();
  const [params] = useSearchParams();
  const matches = ids.filter(id => pathname.replace(/\/$/, "") === "/runtime/" + features[id][0]);
  if (!matches.length) return null;
  const selected = matches.find(id => id === params.get("feature_check"));
  const others = matches.filter(id => id !== selected);
  const links = others.map(id => <RuntimeCheckTag id={id} key={id} />);
  return <nav className={s.row} aria-label="관련 점검">
    {selected && <><span>점검으로 돌아가기</span><RuntimeCheckTag id={selected} /></>}
    {others.length > 3
      ? <details key={selected ?? pathname}>
          <summary>{selected ? "다른 점검" : "관련 점검"} {others.length}개</summary>
          <div className={s.list}>{links}</div>
        </details>
      : <>{!selected && <span>관련 점검</span>}{links}</>}
  </nav>;
}
