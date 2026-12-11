// 첫 화면. 사이드바 없이 세 영역 카드만 둔다: 정책·환경 입력 → Update(격리 검증) → Runtime(운영 통제).
// 카드를 누르면 그 영역으로 들어가고, 사이드바에는 그 영역 메뉴만 뜬다.
import { Link, useSearchParams } from "react-router-dom";
import { useMeta } from "../api/hooks";
import { PasswordChangeWarning, ThemeToggle, UserMenu } from "../app/Layout";
import { AREAS } from "../app/nav";
import { SourceExampleBanner } from "../components/SourceExampleBanner";
import { carry } from "../lib/url";
import s from "./LandingPage.module.css";

const cards = {
  input: { title: "정책 · 환경 입력", description: "검증에 사용할 정책과 환경을 등록합니다." },
  update: { title: "업데이트 · 격리 검증", description: "엔진 업데이트를 격리 환경에서 검증합니다." },
  runtime: { title: "런타임 · 운영 통제", description: "운영 중인 엔진의 상태와 사건을 확인합니다." },
};

export function LandingPage() {
  const meta = useMeta();
  const [params] = useSearchParams();
  const keep = carry(params);
  return (
    <div className={s.shell}>
      <header className={s.top}>
        <span className={s.brand}>
          <span className={s.brandName}>byul</span>
          <span className={s.brandTag}>PLATFORM</span>
        </span>
        <div className={s.controls}>
          <UserMenu />
          <ThemeToggle />
        </div>
      </header>
      <PasswordChangeWarning />
      <SourceExampleBanner meta={meta.data} />
      <main className={s.main}>
        <nav className={s.grid} aria-label="영역">
          {AREAS.map((a) => (
            <Link key={a.key} to={`${a.home}${keep}`} className={s.card}>
              <span>{cards[a.key].title}</span>
              <span className={s.description}>{cards[a.key].description}</span>
            </Link>
          ))}
        </nav>
      </main>
    </div>
  );
}
