# 3차 런타임 설계 기록

당시 검토한 목표와 배치, 실험 설계를 보관합니다. 시점별 결정은 [결정 기록](../../runtime/docs/plan/결정.md)에서 확인할 수 있습니다. 현재 사용법은 [제품 문서](../README.md), 시험을 마친 범위는 [검증 결과](../validation.md)를 참고하세요.

| 기록 | 내용 |
|---|---|
| [결정](../../runtime/docs/plan/결정.md) | 확정된 결정과 날짜 |
| [01_인수_축소](../../runtime/docs/plan/01_인수_축소.md) | E1 인수 체크리스트·기능의 통과/범위 축소/후속 분류 |
| [02_정책_프로필](../../runtime/docs/plan/02_정책_프로필.md) | strict / agent / multimodal 프로필 설계 |
| [03_공격_성능_시나리오](../../runtime/docs/plan/03_공격_성능_시나리오.md) | 공격 경로 × 통제 층 시나리오와 측정 방법 |
| [04_자원격리_우선순위](../../runtime/docs/plan/04_자원격리_우선순위.md) | 우선순위 기준 후보와 근거 논문 |
| [05_엔진_감사_플러그인](../../runtime/docs/plan/05_엔진_감사_플러그인.md) | 엔진 감사 플러그인 설계 |
| [06_일정_역할](../../runtime/docs/plan/06_일정_역할.md) | 순서, 일정, 역할 분담 |
| [07_목표_매핑표](../../runtime/docs/plan/07_목표_매핑표.md) | 처음 계획(체크리스트 40·기능 81) → 현재 분류·마일스톤 |
| [08_아키텍처_해설서](../../runtime/docs/plan/08_아키텍처_해설서.md) | 해설서 작업본과 수정 대기 표 |
| [09_테스트베드](../../runtime/docs/plan/09_테스트베드.md) | AWS 시험환경 구성·상태, Gateway 판본, 엔진 판본 공유 방법 |
| [전달요약본](../../runtime/docs/plan/전달요약본.md) | 팀원 전달용: 현황, 계획 변경, 계획별 기능, 시험 목록 |

## 같은 제목의 다른 판본

위 표는 Runtime 폴더에 보관한 설계 기록입니다. [기존 저장소 최상위 문서 폴더의 8개 판본](../../runtime/docs/plan/revisions/)에는 별도로 수정한 내용이 남아 있습니다. 갱신 시점은 문서마다 다릅니다.

| 비교 항목 | 기존 최상위 판본 |
|---|---|
| [03_공격_성능_시나리오](../../runtime/docs/plan/03_공격_성능_시나리오.md) | [변경 내용 확인](../../runtime/docs/plan/revisions/03_공격_성능_시나리오.md) |
| [05_엔진_감사_플러그인](../../runtime/docs/plan/05_엔진_감사_플러그인.md) | [변경 내용 확인](../../runtime/docs/plan/revisions/05_엔진_감사_플러그인.md) |
| [06_일정_역할](../../runtime/docs/plan/06_일정_역할.md) | [변경 내용 확인](../../runtime/docs/plan/revisions/06_일정_역할.md) |
| [07_목표_매핑표](../../runtime/docs/plan/07_목표_매핑표.md) | [변경 내용 확인](../../runtime/docs/plan/revisions/07_목표_매핑표.md) |
| [08_아키텍처_해설서](../../runtime/docs/plan/08_아키텍처_해설서.md) | [변경 내용 확인](../../runtime/docs/plan/revisions/08_아키텍처_해설서.md) |
| [09_테스트베드](../../runtime/docs/plan/09_테스트베드.md) | [변경 내용 확인](../../runtime/docs/plan/revisions/09_테스트베드.md) |
| [결정](../../runtime/docs/plan/결정.md) | [변경 내용 확인](../../runtime/docs/plan/revisions/결정.md) |
| [전달요약본](../../runtime/docs/plan/전달요약본.md) | [변경 내용 확인](../../runtime/docs/plan/revisions/전달요약본.md) |
