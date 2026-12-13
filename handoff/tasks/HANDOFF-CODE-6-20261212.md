# Codex 인계 후 코드 작업 6 (2026-12-12)

기준: `origin/main` `9bf3de47` (PR #335 병합).
완료: SUP-03·05, PLT-08·REQ-20, LIF-14·REQ-01, REQ-07·REQ-11.
진행 중: SUP-12·13, SUP-07·10.
이 문서: **OBS-11 + PLT-06**.

## 작업 G: OBS-11 + PLT-06

### OBS-11 (2)
- 남은 작업
  1. 비공개 typed 5-record producer/arrival/gap/ACK/restore 입력 폐쇄.
  2. 정확한 의존성 EVD/RES/RPT와 실제 역할 발급자를 기존 main 도구로 연결.
- 관련: `update/sglang-extension/src/guard_sglang/`의 obs/report/record 모듈, `native_*` 중 5-record 경로, `update/src/guard/` 대응 executor, `tests/test_*obs*`, `test_*record*`.
- 필드 입력(승격 금지): 실제 access/request/policy/execution/result publisher와 역할 능력, 별도 수신자 시계, 사건별 journal 부재 증명, marker/ACK/restore, 같은 PLAN/version/attempt로 봉인된 의존성 EVD/RES/RPT.
- 금지: 5-record를 합성 producer로 채우지 않는다. journal 부재는 “관측 안 됨”과 “부재 증명”을 구분한다.

### PLT-06 (2)
- 남은 작업
  1. 실제 core/worker 그룹 메타데이터를 검토된 protocol/command 효과·독립 수신과 결속. 실제 protocol ABI가 필요.
  2. C50을 실제 source/process·비공개 선택 분석에 결속하고, 실제 ABI 확인 후 peer/protocol/flow/receipt/effect를 join. 합성 sender·발명된 trust boundary 금지.
- 관련: `native_c` platform/isolation 모듈, `sglang_audit_auth_platform_rules.py`, `supply_*`의 trust group 연결, `tests/test_native_c_*platform*`, `test_*isolation*`.
- 필드 입력(승격 금지): 실제 trust group/UID/shared state/protocol/command 효과와 독립 수신, 채택 격리 정책과의 대조. **같은 group은 독립 사용자 경계가 아니다.**
- 금지: ABI가 없으면 추측으로 join하지 않고 정확한 ABI 이름을 남긴다.

## 공통
- 별도 worktree·브랜치: `byul-sglang-obs11plt06-20261212`, `codex/sglang-obs11plt06-20261212`.
- 기준: `origin/main` (`9bf3de47`).
- main 직접 커밋 금지. 원본 EVD/RES/RPT·`runtime/`·`contracts/`·`saved_gateway.py` 수정 금지.
- 시험은 로컬 Windows CPython 3.12.14 직접 시험만; 실행하지 않은 시험을 통과로 쓰지 않는다. Linux CI 최종.
- `code_ready`/`whole_check_verified` 근거 없이 승격 금지.
- 끝나면 커밋(push 가능하면 push), 변경 파일·시험 결과·남은 필드 입력·커밋 해시를 한국어로 보고.
