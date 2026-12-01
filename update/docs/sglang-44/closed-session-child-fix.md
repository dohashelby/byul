# 닫힌 session 이후 자식 기동 보완

2026-12-01의 코드·EXAMPLE 회귀다. SGLang 0.5.22·0.5.23의 native/GPU 자격을 부여하지 않는다.

## 원인과 변경

기존 통합 bootstrap은 모든 관측기의 설치 성공을 요구했고 immutable native8은 SEALED marker가 있으면 설치를 거부했다. 따라서 한 점검을 마친 뒤 새 Python interpreter가 시작하면 닫힌 점검의 설치 실패로 자식 기동이 중단될 수 있었다.

새 `sglang_sealed_session.py`는 정확한 settings를 읽는 기존 native8 기반을 사용한다. private data directory의 소유 UID/0700, NOFOLLOW·NONBLOCK으로 연 SEALED의 UID/0600·빈 regular file·전후 inode/시간·재연 디렉터리를 확인한다. 유효 marker일 때만 source-only observer를 설치한다. malformed marker나 다른 설치 실패를 정상 종료로 간주하지 않는다. marker 확인과 native 설치 사이에 seal이 발생한 경우에도 한 번 재검증한다.

source-only observer는 writer·watcher를 시작하거나 START/요청 기록을 만들지 않는다. 원 함수와 앞서 설치한 다른 delegate의 wrapper를 그대로 반환한다. 정확 source/code import 검사는 계속하며, 닫힌 요청 slot에는 ASGI middleware를 추가하지 않는다. 활성 slot은 원래 방식으로 기록한다. profiler의 source-only delegate도 HTTP source 검사를 유지하므로 profiler만 먼저 닫혔어도 나머지 요청 관측기를 설치할 수 있다.

`allow_sealed=True`는 통합 기동에서만 명시한다. 단독 관측기의 기본 설치는 여전히 닫힌 session을 거부한다. 이미 source-only profiler가 설치된 상태에서 기본 단독 기동으로 바꾸는 것도 거부한다. 원 image의 sitecustomize와 실제 private args/logging-view 보호는 유지한다. 등록 SG v1 센서·projector·launcher와 native8 bytes는 바꾸지 않았다.

공개 helper 한 파일을 추가해 standalone profiler 자산은 8개(settings 포함 9개), combined 공개 자산은 15개가 됐다. 비공개 요청 키는 기존처럼 별도 3개다. helper SHA를 두 센서와 준비물에 고정하고 변경된 helper를 내보내지 않는다. 과거 준비물은 현재 자산 집합으로 재사용하지 않는다.

## 확인한 범위

- 초기 직접 묶음 122건 통과(20.84초, `output/sglang24-sealed-child-r1-20261201.log`). 두 판본 각각 네 session의 모든 닫힘 조합 16가지, 단일 native 호출, 활성 slot의 요청 연결, 닫힌 slot의 writer 부재를 EXAMPLE로 확인했다.
- 후속 r2는 로그 40%에서 끝났고 프로세스 handle과 해당 command line의 Python process가 모두 없었다. 완료/통과로 계산하지 않는다. fixture의 asset-only reader 대역을 원래 함수로 돌려놓은 뒤 mode 거부를 검사하도록 순서를 보완하고 재실행했다.
- 완료한 r3는 **177건 통과(17.17초)**. JUnit/XML과 로그는 `output/sglang24-sealed-child-r3-20261201.*`다. marker FD는 virtual Linux metadata 대역이며 실제 커널/프로세스 spawn 시험이 아니다. 실제 Linux/image 검증은 남는다.
- 원 비밀값을 유지하면서 ServerArgs repr와 logging view에서 감추는 경로는 닫힘 여부별 **4건 통과(0.46초, `...sealed-privacy...`)**했다. 검증된 source만 실행하고 별도 cached code를 실행하지 않는 기존 assert도 유지했다.
- 변경된 자산에서 LIF-10·12·14·REQ-12 × 두 판본의 **CLI 8건 통과(35.19초)**. EVD→RES→RPT→verify→export/restore→동일 시각 재판정을 확인했다. 모두 COMPLETED/EXAMPLE, RPT official False이고 최종 FAIL은 CONDITIONS_UNMET/INSUFFICIENT_EVIDENCE다. 확인된 위반이나 실제 GPU 성공이 아니다.

새 CLI 입력·원본 요청 wire·store·report·bundle·복원본은 `output/sglang24-sealed-cli-fixtures-20261201/`에 보존한다. 정확 여덟 EVD/RES/RPT Ref는 `output/sglang24-sealed-cli-result-refs-20261201.json`이다. private 키 원문은 반출 묶음에 없다. 위 시험 수는 중복이 있어 합산하지 않는다.

## 소스와 다음 작업

source manifest `61e037034df4e1d21bc36c75d759157b47291581b7ad779d1597f18aac4fa99f`/688개 파일과 정확 검토 행의 fresh verifier를 통과했다. 제품 1개 추가·6개 수정이다. 원 verifier는 `output/sglang24-reviewed-source-r8-20261201.json`에 있다. source 검토는 runtime/GPU 승인과 다르다.

범위는 44개×두 판본이며 제한 소비 15개/점검별 모드 잔여 9개는 그대로다. 사용자 후속 방침대로 남은 9개와 기존 15개의 핵심 관측을 먼저 구현하고 전체 88개 첫 GPU 묶음 준비를 마친다. CPU는 필요한 직접 회귀로 제한한다. 첫 GPU 결과 뒤 실패와 수정 영향 범위를 우선 재검증한다. AWS 비용·크레딧 보호 변경 승인은 없으므로 자원은 생성하지 않았다.
