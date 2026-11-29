## 2026-11-29 — GPU 수집기와 중단 진단 인계

- OBS-11 세션과 공급 기동 12개의 역할별 입력을 점검 ID에 연결했다. 단일 L4 준비 도구는 63개 선택 범위를 유지하고 실제 호출이 허용된 점검을 실행 기록에 남긴다. 소유 요청·소켓 수집기와 SUP-10의 수집 중단 단계도 복원했다.
- PLT-05는 새 정상 호출과 비인증 거부 관측을 수집한다. 권한 회수 뒤 비공개 캐시를 읽는 분기는 보존된 역할 기록을 검증한다.
- M15의 각 판본에서 24개는 실행기를 호출했고 PLT-08은 같은 시도의 증거를 판독했다. 두 판본의 미실행 38개 각각에서 중단 코드는 `REVIEWED_NORMAL_PATH_UNAVAILABLE`였다.

## 2026-11-29 — M15 두 판본 체크리스트 원본 연결

- 공식 M15 보고서와 증거 ZIP, 두 판본 대조표를 대조했다. 선택 126개 RPT→RES→EVD의 Ref·판본·실행 상태·검증 수준·출처·판정을 확인했다. 판본별 완료 25개, `NOT_RUN` 38개, TP2 미선택 6개다.
- CSV에 판본별 실행 상태와 Ref, 보고서 비교 판정을 반영했다. 현행 CheckDef와 바이트가 일치하는 M15 부분 실측 25개를 기존 이력에 더했다. 이전 CSV 77행의 이력 기록과 SUP-08의 부분 실측을 확인했다.
- 보존 원본 대조 명령과 체크리스트 생성기 `--check`를 실행했다. Linux CPython 3.12.3에서 관련 시험 76개가 통과했다.

## 2026-11-28 — PR 306 Linux 회귀 수정

- 일반 실행에서 점검별 결합 진단을 먼저 반환한다. 후보 세대의 대상 핀 검사는 일반 실행과 수동 투영의 진입점에 적용한다.
- 실제 Linux 프로세스 목록 변경에서 감독자의 실행 거부를 확인했다. 감독자 시험은 이 진단을 받을 때만 목록 검증을 다시 시도하고 세대가 추가되지 않았는지 검사한다.
- Linux CPython 3.12.3 집중 회귀 7건과 관련 회귀 230건이 통과했다. 관련 회귀는 pytest 89.98초, 벽시계 90.26초였으며 감독자 회귀를 다시 실행한 5회도 모두 통과했다. 고정 소스 666개를 검증했다.
- 다음 확인은 후속 커밋의 GitHub CI다.

## 2026-11-28 — 소유 환경의 정상 점검과 증거 결합

- 전체 선택 계획에서 실행기 호출, 동일 시도의 증거 판독, 호출 전 보류를 별도로 기록한다. 69개 활성 행 중 단일 GPU 비교 범위는 63개다.
- 소유 SSE와 요청 수명의 LIF-04·03 관측, LIF-05 교체 세대 결합, 공급·기동 정상 증거와 PLT-08 원본 검증을 추가한다.
- Linux 3.12.3에서 직접 영향을 받는 회귀를 확인한다. 보관된 기동·증거 아카이브의 판독 회귀 12건이 통과했다.
- 공용 실행 경로는 통합 검토 대상이다. 실험 배포의 설정과 봉인된 원본은 별도 인계 자료에서 대조한다.

## 2026-11-25 — #305 Linux 회귀 실패 보수

- 첫 통합의 Linux 기본 시험에서 40건이 실패했다. worker shard 수집기의 누락된 모듈 가져오기, 단계별 후보 Pod의 실행 입력 결합, 읽기 경로와 판정 시험을 보수했다.
- PLT-08 보관 자료의 재검증은 원본 실행기의 이름과 판본을 확인한다. 승인되지 않은 실행기 판본은 검증된 관측 범위에 넣지 않는다.
- 두 판본 입력의 실행 전 점검, 실제 실행 및 독립적인 실측은 별도로 기록한다.

## 2026-11-25 — 11월 24일 vLLM 비교 작업 통합

- `1222f931`의 0.30·0.31 비교 입력을 #303까지 반영된 `main`에 통합했다. 저장된 실행의 원본 EVD와 판정 버전을 따라 재검증하고, 새 실행에서는 PLAN 잠금과 요청 입력 파일 검증을 적용한다.
- LIF-04는 실행 직전의 대상 파일을 다시 검증한다. V1 eager TP2 실행 선언은 두 GPU와 가중치 로딩 방식을 실제 Pod 구성과 대조한다.
- 소스 목록과 충돌 해소 내용을 대조했다. 실행 회귀는 Linux CI에서 검증하며 GPU 실측은 수행하지 않았다.

## 2026-11-25 — 엔진 센서 입력의 판본·이미지 및 수집 경계 재검토

- 양쪽 ENV를 비교 작업 기록의 기준·후보 판본 및 이미지와 대조한다. 준비 자산의 세션, 대상 결합, 정책값 형식을 검증하고 두 쪽이 준비된 점검만 J02 실행 범위에 넣는다.
- 페이지 사이에 새 기록 작성자가 나타나면 원본 파일 집합의 변화를 기록한다. 체크포인트를 발행한 작성자의 회전 파일과 독립 작성자를 구분한다.
- 이 변경은 정적 입력과 보관된 기록의 검증을 다룬다. 이번 검토에서 엔진을 기동하거나 GPU 실측을 수행하지 않았다.

## 2026-11-25 — 엔진 센서 6개 점검의 두 판본 입력 결합

- 한 일: 공식 원본(PACK-BASELINE@39)에서 REQ-14·15·16·18·19·21이 양쪽 `UPDATE_CHECK_OUTSIDE_EXECUTION_SCOPE`로 NOT_RUN이었다. 원인을 확인했다. 실행기(`engine_sensor` kubernetes)와 0.30.0·0.31.0 관측 고정값은 이미 있다. 빠진 것은 쪽마다 실제 ENV·target·설치 콜백 세션에 묶은 사례 manifest와 J02 점검별 설정이었다. `tools/engine_sensor_pair_inputs.py`를 더했다.
  - 두 판본이 같은 사례 bytes를 쓰고, manifest는 쪽마다 자기 세션·target·ENV에 묶는다.
  - REQ-19 경계(1024 token 이하·초과)와 REQ-21 재기동 사례를 더했다.
  - J02 선언 조각(`sides.<side>.checks.<점검>.executor`)과 정적 보고서를 쓴다.
  - 판정 방식: `run_binding.effective_values`로 `READY_STATIC`·`MISSING_INPUT`을 판정한다. 기업 정책 값(REQ-16 `required_cache_contexts`)은 채우지 않는다. REQ-15는 Gateway 입력이 필요해 `REQ15_GATEWAY_INPUTS_REQUIRED`로 남긴다.
- 테스트 결과: `tests/test_engine_sensor_pair_inputs.py` 7건을 추가했다. 로컬 실행 금지 규칙에 따라 PR Linux CI 결과로 확인한다(미확인).
- 다음 단계: AWS TP2 양쪽 기동에서 콜백 세션 하나씩 설치(`guard prepare-engine-callbacks --lab-kernel-checks`), target 발견 → 이 도구 → J02 설정 → `prepare-update` → `guard update` 실측. GPU 사용 순서는 Codex 순차 실측과 맞춘다.
- 막힌 것: REQ-15 Gateway 입력. REQ-16 정책 값(기업 또는 EXAMPLE 모의 입력). REQ-21 L4 P2P 부재 시 통신기 비활성 UNKNOWN 가능성(`docs/dev-1/tp2-run-plan.md`).
- AWS 양판본 시도 4회(2026-11-25, `/Users/doha/Desktop/Buyl/byul-claude-engine-sensor-20261125/aws*`): SUP-09 봉인 소스와 이 도구를 썼다. 0.30.0·0.31.0을 `v1-callback`(GPU 1장씩)으로 함께 띄우고 REQ-14·18(CONFIRMED)과 REQ-16(EXAMPLE)을 돌렸다. 매번 정리를 확인했다(stopped·g6.2xlarge 복원). 가동은 약 64분이다.
  1. `update_readiness`가 `executor.keys()`를 부르는데 `EngineSensorExecutor`에 이 메서드가 없었다. 그래서 엔진 센서 점검이 입력과 무관하게 준비 실패로 실행 범위에서 빠졌다. → `keys()`를 더하고 회귀 시험을 추가했다. 이 PR이다.
  2. 수정 뒤 세 점검이 처음으로 실행됐다. 기준은 정상 요청 200·위반 없음이었다. REQ-18은 `full_scope=true`까지 찼다. 그러나 콜백 페이지 읽기가 `CALLBACK_CHECKPOINT_UNAVAILABLE`(잘림)이었다. 기본 준비 자산의 옛 `Sink`는 체크포인트를 쓰지 않는데, 현재 페이지 읽기기는 `capture_id`가 있으면 체크포인트를 요구한다. 그 결과 기준이 ABORTED가 됐고, 후보는 `BASELINE_EXECUTION_FAILED`로 실행되지 않았다.
  3. `worker_shards` 모드는 기동 뒤 기록을 봉인해 같은 진단이 났다. `scoped_runner_consumption` 모드에서는 일부 프로세스(pid 1 포함)의 체크포인트 미응답과 `CALLBACK_CAPTURE_NOT_FINALIZED`가 남았다.
  - 다음: 엔진 센서 콜백 읽기 계약(옛 동기 `Sink` 파일의 체크포인트 적용 여부, 또는 기본 준비 자산의 기록기)을 정한다. 이 묶음은 그 뒤에 다시 실측한다. 실측 설정으로 우회하지 않는다.

## 2026-11-25 — 적용 점검의 보안 판정 통일

- 새 적용 점검의 보안 RES와 RPT는 PASS 또는 사유 태그가 있는 FAIL로 기록한다. API와 화면은 각 측의 태그를 표시한다. 위반 근거가 없는 FAIL은 버전 비교의 회귀 수에서 제외한다.
- 원본 보고서 재생은 기록된 판정 방식과 양쪽·전임 증거 참조를 사용한다. 새 판정에서도 확인된 위반과 독립적인 수집·실행 공백을 함께 보존한다.
- 격리 Linux 플랫폼 API 534건, 웹 268건, 계약 검증 및 웹 빌드가 통과했다. UPDATE 직접 묶음은 233건 통과 및 기존 수락 조작 픽스처 2건의 새 스키마 충돌을 확인해 픽스처를 보완했다. 사용자 지시로 Docker 연결을 중단했으며 최종 UPDATE 직접 재검증 및 전체 회귀 결과는 미확인이다.
- 커밋 `21ed780d`의 GitHub Actions에서 런타임·플랫폼, UPDATE 사전검사·ABI·공용 계약은 통과했다. UPDATE 기본 회귀는 14,755건 통과, 150건 실패, 34건 기존 건너뜀을 기록했다. pytest 740.19초, 부모 741.145초다. 소비 경로에 남았던 기존 보안 기대값을 새 태그 기준으로 보완하고 REQ-20 실행 요약을 저장 판정과 연결했다. [원격 UPDATE 검사](https://github.com/dohashelby/byul/actions/runs/45564585670)
- 후속 `7f8b0437`의 UPDATE 기본 회귀는 14,899건 통과, 6건 실패, 34건 기존 건너뜀을 기록했다. pytest 765.36초, 부모 766.468초다. 플러그인 예외의 과거 직접 판정과 새 PLAN 판정에 각각 맞는 기대값을 적용했다. 슈퍼바이저 소켓 시험은 기존 기한 안에서 수신 시작을 기다리며 연결 거부만 재시도한다. [후속 원격 UPDATE 검사](https://github.com/dohashelby/byul/actions/runs/45566927312)
- 독립 판정 브랜치 `249e95e1`은 UPDATE 전체 회귀 14,905건 통과, 기존 34건 건너뜀을 기록했다. 런타임·플랫폼도 통과했다. [UPDATE CI](https://github.com/dohashelby/byul/actions/runs/45568994304) · [런타임·플랫폼 CI](https://github.com/dohashelby/byul/actions/runs/45568994388)
- #302와의 통합에서 정책 예외 판독과 태그를 사용하는 보안 비교를 함께 연결했다. 양쪽 검토 기록을 보존하고 통합 소스 고정 목록을 다시 만들었다.

## 2026-11-24 — 모델 기록 투영과 검증한 파일 재사용

- 가중치 투영 4→1, 매핑 투영 2→1, 호스트 고정 자산 읽기 4→1을 적용했다. 멀티모달 CPU 프로그램 두 개와 lifecycle 확장 프로필 다섯 개의 조립 바이트를 각각 비교했다.
- 수집 증거의 출처 상한, 중단 상태, 정리 오류 적용을 수행하는 본문 11개를 하나로 모았다. 판단 조건은 각 점검에 남긴다.
- 제출된 runner·supply 기록은 레시피가 검증한 파일 본문을 공유한다. 파일이 교체되거나 검증 이후 새로 나타난 경우를 회귀에 추가했다. 레시피의 파일 확인과 ENV·대상·파일 신원 조건은 유지한다.
- 현재 패키지 소스 해시를 642개로 갱신했다. 기존 생산자 자격과 연결된 나머지 소스는 별도로 확인해야 한다. Linux 회귀와 실환경 시간 측정은 별도 기록한다.

## 2026-11-24 — 고정 기록 리더와 실행 검증 공용화

- 고정 기록 리더 구현 5→1, lifecycle 리더 클래스 11→8, 등록 팩터리 설정 전달 30→1을 적용했다. 호출별 대상·크기·오류·정리·보고 계약과 공개 등록 키를 유지했다.
- 모델 소스 검사, 고정 JSON 읽기, 전송 증거 검사, 사전 설정 및 보존 도우미를 공용화했다. LIF-08 기록 실행기는 동일 준비 기록을 재사용하고, 이월 선정은 검증한 기준 미리보기를 후보와 비교한다.
- 기존 자격 소스와 고정 목록 640개를 대조했다. 경로 교차 거부, 파일 읽기 횟수, 이월 미리보기 조회 수를 확인하는 회귀를 추가했다. Linux CI 실행은 남아 있다.

## 2026-11-24 — 실행기·관측기·수집기 중복 전수 감사

- UPDATE 실행·수집·관측 경로의 정적 대조와 작은 반복까지 포함한 전체 위치를 [감사 목록](docs/EXECUTION_REFACTOR_AUDIT.md)에 남겼다. 첫 변경 묶음과 소스 자격 검증을 동반할 후보, 기존 계약상 유지 항목을 확인했다.
- 본문 비교, 호출부와 소스 핀 대조, Git diff 검사를 수행했다. 후보 적용과 Linux 회귀 실행은 남아 있다.

## 2026-11-24 — 동일 관측 원본의 점검 간 공유

- PLAN의 실행 레시피가 읽고 검증한 공통 관측 레코드 바이트를 해당 측의 점검 실행에 전달한다. 여러 점검에서 바이트가 같으면 JSON 해석을 공유하고, 각 소비자는 원래대로 대상·ENV·세션을 확인하고 별도 증거를 남긴다.
- 같은 레코드를 소비하는 단일 환경 PLT-01·PLT-04 사례에서 레코드 본문 읽기는 5회에서 3회, 해석은 2회에서 1회로 줄어드는 경로를 계수 회귀로 추가했다. 입력이 바뀌면 기존 레시피 검사를 유지하며, 레시피 확인 뒤 변경된 기록도 저장된 해시와 대조해 거부한다. 실시간 프로세스 재수집과 점검별 마운트 검사는 기존대로 수행한다.
- 소스 고정 목록과 diff를 정적으로 검증했다. Linux 회귀 실행과 실환경 경과 시간 측정은 남아 있다.

## 2026-11-24 — 관리형 실행·설정·관측 자산·수집 출력 공용화

- 관리형 업데이트와 단일 검증이 같은 기동·대상 확인·진단 수집을 쓴다. 기준 실패 후 후보 차단, 이미 봉인한 증거 보존, 리소스 해제 불확실 상태는 기존 기준으로 처리한다.
- 기준·후보 설정 해석을 공용화하고 사전 검사에서 해석한 값을 재사용한다. 관측 준비와 로딩은 worker 의존성 10개의 목록과 고정 SHA를 공유한다. 로더는 읽은 파일의 SHA를 파일당 한 번 계산한다.
- 시도마다 누적 결과 하나를 사용한다. 고정 자산 프로파일 10개의 의존성을 준비·자산 목록 확인·로드에서 공유한다. 요청 결합 키는 두 호출이 각각 다시 읽고 같은 읽기·형식 확인을 사용한다.
- 네 수집 명령이 크기 확인, 배타 저장, SHA·바이트 보고, 저장 실패 응답 코드를 공유한다. 기존 자격정보 경계와 첨부 바이트 계약을 점검하는 단언, worker 의존성 변조 회귀를 추가했다.
- 기준 커밋 대비 중복 위치와 소스 고정 목록 632개를 정적으로 대조했다. 변경된 제품 소스 7개의 해시를 갱신했다. Python/Linux 회귀 실행과 경과 시간 실측은 남아 있다.

## 2026-11-24 — 고객 시연 전 실행·증거·인수 계약 보수

- 한 일. 저장한 PLAN과 일반 업데이트를 같은 조정기로 연결했다. 기준과 후보는 한 시도 ID와 PLAN 잠금 아래에서 실행한다. 수집한 증거와 고정 판정 시각을 보고서에 남기고 다른 시도의 증거를 비교하지 않는다. 중단 시도는 시험을 다시 수행하지 않고 봉인 증거를 복구할 수 있다.
- 저장·인수. 정확한 객체 관계와 첨부를 확인하고 복원 DB는 읽기 전용으로 검증한다. 보고서의 정확한 판본을 지정해 해당 증거·진단과 재판정에 필요한 이력만 반출할 수 있다. 웹은 보고서 판본·해시, 등록 정책, 각 측의 실행 상태와 자료 등급을 표시한다. 관련 변경에서 출처 사전 검사·회귀·설치 확인이 빠지면 CI 승인 상태를 실패로 처리한다.
- 실행 비용. Kubernetes 외부 프로브와 Gateway가 같은 Namespace를 사용하는 성공 경로에서 전송당 kubectl 호출을 15회에서 13회로 줄였다. 전후 Namespace와 각 Pod 세대 검증은 유지한다. PLT-12는 파일 리더의 검증된 해시를 사용해 정상 수집에서 측당 SHA-256 재계산을 2회 줄인다. 호출 횟수는 코드와 회귀 조건으로 계산했고 경과 시간은 미측정이다.
- 검증. 웹 TypeScript, 프로덕션 빌드 및 Vitest 245건을 확인했다. Diff 검사와 CI 경로·필수 job·skip 동작의 셸 검사를 수행했다. Python/Linux CI와 승인된 GPU 실증은 남아 있다. 적용할 추가 관측·접근 범위는 고객 시연 시 확정한다.

## 2026-11-24 — 준비 오류 일괄 표시와 실행 입력 조회 재사용

- `prepare-update`는 공통 선행 조건을 확인하고, 기준·후보의 독립적인 점검 입력 오류를 환경·점검 ID와 함께 한 번에 표시한다.
- `run_plan` 호출 안에서 검증한 ENV·POL 객체를 공유한다. 실행기 소스로 먼저 읽은 설치 파일도 다음 검증에서 바이트가 같을 때 SHA를 재사용한다. 실행 경계마다 파일 목록과 바이트를 새로 확인한다.
- 웹 준비에서 이미 생성된 ENV·POL·출처 사본은 해시 확인만 수행한다. 실행 직전에는 현재 호스트와 보존 입력을 확인한다.
- 기준·후보 동시 오류, 정확한 저장 참조 조회 횟수, 설치 파일 변경·심볼릭 링크 교체, 웹 입력 사본 쓰기 횟수에 대한 회귀를 추가했다. 소스 핀과 변경 diff를 셸에서 대조했다. Linux CI와 실행 시간 실측은 남아 있다.

## 2026-11-24 — OBS-01 Gateway 재감사의 독립 결합 유지

- 단일 allowed actor 모드에서 준비 인덱스에 기록 핀을 빼고 외부 기대값도 주지 않으면 재감사를 거부한다. 기존 두 actor 입력은 종전 형태를 유지한다.
- 핀 전체 제거와 독립 핀 제공 회귀를 갱신했다. 변경은 오프라인 감사 도구에 한정되며, 다음 검증은 Linux CI다.

## 2026-11-24 — OBS-01 보관 Gateway 정상 행의 actor 결합

- 기존 Gateway 스냅샷에서 보관된 정상 최종 행의 allowed actor를 사용한다. 입력한 denied actor가 있으면 원래와 같이 고정하며, 승인 이벤트 정책과 나머지 OBS-01 분기의 두 actor 요건을 보존한다.
- 부분 actor와 원본 인덱스 바뀜 회귀를 추가하고 소스 핀 650개를 정적으로 대조했다. 다음 검증은 Linux CI이며 현재 대상의 승인 actor 및 소유 근거는 별도다.

## 2026-11-24 — 부분 범위 준비와 보관 Gateway 기록의 결합

- 명시한 Kubernetes 부분 범위에서 포함·제외 ID와 정적 준비 상태를 보고한다. 보관한 Gateway 최종 기록을 변환할 때 원래 실행과 일치하는 행만 받는다.
- 준비 설정 오류와 보관 기록의 실행 불일치 회귀를 포함했다. 네 변경 파일과 소스 핀 650개를 정적으로 대조했다. Linux CI 검증과 실제 실행 승인은 별도다.

## 2026-11-24 — OBS-05 사용 보고 수신 근거 분리

- 기존 수신 기록이 유지되고 새 수신 행이 확인된 경우에 보고 수신을 기록한다. 별도로 검증된 로컬 필드는 보존한다.
- 무수신·수신 기록 교체 회귀를 추가했다. 정적 검사와 소스 핀 650개 대조를 마쳤다. 다음 검증은 Linux CI이고, 실제 사용 보고 정책과 수신지 승인은 별도다.

## 2026-11-24 — 정상 기동과 기록 접근의 선언 파일 검증

- LIF-01 정상 기동과 OBS-06 봉인 기록 접근에서 사전검사와 실행에 같은 제한된 파일 읽기를 적용했다. 검증 뒤 심볼릭 링크로 바뀐 선언을 수집 전에 거부하는 회귀를 추가했다.
- 변경 파일 네 개와 검토 소스 핀 650개를 정적으로 대조했다. 이 후보의 Linux CI는 아직 실행하지 않았다.

## 2026-11-24 — stream·release variant 공용 fixture 분리

- 외부 임시 디렉터리, writer, 봉인된 lifecycle 기록을 공용 fixture로 옮겼다. stream과 release variant 시험은 `conftest.py`에 등록된 이름을 요청한다. 기존 시험 모듈에서 가져오는 fixture 이름은 동일한 테스트 범위에서 계속 사용할 수 있다.
- 기존 시험의 사례, 검증 조건, ABI 선택과 기록 생성·정리 동작을 정적으로 대조했다. Linux 회귀 실행은 남아 있다.

## 2026-11-24 — 실행 레시피 파일 해시 재사용

- 레시피를 검증할 때 같은 경로의 SHA-256을 한 번 계산한다. 한 `run_plan` 호출 안에서 설치 소프트웨어 파일 목록과 바이트를 매번 새로 읽고, 이전 바이트와 같은 파일의 SHA만 재사용한다.
- 진입 시점과 각 점검·환경 직전의 검증을 유지한다. 기존 레시피 다이제스트, 요청 대상 변조, 같은 크기·수정 시각의 소프트웨어 변조, 파일 추가·삭제, 완료된 기준 EVD 보존에 대한 회귀를 추가했다. Linux 시험과 실행 시간 실측은 남아 있다.

## 2026-11-24 — 준비 검사의 점검별 설정 일치

- 지원 범위 평가가 `[check_config.<CHECK>]`를 반영한다. 외부 준비의 지원 평가와 실행기 검증은 환경별로 해석한 점검 설정을 공유한다. 관리형 실행기 검증은 역할 기본값을 넣은 뒤 점검별 설정을 적용한다.
- REQ-09의 baseline·candidate 예산 차이와 J02 입력 검사, 관리형 예산 오류와 잘못된 설정 형식에 대한 회귀를 추가했다. 소스 핀·검토 영수증을 갱신했고 실행 검증은 Linux CI로 남겼다.
- 첫 Linux 전체 실행에서 선택 필드 `collection_profile`이 없는 점검 정의 8건이 실패했다. 기존 정의에서도 선택 필드를 안전하게 조회하도록 보수했고 같은 회귀를 다시 실행한다.

## 2026-11-23 — vLLM 릴리스 관측 자산 선언 통합

- 호스트 수집기의 `/29` stream, `/30` profiler, `/34` rank 준비와 로드에서 같은 의존 자산 이름·SHA를 참조한다. 배포 센서 원본과 관측 프로파일 계약을 유지한다.
- 세 프로파일의 준비·로드 왕복, 누락·초과 자산, 실제 바이트 불일치, 매니페스트 SHA를 다시 기록한 변조에 대한 회귀를 보강했다. 준비 단계의 키 판독기 오류 구분을 별도로 검사한다.
- 기존 검토 절차에 따라 호스트 수집기 소스 SHA와 검토 영수증을 갱신했다. Linux CI에서 확인할 범위는 소스 핀과 회귀 시험이다.

## 2026-11-23 — Linux 핀·프로파일 사전 검사

- 한 일: 기존 전체 CI와 병렬로 `update-preflight`를 추가했다. 소스 목록과 검토 영수증, observer ABI 소스 핀, lifecycle 의존 핀과 프로파일·스키마·관측 지점 충돌을 한 번에 보고한다. 새 작업은 진단이며 기존 필수 `update-ci-ok`와 검토 절차를 유지한다.
- 검증: 워크플로 YAML·경로 필터를 파싱해 기존 작업과 필수 게이트가 그대로임을 대조했다. 셸로 원본 목록의 577개 파일 해시, observer ABI 소스 핀과 일치하는 검토 영수증을 확인했다. 여러 오류의 일괄 출력 회귀를 추가했다.
- 다음 단계: Linux PR CI에서 사전 검사 실행과 회귀 결과를 확인한다. 로컬 Python·pytest 실행과 원격 CI 실행은 하지 않았다.

## 2026-11-18 — #292 병합 뒤 0.30.0 → 0.31.0 A-1 입력 전환

- 작업지시서 정본을 0.30.0 기준·0.31.0 후보 V1으로 전환했다. 후보 amd64 manifest와 부모 index 원문의 SHA-256을 재확인했다. 기동 profile에는 인계 템플릿에 있는 기동 데이터만 추가했다. 기존 GPU HTTP 거부·관측기 자격과 과거 증거는 각자의 정확 신원으로 추적한다.
- J02 사양에 실행기 표가 없으면 양쪽에 등록된 Kubernetes 구현을 채운다. 입력 검사는 정적 준비 상태를 남긴다. 명시적 실행기 표와 과거 rank 준비물의 원 신원을 회귀 시험에서도 고정했다.
- `6d0821c2` Linux Runtime CI는 성공했다. UPDATE 기본 회귀는 14,819개 통과와 11개 실패를 기록했다. 실패는 SUP-08 파일 감사 시험에 남은 이전 기동 선택 전제였다. 수정한 시험은 이번 두 V1 판본과 EXAMPLE 환경 선택자만 사용한다. 수정 커밋의 CI 결과는 별도로 확인한다.
- 같은 POL의 후보 적용 범위, 새 AWS 세션, 양쪽 실환경·원 자료 결합은 남아 있다. [A/B 개발지시서](docs/WORK_ORDER_VLLM_030_031_AB.md)

## 2026-11-17 — 메인 세션 LIF11 호스트 GPU PID·장치 참조 수집과 원 증거 연결

- 한 일: 기존 containerd 이미지/task/커널 루트 마운트 증거를 재사용해 host PID1 anchor와 worker PID/NSpid/시작 시각/UID/namespace를 연결했다. NVML의 UUID/minor/사용 PID와 모든 host PID의 장치 FD를 제한 범위에서 대조한다. pidfd 생존 검사, 전후 NVML 조회, 고정 바이너리 bytes/소유권/불변성, PID·FD·출력/시간·시계 검사를 포함했다. 빈 compute 조회의 상속 FD·다른 GPU 작업·PID 재사용·부분 관측을 구분한다. GPU/요청/비밀 내용은 읽지 않는다.
- 제품 연결: LIF11의 node_gpu_processes opt-in으로 전후 원 packet/선택 GPU 비교가 EVD artifact→RES/RPT→반출/복원에 남는다. 소유자·노드 교체나 뒤늦은 수집 실패 시 이전 관측은 보존하고 완료/전체 회수로 올리지 않는다. 기존 동작·정책·judge·기한·제외는 유지했다. 새 실행기 종류나 의존성·runtime/contracts 변경은 없다.
- 시험: Linux CPython3.12.3, source7b37 관련/불변식386 통과·기존1 deselected(pytest115.53초·부모116.317초), 최종 구성·변경 조회 거부와 기존 B GPU 부분 관측92 통과(14.44초·부모15.142초). 묶음은 중복되어 합산하지 않는다. 이전 sourceaf48 관련305 통과는 별도 이력이다. 기존 공개 head70c04864의 CI20개는 모두 성공했으나 이 새 소스 전체 통과로 이월하지 않는다.
- 최종 배포 bytes: Git LF 정규화 전후 차이가 있던 새 runtime source 파일을 LF로 통일했다. 최종 source8dfa30dd의 관련·불변식289 통과·기존1 deselected(pytest20.76초·부모21.577초). source7b37의386/92는 정규화 전 이력이며 합산하지 않는다. 603개 핀은 Git staged bytes까지 대조한다.
- 보존: 입력 SDK 생산자5c9e6a5c와 제한 범위 등록은 그대로이며, 새 GPU 수집기의 실제 GPU 자격/등록·전체 그룹/GPU 해제·다음 정상 세대는 미완료다. 원래 byul-ma9의 HEADa4c994f6·스테이징 DECISIONS/PROGRESS는 변경하지 않고 공개 PR 사본과 별도 Linux clone/env에서 작업했다. 새 AWS 자원/비용을 발생시키지 않았다.
- 다음 작업/막힌 것: 새 수집기의 실제 GPU 자격, native rank 탐지·통지·회복과 SUP04·PLT01/04·REQ08/09 전체 관측, 항목별 fresh 입력과69개 원 실행/보고서가 남아 있다. PID/장치 참조 부재를 전체 메모리 회수나 보안 PASS로 표시하지 않는다.

## 2026-11-17 — 정체 해제 누락의 명시적 부분 수집·단일 판본69개 입력 점검

- 한 일: 기존 엄격 RPC 투영은 그대로 유지하며, 통신 정체의 적용 원 사건·queue·HMAC·제품 결합·해제 요청/nonce/기한과 클라이언트가 검증되었지만 원 해제 사건만 없는 경우를 명시적으로 부분 수집할 수 있게 했다. 해제가 없으면 fault_released를 만들지 않는다. 변조·잘못된 해제·다른 장애 종류를 이 경로로 받지 않고, rank 생산자 미등록·원본 불완전·실행 미자격 상태를 유지한다. 새 GPU 실증이나 rank 등록 결과가 아니다.
- 입력 연결: tools.mvp_live_readiness --side로 작업지시서의 선택된 한 쪽69개를 준비 점검한다. 다른 쪽 입력을 조용히 제외하지 않고 거부하며, 기존 두 쪽138개 동작과 파일 해시/ENV/정책/target 결합을 유지한다. 파일 결합이 유효해도 실제 대상 검증·실행은 false, 결과는 null이다.
- 시험: Linux CPython3.12.3, sourceb894의 rank 관련/불변식292 통과·기존1 deselected(pytest28.63초·부모29.666초), 최종 잘못된 해제 거부·원 엄격 계약29 통과(6.66초·부모7.583초), 입력 준비 관련/불변식219 통과·기존1 deselected(24.86초·부모26.196초). 묶음은 중복되어 합산하지 않는다. 기존 시험 assert/기대값/제외 조건은 변경하지 않았다. 새 전체 기본 suite는 PR의 정확 head에서 CI로 확인한다.
- 소스 경계: 고정 소스 변경은 RPC 투영·rank 공통 생산자2파일이다. 기존 입력 SDK의 정확 생산자5c9e6a5c와 제한 범위 등록이 유지되는 거부 경계 시험을 포함했다. 새 랭크 생산자는 여전히 미등록이다.
- 다음 작업/막힌 것: 새 정체 부분 경로의 실제 GPU 검증, native 탐지·통지·그룹 회복, SUP04·PLT01/04·REQ08/09 전체 관측과69개 실제 입력/실행/원 보고서는 미완료다. 과거 원본·실제 FAIL/UNKNOWN·정책·판정·기한은 보존했다. 기존 GPU 세션은 종료됐고 새 AWS 자원을 만들지 않았다.

## 2026-11-17 — 사용자 요청에 따른 중간 Draft PR 스냅샷

- 범위: vLLM 0.30.0 관측기 구현·현재 요청 연결·실제 GPU 자격 확인까지의 변경을 별도 사본으로 고정한다. 69개 전체 실행과 원본 EVD→RES→RPT는 미완료이며, 이 PR은 진행분 검토용이다. 메인 작업의 브랜치·스테이징·실행 중인 전체 회귀 사본은 변경하지 않는다.
- 자격: 입력 생산자 `5c9e6a5c`의 HTTP 입력 원 호출/반환/거부 및 현재 요청 연결 범위만 등록했다. 등록 원본 receipt와 실제 SDK bytes를 보존했다. 판정 기준·정책·기존 실패·UNKNOWN·원 시험 기한을 완화하지 않는다.
- 확인: source4708 입력/등록/불변식221 통과(10.29초, 부모10.977초), sourcee61c rank 관련250 통과(13.64초, 부모14.016초). source4708 전체14,265 통과·실패0·기존34 skip·14 warnings(pytest1921.76초·부모1925.084초), 고정 소스·시험·dependency bytes 유지 확인. 기능 커밋0834e254의 PR CI20개도 통과했다. 이 후속 커밋은 진행 문서만 갱신한다.
- 실측·정리: 네 장애를 독립 주입했고 지연 재시험의 정상/장애 명령이 모두0으로 종료됐다. rank의 전체 탐지·통지·복구 자격과 등록은 미완료다. 최종 반출1379개 파일의 크기/SHA 대조 후, 새 J02 인스턴스 종료·볼륨/보안그룹 삭제가 2026-11-17 17:27:47 KST에 확인됐다.
- 다음 작업: SUP04, PLT01/04, LIF08/11, REQ08/09의 전체 관측 범위, 항목별 실제 입력·남은 생산자 자격/등록, 69개 제품 경로 실행과 원본 보고서. 진행 중인 메인 작업에서 계속 다룬다.

## 2026-11-17 — J02 실제 입력 관측기 재자격·제한 범위 등록, 네 장애 주입과 지연 재시험

- 한 일: 사용자 승인 $20·최대2시간의 새 J02에서 정확 이미지·Python3.12.3·OPT125m·TP2를 대조했다. worker 기존 생산자 cf9474e6을 다시 확인했다. native input 정상/거부·8파일15함수 bytes·소스 변조 거부·기록 누락·현재 요청5개 연결을 실제 GPU에서 확인했다. 호스트 root/대상 UID1000 경계와 boot ID 원문/strip 해시 대조를 보수했고 원 실패를 보존했다.
- 새 자격·등록: delay actor가 정지 중 실제 종료된 원 pidfd를 재개하려다 사실 수집을 잃던 경로를 수정했다. 같은 pidfd의 종료와 정확 generation 오류일 때만 미재개로 남기고 원 적용·클라이언트 사실을 보존한다. alive/다른 오류·source/UID/HMAC 검사는 유지했다. SDK가 바뀌어 새 GPU 검증을 수행했으며 생산자5c9e6a5c를 HTTP 입력 원 호출/반환/거부와 현재 요청 연결 범위로만 등록했다. 원본 receipt의 false 플래그는 수정하지 않았고, 자격 데이터의 정확 bytes/SHA와 검증 반출 SHA를 별도로 묶었다.
- 장애 실측: 지연·SIGKILL 종료·원 예외·응답 큐 정체를 독립 Pod에서 각각 주입했다. 종료/예외의 UID 경계 수정 후 원 기록을 새 장애 없이 부분 공통 입력으로 변환했다. 정체는 원 CONTROL_STALL과 클라이언트500은 있지만 원 CONTROL_RELEASE가 없어 엄격 변환이 거부했다. 수정 후 새 지연 세대는 정상/장애 명령 모두0, 원 Future timeout과 HTTP500 송신/EOF 및 선택 Pod UID 부재를 확인했다. 인과/전체 rank/탐지/상위 전달/복구 자격·rank 등록은 여전히 미완료다.
- 시험: Python3.12.3의 rank 관련250 통과·기존1 deselected(pytest13.64초·부모14.016초), 등록·입력·불변식221 통과·기존1 deselected(pytest10.29초·부모10.977초). 외부 실행/정리 도구의 별도 사본98 통과(pytest0.88초·부모1.203초). 최신 source4708 전체 회귀: 14265 passed, 34 skipped, 14 warnings in 1921.76s (0:32:01); 부모 1925.084초. 고정 소스·시험·dependency 유지 여부는 원 summary를 따른다.
- 반출·정리: 최종 ZIP e3864ce6의1379개 원 파일을 크기/SHA로 검증했다. 새 GPU/볼륨/보안그룹만 종료·삭제 확인했다.
- 다음 단계/막힌 것: SUP04·PLT01/04·LIF08/11·REQ08/09 전체 관측 범위와69개 실제 binding/등록/원 EVD→RES→RPT가 남아 있다. 기존 실제 FAIL·UNKNOWN·정책·판정·시험 기한은 유지했다. 이 단계는69개 전체 완료·보안 PASS·완료 PR·영상이 아니다.

## 2026-11-17 — 입력 관측·닫힌 원 기록·현재 요청 연결 제품 통합(GPU 미실행)

- 한 일: .30 실제 설치8파일·15함수를 데이터로 고정하고 원 요청/ASGI root→원 validator의 호출·반환·원 예외 위치를 연결했다. 요청/토큰/출력/예외 문구·property는 읽지 않는다. 별도 private package, 기존 sitecustomize 보존, 정확 보조 코드 대조, 닫힘·fsync 후 비덮어쓰기 link 공개와 HMAC/순서/호출 쌍 검증을 연결했다.
- 실제 입력 연결: opt-in 전송이 새 요청 ID를 명시적으로 선언하고 한 번만 사용한다. 원 전송의 body/path/범위 거부는 그대로 적용한다. 고정 `python -I -S` 읽기로 source assets·live PID/start/UID/namespace를 확인하고 전후 target/시계/원 기록과 현재 요청 구간을 대조한다. 잘못된 기록은 로컬 저장 전에 거부한다. 수집 실패 시 이전 관측을 보존하고 완료/MEASURED를 유지하지 않는다.
- 시험: source298f217b의 관련·불변식288 통과·기존1 deselected(pytest6.64초·부모6.961초). 최종 sourcef3490244의 원본 보존·변조/세대/시계 거부·독립 private helper 시험57 통과(pytest2.18초·부모2.453초). Python3.12.3, 실제 엔진 import/기동·GPU 실행은0이다. source590의 과거 전체14,186 통과를 새 source 전체 통과로 이월하지 않는다.
- 전체 회귀: 최종 sourcef3490244에서14,243 통과·실패0·기존34 skip·14 warnings(pytest1021.56초·부모1022.848초). Python3.12.3, 고정596개 소스·시험·dependency bytes가 유지됐다. 원래 tsc에서 실행했고 커널 설정을 바꾸지 않았다. GPU 실행 결과가 아니다.
- 다음 단계/막힌 것: 현재 source 전체 CPU 회귀 관문은 통과했다. 이 제품 관측은 아직 미등록·미자격 후보이며 원 입력의 실제 소비를 증명하지 않는다. REQ09의 전체 text/chat/token·해당 embedding/mask/offset 범위, REQ08 실제 소비와 LIF08/11·SUP04·PLT01/04 및69개 실제 binding/자격/등록/원 실행은 미완료다. 기업 정책·정본 판정·기존 실패/실측/자원은 변경하지 않았다. 새 GPU 비용 승인도 없다.

## 2026-11-17 — 승인된 WSL 시계 임시 비교·전체 회귀 완료, 원복 확인

- 한 일: 사용자 승인에 따라 `tsc`에서 `hyperv_clocksource_tsc_page`로 임시 전환했다. 부모 EOF/최대 2시간 원복 감시를 유지했고, 시험 종료 후 부모와 guardian·별도 모니터로 원래 `tsc` 복구를 확인했다. 영구 설정·사용자 앱·GPU 자원은 변경하지 않았다.
- 시험: Python 3.12.3, source590126b3에서 실패 두 경로 관련24 통과(pytest34.87초·부모35.409초), 전체14,186 통과·실패0·기존34 skip·14 warnings(pytest1347.48초·부모1349.143초). 고정588개 소스·시험·dependency bytes와 원 단언·기한·기존 제외 조건을 유지했다. 모니터25,118표본에서 인접 비중첩 wall/monotonic 차이 최대0ns를 관측했다. 과거 실패 원본은 보존하며 TSC 자체가 원인이라고 확정하지 않는다.
- 입력 관측 초안: 원 예외의 traceback/code 위치로 직접 raise 여부를 구분하되 예외 문구·property·요청 내용은 읽지 않는다. 설치 CodeType·소유 대역과 거부/원복 시험을 포함한 별도 사본94 통과(pytest1.99초·부모2.715초). 제품 통합·실제 엔진 실행·관측기 등록은 아니다.
- 다음 단계/막힌 것: 전체 CPU 회귀 관문은 통과했으나 69개 실제 GPU 실행은 미완료다. SUP04·PLT01/04·LIF08/11·REQ08/09의 전체 범위와 실제 binding·자격·등록이 남아 있다. J01은 종료됐고 새 GPU 비용 승인은 없다. 새 자원·전체 실행 보고서·완료 PR을 만들지 않았다.

## 2026-11-17 — core 소스 의존성·다음 실증 실행 절차 보완, 전체 회귀 간헐 실패 조사

- 한 일: .30 core의 execute_model은 MP/SchedulerOutput, Future.result는 MP 원본만 요구하도록 판본 데이터를 보수했다. worker의 네 소스 검증·장애 자격은 유지했다. 정확 설치 CodeType을 대역으로 실행한 core/관련72 통과(3.22초·부모3.782초), 추가 ABI72 통과(3.60초·부모4.218초). 현재 source590126b3은 GPU 자격·rank 등록 완료가 아니다.
- 전체 회귀: 직전5de20378은14,183 통과/실패0/기존34 skip(pytest3513.34초·부모3516.178초). 현재590126b3의 첫 전체는14,185 통과/실패1/기존34 skip(pytest1866.18초·부모1869.246초). 진단을 추가한 후속 전체는14,184 통과/실패2/기존34 skip(pytest1888.34초·부모1891.16초). 고정 소스·시험·dependency bytes는 각 실행 중 유지됐다. keepalive의 원 소켓 재사용은 확인됐지만 wall/monotonic 약509.291ms 불일치로100ms 시계 관문이 올바르게 거부했음을 원 packet으로 확인했다. TSC 자체가 원인인지는 미확정이다. egress attachment 사례는 별도22개 직접 시험에서 통과했으나 전체 실행 실패 원인은 미확정이다. 원 단언·기한은 AST 대조로 보존했고, 실패 시 원 packet/stderr·EVD만 추가 출력한다. 원본 실패/JUnit/로그를 유지하며 전체 통과·수정 완료로 표시하지 않는다.
- 다음 실증 준비: 정상 TP2 원 반환과 native Future/HTTP EOF 사전검사, UID1000·새 Pod 네 장애, 운영자 삭제 전 socket/SHM·GPU 메타데이터, 생성 기록 기반 조기 실패 정리와 API UID 삭제 조건을 별도 초안으로 만들었다. 제품 결합 파일은 닫힘·fchown/fsync 후 비덮어쓰기 link로 공개한다. 별도 소스 사본의 실제 파일 경쟁/소유 stub 자식·대역 API/승인·소스·예산·소유권 거부62 통과(1.34초·부모1.776초). 생성 스크립트의 GPU/Kubernetes/AWS 실행 결과가 아니다.
- 현재 한계:69개 factory 존재와 정책5개 런타임 규칙을 확인했으나 새 전체 실행의 항목별 실제 binding은0개다. LIF08/11·PLT01/04·REQ08/09·SUP04의 알려진 범위 공백과 나머지 입력 결합을 유지한다. J01 worker 생산자 cf9474e6의 자격·제한된 원 PASS/FAIL/UNKNOWN은 보존하고 전체 소스 자격으로 확대하지 않는다. 별도 J02 제어기는 미승인·미실행이며 AWS 조회 인증이 만료됐다. 새 비용·GPU 생성·완료 PR은 하지 않았다.
- 입력 관측 초안: 실제 .30 설치 소스13지점을 코드 실행 없이 검토했다. HTTP/ASGI 요청 지문을 원 길이·토큰 validator 반환/예외에 결합하는 별도 초안을 작성했고, 내용/property/예외 문구 trap·동시/스레드·닫힌 root·다른 중첩 요청 거부와 실제 설치 CodeType/소유 대역 시험을 보완했다. 원복 준비를 포함한 별도 사본86 통과(1.14초·부모1.599초)이며 제품 통합·GPU 실측·등록으로 표시하지 않는다. WSL 공통 시계 소스 임시 비교는 부모 EOF/만료 원복과 외부 값 보존·source 불일치 거부를 준비했지만 사용자의 별도 승인을 기다린다. 실제 커널 시계는 변경하지 않았다.

## 2026-11-16 — 소유 namespace 자원·지연 Future·원 HTTP 전달 관측 보완(실제 GPU 미실행)

- 한 일: PID/start/namespace가 결합된 socket·공유메모리 FD와 mmap 참조를 읽고, 선택 FD가 사라져도 다른 프로세스의 잔존 참조를 보존한다. 관측자 자신의 FD 디렉터리를 닫기 전에 stat하도록 보수했다. LIF11의 `namespace_resources=true` 경로는 고정 stdlib 프로그램·원 Pod/CID/restart·시계·닫힌 수집을 요구하고 증거 artifact에 원 packet/비교를 남긴다. 전체 GPU/그룹 회수는 계속 false다.
- 원 RPC: 비동기 RPC가 반환한 실제 Future에 약한 참조만 두고 원 요청 HMAC·원 호출·객체·세대를 연결한다. Future.result의 원 반환/예외를 보존하며 메시지/출력 원문은 읽지 않는다. native ASGI 두 원 send 함수의 정확 설치 bytes/body를 고정해 응답 시작·최종 body 송신 반환과 actor EOF를 별도로 대조한다. 부분 송신 사실은 보존하고 장애 인과·탐지·복구·그룹 자격을 추정하지 않는다. 현재 rank/common 생산자는 미등록이다.
- 시험: namespace 관련106 통과(source b107,55.76초·부모56.418초), 제품 EVD→RES→RPT/export/restore 4 통과(source e181,5.55초·부모5.831초), 추가 ABI44 통과(7.15초·부모7.399초). Future/관련108 통과(source a561,9.66초·부모9.928초), 닫힌 snapshot 변조9 통과(1.27초·부모1.482초). 현재 source5de20378의 native HTTP/관련122 통과(5.10초·부모5.421초), 추가 ABI138 통과(11.24초·부모11.657초). 일부 묶음은 중복이며 합산하지 않는다. 실제 엔진/GPU 시험 수로 세지 않는다.
- 전체 회귀 미완료: a561 원 실행은94%에서 F/E 이후 WSL 종료로 상세/JUnit/부모 요약이 남지 않았다. 소스·시험·runtime/contracts dependency bytes가 유지됐음을 재확인했고 원 로그 SHA와 interruption 기록을 보존했다. 당시 C:119MB를 관측했으나 종료 원인은 미확정이다. 전체 통과를 주장하지 않으며 현재 소스에서 worker1로 다시 실행한다. 시험/단언/기한/기존 제외 조건은 완화하지 않는다.
- 다음 단계/막힌 것: 실제 네 장애와 새 원 관측 자격·정확 등록, native 탐지와 전체 kernel/GPU 회수·다음 정상 세대, SUP04 전체 공급물/변경 관문, PLT01 전체 권한, REQ08 실제 재사용·REQ09 선언된 text/chat/token 범위와69개 실제 결합·실행·보고서가 남아 있다. J01 원본과 종료·반출 증거는 유지하며 새 GPU 승인은 없다. 영상/.31 비교/자동 병합/완료 PR은 현재 결과에 포함하지 않는다.

## 2026-11-16 — 선택 응답 큐의 통신 정체 경로와 PID 1 감독자

- 한 일: .30 설치 원본 `WorkerProc.enqueue_output`와 `MessageQueue.enqueue`를 고정하고 동기 응답 게시의 원 부모 frame/object·요청 HMAC·동일 queue/SHM 결합을 구현했다. 출력 인자나 shared-memory 내용은 읽지 않는다. 새 ARM/target /3은 사전 제품 결합과 정상 대조의 queue object/커널 SHM 지문을 요구한다. READY와 별개의 CONTROL_STALL 원 사건을 요구하고, 덮어쓰지 않는 별도 release 파일과 원 사건으로 해제를 확인한다. SIGSTOP 지연과 통신 정체를 구분한다.
- 시험: source36b1d754의 관련450 통과·기존1 deselected(pytest26.87초·부모27.512초), 격리 자식의 원 제어/공통 변환을 포함한 별도16 통과(2.39초·부모2.822초, 앞 묶음과 일부 중복), 설치 bytes/함수 고정2 통과(0.19초·부모0.404초), 추가 ABI3.12.8 79 통과(2.67초·부모3.027초). 원문/값 접근 trap·잘못된 queue/제품 결합·source ack 누락/변조·READY만의 활성화 거부를 확인했다. 공통 입력은 계속 미등록/불완전이며 탐지·상위 전달·복구를 추정하지 않는다.
- 관측 유지: worker 사망으로 engine PID 1이 끝나 수집기까지 죽는 것을 피하도록 소유 lab의 engine child를 보유하는 `tools/owned_engine_holder.py`를 추가했다. source/PodUID/CID/restart 결합 후 한 번만 기동하고 자동 재기동·live worker 신호·자원 제거를 하지 않는다. 시험 소유 stub 자식만 사용한12 통과(0.81초·부모1.567초); GPU는 실행하지 않았다. 새 준비 스크립트는 holder 원 bytes의 별도 SHA와 검토한 `--no-async-scheduling`을 고정한다.
- 다음 단계/미완료: 실제 GPU의 새 qualification·등록·4종 장애, 원 탐지/상위 전달, 전체 kernel/GPU 자원 회수·재기동과 나머지69개 실행을 계속한다. 새 source를 GPU 실측으로 표시하지 않는다. J01 종료·보존 원본과 비용 경계, 영상/.31 비교/자동 merge 제외는 그대로다.

## 2026-11-16 — J01 실측 반출·정리와 최신 main 관측 프로필 충돌 보수

- 한 일: main `a4c994f6`까지 fast-forward하고 기존 staged/unstaged 작업과 두 backup stash를 보존했다. 최신 기준 stream /33과 .30 rank /33의 신원 충돌을 실제 전체 회귀로 확인했다. 새 rank는 /34로 분리하고 중복 profile/schema 로딩을 거부한다. 기존 /33 stream과 J01 원본은 바꾸지 않는다.
- 정상 대조: 실제 반출 메타데이터를 회귀 fixture로 보존하고 선언된 TP worker 각각의 원 RPC CALL/RETURN·부모 frame/object·요청 HMAC·PID/start·시각을 대조한다. 새 GPU 준비는 이 대조를 명시적으로 요구한다. Python RPC 반환과 GPU 완료·그룹 인증·장애 탐지·복구를 구분하며 후자는 계속 미확인이다.
- 테스트 결과: 통합 소스 ce78fa63 전체 14,015 passed / 8 failed / 기존34 skipped, pytest1173.25초·부모1175.131초. 여덟 실패는 /33 충돌 경로다. 보수한 f43fcf14 직접475 passed·기존1 deselected(29.92초), 추가 ABI3.12.8 73 passed(1.94초·부모2.591초). 이번 보수 뒤 전체 suite를 새로 통과했다고 표시하지 않는다. worker 등록 소스 cf9474e6는 그대로다.
- 실제 GPU: J01 고정 .30/Python3.12.3 worker 정상·부정·누락·자산/이미지 source 불일치 확인과 정확 등록을 마쳤다. 실제 RPT `RPT-01M7J081BJFVQJHR4S9SYYBP7C`는 선택3개(PLT01 FAIL / PLT04 PASS / SUP04 UNKNOWN), 나머지66개 미선정이며 EXAMPLE/비공식이다. 실제1초 SIGSTOP/SIGCONT와 HTTP200은 반출했으나 공통 rank 입력은 미지원·불완전이고 네 장애/탐지/상위 전달/복구 완료가 아니다.
- 자원/반출: 최종 ZIP451파일의 모든 member SHA 검증과 native bundle84파일 복원을 마쳤다. 신규 인스턴스는 11:28:20Z 종료, 신규 EBS·SG 부재를 API로 재확인했다(최대97.72분). $6 예비분 포함 보수적 추산은 $17.12이며 확정 청구액이 아니다. 기존 자원은 변경하지 않았다. [실제 범위](docs/gpu-j01-20261116/session-outcome.json).
- 다음 단계/미완료: SUP04 전체 공급물/변경 관문, PLT01 전체 권한, LIF08 네 장애, LIF11 전체 회수, REQ08 실제 재사용·REQ09 전체 선언 입력 범위와 나머지 실제 입력·등록을 계속 구현한다. J01 승인은 종료한 세션에 한정되며 새 예산을 재사용하지 않는다. 69개 전체 실행·완료 PR은 아직 없고 현재 범위에 영상/.31 비교/자동 병합은 없다.

## 2026-11-16 — .30 새 실증 전 회귀 완료, 실측·전체69는 미완료

- 소스 목록 bb8f21253c0878c03b113d2c415f2d9c06d48b4be98bc730c3841a421e16e422에서 전체 13,897 통과·실패0·기존34 skip. pytest 1078.14초, 부모 경과 1079.746초. 시험 중 소스 목록은 유지됐다.
- 소유 신호 해제의 실제 자식 시험에서 설정 시간과 임대 기한을 분리했다. 실제 pidfd 신호·세대·복구 단언과 제품 기한 거부를 유지했다.
- 제어/원 관측 JSON을 작성 중 먼저 읽는 경쟁을 고쳤다. 완성된 비공개 파일을 원자적·비덮어쓰기 link로 공개하고, read-side HMAC·모드·inode/ctime 검사는 유지했다. 관련 직접224 통과(45.09초).
- 새 자원 생성 전 기존 J00 종료/반출 상태, 새 제어기 소유권 경계4건, 정확한 스크립트·소스·전체 회귀를 확인했다. 실제 worker 정상/부정/누락/소스 불일치 및 TP2 RPC 정상 연결을 새 GPU에서 확인할 준비다. 자격 확인 전 등록하지 않는다.
- 69개 실행기 연결과 정책 형식 점검은 실제 전체 실행 완료가 아니다. SUP04 전체 변경 관문, LIF08 네 장애/전체 rank, LIF11 전체 회수, REQ09 전체 입력 범위와 실제 항목별 입력/등록·원본 보고서는 미완료다. 영상·.31 비교·자동 merge 없이 .30 실제 검증과 완료 후 PR 범위를 유지한다.

## 2026-11-16 — 0.30.0 단독 실증 경로 보완 중 (미완료)

- 현재 소스 기준 main `4f60e9ea`와 사용자 작업을 보존했다. .30 실제 설치 소스에서 MP/core의 12개 함수 행을 두 ABI로 검토하고, /33의 준비→기록 검증→제한된 rank 수집과 자원 회수 프로필을 연결했다. 네 장애 능동 주입·전체 회수 완료를 뜻하지 않는다.
- REQ-09는 고정 .30 GPU 이미지에서 확보한 설치 소스의 토큰 범위/길이 거부 형식을 추가했다. REQ-08의 실제 `kv_transfer_params.prompt_token_ids` 분기에 맞춰 중첩 요청 계약을 고쳤다. 기존 정책 V1은 보존하고 위임 범위의 V2를 별도 준비했다.
- SUP-04는 k3s containerd의 실제 이미지→snapshot→kernel root 관계를 선택 수집한다. 패키지/entrypoint 변경·배포 관문 전체는 아직 미완료다.
- PLT-01/04에는 exact `Worker.load_model` 성공 뒤 해당 worker에서 실행하는 이름/권한/무해 sentinel/자격 후보 open 관측기를 추가했다. 비밀 내용은 읽지 않는다. source·PID/start ticks·namespace·mountinfo·재로딩·실제 준비 자산을 대조하며 미등록 기록은 worker 판정 관측으로 승격하지 않는다. 등록 목록은 아직 비어 있다.
- 회귀: 이전 유효 전체는 13,800 통과·9 실패·기존34 skip이며 원인은 보수했다. 현재 직접 묶음은 Python3.12.3 117 통과(4.26초), Python3.12.8 68 통과(1.73초). 새 전체 회귀를 시작한다. 단위/소스 검토를 GPU 실측으로 표시하지 않는다.
- 새 GPU 자원은 아직 생성하지 않았다. 새 $20·최대2시간 승인은 유효하며, 전체 실행·관측기 자격/등록·69개 원본 EVD/RES/RPT 및 검증 반출은 미완료다. 현재 범위는 영상/0.31 비교 없이 .30 실증·보고서이며, 완료 뒤 PR 공개가 승인됐다.

## 2026-11-16 — 승인된 J00 실제 GPU 자격 확인·원제품 실행 녹화

- 사용자 신규 승인: 서울 g6.12xlarge 1대, 총 $20·최대2시간. 실제 세션은 04:00:05Z 시작했고 95분 노드 종료/100분 독립 감시를 설정했다. 기존 자원은 변경하지 않았다. 증거 반출 후 04:40Z경 신규 자원의 종료·삭제를 요청했고 OS 종료 대기에 대해 강제 종료를 추가했다. **04:49:04Z 신규 인스턴스 종료·새 EBS/보안그룹 삭제를 API로 확인했다**(약49분). 독립 감시의 보수적 예산 추산은 약$11.59이며 실제 청구 확정값이 아니다. 최종 자원 상태는 워크스페이스 `live-mvp69-20261116/live-session.json`에 보존한다.
- 실제 확인: 고정 vLLM0.7.0 V1/0.30.0 V1 각각 OPT125m 정상 추론 HTTP200. 실제 설치 V1 모듈의 별도 프로세스 exact file/function-body 검사는 기준4개·후보1개 일치했다. 엔진 소유 요청/worker/group 전체 자격이나 producer 등록은 미완료다. 설치 vllm/uvicorn 소스615/2726파일을 반출하고 원 엔진 inventory와 모든 SHA를 대조했다.
- 원제품 실행: 실제 ENV/POL/Pod 세대를 결합한 `prepare-update` 뒤 SUP-04·PLT-01·PLT-04 양쪽 수집기6회를 실행해 `RPT-01M7HA9CZ0RADGKWP3ZZE1BZWV`를 생성했다. `guard verify` OK, native bundle88파일 검증·복원 완료. 정책 범위는3개, 나머지66개는 미선정이며 세 점검 모두 보안 UNKNOWN이다. Kubernetes lab 경로의 EXAMPLE/비공식 표시는 유지했다.
- 한계: SUP-04는 runtime image/RepoDigest 관계 미확보로 점검 내 정상 대조·변경 challenge 미실행, PLT-01은 sentinel/권한 거부 challenge 미실행이다. 독립 정상 추론이나 수집기 COMPLETED를 점검 전체 PASS로 대체하지 않았다. 레지스트리21쪽 외에도 양쪽 request_input_checks/기준 sampling 등 상세 가용성이 닫혀 있다.
- 남은 준비: 능동 경로21쪽은 기준19/후보2이며 서로 다른19개 점검이다. 각 쪽에 실제 source SHA·AST 함수/인자 목록·기존 사례 계획·정확한 다음 개발 과제·자격 관문을 연결했다(`live21-preparation/`). 전체 실행 가능이나 등록 완료를 주장하지 않는다. 실행 중 AWS 원본 상태 모니터와 새 RPT를 읽는 플랫폼 화면을 무자막2편으로 녹화했다. **69개 전체 실증은 아직 미완료다.**

## 2026-11-16 — 실제 69개 시연 준비·기동 준비 11건 보수

- 한 일: main3aab9c8c 기준 `/31`·`/32` private 기동 의존성의 오래된 `vllm_rank_ipc_sources.py` SHA를 정확 현재 bytes로 갱신했다. 헬퍼 변경 의미와 `_bytes`·`_codes`·`_function` 소비를 대조했고 검사를 완화하지 않았다. 소스572파일 목록과 사용자 결정5의 검토 영수증을 갱신했다. 69개/138쪽 전체 입력 색인·정확 파일/정책/target/실행 결합·판본별 구현을 점검하는 `tools.mvp_live_readiness`와 직접 시험을 추가했다.
- 테스트 결과: 기동/프로파일러 직접36 passed(1.98초·부모2.669초), CPython3.12.8 관련170 passed(15.46초), 입력 준비 직접44 passed(14.03초). Linux CPython3.12.3 전체는13773 passed/기존34 skipped/실패0(pytest1023.07초·부모1026.256초). engine/docker/network 기본 제외·기존 assert·기대값은 유지했다. 로컬 결과이며 새 CI는 미실행이다.
- 다음 단계: 사용자 위임으로 선택한 정책178개 결정과 실행별5개 실제 결합 규칙을 소유한 격리 MVP 환경에 적용하고, 새 GPU 자격 확인 뒤 현재 ENV/target/세션을 조립한다. 실제 제품 EVD→RES→RPT와 원본 보고서 화면을 촬영한다. [전체 준비 경계](docs/dev-1/mvp-live-readiness.md).
- 막힌 것: 현재 실환경138쪽은 미결합, 능동 구현은 기준19쪽·후보2쪽 닫힘, SUP-03은 관측 전용이다. 사례309개·정책 선택·전체 시험 통과를 실제69개 관측 완료로 세지 않는다. 새 GPU 비용·운영 자원은 아직 만들지 않았다.

## 2026-11-16 — 보고서 FAIL·UNKNOWN 판정 이유 표시

- 한 일: 사용자 요청으로 RPT 쪽 결과 `SideResult`에 선택 필드 `reasons`를 더했다. FAIL·UNKNOWN 축이 있으면 RES.reasons 원문을 그대로 옮기고 PASS·NOT_APPLICABLE 축 이름으로 시작하는 이유만 뺀다. 없으면 직렬화에서 빠져 기존 RPT 해시는 같다. 판정·팩·규칙 의미는 바꾸지 않았고 엔진·판본 문구를 두지 않았다. 공용 계약 `verification-result` 0.2 `sides.<side>.reasons`(선택)를 제안 반영했고(contracts/README 변경 이력), platform 변환·화면 자료 `ReportSide.reasons`·점검 상세의 "판정 이유" 목록·생성 타입 두 파일을 맞췄다. 제품 파일 두 개의 셸 SHA-256으로 소스 목록과 검토 행을 갱신했다.
- 테스트 결과: 직접 시험(`tests/test_report.py` 2개, platform 통합 계약 1개 보강, web `report.test.tsx` 1개)을 더했다. 로컬 Python/pytest·npm은 실행하지 않았고 PR CI로 확인한다. 생성 타입(openapi.json·schema.d.ts)은 손으로 맞췄으므로 CI 재생성 대조 결과를 확인해야 한다.
- 다음 단계: CI 확인 뒤 공용 계약 변경의 사용자 검토. SUP-08 0.30.0 FAIL은 `security: FAIL because code_selection_confirmed_violations nonempty (observed …)`로 표시된다. 사람이 읽는 설명이 필요하면 팩 규칙 데이터에 설명 필드를 두는 안을 따로 검토한다.
- 막힌 것: 없음. 과거 RPT에는 이유가 없으므로 다시 보고서를 만들어야 표시된다.

## 2026-11-16 — 프로파일러 local segment의 소유 callback 연결

- 한 일: 검토된54de2366 router를 기존 callback 준비 경로의 기본 False 옵션으로 연결했다. 명시적 검토 image 선택을 요구하고 실제 로드된 API2/core3 module만 각 segment에 전달한다. engine 추가 import·원격 요청 연결·프로파일러 실행을 하지 않는다. raw source record는 기존 sink로 보내며 엄격한 local consumer의 실제 원 함수 경로 회귀를 추가했다.
- 경계: 기존 profiler_control과의 같은 지점 소유를 분리한다. 부모의 sink를 상속한 callback은 fork 후 router를 재설치하지 않고 원 함수로 통과하며, 자식 소유 sink/새 installer 없음을 전체 관측으로 올리지 않는다. 기존 auxiliary 경로와 다른 callback 지점은 보존한다.
- 검증/다음 단계: 생산 연결44b5115b의 집중 정적 검토에서 blocker가 없고 source578개 목록·고유 영수증을 고정했다. 사용자가97830616의 sampler·graph·attention·profiler 묶음을 #288에 추가 push하도록 승인했다. 정확 공개 head의 GitHub Linux CI를 확인한다. 로컬 Python/pytest·기타 테스트 실행은 하지 않았다. GitHub Linux CI에서만 검증한다.

## 2026-11-16 — 기준 attention 메타데이터의 명시적 준비 연결

- 한 일: 검토한1194698c의 실제 준비 반환→attention 입력/분기·반환 사실과000beb96의 프로세스별 profiler local call을 미공개 통합 분기에 보존했다. attention은 기존 callback 경로에 기본 False인 명시 옵션으로만 넣고 정확 source/공유 키·소유 sink·직접 consumer 회귀를 연결했다. source 지점 목록은 같은 runner의 sampling 지점을 덮지 않고 합친다.
- 경계: NumPy scalar interface·실제 native op/library·tensor 범위·초기화·GPU 완료는 검증하지 않았다. profiler local call은 API와 core 내부 segment만 관측하며 원격 causal/RPC 전체·auth·출력 완료는 미확인이다. /15·/31·/32·과거 private pins·기존 기본 실행기 gate를 유지한다.
- 다음 단계: 생산 연결 집중 검토와 최종 source 목록 고정 후 같은 #288의 후속 범위 공개를 별도 요청한다. 공개된7145627e의 CI는 이 미공개 source의 검증으로 세지 않는다. 로컬 Python/pytest·GPU는 실행하지 않았다.

## 2026-11-16 — 기준 sampler·piecewise 관측의 다음 로컬 통합

- 한 일: 고정599494ed·보완35771d72의 sampler 연결과 graph90963b4e를 별도 미공개 분기에 통합했다. sampler는 이동 전 기록의 잘못된 재연결·기본 restricted 의미 변경·단계별 안정성 누락·필수 child 관측 누락을 집중 검토 뒤 보완했다. graph는 고유 session/process/call/source/code/time pair와 비어 있지 않은 객체 세대를 요구한다.
- 연결: graph를 기존 engine callback 준비 자산·import installer·소유 스트리밍 sink·gap 배출에 opt-in으로 넣었다. 기본값은 False이며 sampler·graph 직접 회귀를 CPython3.12.8 CI 목록에 추가했다. 이 분기는 공개 승인/CI 전이고 #288의 공개 snapshot과 구분한다.
- 검증/다음 단계: 두 고정 소스의 정적 집중 검토는 blocker가 없다. 새 graph 생산 연결은 추가 검토하며 최종 source 목록은 후속 묶음 고정 뒤 갱신한다. 로컬 Python/pytest는 실행하지 않았다. REQ19의 bounded metadata/lineage와 기준 profiler local call 경로는 독립 개발을 계속한다.

## 2026-11-16 — #288 기존 fixture 증거 경로 보존

- 결과: head7145627e CPython3.12.8은1 failed·180 passed(pytest10.81초·부모11.577초)였다. 공용 case가 이미 소유한 assets 디렉터리에 새 /33 자산을 만들려 해 기존 증거 덮어쓰기 거부가 올바르게 동작했다.
- 보수: 새 stream 자산은 별도 baseline-stream/assets 아래에 준비하고 기존 case evidence를 보존한다. 덮어쓰기 거부·기존 assert·제품 source/관문은 바꾸지 않았다. 기본 suite 결과도 수집해 같은 PR의 시험 보수로 재검증한다. 로컬 Python/pytest는 실행하지 않았다.

## 2026-11-16 — #288 기준 전용 슬롯 대상과 후보 계약 분리

- 원 결과: head31954efe 기본 suite는3 failed·13792 passed·기존34 skipped·10 warnings·1 error(pytest627.85초·부모628.717초)였다. stream 두 시험의 fixture/envelope 오류 외에 기준 전용 clear를 후보 판본 대상 목록에도 광고한 충돌과, 새 승인 대기 원인을 이전 원인 집합만 받던 시험의 불일치가 있었다. 원 로그 SHA d47fd0eb72157f5371e2bac4184225b10594a1c2ec2992670e1d21024874af90.
- 보수: SlotObserver의 공통 class 대상은 기존 두 함수 그대로이며 정확 baseline pin을 선택한 instance에서만 추가 함수를 감싼다. 후보의 추가 함수 거부와 class 대상 불변을 직접 검사한다. stream은 기본 gate를 계속 닫고 기준 stream 한 쌍에서 승인 대기 원인·basis·next를 정확히 요구한다. 다른 원인 집합·assert·판정/수락 기준은 유지했다.
- 검토/검증: 2de0a45b·fixture 보수45764f2e 집중 정적 검토에서 blocker가 없었으며 source574개 목록/고유 영수증을 고정했다. 승인된 같은 PR의 원인 보수로 공개한다. 로컬 Python/pytest·GPU 실측은 실행하지 않았다.

## 2026-11-16 — #288 stream 회귀의 fixture 연결 보수

- 결과: head31954efe에서 catalog import 차단이 해소돼 Docker stub·platform 계약 검사가 통과했다. CPython3.12.8은1 failed·179 passed·1 error(pytest11.10초·부모11.907초)다. 새 시험이 공용 case에 필요한 external/writer_factory fixture를 import하지 않았고, 다른 새 시험이 기록 envelope의 source_module을 payload 밖에서 찾았다.
- 보수: 필요한 두 fixture를 명시적으로 가져오고 실제 envelope의 payload.source_module을 고른다. 기존 assert·기대값·제품 소스·엄격한 source 목록·관문은 바꾸지 않았다. 기본 suite가 진행 중이므로 원 결과를 확인한 뒤 같은 시험 보수 snapshot을 공개한다. 로컬 Python/pytest는 실행하지 않았다.

## 2026-11-16 — #288 첫 CI의 stream/native 지점 충돌 보수

- 원 결과: 공개 head eefd7c21의 기본 suite는169 failed·4378 passed·1336 errors·6 warnings(pytest116.27초·부모117.502초)였다. /33에 넣은 두 Uvicorn 구현의 RequestResponseCycle 동명 메서드가 일반 native 지점 목록의 기존 중복 검사를 통과하지 못해 import가 연쇄 실패했다. Docker stub도 같은 오류로 수집 단계에서1 error였다. 이 결과를 테스트 통과로 집계하지 않는다.
- 보수: 일반 지점 중복 검사를 유지하고 /33의 Uvicorn 행은 정확 source SHA/크기만 고정한다. 실제 stream hook은 기존 /12 전용 installer의 module-qualified TARGETS와 정확 source/code 검증을 사용한다. native point 목록은 /28과 같고 새로운 중복 native 지점은 계속 거부하는 직접 회귀를 더했다. 원 /12 bytes·기존 private pins·HMAC/runtime·기본 gate는 보존했다.
- 검토/검증: 1b902eca 정적 집중 검토에서 blocker가 없었으며 source 목록·고유 영수증을 갱신했다. 로컬 Python/pytest는 실행하지 않았다. 승인된 같은 PR의 CI 원인 보수로 공개해 재검증한다.

## 2026-11-16 — 병합 뒤 슬롯·stream 보완과 고정 helper 보존

- 한 일: 다른 세션이 병합한 main3aab9c8c 위에 검토된 슬롯 이동/불확실 경계 보완과 기준 stream /33 준비를 옮겼다. CPython3.12.8 CI의 임시 pycache·rank 시험과 stream 시험을 함께 보존했다. /31·/32는 과거 rank helper bfa843de bytes를 별도 고정 자료로 준비하고 host 측 경로만 선택해, 현재 M-A3 helper 확장과 기존 비공개 의존 파일·rendered profile을 함께 보존한다.
- 테스트 결과: #284 마지막 head821dc10f의 update-default·CPython3.12.8 CI 실패를 확인했다. 원 로그의 기본11 failed·13753 passed·기존34 skipped(pytest966.44초·부모967.525초), ABI11 failed·159 passed(pytest10.26초·부모11.040초)는 모두 같은 고정 의존 파일 오류다. 새 보완은 CI 미실행이다. 로컬 Python/pytest는 실행하지 않았다. 정확 고정 helper SHA와 통합 diff는 셸로 대조했다.
- 다음 단계: slot45·streamc79·helper1795 집중 검토를 마쳤고 574개 source 목록과 고유 검토 행을 고정했다. 사용자가618c36ba의 push·새 draft PR 생성을 승인했으며 정확 공개 head의 CI를 확인한다. REQ18 batch→metadata→sampler lineage와 REQ20 개발을 계속한다. REQ20의 실제 piecewise capture/replay 분기는 별도 독립 개발한다.
- 막힌 것: /33 기본 stream gate는 BASELINE_STREAM_DEFAULT_GATE_PENDING_APPROVAL로 닫혀 있다. 실제 이미지 설치 소스·GPU 관측·생산자 등록·공식 RPT는 준비/CI와 별개다.

## 2026-11-16 — PR #284 일괄 통합·기존 실패 두 건 보수

- 한 일: main47bee7fc의 #283·#285·#286을 통합했다. 문서·검토 영수증·원 fixture 출처를 양쪽 보존하고 CPython 3.12.8 CI의 임시 pycache와 두 PR의 직접 시험 목록을 함께 유지했다. 캐시 시험의 kwargs 인자 누락과 SlotObserver의 스트리밍 sink 미수집만 고쳤다. 기존 assert·UNKNOWN·판정 조건과 제품 소스 범위는 유지했다. 별도 worktree의 미공개 슬롯 이동 후속 커밋은 이번 병합에 넣지 않았다.
- 테스트 결과: 종전 head29e6d1d2의 기본 suite는 2 failed / 13709 passed / 기존34 skipped(pytest712.23초·부모713.397초)였다. 실패 원인 두 건을 정적 대조로 수정했고 합친 572개 제품 파일의 셸 SHA-256 목록·검토 행을 갱신했다. 새 통합 head CI는 미확인이고 로컬 Python/pytest는 실행하지 않았다.
- 다음 단계: 사용자 “치명적인 문제 없으면 그냥 전부 병합해” 지시에 따라 같은 PR을 갱신하고 초안을 해제해 main에 병합한다. 새 CI 결과를 과거 결과와 구분한다.
- 막힌 것: 실제 GPU 실측·생산자 등록·공식 RPT는 이번 병합으로 완료되지 않는다.

## 2026-11-16 — PR #283 일괄 병합 준비

- 한 일: 초안을 포함한 일괄 병합 지시에 따라 main48d73e93을 통합했다. 양쪽 결정·진행·작업지시 기록과 과거 소스 검토 영수증을 보존했다. 제품 파일 충돌은 없었고 566개 파일의 셸 SHA-256으로 통합 목록과 검토 행을 맞췄다.
- 테스트 결과: 종전 head5ea6c2bc의 CI 10개 모두 성공이었다. 새 통합 head의 CI는 아직 없으며 로컬 Python/pytest는 실행하지 않았다.
- 다음 단계: 기존 /2 관측 후보 범위를 유지하며 같은 PR을 갱신하고 main에 병합한다.
- 막힌 것: 실제 worker/모델/GPU 실측·전체 그룹 수락·생산자 등록은 이번 병합으로 완료되지 않는다.

## 2026-11-16 — PR #285의 최신 main 문서 통합

- 한 일: 사용자 일괄 병합 요청에 따라 main7cbaa4e1을 #285에 통합했다. DECISIONS·PROGRESS의 양쪽 기록을 보존하고 겹친 판본 적용표 번호를 28절로 정리했다. REQ-10 검토 JSON과 제품 소스·팩·원 증거는 그대로다.
- 테스트 결과: 종전 head72a1a2bf의 CI 10개가 모두 성공했다. 이번 문서 통합의 새 head CI는 아직 확인 전이다. 로컬 Python/pytest는 실행하지 않았다.
- 다음 단계: 통합 head의 CI와 최종 diff를 확인한 뒤 main에 병합한다.
- 막힌 것: 실제 ENV/target·sampler/GPU 관측은 이번 문서 병합의 결과가 아니며 미확인 상태를 유지한다.

## 2026-11-15 — REQ-10 초기 V1 제약 소비의 한정된 소스 검토

- 한 일: 별도 main 기반 브랜치에서 기존 승인 설치 소스6파일/V1 Python42파일을 검토했다. API guided 필드 전달과 V1 sampler 소비를 구분하고 원 sampler 메서드+EXAMPLE 협력 객체로 greedy/random2개 경로를 확인했다. 후보의 grammar bitmask/logits processor 경로는 별도 후속으로 표시했다. 검토 JSON과 적용표28절을 추가하며 제품 소스/판정/고정값·지원표/팩·M-B4는 바꾸지 않았다.
- 테스트 결과: 저장소 밖 한정된 함수 실행2개가 제약 getter 미접근 대조를 통과했다. engine/torch import·실제 GPU/모델 실행은0이다. 이 수를 pytest/실측이나 기능 부재 인증으로 세지 않는다. 현황77/23/68·경로16개(pytest0.49초·부모0.662초)·검토 JSON 구조·diff 검사가 통과했다. 제품/도구/시험 소스 무변경을 확인했다. 새 PR CI와 실제 sampler/GPU는 미실행이다.
- 다음 단계: 현재 V1 API/모델/설치 source/선택 backend를 실제 입력과 맞추고 허용/거부·후속 변환/모델 제출과 sampler 소비를 관측한다. 확인 불가 예외를 MVP 완료로 인정하려면 별도 결정을 요청한다. 공개 전 source/문서 검토와 push 승인이 필요하다.
- 막힌 것: 실제 ENV/target·선택 V1·sampler/worker 원 관측이 아직 없다. 필드 대응/HTTP 오류/EXAMPLE 함수 실행만으로 runner_consumption_verified=true/PASS/비적용으로 바꾸지 않는다. 새 GPU/비용/다운로드·M-B4 재개·판정/계약 변경은 승인하지 않았다.

## 2026-11-15 — 통합 CI 실패 보완·기준 profiler /32와 cache 연결

- CI 원결과: head8d828e1a는 227 failed·13250 passed·기존34 skipped·89 errors·10 warnings(pytest1024.87초·부모1026.210초)였다. 새 REQ-10 조건식 줄바꿈의 문법 오류와 새 영수증 설명3개의 기존128자 제한 초과가 제품 실행기/소스 gate를 연쇄 차단했다. 조건식을 고치고 검토자 설명만 제한 안으로 줄였으며 원문은 Git과 별도 evidence `receipt-format-corrections.json`에 보존했다. 기존 gate·판정·기대값을 바꾸지 않았다. CI에는 전체 시험 전에 Python compileall을 추가했다. 새 profiler 회귀에서 모든 stop 후보와 실제 충돌 flag를 혼동한 기대를 실제 projector 의미에 맞췄다. 별도 RPC control-ready 파일 거부1건은 원 로그에 보존하고 재검증한다. 원 로그 SHA70617d0b342f5d757719063f4aba79e6d125806c4a1b50d46bb4d252a1391808.
- 한 일: 집중 검토한 기준 cache/slot9843129f·4c22d4c2와 profiler8eae090b·용량 보완6b9ec8cc를 통합했다. 캐시는 실제 baseline의 flat2-tuple과 요청 metadata를 읽되, timing 대조군의 실제 native hit가 없으면 UNKNOWN이다. 슬롯 index는 최종 sampler 소비가 없어 후보/UNKNOWN을 유지한다. 후속 condense 역사·batch 결합 수정은 별도 분기이며 아직 통합하지 않았다.
- profiler /32: 실제 Worker.profile의 direct Torch backend와 성공한 start 호출의 세대, stop 결과를 관측한다. 원 /15 bytes는 유지하며 wrapper ID로 backend ID를 대체하지 않는다. 새 profile은 request-free이고 trace directory는 선언한 소유 경로의 파일 사실만 남기며 실제 소비된 callback 경로·출력 완료·RPC를 주장하지 않는다. object 한도에서 신규 owner 기록을 건너뛰고 generation nonce가 없으면 qualified로 올리지 않도록 보완했다.
- 다음 단계: 엄격한 source 목록·영수증을 고정해 새 통합 CI에서 확인한다. /32와 기존 startup/stream 변형은 CPython3.12.8 별도 CI에도 넣는다. 승인받아 받은 uvicorn0.34 wheel은 정확62,315bytes/SHA·이미지 distribution METADATA 일치를 확인했고, /33의 실제 함수/기록 소비 연결을 진행 중이다. 로컬 Python/pytest·GPU 실측·생산자 등록·공식 RPT는 수행/완료로 주장하지 않는다.

## 2026-11-15 — 기준 startup 전용 /31의 소유 journal·capture 연결

- 한 일: 집중 검토한 b5db8b92·23f2ea49를 통합했다. 정확 MP·Worker 두 source만 감싸고 기존 per-process Writer에 기본·미지원·로드/constructor 실패 기록을 남긴다. prepare/load의 고정 비공개 의존 파일 검사, fork 뒤 새 process binding, strict 파서와 capture summary까지 연결했다. READY는 transport handshake이며 전체 준비·상위 집계·외부 접수 gate는 여전히 미확인이다.
- 개인정보 경계: 검토 중 발견한 /27 요청 관측 상속을 제거했다. /31은 startup 전용이고 HTTP 헤더를 읽지 않으며 ASGI·NATIVE·SELECTION 기록을 생성/수락하지 않는다. 원 /27 template·/14·/15 bytes와 기존 실행기 관문은 유지한다. 실제 middleware와 무관한 Processor 호출 뒤 원 ID/단순 SHA가 비어 있지 않은 journal에 없는지 검사하는 회귀를 추가했다.
- 테스트 결과: 정확 head8d828e1a의 CPython3.12.8 CI는 93 passed(4.53초·부모5.106초)다. 전체 update CI는 진행 중이다. 이번 /31 통합은 그 뒤의 source 변경이어서 별도 CI가 필요하다. 로컬 Python/pytest는 실행하지 않았다.
- 다음 단계: 통합 source 목록/결정5 검토 행을 고정한다. 기준 cache/slot 및 request-free baseline profiler 의미 연결을 별도 worktree에서 계속한다. 기준 uvicorn0.34 wheel 한 개 다운로드 승인은 별도 질문 중이며 그 분기에만 대기한다. 실제 GPU/생산자 등록/공식 결과는 미완료다.

## 2026-11-15 — 후보 REQ-10 소스·값 소비·원 receipt 정합 통합

- 한 일: 집중 검토한 a0353d87→a00c4780→0efde02의 후보 REQ-10을 통합했다. 이미지·serving/input/worker/batch 9개 정확 파일과 준비 자산·V1 환경을 전후 대조한다. 생략한 sampling 값을 추정하지 않고 실제 API 정규화 값→runner→sampler를 같은 요청 HMAC으로 대조한다. 값 누락/차이는 처음 쓰는 준비 receipt와 capture·최종 B projection에 같은 공백으로 남겨 소비 완료를 보류한다. 기존 0.31 동작·기준 W5 관문·판정·과거 source/영수증은 보존한다.
- 테스트 결과: 이번 source의 CI 결과는 아직 없다. 앞선 76706626의 CPython3.12.8 추가 회귀는 startup 양성 자격 9개 실패·84 passed(5.32초·부모5.949초)였다. fixture의 AST 재구성을 제거하고 원본 전체 source에서 컴파일한 변경 없는 함수 code 객체를 써 엄격한 자격 비교를 유지했다. 기존 기대·고정값·ABI gate를 완화하지 않았다. 로컬 Python/pytest는 실행하지 않았다.
- 다음 단계: 이 통합 source의 Linux CI를 확인하고 실패를 고친다. startup의 실제 소유 journal/profile31 연결과 기준 cache/slot의 판본 의미 연결은 독립 worktree에서 계속한다. 준비·EXAMPLE·CI는 GPU 실측·등록·공식 PASS가 아니다.

## 2026-11-15 — M-A6 profiler 호환 보완·기준 startup 원관측 연결

- 한 일: #284의 통합 head3afd4859에서 나온 기존 profiler packet 호환성, 형식이 잘못된 profile 조회, 회귀 writer fixture 연결을 보완했다. 기존 음성 기대/assert를 유지한다. 후보의 실제 wrapper·worker·API 정확 소스 bytes를 고정 자료로 넣고 두 번의 start/stop 객체 재사용과 시작/정지/출력 실패 기록을 실제 소비기에 넣는 회귀를 추가했다. 원 센서 /12·/15 bytes는 보존한다.
- 기준 startup: 정확 태그 소스의 WorkerProc constructor와 Worker.load_model 본문을 읽기 전용 hook으로 연결해 같은 자식 구간의 로드 반환·예외를 소비한다. READY는 초기화·로드 이전의 transport 신호임을 실제 constructor 회귀로 구분했다. 원 /14·callback bytes·팩·판정과 initialization gate는 보존하며, 준비/journal/제품 capture 연결은 다음 독립 개발이다([범위](docs/dev-1/ma6-baseline-startup-candidate.md)).
- 테스트 결과: head3afd4859 전체 CI는 16 failed·13636 passed·기존34 skipped·fixture 오류1개(pytest658.72초·부모660.053초)였다. 나머지 CI는 성공했다. 원 실패 로그 SHA는 851023cf01cd1a604729e2f2d4c80fd1b5bde9eeb821f0e9201bf546f2fb820f이다. 보완 source의 CI 결과는 아직 없다. 새 startup 시험과 후보 변형 거부 시험은 기존 CPython3.12.8 job에도 넣었다. 로컬 Python/pytest는 실행하지 않았다. 새 baseline 원본 fixture의 기존 trailing whitespace는 정확 bytes 보존을 위해 유지했다.
- 검토·다음 단계: profiler 보완과 후보 실제 함수 회귀는 고정 변경 집중 검토를 마쳤고 startup 원관측은 주 세션이 검토했다. source 목록/결정5 영수증을 고정해 같은 #284에 올린다. 후보 REQ-10의 생략 옵션 기본값 추정·실제 소비 정합 관문을 보완하고, startup의 소유 journal/자산/파서 연결을 별도 worktree에서 계속한다. baseline cache/slot/graph·stream/profiler와 실제 GPU/등록·공식 RPT도 남아 있다.

## 2026-11-15 — #282 병합과 M-A6 W1·후보 stream/profiler 통합

- 한 일: 사용자 “#282 main 병합” 승인으로 정확 head1b07af80을 main7cbaa4e1에 병합했다. 병합 tree5d45624c가 검증 head와 같음을 확인했다. 이를 #284에 통합하고 기준 /28 HMAC 소비·전송 경로와 후보 /29 stream·/30 profiler의 정확 소스/비공개 키 경계를 묶었다. 기존 /12·/15 센서 bytes·이전 profile·승인 UNKNOWN_V1은 보존한다. 후보의 원 request SHA는 명시적 필드만 HMAC으로 재표현하고 키·의존 소스 검증 뒤에만 hook을 설치한다.
- 테스트 결과: #282 CI는 13637 passed·기존34 skipped(pytest964.40초·부모965.939초), 플랫폼 계약477 passed와 나머지 확인까지 전부 성공했다. #284 초기05915be2의 CI는 8 failed·13597 passed·기존34 skipped(pytest854.70초·부모855.906초)였다. 오래된 판본표 기대 1개와 profile 없는 과거 부분 packet 7개의 KeyError를 고쳤다. 세 projector의 호환 조회를 보완했고 기존 음성 기대/assert를 바꾸지 않았다. 새 통합 source의 전체 CI는 아직 없다. 로컬 Python/pytest는 실행하지 않았다.
- 집중 검토: 실제 /28 생산자의 기본/단절 기록→종료/상태/시도 소비, 키 오류의 세 실행기 미전송, 후보 SELECTION·native call_chain의 scalar/list HMAC, /30 정확 control route·요청/호출 Ref 쌍, 실제 후보 profiler API 생산→파서→API join을 회귀로 추가했다. 원 소스/모델/파일 해시는 바꾸지 않는다. backend·trace·RPC·worker·전체 범위·GPU 자격은 별도 미확인으로 보존한다.
- 다음 단계: source 목록과 결정5 검토 행을 고정해 같은 #284의 새 head CI를 확인한다. 남은 승인 CPU 개발인 후보 REQ-10 runner capture/실제 제약 소비를 별도 브랜치에서 계속한다. 기준 startup·cache/slot·stream/profiler의 의미 대조도 남아 있어 전체 M-A6/69개 완료로 세지 않는다.
- 막힌 것: 실제 ENV/target·기록 생산자·GPU/lab 수집·공식 보고서는 미완료다. baseline REQ-10 W5는 승인된 GPU 확인 절차를 기다리며, W2/W4의 승인 UNKNOWN을 다른 분기로 확대하지 않는다.

## 2026-11-15 — 팩38 전체 CI 실패 보완과 승인된 #280 통합

- 한 일: 6badc405 전체 CI의 20개 실패를 분류해 보완했다. 현행 팩으로 재사용하는 PLT-12·OBS-01·REQ-04 EXAMPLE 생산자가 실제 POL 행의 새 해시를 쓰고, copy 결정/원 inventory 해시를 고정하도록 입력을 맞췄다. OBS-06 시험 subjects는 현재 봉인된 POL Ref를 사용한다. 파일 변경 회귀의 설정 키를 실제 `input_validation`으로 고치고 CSV의 빈 필드를 생성기와 같은 표현으로 맞췄다. 원 assert·FAIL/UNKNOWN 기대·기존 파생 팩 입력은 보존했다.
- 테스트 결과: 원 CI는 20 failed, 13617 passed, 기존34 skipped(pytest634.15초·부모635.035초)였다. 별도 ABI·Docker·공유·플랫폼·웹·runtime 검사는 성공했다. 실패 로그는 `/tmp/byul-pr282-6badc405-ci-failure.log`에 보존했고 로컬 Python/pytest는 실행하지 않았다. 이번 보완의 새 CI 결과는 아직 없다.
- 다음 단계: 사용자 “#280 main 병합” 승인으로 정확 head008dc76f의 CI 전부 성공을 확인하고 main7b8bf0af에 병합했다. 이를 #282에 통합하고 합쳐진 source 목록/검토 행을 갱신해 새 head CI를 확인한다. 별도 M-A6 실제 연결·후보 변형 개발을 계속한다.
- 막힌 것: 실제 lab 자산·생산자·GPU 관측/등록은 미완료다. 로컬/EXAMPLE/CI를 실측 PASS로 바꾸지 않는다.

## 2026-11-15 — 클로드 인계: RB3 승인 후속·팩38

- 한 일: PR #282의 미커밋 Q3/Q4 변경을 인계했다. PLT-12 사전 점검 시험에 생산자 파일이 빠진 CI 실패를 dc80c753으로 보완했다. Q1/Q2의 고정 모델 inventory·기본 템플릿·별도 승인 공급 신원 DRAFT 자동 채움, Q3 정책 행 해시, Q4 기업 기준/실행 파일 분리, OBS-06 현재 POL Ref 결합과 닫힌 입력 검사를 연결했다. 팩38/플랫폼 연결표/MA7 요구 목록·이전 도구·회귀를 맞췄다. #281 병합 main82831e36을 통합하며 원 결정·진행 기록·검토 영수증을 모두 보존했다.
- 테스트 결과: 로컬 Python/pytest는 실행하지 않았다. 실패 보완 dc80c753의 PR CI에서 update-default는 아직 진행 중이고 다른 확인은 성공이다. 팩38 최종 변경의 CI 결과는 아직 없다. 정적 검토가 지적한 정책 자기 참조·결정 형식·회수 종류 누락·파일 변경 경합을 보완했으며 diff 검사는 통과했다. 원본 팩37 해시/정의와 새 입력의 원 bytes·정규 JSON·현재 POL Ref를 대조하는 회귀를 추가했다.
- 다음 단계: 최종 source 목록/검토 영수증과 팩 Ref를 고정해 같은 #282에 올리고 정확 head의 CI를 확인한다. #281 병합 뒤 승인된 M-A6 종료 계열·후보 stream/profiler 후속은 별도 최신 main 브랜치에서 진행한다.
- 막힌 것: SUP-08 고정 모델/캐시/기동 자산은 다른 기기에 있고 AWS lab에서 새 팩으로 재확인해야 한다. lab 기록 생산자·실제 ENV/target·GPU 관측/등록·기업 정책 확인은 미완료다. 원 경로의 session-checkpoint.json은 이 기기에 없어 실제 Git/클로드 기록에서 복구했다. 준비 상태를 PASS·실측 완료로 올리지 않았다.

## 2026-11-15 — RB3 정책에 남은 실행 결합값 자동 채움(팩 37)

- 한 일: 사용자 지시 "그거 자동으로 채우게 3단계 진행해"로 생산자 소스 SHA(C, 생산자 파일 bytes·REQ-06은 adapter 검토 소스), OBS-01 시험 주체(D), PLT-10·11 발급자 사건과 실행 창(E)을 `[run_binding.<점검>]`에서 계산하게 했다. 22개 점검 38키, PACK-BASELINE@37(revision+1만, 판정 규칙·필수 관측 무변경, 검토 표기 결정 5). 정책 이전 `--stage 3`, J02 도구 REQ-05 결정값(RB3-D1). platform `MVP_PACK` 37.
- 테스트 결과: 직접 시험(결합 1·2·3단계, 변환기, J02 도구, 3단계 키 영향 시험 35개 파일)은 main에서도 실패하는 macOS 환경 의존 28개를 빼고 통과. 전체는 PR CI.
- 다음 단계: RB3-Q1~Q4 사용자 결정. SUP-08 @37 사전 확인 재실행(고정 자료가 다른 기기에 있음).
- 막힌 것: lab에 기록 생산자가 없어 3단계 점검은 생산자 파일이 생길 때까지 UNKNOWN.

## 2026-11-15 — 클로드 인계: #280 main 통합·남은 관측 연결 구분

- 한 일: #281 병합 main82831e36을 #280에 통합해 문서·검토 영수증의 충돌을 양쪽 원문 보존으로 정리했다. W1의 선행 병합은 끝났지만 /28 HMAC ID를 기존 상태/종료 소비기에 실제 연결하는 후속이 남아 있음을 공백 기록에 적었다. W3 센서의 성공한 start마다 새 세대가 생기는 원문 동작을 확인했으며 센서 bytes를 바꾸지 않는다. 후보 정확 모듈 행/composition은 별도 최신 main 브랜치에서 진행한다.
- 테스트 결과: 종전 head27ca28e2의 PR CI 모든 확인이 성공했다. 새 통합 head의 CI는 아직 없고 로컬 Python/pytest는 실행하지 않았다. 셸 해시 도구로 합쳐진 source 목록과 결정5 검토 행을 갱신했다.
- 다음 단계: 같은 #280을 갱신해 정확 head CI를 확인한다. 별도 후속의 실제 HMAC/관측 연결·직접 회귀를 완성하고 검토한다. #282의 팩38 입력 변경과 독립으로 유지한다.
- 막힌 것: 새 실행기/생산자/GPU 자격은 이번 기록 PR에서 열지 않는다. 실제 ENV/target·GPU 실증/등록은 별도다.

## 2026-11-15 — 사용자 결정 M-A6-W1~W6 반영(문서·원인 기록)

- 한 일: W1~W6을 DECISIONS에 기록했다. W6으로 PyPI uvicorn 0.53.0 wheel(87,081 bytes)을 받아 셸 도구로만 대조했다. METADATA SHA가 M-A3 후보 이미지 메타데이터와 같고, stream_buffer가 고정한 uvicorn 세 파일 SHA가 wheel과 같다. W5 GPU 확인 절차를 판본 적용표 27.3절에 적었다. W2·W4는 0.7.0 원인 코드를 `APPROVED_UNKNOWN_V1`로 기록했다. PR #281(`/28` 요청 연결)이 #280의 `/27` 선택 지점과 같은 파일·목적이라 W1 열기와 stream 변형 profile은 #281 병합 뒤로 미뤘다.
- 테스트 결과: 로컬 실행 금지 규칙에 따라 pytest·파이썬 도구를 실행하지 않았다. 소스 목록 SHA는 `shasum`으로 바꾼 파일 한 행만 고쳤다. 검증은 PR #280 CI 결과로만 확인한다.
- 다음 단계: #281 병합 뒤 W1(`/28`을 termination 계열 지원 집합에), 후보 stream 변형 profile. W3은 profiler 센서 지문 재계산 장소(CI 또는 원격) 결정이 필요하다.
- 막힌 것: #280의 `/27` 선택 지점 코드를 #281과 어떻게 정리할지 결정 필요.

## 2026-11-15 — M-A6 기준 V1 요청 연결(`/27` 선택 지점)과 남은 점검 정리

- 한 일: 0.7.0 V1의 엔진 요청 ID가 호출자 ID(`cmpl-<X-Request-Id|uuid>`) 그대로임을 확인했다. `/27` 판본 데이터에 선택 지점 `Processor.process_inputs`를 더하고, live 선택 문맥에서만 SELECTION·ASGI 연결을 기록하게 했다. 기록 검증·연결 함수·termination projection이 판본 선택 지점을 받는다. 작업지시서 7절 결정 14 행을 V1 결정으로 고쳤다. 기준 19개·후보 4개의 상태와 원인, 결정 질문 M-A6-W1~W6을 판본 적용표 26절·DECISIONS에 적었다.
- 테스트 결과: `test_ma6_v1_selection_link.py`와 기존 `test_configured_lifecycle.py` 37개가 CPython 3.12.3·3.12.8에서 통과(`-n` 없이). 전체 pytest는 PR CI로 확인한다.
- 다음 단계: W1 승인 시 0.7.0 termination 계열 열기, W2~W6 답에 따른 대상표·행.
- 막힌 것: 실행기 열기는 기존 assert 변경 승인(W1)이 필요하다. 열린 점검 수는 이번 PR에서 늘지 않았다.

## 2026-11-15 — 기준 V1 worker /2·fresh HMAC 연결 로컬 검증

- 한 일: 승인된 후속 /2의 정확 queue/worker 루프 수신·응답, /28 키/세션·HMAC 대응·닫힌 원 기록 검토/준비 도구를 구현했다. 원 호출/반환·예외/원문 비노출과 미결합/빈 일정 진단을 보존한다. 공통 bootstrap/writer/객체 HMAC을 재사용하고 SDK 선언 함수가 다른 namespace 함수로 교체된 경우도 거부한다. #281은 승인대로 main82831e36에 병합했고 #283은 draft다. 현재8cc79523 소스로 기준 /28·worker /2 준비 파일을 새로 만들고 정확 SDK/키/세션/소스 결합을 검토했다. 실제 ENV/target·ARM2와는 미결합이다.
- 테스트 결과: 직접 묶음214개 중213개 통과(pytest29.45초·부모29.994초), 시험용 filesystem root 매핑 실패1개를 fixture만 보완해 해당 격리 설치1개 재검증 통과(1.10/1.500초). 앞선206통과/빈 일정 미기록1실패는 명시적 IDLE_UNBOUND 진단으로 고쳤다. 승인 이미지 CPython3.12.8 직접82개 통과(14.38/15.337초). 최초 ABI81통과/코드 동결1실패는 공유 .pyc의 패치 판본 혼용으로, 빈 pycache_prefix에서 원문 재컴파일 지문4개 일치와 같은82개를 재검증했다. 고정값/검사는 그대로이며 CI도 명시3.12.8·분리 캐시로 확인한다. CI 경로16개(1.43/1.873초), 현황77/23/68·소스566파일/정확 검토 기록 통과. 원본 태그 고정 자료의 trailing whitespace1건은 bytes/SHA 그대로 보존하고 직접 작성한 코드/문서/시험의 공백 검사를 구분했다. 새 전체 pytest/PR CI·실제 엔진/GPU는 미실행이다.
- 다음 단계: 로컬 결과/준비 파일과 Source8cc79523을 검토해 기존 #283에 main 통합·후속 /2를 draft로 반영할 커밋을 정리하고 push 승인을 요청한다. 실제 현재 V1 ENV/target·Pod/CID/세대와 ARM 전 결합, 후보 후속 의미·전체 그룹/기한·실제 해제/새 세대 회복·별도 communication-stall·제품 변환/등록은 후속이다.
- 막힌 것: 새 /2 push/병합·GPU/비용·추가 다운로드는 아직 승인 전이다. 현재 C 여유13.03GiB이며 추가 이미지/모델 다운로드는0이다. 읽기 전용 /2를 새 장애 제어점/실행기/공통 GPU 계약/판정/수락/등록의 완료로 세지 않는다. M-B4는 보관하며 원본 센서15개·native /28·팩·root runtime/contracts bytes는 main 그대로다.

## 2026-11-15 — 기준 V1 worker 연결 /2 진행 중 체크포인트

- 한 일: 사용자가 후속 /2·HMAC 연결을 승인했고 #281만 main82831e36으로 병합했다. #283/7711cb80는 CI전체통과(update13,599/기존skip34,624.70/625.585초)·draft다. 새 main에서 로컬 브랜치 codex/ma3-v1-worker-binding-20261115를 구성해 #283의 source 대조와 새로운 queue 수신/응답 코어·동결 설치/키 검증 골격을 연결했다. 기준 V1의 정확 queue2함수·scheduler1함수를 기존 별도 검토 행에 추가했다. 기존 /1 기본 snapshot 형식은 유지하고 공통 writer를 /2에서 상속한다. 제어/실행기/판정/등록과 M-B4 보관은 그대로다.
- 테스트 결과: 새 /2는 아직 미시험·미완성이다. 새 두 모듈의 구문 컴파일만 확인했다. 새 upstream queue 고정 자료에는 원본 trailing whitespace1건이 있어 전체 diff --check가 이를 보고했다. 정확 bytes/SHA를 보존하며 원문을 정리하거나 검사를 끄지 않았다. 직접 작성한 코드/문서/시험의 공백 검사와 이 upstream 진단을 구분한다. #281/972783ea의 실제 CI20개 성공(update13,598/기존skip34,1055.08/1056.445초)과 #283의 과거 source 범위 CI를 새 코드의 통과로 세지 않는다. source 목록/검토 기록은 현재 WIP bytes를 식별할 뿐 GPU/그룹 자격이 아니다.
- 다음 단계: 준비 도구·닫힌 원 기록 검증/호스트 fresh 연결, 실제 태그 메서드+EXAMPLE 협력 객체의 직접/거부/ABI 시험을 한 묶음으로 마친다. SDK 전체/alias의 동결·키/세션/원 prepared SHA·출력/예외/원 함수를 보존하는지 확인한다. 최종 source/검토 기록·현황/경로를 갱신한 뒤 기존 #283에 반영할 구체 커밋을 별도 push 승인 요청한다.
- 막힌 것: 새 /2 공개/병합·GPU/비용·추가 다운로드는 승인 범위 밖이다. 실제 worker/IPC 전체 그룹·모델 소비·기한/물리 해제/새 세대 복구·별도 communication-stall·새 ENV/target·등록은 미완료다. #283은 이 로컬 기능의 공개 전 상태를 포함하지 않는다.

## 2026-11-15 — 현재 V1 RPC 소스/원 함수의 오프라인 대조

- 한 일: 최신 main9365a65b에서 codex/ma3-v1-rpc-source-20261115를 분리했다. 승인되어 확보한 설치 소스3파일·함수12개를 현재 V1 별도 검토 표로 고정하고 기존 exact 파일/본문/globals 검사 기반을 재사용한다. 기준의 직접 worker 루프, 원 오류의 failure response 전달, 모든 rank 응답 수신 뒤 rank0 선택, READY가 device/model 초기화보다 먼저인 실제 의미를 원 code와 EXAMPLE 협력 객체로 대조했다. 기존 활성 IPC/제어 profile과 고정값·공통 입력/수락/등록·M-B4 보관은 유지한다.
- 테스트 결과: 직접159개 통과(pytest7.41초·부모7.590초), 기존 승인 이미지 추출 CPython3.12.8 직접69개 통과(pytest0.40초·부모0.522초). 첫 새 루프 시험은 실제 __init__의 필수 인자를 생략한 EXAMPLE 상태 구성 오류로1실패·158통과였고 상태 구성을 고친 뒤 같은 범위를 재검증했다. 원 함수/assert/기한/skip은 바꾸지 않았다. 현황77/23/68·경로16개·소스561파일/정확 검토 기록 관문이 통과했다. 로컬 전체 pytest·새 PR CI·실제 엔진/GPU는 미실행이다.
- 다음 단계: 현재 V1의 정확 활성 RPC 프레임·worker 객체와 요청 HMAC, IPC·프로세스 세대를 관측에 연결하고 새로운 prepared/ARM2 실제 입력으로 검증한다. 이 소스 검토만으로 실행기/TP2 전체 인과/기한/실제 해제·새 세대 회복/communication-stall·등록은 열지 않는다. push 승인 뒤 main 대상 draft PR에서 CI를 확인한다.
- 막힌 것: 새 브랜치 push는 사용자 승인 전이다. 현재 V1의 실제 관측/그룹/ENV·target과 GPU 자격은 아직 없고 별도 승인 비용이 필요하다. 기존 V0 기록·후보 자격을 이월하지 않는다. 기준 worker의 torch 장식자 함수는 원 함수 확인 없이 unwrap하거나 활성화하지 않는다.


## 2026-11-15 — 승인된 runtime final 저장 경합 시험 보수

- 한 일: 사용자 “시험 한 파일만 예외 승인”에 따라 runtime/tests/test_mvp_zeroday_profile.py의 두 final 조회가 저장 완료를 먼저 확인하도록 보완했다. 기존 assert37개·상태/필드/비밀 비노출·실제 소켓·제품 기한은 유지했다. 다른 runtime 파일/제품 소스·정책·의존성과 M-B4는 바꾸지 않았다. 원 CI 실패 로그와 저장소 밖의 정확 제안/진단을 보존한다.
- 테스트 결과: 적용한 시험 파일·경로 직접42개/60 subtest 통과(pytest6.54초·부모6.869초), 현황77/23/68·diff 통과. 적용 전 원 실패1개 확정 재현, 제안의 지연 조건1개·기존 실제 소켓7개 통과, final 미저장/손상 음성2개 거부를 확인했다. 기존 전체 assert/skip 호출 AST는 같다. guard source6796f881/561파일은 그대로다. 새 최종 head의 전체 CI는 대기한다.
- 다음 단계: 같은 #281에 승인된 CI 보수를 반영하고 정확 head의 CI를 확인한다. 기존30974aaf의 update전체13,598통과와 runtime 원 실패는 당시 head 결과로 보존한다. 별도 #283은 draft로 현재 V1 RPC 소스 대조를 검증한다.
- 막힌 것: fresh→worker/전체TP2 인과·파생 관측·현재 실제 ENV/target·GPU 자격/등록은 미완료다. 병합·새 GPU/비용·M-B4 재개는 승인하지 않았다.

## 2026-11-15 — fresh 요청 연결 PR/CI 결과와 runtime 외부 경합

- 한 일: 승인된 후속 profile/HMAC 구현을 #281(main 대상)로 공개했다. 검증 대상 head30974aaf, source6796f881을 보존한다. 코드/시험 원문·판정/고정값·M-B4 보관은 유지한다.
- 테스트 결과: PR 실행 update-default 13,598통과·기존skip34(pytest608.14초·부모608.994초), 별도CPython3.12.8·Docker stub·공유/플랫폼 계약·wheel449파일 일치가 통과했다. 전체 시험은 CI에서만 실행했다. 같은 head의 runtime PR 실행은 성공했지만 push 실행은 test_mvp_zeroday_profile.py:447의 final 행 부재로1실패·1809통과·기존skip4였다. 전체 CI 통과로 세지 않는다.
- 다음 단계: runtime의 HTTP 응답 완료 뒤 final 저장 순서와 시험의 즉시 read_all 사이 경합을 외부 검토 자료로 남긴다. 별도 예외 승인 없이 runtime을 고치거나 재실행으로 실패를 지우지 않는다. M-A3 현재 V1 exact 원 함수 대조는 별도 #283 draft에서 잇는다.
- 막힌 것: runtime 실패 해결은 update/CLAUDE.md11절의 변경 금지 범위다. 실제 worker/그룹 연결·파생 관측·새 ENV/target·GPU 자격/등록과 전체 MVP는 미완료다. 병합은 승인하지 않았다.

## 2026-11-15 — 재개: 기준 V1 fresh 선택/입력 연결 로컬 후속

- 한 일: 최신 main9365a65b에서 새 브랜치를 만들었다. #276/#278/#279와 원격 READY 수정은 보존하고 이전932490de WIP는 재적용하지 않았다. 사용자 재개·후속 native /28/HMAC 키 자산 승인으로 fresh ASGI→기본 선택→API 전체 native ID 선택→원 AsyncLLM/Processor 입력의 code/globals/self/객체·ID를 대조한다. 비밀 키는 생성부터0600·owner/NOFOLLOW/256바이트/세션·정확 bytes로 검증한다. 원본 센서/ABI와 /27 행은 main 원 bytes 그대로다. M-B4 보관·실행기/판정/공통 GPU 계약·runtime/contracts 무변경.
- 테스트 결과: 직접 영향/기존 lifecycle·파서·중립성/경로243개 통과(pytest3.71초·부모4.167초), 기존 승인으로 추출한 CPython3.12.8로 관련61개 통과(pytest1.48초·부모1.683초). EXAMPLE 협력 객체·태그 함수 본문만 실행했다. 최초 새 시험의 협력 객체 누락 수정 뒤 재검증했고 기존 assert/기한/skip은 바꾸지 않았다. 로컬 전체 pytest·새 PR CI는 미실행이다.
- 최종 관문: 현황 --check·source 검토·경로16개(pytest0.59초)·diff 검사를 완료하고 정확 source 목록 SHA 6796f881c7ef541d9b54cfe772d6354b1ab95f160fbb2c372e273a72a313d584의 결정5 검토 행을 추가했다.
- 다음 단계: 구체 커밋 push/main PR 승인을 요청한다. 승인 대기 중에는1.2절의 독립적인 source/관측 의미 대조를 계속한다.
- 막힌 것: fresh worker/RPC·캐시/runner/기동/해제의 파생 의미·실제 V1 입력/실행/등록·GPU 비용/추가 다운로드·M-B4 재개·정책 확정/J03. 이 구현을 PASS/실측/1차 완성으로 세지 않는다.

## 2026-11-15 — #278·#279 통합 검토와 1차 완성 잔여 정리

- 한 일: 사용자 요청에 따라 #276 병합 main7e8a0900·#278 통합373a360f를 #279에 합쳤다. DECISIONS/PROGRESS의 양쪽 원문·기존 검토 영수증55개를 보존하고, WORK_ORDER의 최신 M-A6/M-A7 행을 함께 유지했다. #279의 원본 센서 보존·정확 source/ABI/준비 bytes·snapshot만 지원·미검토 실행기 미개방 경계를 검토했다. 합쳐진560파일 목록 자체SHA a98a34360d9766ce22519c67edc6603efabc9e6ef58b4ecde9ad41e49ae67ec0을 재생성하고 결정5의 정확 검토 행1개를 더했다.
- 개발문서: WORK_ORDER_VLLM_MVP.md 1.1·1.2절에 반영된 구현과 남은 관측/제품 연결·TP2 장애/복구·실제 입력/모델/세션·J01/J02·J03의 종료 근거를 정리했다. V0 D1~D3 계획 중단과 M-B4 보관, 과거 SUP08 실측·준비 자료의 source 범위, 현행 팩36과 생성 현황의 한계를 구분했다. 판정·1차 제외/비적용·정책 확정 기준은 바꾸지 않았다.
- 테스트 결과: CPython3.12.3 관측기/ABI·기존 수집/센서·판본 핀·입력 조립/사전 점검/준비·설정/실행 결합·READY·CI 경로/불변식393개 통과(기존 Linux 전용skip2·기존 engine 기본 제외1, pytest17.35초/부모17.643초). 최초 명령의 존재하지 않는 시험 파일명은 수집 전에 정정했다. source560파일·현황 --check·diff --check 통과. 원본 fixture bytes는 수정하지 않았다. 전체 로컬 suite는 실행하지 않았고, 최종 head의 기본/CPython3.12.8 Linux CI를 기다린다.
- 다음 단계/경계: 정확 head CI를 확인하고 #278 뒤 #279를 병합한다. 두 PR 인수와 잔여 문서 정리 승인은 새 GPU·비용·대용량 다운로드·M-B4 실행 재개·root runtime/contracts 변경이나 정책 CONFIRMED 승인을 포함하지 않는다. 준비·CI 결과를 GPU 수락/등록·1차 완성으로 올리지 않는다.

## 2026-11-15 — 기준 V1 관측 행·CPython 3.12.8 후속

- 한 일: 병합된 #277(main `77bc05a3`)의 기존 작업트리에서 `codex/baseline-v1-observers-20261115`로 이어갔다. 원본 센서 15개/의존 파일의 정확 bytes와 CPython 3.12.3·3.12.8 코드 지문 재현 표/도구, Linux 3.12.8 CI job을 추가했다. 3.12.8 Linux x86_64와 macOS ARM에서 15개 계약 및 기반 전체 코드 지문이 일치했다. 기존 센서 bytes/런타임·OS 정책은 유지한다.
- 구현: 기준 V1 정확 설치 8파일·실제14함수의 adapter 데이터와 공통 snapshot `/27`을 추가했다. 기존 기반 사본을 사용하고 `None` 반환의 종료 함수만 입력 ID/현재 상태로 대응한다. 소스·실행 코드·런타임/OS·준비 bytes·기준 이미지/V1 선택을 대조한다. 다른 판본/미검토 함수는 섞지 않는다. fixture 원본/라이선스·미래 판본 데이터 시험·원문/iterator/property/예외·자체 재해시 거부 회귀를 추가했다.
- 테스트 결과: CPython3.12.3 기반/수집/판본/경계/CI 경로 직접8파일144통과·기존 Linux 전용skip2(pytest2.28초/부모2.434초), 추가 판본·핀·소스 관문·INV-01/02/05 묶음124통과(pytest1.92초/부모2.086초). 신규 fixture의 센서 파일 경로 누락으로 생긴 최초7실패를 실제 준비 자산 경로로 바로잡았으며 기존 assert/skip을 바꾸지 않았다. CPython3.12.8 신규2파일39통과(pytest1.50초/부모1.904초), 정상 dependency 파일 읽기 사례를 더한 최종31개 구성 시험도3.12.3 통과(pytest0.43초/부모0.593초). 소스556파일/목록 `f302eaf2b5d4b2122b0ed9b0d147db5087fa8109f61768c057b2fa3afa1c5d37`과 결정5 검토 행, 현황 --check 및 원본 fixture를 제외한 staged diff --check 통과. fixture 원본의 trailing whitespace10곳은 정확 bytes 보존을 위해 유지했다. 전체 로컬 suite는 실행하지 않았으며 전체/3.12.8 최종 검증은 새 PR CI에서 확인한다.
- 다음 단계/미확인: `/27`은 raw snapshot 준비/수집만 지원한다. fresh 요청 선택/ASGI 연결·캐시/runner/worker/rank/profiler/uvicorn 파생 의미와 실행기 개방은 별도다. GPU 실행·모델 다운로드·실측/생산자 등록·판정/팩·공용 계약은 바꾸지 않았다.

## 2026-11-15 — #278 최신 main 통합 검토

- 한 일: 사용자 요청으로 #276 병합 main7e8a0900을 #278에 통합하고 PROGRESS의 양쪽 원문을 보존했다. 조립 도구의 정확 파일/정책/ENV·target·prepared·공통 입력 범위, 원 bytes 복사, 실환경 준비 false 경계를 검토했다. 현재 main의 common-input 구현을 실제 조회하는 경로를 확인했으며 이전 준비 보고서와 원자료를 소급 수정하지 않았다.
- 테스트 결과: CPython3.12.3 입력 조립·계획/사전 점검/준비·설정·실행 결합·READY 회귀·CI 경로107개 통과(pytest14.15초/부모14.310초). 전체 로컬 suite는 실행하지 않았으며 통합 head의 Linux CI로 확인한다. 제품 source는 main과 동일한555파일/e8be89b9 목록이다.
- 다음 단계/경계: 통합 head를 기존 PR에 push하고 CI 통과 후 #278을 병합한다. #279도 통합·검토하고 1차 완성의 남은 개발/실측/공식 판정 조건을 작업지시서에 갱신한다. 새 GPU·비용·다운로드·M-B4 재개·runtime/contracts·수락 기준 변경은 없다.

## 2026-11-15 — M-A7 입력 조립 후속 PR 생성

- 한 일: 결정39의 push·PR 승인 뒤 기능 검토6167e30d를 일반 push하고 main 대상 [#278](https://github.com/dohashelby/byul/pull/278)을 열었다. 소비 구현을 담은 [#276](https://github.com/dohashelby/byul/pull/276)은 draft 유지다.
- 테스트 결과: 직접73개·후속25개·EXAMPLE4사례 제품 결합·현황/diff 관문은 통과했다. 새 head 전체 CI는 진행 중이다. 실제 입력/엔진 결과를 만들지 않았다.
- 다음 단계: 정확 head CI를 확인한다. 소비 구현이 없는 main에서는 조립 도구의 implementation_available와 실행 결합 사전 대조 상태가 false로 남는 의존 관계를 유지한다.
- 막힌 것: 현재 V1 ENV/target·선택 모드 함수/핀/기동 자격·ARM2 실제 원 기록과 전체 TP2 수락/등록. 새 비용·병합은 별도이며 M-B4 보관.

## 2026-11-15 — #276 READY 원 기록 저장 경쟁 수정

- 한 일: 최신 원격 bb14f094까지 보존했다. PR 전체 시험에서 candidate/death의 CONTROL_READY 원 snapshot 누락1건을 확인했다. source가 READY 파일을 쓰고 snapshot을 닫기 전에 actor가 SIGKILL할 수 있어, actor가 같은 CALL/상위 프레임·대상 세대·nonce·ARM/READY 해시·정확 source의 검증된 닫힌 snapshot을 확인한 뒤에만 동작하도록 고쳤다. 기존 ARM 기한 안에서 기다리며 누락·중복·불일치는 장애 적용 없이 거부한다. 제품 소비와 #278 파일 조립은 구현된 작업으로 인계 문서를 갱신했다.
- 테스트 결과: 새9개 회귀는 수정 전 모두 snapshot 저장 전 동작으로 실패했고 수정 후 통과했다. CPython3.12.3 직접 영향/설정/공통 입력/소스/경로/불변식370개 통과(기존 engine 기본 제외1, pytest19.69초/부모19.893초). source555파일·목록 자체 SHA e8be89b903031631806fde51cf873d84ccb75779665479cd0ff7526f733ba287의 정확 검토 행, 현황 --check와 diff --check를 확인했다. 새 source의 전체 Linux CI는 push 후 확인한다. 전체 로컬 pytest는 실행하지 않았다.
- 실패 이력: bb14f094 PR 기본 suite는1실패/13,511통과·기존skip34(pytest804.01초/부모805.430초)였다. 제품 소스가 같고 PROGRESS만 다른 a15f426b의 push suite13,512통과를 이 실패의 해결로 대신하지 않는다. bb14f094의 runtime 첫 실행은 각각 응답504와 벽시계0.270초<0.25초 주장 실패였고, 같은 head의 2회차는 양쪽1,810통과·기존skip4·하위시험1,012다. runtime 원인 해결로 세지 않으며 원 실패 로그를 보존한다.
- 다음 단계/경계: 기존 #276 브랜치에 수정과 검토 목록을 push하고 정확 head CI를 끝까지 확인한다. actor bytes가 바뀌었으므로 실제 실행 준비물은 최종 확정 source로 새로 만들고 기존 준비물/ARM1 원 증거를 소급 갱신하지 않는다. 현재 V1 자격·새 ARM2 실제 입력·TP2 전체 수락/등록은 별도다. runtime/contracts·판정/기한·기존 assert/skip·고정값·등록표 변경, 병합·GPU/비용·다운로드는 없다.

## 2026-11-15 — M-A3 제품 경로 후속 원격 반영

- 한 일: 결정39 승인 뒤 기존 [#276](https://github.com/dohashelby/byul/pull/276)을 갱신했고 draft를 유지했다. 기능 검토c7500bcc 및 승인 기록a15f426b를 일반 push했다. M-A7 후속 [#278](https://github.com/dohashelby/byul/pull/278)도 main 대상으로 열렸다.
- 테스트 결과: 직접200개·후속75개·최종 경로16개·소스555파일/현황 관문은 통과했다. 새 head의 원격 전체 CI는 진행 중이며 실행하지 않은 결과를 통과로 기록하지 않는다.
- 다음 단계: 두 PR의 정확 head CI를 끝까지 확인하고 실패 원인을 고친다. 판정/기한/고정값·기존 assert·skip을 완화하지 않는다.
- 막힌 것: 현재 V1 실제 입력·ARM2 원 기록·TP2 전체 수락/등록. #276/새 PR 병합과 새 GPU/비용은 이번 승인 범위 밖이다. M-B4 보관.

## 2026-11-15 — 제품 경로 후속 공개 승인

- 한 일/다음 단계: 결정39로 M-A3 c7500bcc·M-A7 6167e30d의 push·PR 반영이 승인됐다. 기존 #276 draft를 갱신하고 M-A7 main PR을 열어 새 CI를 확인한다. 원격 head5dc166cc와 main77bc05a3는 승인 시점 재확인했다.
- 테스트 결과/막힌 것: 승인 기록만 추가해 제품 source555파일/목록 SHA와 직접 시험 결과는 그대로다. 실제 입력·전체 TP2 수락/등록 미완료와 병합/새 비용 별도 경계를 유지한다.

## 2026-11-15 — M-A3 공통 rank 입력의 제품 실행 연결 후속

- 한 일: #275가 사용자 계정으로 main b00e4126에 병합됐음을 확인하고 #276 draft·M-B4 보관을 유지했다. 최신 main #277 및 원격 #276의 main 통합 이력을 모두 보존했다. 기존 rank_failure의 common-input 파일 소비 구현으로 공통 rank-fault 파일을 guard select/run/judge/report·guard update의 양쪽 비교·정확 EVD/RES/RPT 저장/복원에 연결했다. native Kubernetes source 자격·팩/판정/기한·등록표는 그대로다.
- 소스/입력: source555파일·목록 자체SHA ea734eb57a98626f599725ac9d11e5f6483a9fc83439e4abcd0b4bfae88a70be의 정확 검토 행을 넣었다. 새로운 미결합 준비물6개는 product-v4 경로에 두고 과거 준비물/키/원자료를 덮어쓰지 않았다. 두 쪽 V1 선택은 요청 구성이며 실제 모드/함수/핀 자격은 미확인이다. SDK14 bytes 동일은 GPU 자격이 아니다.
- 테스트 결과: 최신 main 통합 직접200개 통과(pytest41.56초/부모41.876초). 양쪽 guard update 비교를 추가한 최종 직접75개 통과(pytest34.73초/부모34.992초). 새 M-A7 조립 도구와 /1·/4·두 쪽 EXAMPLE 네 사례의 select/run/judge/report/verify 직접 결합도 통과(25.989초). 묶음은 중복되므로 합산하지 않는다. ABORTED/EXAMPLE/세 축 UNKNOWN·원 기록/공백·기존 독립 FAIL 보존을 확인했다. guard update의 ABORTED 종료코드1과 필수 관측만 EVD에 남기는 기존 동작을 유지했다. 새 시험의 잘못된 객체 API·종료코드 기대를 바로잡았으며 기존 시험/assert/기한/skip·판정 변경은 없다. 새 변경의 전체 CI는 아직 없다.
- 현황: 생성 CSV에서 LIF-08의 supported_implementations에 common-input만 추가됐고 연결 수23/68·실측 상태는 그대로다. source/현황 관문 통과. 통합 diff 검토에서 진행 기록 누락을 발견해 원격 전체 기록을 복구했고 최종 기록 보존을 대조한다.
- 다음 단계: 직접 영향 최종 관문·한국어 검토/인계 메모를 마치고 구체 커밋의 push 승인 뒤 #276 draft를 갱신해 새 CI를 확인한다. M-A7 후속은 별도 main PR로 올린다.
- 막힌 것: 현재 V1 ENV/target·선택 모드의 정확 함수/핀/실제 기동 자격·ARM2 새 원 기록·전체 TP2 그룹/정상/탐지/상위 전달/새 세대 복구·GPU 등록. 실제 M-A3/J01 전체 완료는 아니다. 새 GPU/비용/대용량 다운로드·후속 push/병합은 미승인이다.

## 2026-11-15 — #276 최신 main 통합과 검토 소스 재고정

- 한 일: 사용자 요청으로 #275·#277 병합 main `77bc05a3`를 #276 head `3df5fb9c`에 통합했다. DECISIONS/PROGRESS의 양쪽 원문과 모든 기존 검토 영수증49개를 보존해 충돌3곳을 해결했다. 합쳐진 제품 source554파일의 목록 자체 SHA `cbbc57b3e3b05b167509024b357f0abc97b55b2e768f26f71f6ed209d2807d15`를 재생성·검토하고 결정5 검토 기록1개를 더했다. 새 미등록/부분 입력의 한계와 원자료/ARM1 귀속은 유지한다.
- 테스트 결과: CPython3.12.3 로컬의 사전 결합 파일·잘못된 입력/사후 귀속 거부·source/요청 식별·입력 계획/점검별 설정·J02/CLI·불변식288개 통과(기존 engine 기본 제외1, pytest17.86초/부모벽18.038초). SDK14 자산(bootstrap 포함)은 통합 전 #276과 bytes가 같다. source554파일·현황 --check·diff --check 통과. Linux 전용 /proc·pidfd·원 RPC/물리 신호 묶음과 전체 기본 suite는 새 head의 Linux CI로 확인한다. 기존 macOS 환경 제한을 시험 skip/기한/기대값 변경으로 숨기지 않는다.
- 다음 단계: 기존 #276 브랜치에 반영해 PR/push의 새 CI를 확인한다. 작성자 후속은 ma3-rank-fault-producer 문서에 LIF08 소비/EVD→RES→RPT, 기준 초기 V1의 정확 RPC 관측 자격, TP2 그룹·탐지/상위 전달·기한/복구 원 근거, 새 ARM2 실제 입력·J01 대조/등록 순으로 적었다.
- 막힌 것/경계: 전체 M-A3 미완료를 명시한 Draft를 유지한다. 이 요청은 #276 병합·새 GPU/비용/다운로드·M-B4 재개·root runtime/contracts/기존 판정/기한/고정값/등록 관문 변경을 포함하지 않는다. 과거 준비 보고서/원 증거와 현재 source를 구분하고 기존 준비물의 검토 source SHA를 소급 수정하지 않는다.

## 2026-11-15 — #275 병합·#277 J02 실행 및 점검별 사전 점검 수정

- 한 일: 사용자 승인으로 #275를 main `b00e4126`에 merge했고 #277 기반 `858ac35e`에 main을 통합했다. J02의 여러 실행기가 함께 있어도 기존 Kubernetes 전환 관문을 사용하게 했다. 양쪽 HTTP 실행기 집합·각 쪽 모든 HTTP target의 같은 내용·ENV/Pod 신원·baseline 종료/candidate Ready·지연 결합 신규 파일 조건을 유지한다. 전환 target 해시는 검증한 HTTP 실행기에만 전달해 다른 수집기의 역할/세대별 target을 덮지 않는다. M-A 파일 사전 점검은 쪽별 설정 뒤 `for_check()`를 적용해 실제 점검별 파일을 검사한다.
- 추가 수정: 기존 #277 CI `43686824138`의 6실패/13,353통과/34skip(pytest621.66초)은 원 로그로 보존했다. 기준 V1 선택 변수만 추가되면서 SUP08 로컬 감사가 서로 다른 환경변수 이름을 비교하던 문제였다. 정확한 판본 데이터·렌더 기록·선택 변수 값을 대조한 뒤 선택 엔진 의미로 비교하며, 누락/변경/중복/valueFrom/과거 선택 미기록·다른 환경변수 차이는 계속 거부한다. 과거 V0 결과/파일은 수정하지 않았다.
- 테스트 결과: CPython3.12.3 직접 영향·update CLI·불변식 386개 통과(기존 기본 engine 제외1, pytest19.42초/부모벽19.560초). J02 전체 실행기 설정에서 선정한 점검의 양쪽 EVD→RES→RPT, 전환 실패 시 baseline 보존/candidate 미전송, 추가 HTTP target의 잘못된 ENV/내용/누락·지연 결합, 점검별 root/side 우선순위·없는 파일/다른 ENV 거부를 확인했다. source551파일/목록 `461087ef808a63c8c9784d9178c2406bca141237b46f0fef50393cf5895f5858`와 결정5 검토 행, 현황 --check·diff --check 통과. 로컬 신규 시험의 예외 형식과 기존 재사용 시험 호출 인자를 바로잡은 뒤 같은 묶음을 재검증했다.
- 원격 통합 검증: 첫 일반 push는 병행 반영된 `b8cb8510` 때문에 거부돼 원격 커밋을 merge했다. SUP08 감사 구현은 원격의 정확한 선택 변수 검사를 보존하고 양쪽 회귀 시험을 모두 합쳤다. 같은 CPython3.12.3 묶음의 최종393개 통과(기존 engine 제외1, pytest21.28초/부모벽21.450초), 제품 소스/목록 SHA는 위와 동일하다.
- 다음 단계/막힌 것: 수정 커밋을 #277에 push하고 새 head Linux CI로 전체 기본 suite를 확인한다. #277 병합은 이번 요청에 포함되지 않는다. root runtime/contracts·팩·판정/기한·등록표·원본 증거와 실제 GPU 자격은 바꾸지 않았으며 엔진/클라우드/GPU 실행이나 다운로드는 하지 않았다.

### #277 최신 main 통합 — M-A7 팩36 입력/준비물 보존

- 한 일: #275가 mainb00e4126에 병합된 뒤 #277의 PR 충돌로 CI가 시작되지 않음을 확인했다. 최신 main을 통합하고 PROGRESS의 양쪽 추가 기록을 모두 보존했다. M-A7 입력/준비물·현재 팩36 기본 감사 연결과 CI 경로를 그대로 받았다. 제품 소스 목록은551파일/a0706cf1…로 동일하며 새 검토 행을 중복 추가하지 않았다.
- 테스트 결과: CPython3.12.3 직접 통합 영향6파일88개 통과(pytest14.45초/부모14.583초), 소스 목록 관문·diff --check 통과. 전체 로컬 pytest는 실행하지 않았으며 통합 head의 PR CI를 확인한다.
- 다음 단계/미확인: 새 V1 관측 대상표·실제 기동/GPU 자격은 앞선 범위대로 남는다. main의 과거 SUP08 입력 유효/52쪽 부재 보고를 새 V1의 실제 입력 자격으로 승격하지 않는다.

### #277 CI 후속 — SUP08 로컬 기동 비교를 V1 선택 의미와 연결

- CI 결과: head858ac35e의 전체 시험은 6실패·13,353통과·기존skip34(pytest621.66초/부모622.585초). 실패는 두 판본의 raw env 전체를 비교하던 SUP08 로컬 감사에서 기준에만 필요한 V1 opt-in을 차이로 본 한 원인과 그 자료를 받는 입력 준비의 전파였다. 별도 runtime/web·계약/플랫폼/Docker 검사는 통과했다.
- 한 일: 현재 provider의 정확한 선택 엔진/변수를 render와 YAML에 먼저 대조한 뒤, 확인한 선택 변수만 엔진 의미로 정규화했다. 다른 환경은 계속 원래대로 비교한다. 원 assert·판정·기한·skip은 바꾸지 않았다. 자체 재해시 뒤 선택값/변수 변경·중복·과거 미기록 구성과 무관한 환경 차이를 거부하며, 임의의 새 선택 변수 이름도 provider 데이터만으로 처리함을 검증했다.
- 테스트 결과: CPython3.12.3 관련 3개 파일41개 통과(pytest5.77초/부모6.022초, 단일 실행). 제품 source/packs/등록표는 그대로라 소스 목록a0706cf1…도 유지한다. 전체 suite는 로컬에서 돌리지 않고 새 PR head의 CI로 확인한다.
- 다음 단계/미확인: V1 기동·관측 자격/GPU 실측은 위 기록과 동일하게 미완료다. 로컬 파일/EXAMPLE 준비 성공을 실제 실행이나 공식 판정으로 올리지 않는다.

### #277 V1 전환 후속 — 세대의 최신 옵션 가정 제거

- 한 일: 기준 소스에 없는 V2 runner 환경변수와 최신 `--no-async-scheduling`·`--profiler-config`를 세대가 요구하던 경계를 확인했다. 금지 환경변수 값/인자를 판본 데이터로 선언하고 일반 렌더 코드가 거부하게 했다. 세대 이름·판본 문자열 조건을 새로 넣지 않았다.
- 테스트 결과: CPython3.12.3 새/직접 영향 두 파일 38개 통과(pytest0.60초/부모0.742초). 가상 판본의 임의 환경변수 금지값도 데이터만으로 적용됨을 확인했다. 최신 소스 목록은 `a0706cf1549b216e9503839e7338a52b2cee48a60e4ddb2289b262243b53fa2e`이며 결정5 검토 행을 추가했다. 전체 시험은 최신 head의 CI로 확인한다.
- 다음 단계/미확인: 위 본문과 동일하다. 기준 초기 V1의 지원 범위를 넓히려면 해당 세대의 실제 기동 방식/관측 의미가 필요하며 금지 목록을 끄거나 다른 판본의 자격을 이월하지 않는다.

## 2026-11-15 — #277 기준 V1 전환과 판본 앵커링 방지

- 한 일: 클로드의 미커밋 기동 설정 두 파일을 이어받았다(기준 head `c60be056`). 기준은 upstream V0 기본값을 보존하고 판본/정확 이미지 데이터로 V1을 선택한다. 렌더 기록·ENV 요청 구성·실제 Pod 환경변수 대조·엔진 의미의 비교 조건까지 연결했다. 초기 V1이 거부하는 LoRA 세대도 판본 데이터로 거부한다. V0 D1~D3와 전용 질문은 중단 기록으로 바꾸고, 기존 V0 예외/실측을 V1에 이월하지 않도록 원인/다음 작업을 재분류했다. 개발 기준은 ma6-version-applicability 24절이다.
- 테스트 결과: CPython3.12.3 직접 관련 7개 파일 85개 통과(pytest3.44초/부모3.823초), 단일 실행·병렬 옵션 없음. 미래 판본/임의 환경변수 데이터만 추가해 렌더, 다른 이미지 비적용, 충돌·Pod 변수 누락/변조/중복/valueFrom 거부, 양쪽 같은 선택 비교와 과거 미기록 구성 비승격을 확인했다. 소스 검증551파일·현황 `--check`·`git diff --check` 통과. 소스 목록 SHA `c3998cbd21b58c94075c8a6f3c09267806f86d11859945e4924699801693dfda`에 결정5 검토 행을 넣었다. 전체 시험은 로컬에서 실행하지 않았으며 이번 head의 PR CI로 확인한다.
- 다음 단계: 기존 #277 브랜치에 반영하고 CI를 확인한다. 이후 기준 초기 V1의 대상표·정확 행/관측 의미, CPython3.12.8 자기 코드 지문, 후보 stream_buffer/profiler·REQ10을 잇는다.
- 막힌 것: V1 선택은 엔진 내부 지원/실제 V1 기동·모델 호환·GPU 등록의 완료가 아니다. 기존 LoRA/REQ16 adapter 분기는 V1에서 별도 대응이 필요하다. 과거 모델 기동/캐시 예외/SUP08 실측은 V0 구성의 결과로 보존한다. runtime/contracts·공통 판정/기한·팩·생산자 등록표·원자료를 바꾸지 않았고 AWS/GPU/이미지/모델 다운로드는 하지 않았다.

## 2026-11-15 — 0.30.0 파생 센서 행: termination 계열 `/25` 연결, initialization `/26`

- 한 일: request_termination·observation_state(LIF-10·12, REQ-12, OBS-02)를 `/25` 기록으로 0.30.0에서 열었다(사용자 승인으로 판본표 assert 1개 변경). initialization 센서를 바꾸지 않고 0.30.0 `multiproc_executor` 행으로 겹치는 `/26`을 추가해 LIF-09를 열었다. 관측 세 함수는 두 판본 소스가 같다. stream_buffer(uvicorn 0.53.0 bytes 없음)·profiler(동작 차이)는 원인을 적고 닫아 두었다. ma6-version-applicability 23절.
- 테스트 결과: CI와 같은 CPython 3.12.3 venv에서 새 직접 시험(`test_ma6_initialization_release.py`, release rows·판본표)과 initialization·lifecycle capture 관련 시험 162개 통과(`-n` 없이). 전체 pytest는 PR CI로 확인한다.
- 다음 단계: uvicorn 0.53.0 설치 파일 확보 뒤 stream_buffer 행, profiler 의미 검토, V0 관측기 D1~D3.
- 막힌 것: uvicorn 설치 bytes 확보 방법(이미지 레이어 또는 배포 wheel)은 다운로드 승인이 필요하다.

## 2026-11-15 — M-A6-V6 0.30.0 lifecycle 정확 행 profile `/25`

- 한 일: 사용자 결정 M-A6-V6에 따라 기반 `/8`을 바꾸지 않고 0.30.0 정확 설치 행 18개로 기반을 설정하는 `vllm_lifecycle_release_sensor.py`(`/25`)를 추가했다. 검토 4개 모듈 중 scheduler·gpu_model_runner·gpu_input_batch는 기반 지점 의미가 같아 행을 넣었고 default_loader는 반환 tuple이 달라 공백으로 두었다. 준비 자산·기록 검증·세션 결합(카탈로그 `lifecycle_release_rows`, 0.30.0만)을 연결하고, 기반 지점만 쓰는 REQ-05·PLT-10·PLT-11·native_route를 0.30.0에서 열었다. 판본 혼합 bytes는 거부한다. ma6-version-applicability 22절.
- 테스트 결과: 직접 시험 `test_ma6_lifecycle_release_rows.py` 6개와 판본표 시험 통과. 관련 시험 11개 파일을 `-n` 없이 돌렸고 실패·오류 목록이 V6 직전 커밋과 같다(로컬 CPython 3.12.13 원인). 전체 pytest는 PR CI로 확인한다.
- 다음 단계: 파생 센서별 0.30.0 추가 모듈 행(termination·stream_buffer·initialization·profiler·attempt/output), V0 관측기 D1~D3, REQ-05 V0 대상표.
- 막힌 것: GPU 생산자 등록·실제 기동 확인 전이다. multiproc_executor 고정값은 두 이미지 모두 불일치(M-A3).

## 2026-11-15 — M-A6 실행기 단위 판본표(0.7.0·0.30.0)

- 한 일: 판본 관문을 실행기→카탈로그 기능 조회로 바꿨다(`engine_profiles.EXECUTOR_FEATURES`, 0.31.0 결과 동일). 외부 관측 실행기 10종을 `vllm-external-observation/1`로 두 판본에 열고 런타임 판본 확인도 실행기 기능으로 좁혔다. 엔진 안 관측 실행기는 닫아 둔 채 판본 프로필 `executor_gaps`에 원인을 기록하고, `j02_run_config` 보고서에 `version_gap`을 붙였다. 결정 31 이미지 대조 근거로 후보 고정값 13행을 `image_pin`으로 올렸다. 기준 V0 D1~D3 설계와 J02 남은 공백을 ma6-version-applicability 19~21절에 썼다. 결정 질문 M-A6-V1~V6.
- 테스트 결과: 직접 시험 `test_ma6_executor_version_table.py` 7개, 판본표·J02 조립·코드 선택 시험 통과. 영향 시험 45개 파일에서 새 실패 없음(로컬 CPython 3.12.13 원인의 기존 실패는 기준 커밋과 같음). 전체 pytest는 PR CI로 확인한다. 지난 J02 입력으로 본 정적 보고서: 판본 원인 기준 19행·후보 13행 모두 기록, READY_STATIC 6→18.
- 다음 단계: 사용자 결정 M-A6-V1~V6(2026-11-15, 모두 추천안)에 따라 V0 관측기(D1~D3)·REQ-05 V0 대상표·0.30.0 lifecycle 센서 행(V6) 구현. 기준 CPython 3.12.8 센서 지문 행.
- 막힌 것: 두 판본의 엔진 안 관측 비교는 V0 관측기와 0.30.0 센서 행이 없어 아직 나오지 않는다. 기준 이미지 레이어 4개(5.04 GB)를 결정 31 범위 밖에서 중복으로 받았다(클라우드 비용 없음).

## 2026-11-14 — RB2-S 점검별 실행기 설정

- 한 일: 사용자 결정 "점검별 설정 둔다"로 `[check_config.<점검>]`을 그 점검의 실행기 칸 위에 병합하게 했다(`configuration.for_check`; core 실행·결합 계산, 사전 준비 점검, 지원 평가, 이월 미리보기). 실행기·판정·팩 무변경. DECISIONS RB2-S, RUN_BINDING 10절, SPEC §4.5.
- 테스트 결과: 직접 시험 `test_check_config.py` 3개와 결합 시험 포함 35개 통과. 준비·이월·지원 평가 관련 시험 묶음은 아래 PR 기록 참고. 전체 pytest는 PR CI로 확인한다.
- J02 조립: `tools/j02_run_config.py`(운영자 선언 → guard.toml, 63×2 정적 보고)와 직접 시험 4개를 더했다. 빈 선언 보고에서 OBS-03은 Kubernetes 구현 미등록으로 나왔다.
- RB2-J 반영: 사용자 결정(J1 웹 초안 값, J2 kubectl get 자동, J3 포함, J4 원인 기록 UNKNOWN)으로 `--web-values`(팩 36 DRAFT 정책 변환)·`--discover`(읽기 전용 get으로 쪽별 target)·OBS-03 원인 기록을 더했다. 직접 시험 11개 통과. 실제 웹 값으로 본 공백은 RUN_BINDING 12.1.
- 다음 단계: 실제 lab에서 `--discover` 실행, 정책 값 없는 24개 점검과 `[run_binding]` 16개의 값 출처 정리, SUP-08 @36 재검증(고정 자료가 있는 기기에서).
- 막힌 것: 기록 생산자 미배포(세션), PLT-07·08·09·SUP-13 프로필 불일치, SUP-08 고정 자료 위치.

## 2026-11-15 — M-A3 준비물 J01 연결·M-A7 현재 파일 재점검

- 한 일: 기존69개 행·M-B 입력·정책값·A18개 준비물/사례10파일2,078개를 보존한 별도 J01 계획 사본에 M-A3 미결합 준비물6개를 연결하는 도구를 구현했다. manifest/settings·14자산·소스 귀속/이미지·6독립 세션·빈 관측 폴더를 대조하고 이미 관측/결합/완료한 입력은 미입력으로 바꾸지 않는다. 현재 common-v3 준비물6개를 실제 파일로 확인해 rank-linked-v2 계획을 만들고 공개 요약/CI 경로를 추가했다. ENV/target/binding/common input/실제 결과는 null, 실행/실환경 자격은 false다.
- 테스트 결과: 직접56개 통과(pytest17.25초·벽17.486초), 최종 경로16개·현황 --check·기존 source549파일 관문 통과. 현재 파일 결합을 다시 점검해 과거 SUP08 두 쪽 유효·나머지 A52쪽 파일 부재를 확인했다. 기존18개 준비물 manifest·10사례 파일 SHA는 유지됐고 신규 GPU/엔진/네트워크 실행은 없다. 기존 #275 head8b7360bf CI11개 성공과 새 로컬 변경의 검증을 구분하며 새 CI는 아직 실행하지 않았다.
- 다음 단계: 사용자 결정37로 추가 push가 승인됐다. 기존 #275에 반영해 새 head CI를 확인한다. 현재 ENV/target·기동 전 자격이 확보되면 ARM 전에 제품 입력을 결합하고 실제 새 원 기록을 조립한다.
- 막힌 것: 현재 시험 GPU는 삭제된 상태라 현재 live 입력을 수집하지 않는다. 과거 ARM1 사례를 새 ENV/target에 사후 귀속하지 않는다. 전체 TP2 그룹/탐지/상위 전달 기한/복구 수락·실제 등록 및 나머지136쪽의 결합은 미완료다. M-B4 보관·runtime/contracts 무변경·새 비용/대용량 다운로드/병합 별도 승인 원칙을 유지한다.

## 2026-11-15 — #271 병합 확인과 M-A7 팩36 파일 사전 점검

- 공개: 사용자 승인으로 main 대상 [#275](https://github.com/dohashelby/byul/pull/275)을 열었다. 병합은 별도 승인 전이다. PR CI는 최신 head의 checks로 확인한다.

- 한 일: #271을 사용자 승인으로 main86ef57c1에 병합했고 검증 head1aeb946a와 tree가 같음을 확인했다. 이 main 기반 별도 브랜치에서 팩36 감사·v8 prepared18개/독립18세션·사례10파일/2078개·REQ17그룹2개를 연결했다. 파일 SHA/신원·정책 형식·현재 /1·/2 실행 결합을 네트워크 없이 확인하는 mvp_a_input_preflight 도구를 더했다. 기본 materialize의 감사 파일을 팩36으로 바꿨고 새 문서를 CI목록 두 곳에 넣었다. 기존 실제 SUP08 ENV/target 두 쪽의 팩36 계약 조립/파일 결합은 유효하지만 과거 입력임을 보존했다.
- 테스트 결과: 직접 입력/감사/결합2단계/경로78개 통과(pytest13.66초·부모벽14.370초), 앞선 직접30개 통과. 실제 prepared18개·settings/모든 자산 bytes·사례10파일·분할그룹 SHA를 재확인했다. 팩36 모델/코드/기동 실제 파일 감사60.173초·오류0. 새 도구의 결과2쪽 유효·52쪽 입력 부재이고 모든 ready/input_preflight/live 자격=false·actual_results=null이다. 제품 소스는 main과 같아 기존 소스549파일/목록87b6e926 검토 행을 사용한다.
- 다음 단계: 사용자의 후속 push·PR 생성 승인을 받아 main 대상 PR을 열고 CI를 확인한다. 실제 실환경의 ENV/target·수집기 자격을 갖춘 뒤 실행 직전 사전 점검을 다시 해야 한다. M-A3의 제품 입력 결합을 별도 main 브랜치에서 진행한다.
- 막힌 것: 신규 GPU는 삭제돼 새 실제 수집을 하지 않았다. M-B4는 보관하며 다른 생산자 자격·A52쪽/전체136쪽·M-A3 그룹/기한/등록 및 전체69개는 미완료다. #271 통합 CI의 runtime 게이트웨이504/200 한 실패를 보존했고 같은 head의 다른 실행과 재실행은 통과했으나 원 경합 해결로 세지 않는다. 전체 로컬 pytest는 실행하지 않았으며 새 브랜치 push·PR 생성은 승인됐고 병합은 별도다. PR CI는 해당 head의 checks로 확인한다.

## 2026-11-15 — M-A3 사전 결합된 RPC 공통 부분 입력 구현 후속

- 한 일: 보조 대화에서 사용자가 승인해 전달한 M-A7/M-A3 후속을 기존 main86ef57c1·#275/#276 위에서 이어갔다. 기존 원 snapshot 검증3함수를 AST 동일하게 host adapter로 옮겨 tools 의존을 제거하고, ARM2/외부 예상 범위·선택 원 기록/HMAC/claim/READY/물리 영수증·시계를 검증하는 미등록 공통 /1·/4 생산자와 입력 도구를 구현했다. 실제 장애 적용과 지연의 물리 CONT+SOURCE RELEASE만 사건으로 옮긴다. 기존 delay/death/exception 의미와 별도 communication-stall 분기를 유지하고 탐지/상위 전달/복구를 채우지 않는다. SOURCE RELEASE가 빠져도 확인된 적용 사실을 보존하며 계약의 독립 FAIL이 누락 공백과 함께 유지됨을 확인했다.
- 한 일: 현재 소스552파일/목록5b38f322의 정확 검토 행을 기록하고 새 미결합 준비물6개/독립 세션6개를 common-v3에 생성했다. 엔진 SDK14 bytes는 이전 미실행 후보와 같고 host 변환만 추가했다. 기존 후보/실제 원 기록은 보존했다. 현재 준비 보고서와 CI 경로 두 곳을 추가했다. 새 생산자와 기존 생산자를 실제 등록하지 않았다.
- 테스트 결과: 직접187개 통과(pytest11.71초·부모벽11.982초), 최종 기준 이미지 Python ABI131개 통과(pytest8.84초·벽9.172초). 최종 source로 과거 실제6사례/329개 snapshot·제어 HMAC/원 CALL/물리 영수증을 재검증해 gap0과 원 소스 귀속을 유지했고 ARM1의 사후 결합을 전부 거부했다. 별도 새 producer 호출도6사례 모두 PRODUCT_BINDING_REQUIRED로 거부했다. 현황 --check·정확 source552파일·최종 경로16개 통과. 기존 #276 headafe78c39의 CI18개 성공과 새 로컬 변경의 검증을 구분하며 새 CI는 아직 실행하지 않았다.
- 다음 단계: 사용자 결정37로 추가 push가 승인됐다. 기존 #276 draft에 반영해 새 head CI를 확인한다. 현재 실환경 ENV/target 확보·ARM2 사전 결합·새 실제 원 기록의 부분 입력 조립을 이어간다.
- 막힌 것: 삭제한 GPU를 재생성하지 않았다. 현재 입력/관측 자격·실제 부분 입력·전체 TP2 인과 그룹/탐지/상위 전달 기한·같은 소유자 복구 수락·communication-stall의 별도 관측·새 소스 GPU 확인/등록은 미완료다. M-B4 보관·runtime/contracts/기존 판정·고정값·기한·등록 관문을 유지한다. EOF가 EXITED 관측보다 먼저 올 수 있어 이를 상위 전달의 인과/기한으로 쓰지 않았다. 전체 로컬 pytest·신규 엔진/클라우드 실행은 없다.

## 2026-11-15 — #271 병합 확인·M-A3 제품 입력 사전 결합 후보

- 공개: 사용자 승인으로 main 대상 [#276](https://github.com/dohashelby/byul/pull/276)을 열었다. 전체 미완료를 명시한 draft로 유지하며 병합은 별도 승인 전이다. PR CI는 최신 head의 checks로 확인한다.

- 한 일: #271을 main86ef57c1에 병합했고 병합 tree는 검증한 head1aeb946a와 같다. PR CI18개와 병합 후 main의 UPDATE/Runtime 두 workflow가 성공했다. runtime gateway의 최초504/200 실패 로그와 동일 head 재시도 성공을 함께 보존하며 원인 해결로 세지 않는다. M-B4 브랜치745e76f0는 보관했다.
- 한 일: 현재 정확 검토 소스의 준비물·sealed ENV·target·세션·Pod/container/restart를 ARM 전에 HMAC으로 묶는 도구와 actor/source ARM/2를 구현했다. 현재 TP2/PP1/DP1 입력만 받으며 기존 ARM/1 lab 재생·nonce/물리 신호/lease·기한·등록 관문은 유지했다. 두 판본의 지연/예외/종료용 새 미결합 준비물6개·독립 세션6개를 만들고 보고서와 CI 경로 두 곳에 기록했다. 새 ENV/target/결합 파일·실행 결과는 생성하지 않았다.
- 테스트 결과: 직접 입력/제어/실제 시험 소유 자식의 신호·해제/설치/기존 생산자/경로151개 통과(pytest10.95초·부모벽11.384초). 기존 기준 이미지 Python ABI에서는 직접95개 통과(pytest7.30초·벽7.638초). 과거 여섯 실제 ZIP의 크기/SHA·snapshot329개·제어 HMAC/원 CALL/물리 영수증/새 Pod 정상 요청을 재검증했고 gap0과 기존 소스 귀속을 보존했다(벽12.849초). 여섯 ARM/1 모두 제품 사후 결합을 거부했다. 현황 --check·소스549파일/목록e0c39ae8의 정확 검토 행 관문 통과. 전체 로컬 pytest·신규 GPU/클라우드 실행은 하지 않았다.
- 다음 단계: 사용자 결정36으로 새 M-A7/3 브랜치 push·main PR 생성이 승인됐다. M-A3 draft를 유지하고 새 PR CI를 확인한다. 이후 사전 결합을 필수로 한 정확 원 관측/물리 영수증의 공통 rank-fault 사건 변환과 TP2 전체 그룹/탐지/상위 전달/복구 수락을 이어간다.
- 막힌 것: 현재 시험 GPU는 삭제된 상태다. 현재 TP2 ENV/target·기동 전 자격·새 SDK GPU 대조가 없고 새 준비물6개는 미결합/미실행/미등록이다. 전체 인과 그룹·기한·새 소유자 복구·생산자 등록·M-A3 전체 완료는 미완료다. 새 GPU/비용/대용량 다운로드와 새 브랜치 push/병합은 별도 승인 범위다. C 여유11.61GiB를 확인했으며 추가 대용량 추출의12GiB 하한을 적용한다.

## 2026-11-15 — 승인된 #271 병합을 위한 팩36 main 통합

- 한 일: 사용자 결정35를 기록하고 main31e4c3c6의 승인된 B2/팩36을 #271에 통합했다. PROGRESS 양쪽 모든 행·결정34/기존 결정·전체 검토 행을 보존했고 현황을 재생성했다. 통합 소스 목록 자체SHA87b6e926/549파일의 변경23개는 main과 정확히 같고 rank SDK bytes는 d5102e5b와 같다. 기존 여섯 GPU 사례·@34 SUP08 실측을 팩36 실행으로 바꾸지 않았다.
- 테스트 결과: 직접 실행 결합1/2·현행 제품 연결·입력 도구·현황·경로143개 통과(pytest61.10초·부모벽61.532초). 소스549파일 관문·현황 --check·diff --check 통과. 기존 d5102e5b CI9개 성공은 보존하고 새 통합 head CI를 별도로 확인한다. 전체 로컬 pytest는 실행하지 않았다.
- 다음 단계: 새 CI 통과 뒤 승인한 #271을 main에 병합한다. 그 main에서 M-A7 팩36 실제 파일/입력 조립과 M-A3 판정 입력 연결을 별도 작업으로 이어간다.
- 막힌 것: 현재 GPU 노드는 삭제돼 새 실측/실환경 수집은 실행하지 않는다. M-A7의 기본 로컬 감사는 팩35로 남아 팩36으로 재검증해야 하고, 실제 ENV/target·관측 자격 및 M-A3 전체 그룹/기한 수락·등록은 미완료다. M-B4 보관·runtime/contracts 무변경을 유지한다.

## 2026-11-14 — 기존 async 큐 센서 시험의 30ms 시계 경합 보수

- 후속 검증: 같은 원인의 예외 정상 경로도100ms READY 지연으로 재현해, 해당 시험에서 제어기와 센서의 주입 단조 시계를 함께 맞췄다. 기존30ms 한도와 원 RPC 예외/출력 assert는 그대로다. 이전 지연 실패·수정 지연 성공·수정 활성화 무시 만료의 추가 진단3건과 직접72개(pytest1.88초·벽2.228초)가 통과했다. 제품 시계나 소스/판정은 바꾸지 않았다.

- 한 일: head6da10660 CI에서 앞선 PLT12/현황 실패는 통과했으며 기존 async 큐 시험의 READY 파일 fsync/스레드 준비가30ms 제어 기한을 소모해 RELEASE 대신EXPIRED가 나왔다. 제품 제어기는 그대로 두고 해당 시험의 주입 가능한 단조 시계만 고정한 뒤 wait가10ms씩 전진하며 release 파일을 쓰도록 했다. 기존30ms 기한·원 async/worker 함수·스레드·출력 동일성·모든 assert/skip을 유지했다.
- 테스트 결과: 직접 센서/제어/경로72개 통과(pytest2.54초·벽2.799초). 저장소 밖 진단3건에서 이전코드는100ms READY 게시 지연으로 기존 assert가 EXPIRED를 검출했고, 수정코드는 같은 지연에서도 RELEASE/원 출력이 유지됐다. 수정코드도 해제 게시를 막으면30ms 시계에서 EXPIRED로 기존 assert가 실패함을 확인했다. CI 원 결과13299통과·1실패·기존34skip(pytest834.62초·부모벽835.983초)은 원본대로 보존했다.
- 다음 단계: 시험 보수의 최종 PR CI를 확인한다. 원자료·소스564e73b1/549파일·등록표·판정·기한·runtime/contracts·의존성은 바꾸지 않았다.
- 막힌 것: 전체69개/실제 공통 판정 입력과 그룹 수락·등록은 앞선 기록대로 남아 있다. 신규 EC2/EBS/SG 정리는 확인됐고 추가 GPU 실행은 없다. #271은 draft·병합 미승인이다.

## 2026-11-14 — 승인된 신규 GPU 자원 최종 정리 확인

- 한 일: 여섯 RPC 원자료 ZIP과 각 대조 기록을 로컬에 보존하고 13:10 UTC 최종 무부하 감사에서 실증 Pod0·GPU 계산프로세스0·L4 네 개 모두 메모리0MiB를 확인했다. AWS 종료 지연에 강제 종료를 적용한 뒤 13:18:06 UTC 신규 인스턴스 TERMINATED, 새200GiB EBS·전용SG 삭제를 각각 API로 확인했다. 기존 사용자 자원은 변경하지 않았다. 공개 RPC 요약에 정리 확인·보수 예산 추산을 덧붙였다.
- 테스트 결과: 최종 문서/CI경로 직접16개·현황 --check 통과. CI 원인 보수117개 중 생성물1건 외116개가 통과했고 재생성 후 현황21개 전부 통과했다. 마지막 코드/자료 수정7059ffc5의 PR CI는 실행 중이다. 전체 로컬 pytest를 돌리거나 전체 통과로 보고하지 않았다.
- 다음 단계: #271의 최종 문서/수정 CI를 끝까지 확인한다. 이후 남은 범위는 실제 판정 입력/그룹 수락·등록 및 나머지 실행 입력이며, M-B4 보관과 병합 미승인을 유지한다.
- 막힌 것: 전체69개·A52쪽/전체136쪽 입력 결합·공식 재판정은 미완료다. 예비비15달러·단가 여유를 포함한 최종 보수 추산은36.8269달러이며 실제 청구액이 아니다. 승인 상한100달러와 구분한다.

## 2026-11-14 — 두 판본 RPC 6사례 원자료 대조와 통합 CI 원인 수정

- 한 일: 기준 소스789817e3/목록30f4ea1d, 후보 소스5a39cb4e/목록564e73b1의 지연·예외·종료6사례를 각각 새 Pod 복구와 함께 검증했다. 329개 원 snapshot·제어 HMAC·정확 source/자산을 대조했고 모두 gap0이다. 지연은 실제 STOP/CONT·영향 요청200, 예외/종료는500, 각 새 세대 요청은200이다. 공개 원본 ZIP/SHA/소스 귀속은 `docs/dev-1/ma3-rpc-gpu-observations-20261114.json`에 남겼다. 과거 진단 실행은 실패로 보존했다. 팩35 통합 후 누락된 팩34 정의 색인은 고정커밋의77개 파일 bytes SHA를 대조해 보완했고, PLT12 모의 사건/실행 결합은 같은 고정 시계를 써 초 경계 경합을 없앴다. 판정 기준·기존 assert/skip·EVD/RES/팩 원본은 바꾸지 않았다.
- 테스트 결과: head5b6597c9 CI 기본 suite는13298통과·2실패·기존34skip(pytest614.22초·부모벽615.107초)이므로 전체 통과로 보고하지 않는다. 직접 영향117개 중116개가 통과했고 색인 완료 전 생성물 정합성1건은 현황 재생성 후21개 전부 통과했다(pytest1.26초). 나머지 직접 회귀/경로 및 source549파일 대조는 앞선 결과를 보존한다. 새 소스 관측은 등록/전체 그룹 수락이 아니다.
- 다음 단계: 이 수정의 PR CI를 다시 확인하고 원인을 고친다. 6개 원자료 반출과 Pod/GPU 계산프로세스0개 감사를 마친 동일 신규 노드의 종료·EBS/전용SG 삭제를 확인한다. AWS 종료 지연으로 강제 종료도 요청했고 완료 확인 전에는 정리 완료로 세지 않는다.
- 막힌 것: 전체 TP2 인과 그룹·탐지/상위 전달 기한·실제 공통 판정 입력 연결/등록·A52쪽/전체136쪽 입력 결합·전체69개는 남아 있다. 결정34의 V0·REQ16 해당 캐시 UNKNOWN은 유지한다. M-B4 보관/runtime/contracts 무변경. #263은 현재 GitHub에서 CLOSED/미병합으로 조회되며 변경하지 않았다. #271은 draft이며 병합 승인 없음.

## 2026-11-14 — 팩35 로컬 입력과 후보 정상 RPC 실제 대조

- 한 일: 팩35 SUP-08 기동/정책 파일과 로컬 감사 보고서를 새로 만들고, M-A7 v7 prepared18개·사례10파일/2,078개·REQ-17 분할 그룹2개의 실제 파일 SHA·설정·독립 세션을 재확인했다. 현행 입력 계획·공개 준비 기록을 v7에 연결하고 팩34 v6/실측 원본은 보존했다. 기본 입력 생성 도구가 팩35 감사 보고서를 읽도록 바꾸고 CI 경로 목록 두 곳에 추가했다. 후보 새 SDK의 실제 읽기 전용 원자료29행은 gap0/HTTP200이며 빈 일정16행은 요청/장애 자격=false로 별도 기록됐다.
- 테스트 결과: 입력 생성·SUP-08 감사·경로36개 통과(pytest6.13초), 현황 --check 통과. 새 SDK 직접106개와 기준 Python53개(pytest2.83초) 통과 결과를 보존한다. 후보 정상 원 ZIP/개별 snapshot HMAC·소스/자산을 대조했다. 기존 후보 v2 진단을 소급 삭제하지 않았다.
- 다음 단계: 동일 확정 SDK의 후보 지연·예외·종료와 독립 새 Pod 복구를 순차 검증한다. PR CI·현재 입력 자료와 미완료 범위를 정리한다.
- 막힌 것: v7은 미결합 준비물로 실제 ENV/target·노드 설치·실행 사전 점검은 미완료다. 과거 SUP-08 팩34 실측을 팩35 실행으로 바꾸지 않는다. 전체 그룹·기한 수락·생산자 등록과 전체69개는 미완료다.

## 2026-11-14 — 빈 일정과 활성 요청을 구분하는 RPC 후보 보수

- 한 일: 실제 후보 정상 요청에서 ID 읽기 거부 진단을 재현했다. 정확 클래스의 예정 요청 dict가 비고 총 예정 토큰이 정수 0인 경우만 adapter 데이터로 구분해 IDLE_CALL/RETURN/RAISE로 남긴다. 이 행은 요청 HMAC·상위 활성 결합·장애 자격이 없고 control을 호출하지 않는다. 기존 요청 ID 읽기의 빈 값 거부, 정확 소스/ABI/파일 고정값, 기존 gap·등록표·판정은 유지했다. 잘못된 합계·거짓 요청/부모 결합·장애 자격으로 다시 서명한 원자료도 거부한다. 팩35 로컬 준비물 v7은 prepared18개·사례10파일/2,078개이며 팩34 v6는 보존했다.
- 테스트 결과: 직접 영향·입력 생성·경로106개 통과(pytest7.81초·벽시계8.099초), 추가 ABI 대조를 수행했다. SUP-08 팩35 로컬 모델/코드/기동 파일 재대조31.081초, 오류0개다. 실행·사전 점검 완료를 뜻하지 않는다.
- 다음 단계: 새 고정 소스로 후보의 읽기 전용 정상 요청을 먼저 대조하고, 관측 자격을 충족한 경우에만 후보 지연·예외·종료를 순차 실행한다.
- 막힌 것: 새 빈 일정 분류의 실제 GPU 확인, 후보 장애 사례, 실제 ENV/target 결합 및 전체 점검 실행은 미완료다. 과거 실제 팩34 SUP-08 결과는 팩35 실측으로 바꾸지 않는다.

## 2026-11-14 — 실제 RPC 관측 공백 원인 코드 보존

- 한 일: 관측 실패 시 기존 gap을 그대로 두고 실패 단계와 허용된 고정 진단 코드만 더했다. 사용자 예외의 원문·본문·토큰은 문자열로 만들지 않는다. 후보 지연 v2의 실제 STOP/CONT·HTTP 200·새 Pod 정상 응답은 원자료에 있으나 fault 16개·recovery 8개 RPC gap이 있어 전체 무결성 대조는 통과하지 않았다. 기준 지연·예외 v2는 각각 gap 0으로 대조됐다. 기준 예외는 HTTP 500·새 세대 HTTP 200이며, 전체 점검 완료·등록은 아니다.
- 테스트 결과: 직접 영향·경로 40개 통과(pytest 2.28초), 정확 소스 549파일 대조 통과. 빈 일정의 기존 거부 시험과 원 호출 보존을 유지하고, 고정 진단·비밀 원문 거부 시험 2개를 추가했다.
- 다음 단계: 확정된 새 소스로 후보의 읽기 전용 정상 요청을 관측해 실제 실패 코드를 확인한다. 추가 장애 주입은 해당 관측 자격을 확인한 뒤 진행한다.
- 막힌 것: 후보 관측 공백 원인 및 나머지 장애 사례·전체 점검 입력은 미완료다.

## 2026-11-14 — #271 최신 main의 실행 결합값 분리 통합

- 한 일: main `2ba7a072`의 PACK-BASELINE@35·B1 실행 결합값 구현과 B2 설계 문서를 통합했다. 양쪽 진행·결정·검토 기록을 보존하고 현황표를 재생성했다. 관측 SDK bytes는 `789817e3`와 같으며, 진행 중 GPU 사례는 기존 소스 목록 `30f4ea1d`에 계속 귀속한다. B2 구현은 하지 않았다. 새 통합 소스 목록은 `35705431`(549파일)이다.
- 테스트 결과: 실행 결합값·입력 도구·rank SDK·경로 직접 회귀 162개가 통과했다(pytest 21.27초·벽시계 21.603초). 목록 재생성 직후 검토 행이 없어 관문 15건이 거부됐고, 결정 5의 정확 SHA 검토 행을 추가한 뒤 해당 15개가 통과했다. 소스 549파일 대조·현황 --check가 통과했다. 전체 pytest는 PR CI로 확인한다.
- 다음 단계: 통합 입력 생성과 GPU 장애 사례 원자료 대조를 이어간다. 후보 지연의 RPC 관측 공백은 성공으로 처리하지 않고 원본을 보존한다.
- 막힌 것: 후보 RPC 추가 호출의 관측 공백 원인 확인·수정, 실제 ENV/target과 나머지 점검 실행은 미완료다.

## 2026-11-14 — 실제 기준 TP2 지연/재개·새 세대 정상과 후속 단계 진단 보수

- 한 일: source70f2607a/8761acb0를 실제 기준 GPU 이미지에 설치해 정상 source/RPC/ID/초기IPC 자격 뒤 rank0에 pidfd SIGSTOP을 보냈다. 실제 S→T, 같은 전체 문맥의 SIGCONT/T→S와 시각 순서를 별도 HMAC 영수증으로 확인했고 해당 요청HTTP200·새 Pod/프로세스 세대 정상HTTP200을 확인했다. 원 ZIP101,251 bytes/SHAafce6cca와 fault24/복구12 snapshot을 반출했다. 원 실행의 후속 모델 단계에서 이미 사용한 nonce claim을 재확인하며 진단1개가 나와 전체 자격 통과로 세지 않는다.
- 테스트 결과: 물리 적용/재개·클라이언트·새 세대 정상 사실과 모든 control HMAC은 확인했다. fault source23행/진단1개, recovery12행/진단0개를 원본대로 보존한다. 보수 뒤 직접 영향/경로131개 통과(pytest4.78초·벽시계4.983초), 기준Python 새67개 통과(pytest2.35초). 같은 ARM SHA/문맥/부모 객체에 결합된 정확 claim만 소비 완료로 인식해 후속 호출에 재적용하지 않으며, 잘못된 claim은 진단/무주입으로 거부하는 회귀를 추가했다. 기존 READY/파일/nonce/물리 적용 검사를 완화하지 않았다. 새 목록 자체SHA30f4ea1d/548파일에 결정5 정확 행을 추가한다. 전체 로컬 pytest는 실행하지 않았다.
- 다음 단계: 수정 묶음과 원 실패를 같은 draft PR에 반영하고 새 준비물/세션으로 기준 지연을 다시 검증한다. 원 진단을 지우거나 PASS/완료로 바꾸지 않는다. 통과한 자격에서만 나머지 두 판본 사례와 새 세대 정상/입력 정합성 검토를 계속한다.
- 막힌 것: 첫 실행의 물리 사실은 유효하지만 source 진단1개 때문에 전체 자격은 미완료다. 독립 클라이언트200을 장애 오류 전달로 만들지 않고 scope_complete/인증/등록=false를 유지한다. 나머지5개 실제 사례·A 입력52쪽/전체136쪽·전체69개 실증은 남았다. 동일 신규 노드는 재개 상태이며 예산 감시를 유지한다. M-B4 보관/runtime/contracts 무변경을 유지한다.

## 2026-11-14 — 일회용 nonce·pidfd 신호·독립 해제 감시의 CPU 묶음

- 한 일: private ARM/READY/action의 HMAC·정확 세대/설정/자산·원 CALL/API ID·rank0/TP2를 결합하고 일회용 claim/만료/취소를 분리했다. 예외 주입 경계는 CONTROL_RAISE/original_invoked=false로 원 함수 실행과 구분한다. 실제 초기 IPC/정상 nonce 관측 후 같은 UID/PID namespace의 pidfd만 대상으로 하는 actor와 별도 resume lease를 구현했다. 신호 전 잠재 stop 의도를 전달해 actor 사망/lease 만료에도 pending SIGSTOP를 지우며 death에는 CONT를 보내지 않는다. 새 자원/이미지/의존성/판정/등록은 추가하지 않았다.
- 테스트 결과: 직접 영향/경로130개 통과(pytest4.90초·벽시계5.079초). 새66개는 기준 이미지 Python에서도 통과(pytest2.28초·벽시계2.508초). HTTP 대역과 실제 원 RPC/barrier·소유 Python 자식에 대한 SIGSTOP/SIGCONT/SIGKILL·finally 없는 actor 사망/lease 만료의 재개를 확인했다. 제품 소스548파일/목록 자체SHA70f2607a의 결정5 정확 행을 추가했다. head0e5cf695 CI9개 모두 SUCCESS이며 새 묶음 CI는 별도 확인한다. 전체 로컬 pytest·GPU 장애는 실행하지 않았다.
- 다음 단계: 묶음을 고정해 새 prepare/비밀 자산으로 만들고 동일 승인 GPU 노드를 재개한다. 실제 정상 요청의 source/ID/IPC/프로세스 자격을 먼저 검증한 뒤 맞는 경로만 주입한다. 물리 영수증·독립 클라이언트 결과·새 세대 복구/실행 입력을 별도로 반출·검토한다. 전체 그룹/상위 전파/기한·등록 여부를 실제 근거 범위 밖으로 올리지 않는다.
- 막힌 것: 새 nonce/actor 경로는 아직 실제 두 엔진에서 자격을 확인하지 않았다. 실제 GPU 장애0회, scope_complete/source_authenticated/engine_group_verified/producer_registered=false를 유지한다. 새 세대 복구의 실제 결과·A 입력52쪽/전체136쪽·다른 관측기/전체69개 실증은 미완료다. 동일 신규 노드는 stopped로 설치본 임시 보존 중이며 #263 draft·M-B4 보관·runtime/contracts 무변경을 유지한다.

## 2026-11-14 — 정확 상위 RPC 프레임·동일 worker/요청의 CPU 연결

- 한 일: 같은 구현에 판본별 RPC source 데이터를 더해 기준 driver 안 worker 호출과 후보 worker RPC 안 wrapper 호출, API 반환 ID/후보 내부 재배정을 관측한다. 같은 요청 HMAC·문맥·실제 원 함수 code/globals/self 프레임·worker 객체 경로를 모두 대조하며 토큰/ID/시각만으로 연결하지 않는다. 앞뒤 call 지문·원 호출/예외를 보존하고 관측 sink의 BaseException도 원 호출을 바꾸지 않는다. 기존 IPC scope와 source 행은 그대로다. 실제 과거 준비물은 정확 소스 SHA/전체 자산 해시로만 재검증하며 현재 자산 누락을 거부한다.
- 테스트 결과: 직접 영향/경로103개 통과(pytest8.14초·벽시계8.541초). 새39개가 두 Python ABI에서 각각 통과했다(기준3.08초·후보2.94초). 설치6/8파일·4/5함수의 정확 bytes/ABI 컴파일 소비를 확인했지만 모듈 namespace 대역이며 실제 엔진 실행은 아니다. 과거 실제 GPU 원 기록은 각3개/gaps0로 다시 대조했다. 현황 --check·546파일 소스 관문·diff --check 통과. 소스 목록 자체SHAa65e78f3의 결정5 행을 추가했고 기존 native24·등록표·TP1 조건은 무변경이다. 앞선 head998a5d20 CI9개 모두 SUCCESS이며 새 코드 CI는 별도 확인한다. 전체 로컬 pytest는 실행하지 않았다.
- 다음 단계: 이 묶음을 고정해 같은 draft PR에 반영하고 nonce 제어·실제 PID/세대·물리 주입/해제·새 소유자 복구를 연결한다. source/CPU 거부 시험을 충족한 경로만 동일 승인 GPU에서 실행한다. 현재 원 RPC 프레임 연결 true를 전체 그룹 수락/생산자 인증으로 쓰지 않는다.
- 막힌 것: 새 RPC 연결은 CPU EXAMPLE 검증이고 실제 엔진 관측·nonce/주입/해제/복구 제어는 미완료다. 실제 장애0회·source_authenticated/engine_group_verified/producer_registered=false, 동일 노드 stopped/설치본 임시 보존을 유지한다. A 실제 입력52쪽/전체136쪽과 다른 관측기 등록·전체69개 실증은 별도다. #263 draft·M-B4 보관·runtime/contracts 무변경을 유지한다.

## 2026-11-14 — 활성 요청 연결의 구조체 ID 읽기 구성요소

- 한 일: 정확 source hook이 넘길 요청 metadata에서 ID만 세션 HMAC으로 바꾸는 adapter 구성요소를 구현했다. 구조체 목록·양수 스케줄 dict·external/internal 재배정 쌍을 구분하고 실제 클래스 namespace/표준 슬롯 또는 일반 dict만 읽는다. property·사용자 getter/descriptor·원문 본문/토큰을 읽지 않으며 다른 클래스·중복/상한·형식·읽는 도중 교체를 거부한다. 기준/후보의 헤더 ID와 후보 내부 ID 재배정, 기준 비-driver worker broadcast 구조 및 정확 실행 지점을 설치 소스에서 확인했다. 현행 모델 표의 미고정/미기동 설명을 실제 기동 사실과 결정34에 맞췄다.
- 테스트 결과: 새17개가 CPython3.12.3/3.12.8에서 각각 통과했다. 기존 승인 레이어의 msgspec C 모듈844,672 bytes를 추가 다운로드 없이 제한 추출해 두 이미지의 실제 C 슬롯에서도 ID 읽기/변경 구분을 확인했다. 프로젝트/venv 의존성은 무변경이다. 직접 영향/경로81개 통과(pytest5.16초·벽시계5.649초), 현황 --check·545파일 소스 관문·diff --check 통과. 기존544파일 bytes는 모두 같고 새 reader 한 파일만 목록에 추가했다. 목록 자체SHAbdb24d02에 결정5 정확 검토 행을 추가했다. 문서 커밋a3bcf197의 CI9개 모두 SUCCESS이며 이 새 코드 CI는 별도 확인한다. 전체 로컬 pytest는 실행하지 않았다.
- 다음 단계: 요청 ID와 정확 RPC 진입/반환, 실제 worker 객체·PID/시작세대/IPC를 같은 nonce의 제어에 결합한다. 기준 driver 실행 안 worker 호출과 후보 내부 ID 재배정/worker RPC 안 호출을 각각 고정 source 데이터로 고르고 원 호출/예외를 보존한다. 물리 주입·해제 보장·새 세대 복구의 CPU 거부 시험 뒤에만 같은 승인 노드에서 실제 장애를 검증한다.
- 막힌 것: 이 구성요소는 아직 실제 source hook/제어에 연결하지 않았고 rpc_active_verified/source_authenticated/producer_registered=false다. 주입·해제·새 세대 복구는 미완료이며 실제 장애0회다. 기존 native24 고정값/TP1 자격·판정/등록표·runtime/contracts·M-B4는 무변경이다. 동일 GPU 노드는10:28:01 UTC stopped이며 설치본을 임시 보존한다. 실제 A 입력52쪽/전체136쪽은 이 구성요소로 채워지지 않는다.

## 2026-11-14 — 두 판본 실제 IPC/TP2 기동과 REQ-16 결정34

- 한 일: head7e49f608/source7c225d4e의 읽기 전용 hook을 동일 승인 GPU 노드의 두 이미지에 실제 설치했다. 두 쪽 TP2 모델 로드·GPU2개·정상 HTTP200, 각각3개의 닫힌 source/IPC snapshot을 확인했다. 기준 부모/실제 rank1의 시작세대·task/result pipe와 후보 부모/rank0·1의 시작세대·broadcast/개별 response HMAC이 일치했다. 원 ZIP28,565 bytes/SHA220d8d64와10파일 해시를 반출하고 정확 자산/본문/세션/HMAC을 재검증했다. 기준 모델 로드의 실제 디스크 대기와 가중치2개 순차 읽기/SHA 재대조를 기록했으며 새 다운로드/설정 변경은 없다. 기준 V0가 지정 멀티모달 prefix caching을 꺼 비교 측정력이 없음을 확인했고 사용자 결정34로 V0 유지·해당 기준 캐시 분기만 원인 있는 UNKNOWN 예외를 기록했다.
- 테스트 결과: 제품 코드가 같은 head7e49f608의 PR #271 CI18개 모두 SUCCESS. 실제 두 쪽 정상 HTTP200과 source_rows_verified=3씩/gaps0, 부모-자식 세대/IPC 원 기록 대조가 통과했다. 문서 연결 뒤 경로16개 통과(pytest1.70초·벽시계2.234초), 현황 --check·544파일 소스 관문 통과. 실제 상태를 요약한 문서만 수정했고 src/packs/검토 목록·기존 고정값/등록표·판정·runtime/contracts는 바꾸지 않았다. 전체 로컬 pytest는 실행하지 않았다.
- 다음 단계: 같은 승인 브랜치의 draft #271에 실측/결정 기록을 반영하고 새 CI를 확인한다. 초기 IPC 근거와 활성 요청/RPC·nonce·대상 세대의 결합, 정확 주입 경계·물리 해제·새 소유자 복구의 필수 경로를 설치 source에서 확정해 구현한다. 코드 준비 동안 동일 신규 노드는 일시 정지를 요청했고 반출본/설치본을 보존한다. 최종 종료 시 이번 신규 EBS/SG까지 정리한다.
- 막힌 것: 이번 hook은 초기 메타데이터 관측이며 활성 요청·장애 전파·기한·물리 해제·새 세대 복구 전체를 검증하지 않는다. source_authenticated/engine_group_verified/producer_registered=false, 장애 주입0회를 보존한다. 기준 V0 요청 전달/작업자 실행 구조는 후보와 다르며 기존 native24 source 불일치와 TP1 거부 조건을 유지한다. 실제 ENV/target은 SUP-08 두 쪽만 봉인했고 A27개 기준52쪽/전체69개 기준136쪽이 남는다. 결정34로 해당 캐시 예외만 닫았으며 나머지 입력·관측 완료나 새 결과 객체를 만들지 않았다. #263 draft·M-B4 보관·runtime 경합 미해결/무변경을 유지한다.

## 2026-11-14 — M-A3 읽기 전용 source hook·비밀 준비 자산·닫힌 snapshot 후보

- 한 일: 같은 hook 구현에서 adapter 데이터로 기준 queue·후보 shared-memory 관측 위치를 고른다. 정확 Python ABI/이미지·설치 파일/SHA·함수7개 본문·namespace를 먼저 대조하고, 원 함수의 인자/반환/예외를 보존한 앞뒤 경계에서만 읽는다. 커널 IPC 지문과 동일 UID·PID/time namespace의 실제 자식 시작 세대, source graph·원 관측 구간을 남긴다. 기존 sitecustomize/loader 선택과 원래 guard 패키지를 보존한다. 준비 경로는 import 경로에서 제거하고 _byul_rank_ipc 전용 namespace로만 로드한다. 비밀 키는 준비 디렉터리에만 두며 snapshot은 HMAC·O_EXCL로 봉인한다. 기존 native24·판정·등록표·M-B4는 변경하지 않는다.
- 테스트 결과: 독립 Python 프로세스 설치/원 호출·payload 보존과 HMAC/본문/자산 변조 거부 등을 포함한48개가 CPython3.12.3/3.12.8에서 각각 통과했다. 직접 영향/경로305개 통과(pytest73.71초·벽시계74.412초), 현황 --check·544파일 소스 관문 통과. 60초를 넘겨도 중단/실패 gate를 추가하지 않았다. 목록 자체SHA7c225d4e의 결정5 정확 검토 행을 추가했고 기존 기록을 보존했다. 앞선 #271 head407640c2 CI18개도 모두 성공했다. 전체 로컬 pytest는 실행하지 않았다.
- 다음 단계: 이 묶음을 고정해 같은 승인 브랜치/PR로 올리고 새 CI를 확인한다. 동일 신규 GPU 노드의 설치본을 재개해 실제 두 이미지에서 읽기 전용 hook·물리 IPC/프로세스 세대와 정상 요청을 확인한다. CPU 예제와 실제 source/GPU 확인을 구분하고 raw 원자료를 보존한다.
- 막힌 것: 아직 실제 엔진에 새 hook을 설치하지 않았으며 source_authenticated/engine_group_verified/producer_registered=false다. 초기 IPC 연결은 요청별 TP 계산·장애 탐지/상위 전달/기한·해제·새 소유자 복구 전체를 증명하지 않는다. 기존 fault source 불일치와 미등록 관문을 유지해 장애 주입은0회다. runtime 무변경·기존 경합/추가504 문제 기록·#263 draft·M-B4 보관을 유지한다.

## 2026-11-14 — M-A3 물리 IPC 식별·정확 source 후보와 원격 병합 상태 정정

- 한 일: 부모/worker IPC의 실제 커널 객체를 세션 HMAC으로 지문화하는 읽기 전용 구성요소와 정확 이미지/파일/SHA·함수 본문/정의 namespace 대조를 추가했다. 기준 task/result queue와 후보 shared-memory broadcast/response를 adapter 데이터로 분리해4파일/7함수를 후보로 검토했다. 기존 native24·TP1 자격/고정값·판정/등록표는 유지한다. #264/#269가 사용자 계정으로 이미 main512915e1에 병합돼 있음을 재확인해 실제 GPU 후속31ec6884와 구분했고 양쪽 변경을 정상 통합했다.
- 테스트 결과: 신규18개 직접 시험이 CPython3.12.3/3.12.8에서 각각 통과했다. 실제 자식의 동일 IPC·payload 보존과 다른 객체/키·FD 교체·변경 source/body/namespace·property·symlink 거부를 확인했다. 최신 main 통합 뒤 직접 영향/경로275개 통과(pytest35.13초·벽시계35.369초), 현황 --check·542파일 소스 관문 통과. 새 소스 목록은 기존539파일에3파일만 더했으며 목록 자체SHA c04480e5의 결정5 정확 검토 행을 추가했다. 전체 로컬 pytest는 실행하지 않는다.
- 다음 단계: 최신 main 통합 뒤 직접 영향/경로·소스 관문을 검증하고 같은 승인 브랜치의 별도 후속 PR/CI로 넘긴다. 실제 source hook과 세대/양방향 IPC 원 기록을 연결한 뒤 같은 신규 GPU 노드에서 자격을 확인한다. 노드는 stopped로 확인했고 EBS/설치본을 임시 보존해 CPU 보완 중 EC2 비용을 줄인다. 발생분 포함 총100달러·예산 감시와 최종 신규자원 정리를 유지한다.
- 막힌 것: 구성요소는 관측기 설치/그룹 인증/등록이 아니며 source_authenticated/engine_group_verified/observer_installed/producer_registered=false다. TP2 인과 그룹·탐지/상위 전달/기한·해제/새 소유자 복구의 제품 연결은 미완료다. 31ec6884의 update CI는 성공했으나 runtime test_mvp_03_denial_does_not_poison_next_request가 기대(403,200) 대신(403,504)로 실패했다(1실패/1,809통과·기존skip4·subtest1,012·208.36초). 원 로그/문제 기록을 보존하고 runtime 무변경 방침을 따른다. 원 S2-05와 같은 원인으로 단정하지 않는다. #263 draft·M-B4 보관을 유지한다.

## 2026-11-14 — SUP-08 정본 GPU REGRESSED·양쪽 TP2 모델 기동·결정33

- 한 일: 결정32의 신규 단일 GPU 노드에 실제 설치·모델 파일을 검증하고 SUP-08의 실제 ENV/target을 연결했다. @34/revision5의 guard update에서 기준 ignored/PASS·후보 비승인 코드 consumed/FAIL·REGRESSED, 기능 양쪽PASS·성능UNKNOWN을 확인했다. EVD2/RES2/RPT1을 새로 생성·반출하고 공개 요약/정확 Ref·원자료 SHA와 현황을 연결했다. verification_level=MEASURED, EVD origin=MEASURED·RES origin=EXAMPLE·official=false를 원본대로 보존했다. REQ16 고정11파일4,429,592,647 bytes를 SHA 검증했고 두 판본 모두 같은 모델의 TP2 기동·GPU2개·정상 HTTP200을 확인했다.
- 테스트 결과: 원본 ZIP 경로/정규파일 검사·읽기 전용 Store의 객체/Ref/첨부 해시 검증 오류0, 자격 ZIP16개 파일의 SHA/크기 대조 통과. 직접/현황/경로51개 통과(pytest3.05초·벽시계3.31초), 현황 --check·539파일 소스 관문 통과. 첫 현황 시험은 “@34 실측 없음” 전제로 실패해 새 실측 두 행의 정확 ID/revision/SHA·EXAMPLE 출처·PASS/FAIL과 다른 점검 미승격을 요구하도록 갱신했고 과거@33 검증도 유지했다. 제품 소스/판정/팩/의존성·고정값/등록표·runtime/contracts는 변경하지 않았고 전체 로컬 pytest는 실행하지 않았다.
- 다음 단계: 결정33의 동일 신규1대·발생분 포함 누적100달러 범위에서 M-A3 정확 소스/profile·TP2 인과 그룹/전파·해제/복구를 CPU 시험으로 보완한 뒤 실제 자격을 확인한다. 코드 준비 중 노드를 일시 중지해 EC2 비용을 줄이며 같은 EBS/설치본으로 재개한다. 최종 증거 반출 뒤 신규 노드/EBS/SG를 정리한다. 고정 시간 종료는 취소 확인했고 로컬/노드 예산 감시로 비용 추산+20% 여유·전송/기타15달러 예약, 보수 총95달러에서 정리한다.
- 막힌 것: 기존 fault sensor의 정확 MP 소스는 두 이미지 모두 불일치하고 기준 CPython의 자기 코드 지문 자격도 없다. TP2 모델 정상 응답을 장애 관측 자격으로 올리지 않았으며 실제 장애 주입은0회다. TP2 인과 그룹·탐지/상위 전달/기한·death 새 소유자 복구·생산자 등록, 다른136쪽 ENV/target 결합·추가 사례/소유 범위·전체69개/J01/J02/J03은 남았다. #269는 열림/미병합, 병합 승인은 없다. #263draft·#264미병합·M-B4보관·runtime 원 경합 미해결을 유지한다.
## 2026-11-14 — RB2 실행 준비값 분리 구현(팩 36)

- 한 일: 사용자 결정 RB2-Q1~Q7로 B2 53개 키를 정책에서 빼고 `guard run`이 점검별 설정 표 `[run_binding.<점검>]`에서 읽게 했다(`run_binding` 단계별 판별·값 출처·`guard-run-binding/2`, `lifecycle_transition.inputs_manifest`, REQ-02 선언 파일 대조 생략·해시 기록, core·준비 점검 연결). 팩 36(17개 점검 revision+1), 정책 이전 도구 `--stage 2`, 예시·GPU 초안·MA7 계획·SUP-08 관문, SPEC §4.5, platform `MVP_PACK`·연결표·34 하드코딩 문구를 맞췄다. E 4개는 정책에 남겼다.
- 테스트 결과: 직접 시험 `test_run_binding.py` 13개·`test_run_binding_stage2.py` 11개 통과. 실제 팩을 쓰는 영향 시험 파일을 돌렸고, 남은 로컬 실패는 main 기준에서도 같은 원인으로 실패하는 macOS 환경 시험(initialization 제품 16, owner2 6, 기록 접근 native 2)뿐이다. 변환기 재현·현황 --check 통과. 전체 pytest는 PR CI로 확인한다.
- 다음 단계: PR CI 결과 확인. J02 공백(RUN_BINDING 9절): 점검별 실행 설정 조립 도구 확대, 공유 실행기 칸 문제(RB2-S), E 키 분리(RB2-E), MA8 감사의 팩 Ref 재검증.
- 막힌 것: 없음. 실제 GPU 실행에서 /2 결합을 확인하는 일은 다음 GPU 세션 범위다.

## 2026-11-14 — B2 실행 준비물 결합값 점검별 확인·승인안 (RB2)

- 한 일: @35에 남은 B2 키 57개(17개 점검)를 실행기 코드로 하나씩 확인해 G 20·E 4·P 33으로 나눴다. 기록 세션 9개는 lifecycle prepared의 `session`이 아닌 다른 생산자 폴더 열쇠라 prepared에서 읽을 수 없음을 확인했다. `retry_scope`·`copy_inventory`는 bytes 해시, OBS-06 계획 파일은 정책 참조를 스스로 내는 구조, LIF-11 `require_absent`는 판정 기준임을 확인했다. 1단계 `keys_for`를 그대로 넓히면 @35 재생이 깨지는 점을 찾아 단계별 판별로 설계했다. `docs/RUN_BINDING.md` 7절과 DECISIONS RB2-Q1~Q7에 올렸다.
- 테스트 결과: 문서만 바뀌어 시험 없음. 판정기·core·보고서·models·store가 B2 키를 읽지 않음을 grep으로 확인했다.
- 다음 단계: RB2 승인 범위에 따라 2단계 구현(run_binding 단계 표·값 출처, 실행기 설정 칸, 팩 @36, 정책 이전 `--stage 2`, 직접 시험, 소스 목록·검토 행)과 PR.
- 막힌 것: 팩 판본 상향·실행기 설정 형식 변경·E 키 분리는 사용자 승인 전이라 하지 않았다.

## 2026-11-14 — RB 실행 결합값 분리 구현(팩 35)

- 한 일: 사용자 승인으로 `guard-run-binding/1`을 구현했다(`executors/run_binding.py`, `core/run.py`·`application.py` 연결, `Execution.run_binding`). 44개 점검의 결합 키 222개를 `tools/overrides`와 팩에서 빼 PACK-BASELINE@35를 만들었다. 정책 이전 도구, 예시·GPU 초안 정책·MA7 계획의 @35 이전, GPU·TP2·SUP-08 입력 도구 조정, SPEC §4.5·설계 문서 6절 갱신을 했다. 소스 목록 bdc9eeec와 검토 행(결정 5)을 추가했다.
- 테스트 결과: 직접 시험 `test_run_binding.py` 13개가 통과했다. 실제 팩을 읽는 시험 파일 37개와 영향 제품 시험을 돌렸고, 남은 실패는 변경 전 기준에서도 실패하는 로컬 환경 시험뿐이다. 해당 시험은 `.pytest_tmp` 저장소 내부 경로 거부 2종, 관측기 코드 미가용 3건, Linux 소켓 1건, macOS 임시 경로 링크 1건이다. 변환기 재현 시험이 통과했고 현황 --check도 통과했다. 전체 pytest는 PR CI로 확인한다.
- 다음 단계: PR CI 결과를 보고 실패를 고친다. 플랫폼 정책 양식에서 B1 칸이 빠졌는지 확인한다. B2 키(세션·준비 파일·PLT-07/08 실행 신원)를 점검별로 확인한 뒤 별도 승인안을 만든다.
- 막힌 것: 없음. 실제 GPU 실행에서 결합 계산을 확인하는 일은 다음 GPU 세션 범위다.

## 2026-11-14 — 실행 결합값 분리 설계안·승인 요청 (RB)

- 한 일: @34 정책 키를 A(기업 결정)·A′(정책 문서 참조)·B1(guard가 계산하는 실행 결합)·B2(준비물 결합)·C(생산자 소스 SHA)·D(시험 주체)·E(외부 사건)로 분류했다. B1은 44개 점검·키228개다. sensor /2를 일반화한 `guard-run-binding/1` 설계(run 단계 계산, EVD 증거 파일+`Execution.run_binding`, config 해시 제외, 대조식·UNKNOWN/ABORTED 의미 유지, @34 재생 호환)를 `docs/RUN_BINDING.md`에 쓰고 DECISIONS 열린 질문 RB-Q1~Q5로 올렸다.
- 테스트 결과: 문서만 바뀌어 시험 없음. 판정기·core·보고서가 B1 키를 읽지 않음을 grep으로 확인했다.
- 다음 단계: RB-Q1~Q5 승인 뒤 1단계 구현(run_binding·models/core·실행기37파일·팩@35·정책 이전 도구·직접 시험·소스 목록/검토 행)과 PR.
- 막힌 것: 팩 판본 상향·정책 키 제거·`models/`·`core/` 변경은 사용자 승인 전이라 구현하지 않았다.

## 2026-11-14 — 결정32 신규 GPU 환경 승인·CLI 단기 인증 연결

- 한 일: 서울 신규 g6.12xlarge1대·암호화 gp3 200GiB·최대2시간/총20달러·노드 다운로드32GB 이내의 한정 승인을 결정32/작업지시서7절에 기록했다. 같은 계정의 단기 CLI 인증을 사용자 직접 승인으로 연결했고 STS로 계정끝3745를 확인했다. 기존 세 노드는 모두 stopped이며 아직 새 노드를 만들지 않았다.
- 테스트 결과: 기존 main 통합d7940124의 PR CI18개 모두 통과. 설치 원본 대조/경로16개·현황/539파일 소스 관문은 바로 앞 기록과 같고 제품·runtime/contracts·검토 행은 불변이다. 실제 CLI 읽기 전용 조회로 지정 AMI의 amazon 공식 소유·available/x86_64, g6.12xlarge의48vCPU/L4 4개, 기존 SSM프로필·서브넷을 확인했다.
- 다음 단계: 새 전용 SG의 외부 인바운드 없음·기존 SSM 프로필 재사용·정확 RunInstances dry-run을 확인하고 승인된 새 노드만 생성한다. driver/디스크·고정 이미지/모델·실제 ENV/target 준비와 CPU의 MP/TP2 자격 보완을 잇는다.
- 막힌 것: MP 원본 불일치/TP2 인과그룹·전파·복구와 기준 runtime 자격이 미완료다. 정확 관문/CPU 시험을 통과하기 전 장애 주입하지 않는다. #269 병합은 미승인이고 기존 자원·M-B4 보관·runtime 무변경을 유지한다. 생성 뒤 실패/상한에는 증거 반출 후 새 노드/EBS/보안그룹을 정리한다.

## 2026-11-14 — 승인된 이미지 설치 bytes 대조 완료·M-A3 차단 근거 확인

- 한 일: 결정31의46개 레이어13,630,448,638 bytes를 로컬 다운로드하고 기존 Python 두 레이어와 합친48개 SHA/크기를 검증했다. 모든 레이어 순서/whiteout/링크를 반영한 선택 추출은660,944,108 bytes로2GiB 상한 안이다. 실제 설치 소스의 태그 정확 대조 기준41/41·후보73/73개와 후보 표13행/함수53개가 일치했다. 원자료 지문·결과를 M-A3 이미지 자격 문서에 기록했다.
- 테스트 결과: 앞선 main 통합 직접115개·현황/539파일 소스 관문이 통과했고 d7940124를 기존 승인 범위의 최신 main 통합 후속으로 push했다. 외부 추출/거부7건·POSIX6건과10만 경로 overlay 대조를 확인했다. 새 문서/CI 경로 등록 뒤 경로16개 통과(pytest1.17초·벽시계1.595초), 현황 --check·539파일 소스 관문·runtime/contracts/제품/검토 행 무변경 대조 통과. 전체 로컬 pytest·엔진/컨테이너/GPU 실행은 하지 않았다.
- 다음 단계: 실제 소스에 맞춰 M-A3의 MP 관측 의미/profile과 TP2 인과그룹/전파를 보완한다. 별도 제한 GPU 세션으로 SUP-08/실제 ENV/target·모델 로드 준비를 추진할 수 있도록 노드/시간/비용/중지 계획을 정리했다.
- 막힌 것: 기준 바이너리는3.12.8이고 관측기15개에 runtime 키가 없다. 후보3.12.3의 키15개가 있어도 두 이미지의 fault MP 원본은 기존 정확 고정값과 달라 현재 기동 자격이 없다. 검사를 넓히거나 후보/등록 상태를 바꾸지 않았다. 실제 ENV/target138쪽·최종 사전 점검·GPU 실행/비용 승인도 미완료다. #269 draft/미병합·#263 draft·M-B4 보관·runtime 무변경/원 경합 미해결을 유지한다.

## 2026-11-14 — #268 병합 반영·실제 GPU 자격의 선행 조건 확인

- 한 일: 사용자 결정30으로 #268의 head8f8c33a0/CI18개·보호 소스와 경계 무변경·예상 병합 tree를 검토해 main03f70187에 병합했다. 실제 tree 일치와 main update/runtime CI 성공을 확인했다. #269에 최신 main을 정상 통합하며 PROGRESS 양쪽 기록을 보존했다. 로그인한 서울 계정의 중지된 단일GPU 인스턴스3개·G/VT48vCPU 할당량·공식 요금과 로컬 GPU/공간을 읽기 전용으로 확인했다.
- 테스트 결과: 통합 뒤 rank-fault·입력 재생성·REQ17·엔진 중립·경로 직접115개 통과(pytest11.89초·벽시계12.436초), 현황 --check·539파일 소스 관문 통과. 소스 목록을 --write로 다시 만들었으며 source1946073c와 기존 정확 검토 행은 같았다. 승인된 Python 레이어661,014,960 bytes의 SHA/크기 재검증 통과. 전체 로컬 pytest는 실행하지 않았다.
- 다음 단계: 결정31로 승인받은 나머지46개 레이어를 최대13,630,448,638 bytes 로컬 다운로드하고 설치 소스를 최대2GiB 추출한다. 실제 설치 소스 대조 뒤 TP2 인과적 그룹·장애 전파의 검증 경로를 보완한다. 준비된 노드/시간/비용/중지 계획으로 별도 GPU 승인을 받은 뒤 실제 ENV/target을 수집한다.
- 막힌 것: 현재 인스턴스는 각각 GPU1개이고 #269의 인과적 그룹/TP2 장애 전파는 미구현이다. 기존 후보 고정값·TP1 검사를 넓히지 않는다. 실제 설치 bytes·노드 내부 상태/접속·모델 로드·ENV/target138쪽·최종 사전 점검은 미완료다. 다운로드는 승인됐으나 아직 미실행이며 새 과금 기동도 하지 않았다. #269 미병합·#263 draft·#264 미병합·M-B4 보관·runtime 무변경/원 경합 미해결을 유지한다.

## 2026-11-14 — M-A3 CPU 후보를 REQ-17 병합 main에 통합

- 한 일: 메인 세션으로 전달된 사용자 승인(결정28, M-A7 PR #268의 결정 기록)으로 기존7997187b의 push·main 대상 draft PR 생성을 진행한다. #267이 병합된 main7181e57a를 정상 병합하고 진행 기록/검토 기록 양쪽을 보존한다. 원 후보와 REQ-17 제품 소스는 각각 그대로 보존하며 합쳐진 제품 전체의 소스 목록과 정확 검토 SHA를 다시 만든다. 기존 #263의 d81692c2 draft는 변경하지 않는다.
- 테스트 결과: 앞선 CPU 직접/인접/경로245개가 통과했다. main 통합 뒤 rank-fault·REQ17·공통 /4·엔진 중립·경로 직접279개 통과(pytest11.62초·벽시계12.246초), 현황 --check·새539파일 소스 관문 통과. 합쳐진 source1946073c의 정확 검토 행을 추가했고 기존 검토 행도 보존했다. 전체 로컬 pytest는 실행하지 않는다.
- 다음 단계: 승인된 후속 브랜치를 push해 main draft PR을 열고 CI를 확인한다. 실제 입력 자료가 확보되면 A7/A8 실행별 결합과 최종 사전 점검을 이어간다.
- 막힌 것: TP2의 인과적 executor 그룹 소속·기존 TP1에서 거부되는 탐지/상위 전달/기한은 UNKNOWN이다. death 새 소유자 복구·실제 설치/GPU 자격·ENV/target138쪽·GPU 대상 접근도 미완료다. 새 PR 병합·GPU/비용·추가 대용량 다운로드·runtime 예외 확대는 미승인이다. #263 draft·#264 미병합·M-B4 보관을 유지한다.

## 2026-11-14 — M-A3 TP2 관측·물리 해제·새 프로세스 세대의 CPU 후보

- 한 일: #263의 단일 rank 후보를 보존하고 main df1cf20c에서 후속 브랜치를 만들었다. 기존 고정 소스/자격과 TP1 판정은 그대로 두고, ARM 전 TP2 정상 요청·두 rank의 원 호출, 별도 SIGCONT 영수증과 정확 RELEASE, 독립적인 예상 새 프로세스 세대의 TP2 정상 응답을 각각 검증한다. 새 입력은 공통 /4 봉투를 사용하고 생산자 지문에 새 검증 모듈과 공통 /4 변환을 넣는다. 부분 사실·기존 독립 위반을 보존하며 인증/등록/완료는 주장하지 않는다.
- 테스트 결과: 직접·인접·경로245개 통과(pytest4.02초·벽시계4.408초, CPython3.12.3, 저장소 밖 새 임시 폴더). 앞선 한 건은 저장소 안 기본 임시 출력이 거부된 환경 설정으로, 제품/시험을 바꾸지 않고 --basetemp를 저장소 밖으로 지정해 같은 시험을 통과했다. 새 OS 시험은 시험이 만든 Python 자식만 SIGSTOP/SIGCONT하고 finally에서 회수했다. 현황 --check·538파일 소스 관문·정확 검토 행(source5e37c01a)·diff --check 통과. 기존 assert/skip·기준/한도와 runtime/contracts/등록표/고정값을 바꾸지 않았고 전체 로컬 pytest는 실행하지 않았다.
- 다음 단계: 새 로컬 후보를 검토하고 사용자 승인 뒤 push·main 대상 draft PR/CI로 넘긴다. 기존 #263은 draft, #264는 미병합, M-B4는 보관을 유지한다. REQ-17 #267은 CI18개 통과했으며 병합 승인은 없다.
- 막힌 것: 같은 요청에 두 rank가 관측되어도 프로세스 사이의 인과적 executor 그룹 소속은 미확인이다. 기존 TP1 투영이 TP2에서 거부하는 탐지·상위 전달·기한은 UNKNOWN이며 source_closure/scope_complete는 false다. death/새 Pod 소유자 복구·기준 V0/후보 이미지 설치 자격·GPU 재확인/등록은 남아 있다. 실제 ENV/target138쪽·GPU 대상 접근·J01/J02 실행/비용 승인도 없어 A7/A8 최종 사전 점검을 끝내지 못했다. 새 GPU/클라우드/다운로드/기존 사용자 프로세스 제어는 하지 않았다.

## 2026-11-14 — 결정29 반영: runtime 무변경·S2-05 경합 기록

- 한 일: 사용자 응답 "runtime 변경 없이 문제 기록"을 결정29와 작업지시서7절에 반영하고 M-A7-Q2의 예외 승인 요청을 종료했다. 초기 #268 headb086b195의 S2-05 경합은 미해결 문제로 기록하고 재현 로그·저장소 밖 검증 결과·미적용 패치를 보관한다. 실제 runtime 파일은 변경하지 않았다. 앞선 head4d3192e4의 CI18개 통과와 원 문제의 해결 여부를 구분한다.
- 테스트 결과: 문서3개만 수정했다. 경로16개 통과(pytest0.77초·벽시계1.055초), 현황 --check·536파일 소스 관문 통과. runtime/제품 소스·소스 목록/검토 행이 이전 head와 같음을 대조했다. 기존 전체 CI18개 통과 기록은 이전 head의 결과로 보존한다. 전체 로컬 pytest는 실행하지 않는다.
- 다음 단계: 승인된 #268 브랜치에 결정 기록을 커밋·push하고 새 head의 CI를 확인한다. 실제 대상 접근 자료가 확보되면 A7/A8의 실행별 입력 결합과 최종 사전 점검을 이어간다.
- 막힌 것: S2-05의 원 경합은 미해결이다. 예외 승인 대기 항목은 아니며 이번 결정으로 runtime 수정은 하지 않는다. 실제 ENV/target·GPU 대상 접근·노드 설치/자격·정상 요청·추가 사례/대조/소유 범위·REQ16 가중치/로드가 없어 최종 사전 점검은 미완료다. 새 PR 병합/GPU·클라우드 비용·추가 다운로드의 승인 범위도 그대로다.

## 2026-11-14 — M-A7 입력 v6의18개 prepared 직접 연결·CI 차단 기록

- 한 일: source67f1a5be와 원 계획 bytes를 고정해 inputs/ma7-materialized-20261114-v6를 새로 생성했다. REQ-15를 포함한 prepared18개/독립18세션을 같은 계획에 직접 연결하고 사례10파일/2,078개·REQ17 그룹2개·확정5값 초안을 보존했다. 이전 v5/REQ15 별도 묶음은 덮어쓰지 않았다. 현재 포인터·SHA·현행 문서·138쪽 부족표를 v6에 맞췄다. #267은 main7181e57a에 병합됐고 main CI 두 workflow가 통과했다. #269 head428a4981은 draft·CI18개 모두 통과했다.
- 테스트 결과: 실제 v6의 manifest/원 계획·prepared/설정·관측 소스 bytes·사례/그룹 SHA·정책5값·69행/138쪽 미입력·실제 결과null을 검증했다. 새 자료 연결 후 직접/경로25개 통과(pytest7.26초·벽시계7.626초), 현황 --check·536파일 소스 관문·diff --check 통과. 보호 제품 소스는 main의32733555와 같고 기존 검토 행을 유지한다. 전체 로컬 pytest는 실행하지 않았다.
- 다음 단계: 승인된 #268에 새 입력/재생성 보완을 push하고 최신 CI를 확인한다. 별도 요청29가 승인되면 재현된 S2-05 경합의 runtime 시험 한 파일 수정안을 실제 반영하고 직접/CI 검증을 수행한다.
- 막힌 것: #268의 초기 headb086b195는 runtime 두 실행 중 한 번 S2-05가 [ok,null,stale,ok]로 실패했다. 소유 모의 엔진 stop 뒤250ms 지연으로 재현했고 저장소 밖 시계 제어안은7개·음성subtest2개 통과, 기존24개 assert/skip·39개 사례·40ms/150ms·실제 소켓을 보존했다. 해당 runtime 파일은 기존 예외 밖이므로 실제 파일은 미변경이고 승인 요청을 DECISIONS/작업지시서7절에 기록했다. 실제 ENV/target·노드/GPU 접근·정상 요청·추가 사례/소유 범위·REQ16 가중치는 미완료다. 새 PR 병합/GPU·비용·추가 다운로드·runtime 예외 확대를 임의로 진행하지 않는다.

## 2026-11-14 — M-A7 재생성 도구의 REQ-15 prepared 누락 보완

- 한 일: 추가로 준비한 REQ-15 양쪽 prepared가 재생성 도구의 대상 목록에서 빠져 다음 계획에서는 다시 누락되는 것을 확인했다. 기존 native 준비 경로에 REQ-15를 포함해 재생성 시18개/독립18세션을 같은 입력 계획에 결합한다. Gateway 대상·기업 정책·추가 요청 사례·실제 ENV/target은 생성하지 않는다.
- 테스트 결과: 입력 준비/경로25개 통과(pytest7.95초·벽시계8.447초). 새 회귀는 REQ-15 양쪽 prepared/설정 SHA·계획 포인터와 미설치/미자격·기존 정책/사례·결과 보존을 검증한다. 기존 개수 기대값은 추가 자산을 요구하도록16→18로 높였고 assert/skip·기존 사례/REQ17의504·512·200·AUC55는 유지한다. 현황 --check·536파일 소스 관문·diff --check 통과. 보호 제품 소스·runtime/contracts는 변경하지 않았다. 전체 로컬 pytest는 실행하지 않는다.
- 다음 단계: 이 소스 커밋과 원 계획 bytes를 고정한 새 입력 폴더로 재생성해 문서의 현재 포인터를 갱신하고 승인된 #268에 반영한다. #269 draft와 main CI를 함께 확인한다.
- 막힌 것: 실제 ENV/target·노드 설치/자격·정상 요청·REQ15 정책/주체·추가 대조/소유 범위·REQ16 가중치는 미완료다. #268의 runtime S2-05 실패는 미승인 시험 파일에 있어 저장소 밖에서 수정안을 검증 중이다. 새 PR 병합·GPU/비용·추가 다운로드·runtime 예외 확대는 승인되지 않았다.

## 2026-11-14 — #267 병합·M-A7/M-A3 원격 반영 승인과 main 통합

- 한 일: 메인 세션에 전달된 사용자 결정28로 #267의 main 병합과 M-A7 719ae2ca의 push/PR, M-A3 7997187b의 push/draft PR 생성을 승인받았다. CI18개가 통과한 #267 head26f46c8e를 main7181e57a에 병합했고 병합 tree가 검증 head와 같음을 확인했다. M-A7 문서 후속을 최신 main에 정상 병합하며 겹친 PROGRESS의 양쪽 기록을 보존했다. REQ-15 추가 prepared2개와 기존16개, 실제 입력 부족 기록도 보존한다.
- 테스트 결과: 앞선 추가 입력의 bytes/SHA·18세션 독립 확인과 경로16개가 통과했다. 최신 main 통합 뒤 입력 준비/경로24개 통과(pytest6.91초·벽시계7.384초), 현황 --check·536파일 소스 관문과 실제 prepared18개/독립18세션·설정 SHA·관측 자산 bytes 대조 통과. 제품 보호 경로는 main과 같고 기존 정확 검토 행을 유지한다. 전체 로컬 pytest는 실행하지 않는다.
- 다음 단계: 승인된 M-A7 브랜치를 push해 main PR을 열고 CI를 확인한다. M-A3도 별도 worktree에서 최신 main에 맞춘 뒤 소스 목록/검토 행을 재생성하고 draft PR로 게시한다. 실제 접근 자료가 확보되면 실행별 입력 결합을 이어간다.
- 막힌 것: 실제 ENV/target138쪽과 노드 설치/자격/정상 요청·추가 사례/대조·REQ16 가중치/로드는 미완료다. 새 두 PR의 병합·GPU/클라우드 비용·추가 대용량 다운로드·runtime 예외 확대는 미승인이다. #263 draft·#264 미병합·M-B4 보관은 유지한다.

## 2026-11-14 — M-A7 REQ-15 추가 prepared·실제 입력 부족 정리

- 한 일: #267의 CI18개 통과 뒤 실제 입력 부족표를 대조했다. REQ-15 양쪽 prepared2개를 별도 폴더로 추가해 v5의16개와 총18세션 독립·main 관측 자산 bytes 일치를 확인했다. 새 Gateway/기업 정책·ENV/target·측정값은 만들지 않았다. 점검별 부족 입력과 필요한 실제 자료/접근/비용 조건을 현행 문서와 추가 기록에 정리했다.
- 테스트 결과: 실제 추가2개 manifest/설정 SHA·load_prepared·소스 bytes·전체18세션 독립 확인 통과. 기존 코드/정책/의존성/제품 소스는 바꾸지 않았다. 경로16개·현황 --check·535파일 소스 관문·diff --check 통과. 전체 로컬 pytest는 실행하지 않는다.
- 다음 단계: 실제 자료가 확보되면 기존 조립기로 실행별 결합/사전 점검을 수행한다. #263의 TP2·물리 신호 해제·새 세대 복구 CPU 미구현부터 잇는다. 이 문서 후속 push/PR은 별도 승인 뒤다.
- 막힌 것: 실제ENV/target138쪽·노드 설치/자격/정상요청·REQ16 모델·REQ15/19/20/21/LIF13 사례/소유범위는 미완료다. 기존 API거부/원자료탐색을 새근거없이 반복하지 않는다. #263 draft·#264 미병합·M-B4 보관·GPU/클라우드/추가 다운로드 미승인을 유지한다.

## 2026-11-14 — REQ-17 후속 push·PR 승인 기록

- 한 일: 사용자 결정27로53593d77의 분할 수집·집계와 입력 v5의 push·main PR 생성을 승인받았다. 이 기록 외 구현·시험·데이터·소스 검토 SHA는 바꾸지 않았다.
- 테스트 결과: 소스 직접163개·입력 연결35개·536파일 소스 관문은 앞선 확정 커밋에서 통과했다. 승인 기록의 경로/현황 정합성 검사를 확인한다. 전체 로컬 pytest는 실행하지 않았다.
- 다음 단계: 승인된 브랜치를 push하고 main PR CI를 확인한다. 실제 입력 부족 정리와 A3 CPU 미구현은 독립적으로 진행한다.
- 막힌 것: 실제 ENV/target·GPU 사전 점검·REQ-16 모델 준비는 미완료다. 병합·GPU/클라우드·추가 다운로드는 승인되지 않았다. #263 draft·#264 미병합·M-B4 보관을 유지한다.

## 2026-11-14 — REQ-17 실제 후보 입력·M-A7 v5 연결

- 한 일: source fc77399e에서 기존 사례6개/62사례와 REQ-17 추가4묶음/2,016사례를 합친 실제 사례파일10개·2,078사례, prepared16개·서로 다른16세션을 v5로 준비했다. 양쪽의 REQ-17 사례 bytes는 같고 각504개가 기존512 검사를 통과했다. 생성에 사용한 source plan bytes도 별도 보존하고 SHA를 기록했다. SUP-08의 모델14개·코드5개·기동12개를 실제로 다시 읽어 검증했다(34.018초). 보고서와 계획의 현재 포인터를 갱신하고 이전 묶음을 보존했다.
- 테스트 결과: 기능/인접163개·현황/536파일 소스 관문은 소스 커밋 전 통과했다. 최종 준비 자료의 파일 SHA·세션·필수 설정·M-B42행 불변·실제 ENV/target138쪽 null·실행/사전 점검false를 대조했다. 최신 데이터 연결의 직접/경로35개·현황 --check·536파일 소스 관문·diff --check 통과. main df1cf20c의 update/runtime CI도 모두 통과했다. 전체 로컬 pytest는 실행하지 않았다.
- 다음 단계: 검토 가능한 최종 커밋으로 push·main PR 승인을 요청하고 CI를 확인한다. A7/A8의 실제 자료 부족을 점검/판본 쪽별로 정리하고 A3 CPU 미구현을 잇는다.
- 막힌 것: 실제 ENV/target·노드 설치/자격·정상 요청·REQ-16 가중치/첫 기동은 미완료다. GPU/클라우드·추가 대용량 다운로드·새 push/병합 승인은 없다. #263 draft·#264 미병합·M-B4 보관을 유지한다.

## 2026-11-14 — REQ-17 분할 수집·원 표본 집계 구현

- 한 일: 사용자 결정26으로 #265→#266을 CI18개 통과 head로 main에 병합했다(main df1cf20c, 각 검증 tree 일치). 결정23으로 REQ-17 그룹 계약과 원 표본 수집/집계를 구현했다. 504개씩 두 파일을 session/ENV/target·정책·실제 Pod/컨테이너/관측 프로세스 세대·요청 HMAC에 결합하고 원 시계/지연값을 보존한다. 기존 통계 함수를 그대로 사용하며 AUC 평균으로 대체하지 않는다. 개별 또는 완전한 원 표본의 확인된 FAIL은 늦은 수집/아티팩트 오류 뒤에도 보존한다. 불완전한 회수/아티팩트 기록 뒤에는 다음 묶음을 시작하지 않는다.
- 테스트 결과: 직접·인접·경로163개 통과(12.80초), 현황 --check·536파일 소스 관문·diff --check 통과. 정상·회귀·세대/출처/정책 불일치·중복/누락·지연값/시계 변조·NaN/무한대·아티팩트 오류·독립 FAIL의 기존 rule_table 경로를 검증했다. 기존 project_cache_timing/512개 상한·@34/확정값·runtime/contracts bytes는 그대로다. 새 소스 목록 SHA32733555와 결정5 검토 행을 기록했다. 전체 로컬 pytest는 실행하지 않았다.
- 다음 단계: 새 소스 커밋에서 prepared16개와 기존6개/62사례, REQ-17 추가4묶음/2,016사례를 실제 파일로 준비하고 계획에 연결한다. 새 push·PR 승인 뒤 전체 CI를 확인한다. 이후 A7/A8 실제 입력의 부족 자료를 구체화하고 A3 CPU 잔여를 진행한다.
- 막힌 것: 실제 ENV/target·노드 설치/자격·정상 요청·REQ-16 가중치/첫 기동·GPU/클라우드 비용 승인은 여전히 없다. CPU/EXAMPLE 시험은 실측으로 올리지 않으며 최종 입력 사전 점검은 미완료다. 새 REQ-17 브랜치 push/PR·병합은 아직 승인되지 않았다. #263 draft·#264 미병합·M-B4 보관을 유지한다.

## 2026-11-14 — M-A7 그래프 관측 설정 보완·실제 입력 v3 재준비

- 한 일: 입력 생성기의 REQ-20에 기존 실행기가 요구하는 lab_kernel_checks 설정이 빠진 것을 확인해 REQ-19·20 모두 켜도록 고쳤다. REQ-18의 lab_faults 선택은 유지했다. prepared16개·서로 다른16세션·사례6개/62개를 source374d1e77에서 새 v3 폴더로 준비하고 보고서/계획 포인터를 갱신했다. 과거 묶음은 보존한다. 재생성 계획에서 과거 저장소 보고 포인터를 제거해 새 manifest와 혼동하지 않게 했다.
- 테스트 결과: 직접/경로24개 통과(4.73초). 실제16개 manifest/settings의 필수 설정·현재 guard 소스 bytes·개별 SHA와 M-B42행 불변·ENV/target138쪽 미입력을 대조했다. 새 세션의 HMAC 값은 Git에 넣지 않았다. 최종 자료 반영 뒤 직접/경로24개·현황 --check·535파일 소스 관문·diff --check 통과. 전체 로컬 pytest는 실행하지 않았다.
- 다음 단계: 승인된 #266에 push하고 최신 CI를 확인한다. #265는 CI18개 통과 상태이며 두 PR 모두 새 병합 승인이 필요하다.
- 막힌 것: 실제 ENV/target·노드 설치/자격·정상 요청·REQ-16 가중치/첫 기동은 미완료다. REQ-17의504개씩 두 후보 파일은 검증했지만 사용자는 설명을 요청했을 뿐 분할 집계 구현을 승인하지 않았다. UNKNOWN·200개·512개 상한·기존 판정은 유지한다. 엔진/GPU/클라우드 실행은 없다.

## 2026-11-14 — M-A7 prepared 준비 후 현황 설명 정정

- 한 일: 실제 prepared16개를 연결한 뒤에도 남던 “ENV/target/prepared를 만들지 않았다”와 반복 추가 문장을 제거했다. 로컬 prepared 준비와 실제 ENV/target·노드 설치/자격 미완료를 구분하고 재생성해도 같은 설명을 유지한다. 파일·SHA·세션·결과 값과 M-B42행은 바꾸지 않았다.
- 테스트 결과: 직접 입력 준비/경로24개 통과(4.70초), 현황 --check·535파일 소스 관문·diff --check 통과. 재생성 때 서로 다른 세션과 실제 준비 상태·미입력 ENV/target·M-B 불변을 검증했다. 전체 로컬 pytest는 실행하지 않았다.
- 다음 단계: 승인된 #266에 push하고 최신 head CI를 확인한다. 앞선 #265의8540232d는 CI18개가 모두 통과했다. 병합은 별도 승인 뒤다.
- 막힌 것: 실제 ENV/target·GPU 관측·REQ-16 가중치/첫 기동·REQ-17 표본 상한 충돌은 그대로다. REQ-17의504개씩 두 후보 파일은 현행 검증을 각각 통과했지만 분할 집계 계약이 없어 실행 입력으로 연결하지 않았다. 후보·미실행 상태를 보존한다.

## 2026-11-14 — #266 runtime 기록 완료·느린 쓰기 시험 보수

- 한 일: 결정24로 M-A8 #265와 M-A7 #266을 push·main PR로 열었다. #266의 runtime 제품/시험은 main과 같았으나 한 CI 실행에서 final 저장 전 읽기 두 건과 준비 저장 지연에 따른 쓰기 전 기한 소진 한 건이 실패했다. 결정25의 세 시험 파일 예외를 받아 final 요청 ID/phase를 확인한 뒤 읽고, buffered slow-write의 시계만 실제 쓰기부터 진행한다. 제품 소스·정책·의존성·기존 assert·50ms 기한·250ms 전체 상한·실제 socketpair/Timer/저장·skip 호출은 보존했다.
- 테스트 결과: 저장소 밖 복사본의 직접3개 통과(2.13초), 기존 실패 재현3건·수정안 동일 조건3건·인증/receipt 오염 및 watchdog 제거 거부3건이 모두 예상대로 동작했다. AST에서 기존 assert/skip 보존을 확인했다. 실제 반영 후 직접 세 모듈44개·subtest90개 통과(15.54초). 전체 로컬 pytest는 실행하지 않았다. 경로16개 통과(1.26초)·현황 --check·535파일 소스 관문·diff --check 통과.
- 다음 단계: 경로/현황 검사 뒤 승인된 #266에 push하고 새 head CI를 확인한다. #265는 별도 CI를 확인한다. 두 PR의 병합은 별도 승인 뒤다.
- 막힌 것: 실제 ENV/target·노드 자격·정상 요청·REQ-16 가중치와 첫 기동·REQ-17 표본/상한 충돌은 여전히 미완료다. M-B4는 로컬 보관, #263은 draft, #264는 미병합이다. 이 시험 보수로 실제 GPU 사전 점검을 완료한 것으로 세지 않는다.

## 2026-11-13 — M-A7 로컬 배포 자산·사례·정책 입력 준비

- 한 일: M-A8 후속 소스와 실제 로컬 확인 보고서를 기반으로 M-A7의 미결합 입력 준비 도구를 추가했다. M-A8 입력 먼저 반영 후 이 브랜치를 병합할 계획이다. M-A 점검8개의 양쪽 prepared 자산과 기존 preset3개의 사례 파일, 확정 값5개를 반영한 정책 초안을 실제 파일로 만들되 ENV/target·실행 결과는 만들지 않는다. M-B42개 행은 그대로 보존한다.
- 테스트 결과: 직접·인접·경로43개 통과(11.76초), settings 파일 SHA 기록 보완 후 직접·경로23개 통과(4.06초). 실제 자산 bytes·서로 다른16세션·미입력 유지·M-B 행 불변·확정 값 보존·기동 파일 사후 변조 거부를 확인했다. 기존 prepared 자격 관문과 생산자 등록표는 바꾸지 않았다. REQ-17은 현행200개/역할과512개/manifest가 충돌함을 확인했으며 값·상한·판정은 그대로다. 전체 로컬 pytest는 실행하지 않았다.
- 다음 단계: 소스01f95c00으로 첫 로컬 묶음을 만들고, 새 manifest 결합을 보완한 소스로 v2를 만들었다. prepared16개·서로 다른16세션·사례6개/62개·정책 초안과 SUP-08 새 자산 포인터를 실제 파일/SHA로 계획에 연결했다. runtime hash 자리표시자를 제거한 후 직접·경로23개(4.04초)도 통과했다. 재준비한 계획의 manifest SHA 결합을 보완한 뒤 직접·경로23개(4.82초)도 통과했다. 공개 메타데이터에 settings의 로컬 HMAC 값이 없음을 확인했다. REQ-17 분할 수집/집계는 별도 결정으로 올린다. 실제 ENV/target이 생기면 기존 도구로 실행별 결합을 만든다.
- 막힌 것: 실제 GPU/Pod·ENV/target·노드 자격·정상 요청과 J01/J02 비용 승인은 없다. REQ-16 가중치·첫 기동, REQ-17 최소 표본과 상한 충돌이 남는다. 사용자 결정24로 두 후속 브랜치 push·PR만 승인받았다. PR CI와 병합은 아직 미완료이며 병합은 별도 승인 뒤다.

## 2026-11-13 — M-A8 실제 파일 확인·판본 기동 명령 선택

- 한 일: 사용자 지시에 따라 M-B4는 745e76f0 로컬 커밋으로 보관하고 M-A8·M-A7을 우선한다. WSL minikube와 Windows kind의 기존 API는 연결 거부였고, 실행 중인 로컬 엔진을 찾지 못했다. 기존 조립기의 PoC 신원 검사를 재사용해 모델/코드 캐시·기동 파일의 실제 bytes를 읽는 로컬 확인 도구를 추가했다. 미입력과 EXAMPLE ENV, 실제 실행/정상 요청 미관측은 명시적으로 남긴다.
- 테스트 결과: 직접·인접·경로70개 통과(4.38초). 새 양성·음성 시험에서 파일 변조/누락·캐시 ref·자체 해시를 다시 쓴 잘못된 이미지·EXAMPLE 입력·기존 보고서 보존을 확인했다. 실제 기동 계획에서 후보가 과거 wrapper 명령을 상속하는 문제를 발견해 --release-launch로 정확 profile 명령을 선택하게 했다. 과거 기본 렌더 동작·기존 assert는 보존했다. 현황·535파일 소스 관문 통과. 새 기동 자산에서 실제 모델14개(8,295,393,861 bytes)·코드 캐시5개·기동 파일12개의 SHA와 비교 조건을 확인했다(19.575초). 보고서는 로컬 검증 true, 실제 ENV/target4개 미입력·최종 사전 점검 false를 보존한다. 전체 로컬 pytest는 실행하지 않았다.
- 다음 단계: 소스 커밋 fbf1b2d3으로 만든 새 자산과 실제 확인 보고서를 M-A7에 연결한다. 실제 ENV/target이 확보되면 기존 조립기로 최종 계약을 검사한다. M-A7 입력 계획에 새 자산과 미입력 원인을 연결한다.
- 막힌 것: 실제 ENV/Pod target·GPU 노드 배치·권한·정상 요청 관측이 없다. GPU/클라우드·추가 다운로드·새 브랜치 push는 이번 지시로 승인되지 않았다. 최종 입력 사전 점검·REGRESSED 실측은 미완료다.

## 2026-11-13 — M-B1 공통 입력 소비·REQ-12 후속 검증

- 한 일: #257·#262의 반환/소비 연결을 통합 소스에서 대조했다. @34 REQ-12의 /1·/4·미등록/사례 내 모의 등록·독립 FAIL 유무8개를 실제 선택·실행·판정·보고·반출·복원 경로로 확인하는 회귀 시험을 추가했다. 제품 소스·정책·등록표·의존성은 바꾸지 않았다.
- 테스트 결과: 직접 영향84개 통과(20.08초), 새 회귀8개 통과(6.17초). 초안 시험의 Pack 필드 접근과 FAIL 사례의 활성화 입력 누락을 보수했으며 UNKNOWN/FAIL 기대값은 유지했다. actual main 병합 뒤 새 회귀·경로24개 재확인 통과(12.82초), 현황·535파일 소스 고정 관문·diff --check도 통과했다. 소스 목록 SHA는 main과 같은 3b2a2799이며 정확 검토 행 하나를 유지했다. 전체 로컬 pytest는 실행하지 않았다.
- 다음 단계: 승인된 여섯 PR은 새 CI 통과 뒤 main b1d209fc에 모두 병합했다. 이 후속 브랜치를 actual main에 맞춰 최종 검증·커밋했다. 사용자 결정21로 push·PR만 승인받아 PR CI를 확인한다. 병합은 별도 승인 뒤다. 이후 M-B4 후보 고정값/관측 의미를 잇는다.
- 막힌 것: 후속 PR CI·병합이 남았으며 사용자 결정21은 push·PR만 승인했다. 실제 ENV/target·GPU 자격·사전 점검·정식 결과는 미완료다. #263은 draft로 유지한다.

## 2026-11-13 — 세션 계획과 앞선 여섯 작업 통합

- 한 일: #262까지의 승인된 통합 후보를 #261 세션 계획에 보존했다. 두 CI 경로 목록은 후보 모델 메타데이터·실제 SUP-08 준비 자료·후보 관측 검토 경로를 함께 포함한다. 소스 목록을 다시 만들었으며 제품 bytes가 #262와 같고 정확 SHA 검토 행이 하나임을 확인했다.
- 테스트 결과: 계획69개·138쪽·J01 6개/J02 63개·M-A 27개/M-B 42개·SUP-08 실제 manifest SHA·REQ-16 후보 메타데이터 SHA·실제 ENV/target null·실행 승인/사전 점검 false 대조 통과. 경로16개(0.69초)·현황·소스 관문 검증 통과. 전체 시험은 새 PR CI에서 확인한다.
- 다음 단계: 새 CI 뒤 #262 다음에 main 병합하고 비용 없는 M-B1·M-B4 후속을 진행한다.
- 막힌 것: 실제 ENV/target·GPU 등록·설치 bytes·두 판본 첫 기동·J01/J02 비용 승인은 미완료다. REQ-16 가중치는 다운로드하지 않았다. #263은 draft다.

## 2026-11-13 — M-A7 실제 SUP-08 fixture·기동 자산 포인터 연결

- 한 일: #257에서 SHA 검증한 실제 로컬 모델 fixture와 두 판본의 기동 YAML·렌더·EXAMPLE/DRAFT 정책·target 대기 설정을 SUP-08 입력 행에 연결했다. 각 실제 파일 경로·SHA와 고정 준비 기록 URL을 적었다. 69개 배정과 J01/J02 구성은 그대로다. SUP-08 HTTP 코드 선택은 prepared 관측기 자산을 요구하지 않음을 표시했다.
- 테스트 결과: 로컬 fixture 실제 파일과 코드/14개 inventory 식별값, 두 기동 비교 조건·정책/설정, 출력 해시가 확인됐다. 69행·138쪽·J01/J02 배정·실제 포인터 SHA 8개와 ENV/target 미생성 상태 대조 통과. 경로 시험 16개(0.90초)·현황 --check·diff --check 통과. 제품 소스·팩·소스 목록 변경은 없다. 전체 시험은 새 PR CI에서 확인한다.
- 다음 단계: 실제 노드에 모델/캐시를 배치하고 새 ENV·Pod target·정상 요청을 확인한 뒤 최종 입력 조립·사전 점검을 진행한다. 새 PR CI를 확인한다.
- 막힌 것: 실제 ENV/target·노드 권한·정상 요청 관측이 없어 ready_for_execution/input_preflight_passed는 false다. GPU/클라우드 실행과 비용 상한 47달러는 승인받지 않았다.

## 2026-11-13 — M-A7 두 판본 입력 목록·합동 세션 계획

- 한 일: 69개(M-A 27·M-B 42)를 J01 6·J02 63으로 구분한 두 쪽 입력 계획 JSON과 실행 순서·예상 시간·비용·예상 공백 문서를 작성했다. 실제 ENV/target/prepared가 없어 null과 원인을 남겼고 확정 정책 5개만 #257 출처로 복사했다. J01 4~5.5시간, J02 5~7.5시간은 가정이며 과거 단가 EC2 추정 합계 $28.64~40.14, 제안 상한 $47이다. 최신 단가·EBS 등 별도 비용·실행 승인은 미확인이다.
- 테스트 결과: 69개·27/42·6/63·집합 분리 구조 검증 통과. CI 경로 16개 통과(0.89초), 현황 정합성 통과. 문서/선언 자료만 바꿨고 전체 로컬 pytest는 실행하지 않았다. PR CI는 미실행이다.
- 다음 단계: 사용자 push·PR 생성 승인을 받아 계획 PR을 연다. 결정 9 여섯 항목의 개별 승인과 REQ-16·17 기동 조건도 계획에 반영했다. #257 입력 생성기와 실제 fixture·클러스터 입력, M-B1·M-B4 후속을 결합해 사전 점검을 완료한다. J01/J02 시작 전에 최신 단가·할당량·모델 snapshot·새 비용 상한을 확정한다.
- 막힌 것: 실제 두 판본 입력 부재로 input_preflight_passed=false. 이 계획 보고만으로 M-A7 전체 완료를 선언하지 않는다. GPU·클라우드·모델/이미지 다운로드·공식 재판정은 실행하지 않았다.
## 2026-11-13 — /4와 후보 관측 고정값 통합

- 한 일: #260까지의 통합 내용을 #262에 보존했다. 생산자7개의 신원에는 /4 직렬화·공통 감싸기·후보 고정값 helper/데이터를 함께 결합했다. @34의 REQ-12 선언·과거8개 GPU 등록 행·비어 있는 /4 자격표·후보 상태를 유지했다. 소스 목록을 다시 만들고 새 SHA 검토 행을 추가했다.
- 테스트 결과: /4·후보 고정값·생산자·REQ-12·경로 직접 시험240개 통과(13.87초), 현황·소스 고정 관문·diff --check 통과. 고정값 helper/JSON 변조 시 생산자7개 전부 SHA가 바뀌고 미등록임을 검증했다. staged 공백 검사에서 기준 소스 fixture의 원본 공백1행을 확인했고 #260 bytes와 일치하므로 보존했다. 그 fixture 외 diff 검사는 통과했다. 전체 시험은 새 PR CI에서 확인한다.
- 다음 단계: 통합 CI 뒤 승인된 순서로 병합하고 세션 계획을 통합한다.
- 막힌 것: 새 /4 생산자의 GPU 자격과 실제 ENV/target·입력 사전 점검은 미완료다. #263은 draft다.

## 2026-11-13 — 후보 고정값과 정본 팩 통합

- 한 일: #257·#259·#258 통합 내용을 #260에 보존했다. 후보 고정값·기동/HTTP 데이터·36개 함수 검토와 @34·REQ-12·판본 중립 경로를 합쳤다. CI 경로 두 목록과 결정9·14·15·17~20을 보존하고 소스 목록 및 새 SHA 검토 행을 만들었다.
- 테스트 결과: 합쳐진 관측기·생산자·REQ-12·경로 직접 시험182개 통과(11.31초), 현황·소스 고정 관문·diff --check 통과. 전체 시험은 새 PR CI에서 확인한다.
- 다음 단계: 통합 CI 뒤 승인된 순서로 병합하고 /4 작업을 이어 통합한다.
- 막힌 것: 설치 bytes와 실제 GPU 자격·ENV/target·입력 사전 점검은 미완료다. 고정값은 후보로 유지한다.

## 2026-11-13 — 로컬 fixture 재구성 후속 지시·입력 준비 상태 반영

- 한 일: 사용자 후속 지시 18과 실제 결과를 DECISIONS/작업지시서 7절에 기록했다. 실제 고정 가중치 8,293,330,888 bytes의 SHA와 동일 14개 inventory·snapshot·코드 식별값을 확인한 새 로컬 fixture가 생겼다. 두 판본 기동/정책 자산과 M-A7 포인터도 연결했으며, 작업지시서 1.1절에서 fixture 부재와 실제 ENV/target 부재를 구분했다.
- 테스트 결과: #257의 fixture/입력/렌더/경로 직접 75개(7.08초), 실제 파일 SHA·하드링크·PNG/기동 비교 조건 대조 통과. #261은 69행·138쪽 배정·실제 포인터 SHA 8개와 경로 16개(0.90초) 통과. 이 브랜치는 기록 문서만 바꿨으며 경로 16개(1.03초)·현황 --check·diff --check 통과. 제품 소스·팩·소스 목록은 그대로다. 새 head 전체 결과는 PR CI로 확인한다.
- 다음 단계: 실제 GPU 세션의 노드 모델/캐시 배치·권한·정상 요청과 새 ENV/target을 확인한 뒤 최종 입력을 조립한다. 이틀 범위의 PR CI 상태를 확인한다.
- 막힌 것: 실제 ENV/target·기동 관측·입력 사전 점검은 미완료다. GPU/클라우드·이미지 설치 레이어·병합 승인은 없으며 새 정본 결과를 만들지 않았다.

## 2026-11-13 — SUP-08 원자료 회수 승인·대상 계정 확인

- 한 일: 사용자 승인(기존 대상 최대 20분·신규 EC2/전송 비용 1달러·작은 파일 10MB 이하 회수)을 결정 17과 작업지시서 7절에 기록했다. 로그인 뒤 현재 계정의 서울 리전을 읽기 전용으로 확인했으나 대상 인스턴스는 존재하지 않는다는 응답이었다. EBS 세 개도 다른 기존 노드에 연결돼 있고 내 소유 스냅샷은 0개다. 다른 노드는 기동하지 않았다.
- 테스트 결과: 앞선 c1b11d84의 전체 CI 18개 통과, update 12,944 통과·기존 skip 34개(805.44초, 부모 806.971초), wheel 검증 통과. runtime 첫 시도의 인증 기록·heartbeat 기한 실패는 소스 변경 없이 실패 job 한 번 재실행해 통과했으며 원인 해결로 세지 않는다. 이번 변경은 결정/진행 문서뿐이며 경로·현황 검사를 확인한다.
- 다음 단계: 다른 계정의 원본·전달 ZIP이 확보되면 같은 승인 범위에서 회수한다. 사본이 모두 없으면 고정 모델로 새 fixture를 준비하고 새 실행 세대의 입력·Ref를 만든다. 추가 가중치/이미지 다운로드·GPU 실행은 별도 승인 뒤다. 작은 공식 소파일과 LFS 메타데이터에서 재현한 코드/14개 inventory 해시 일치는 전체 fixture·실제 가중치 확보와 구분한다.
- 막힌 것: 현재 계정에서 대상 인스턴스를 찾을 수 없어 회수는 아직 시작하지 못했다. 신규 EC2 실행 비용 0, 모델/이미지 다운로드와 GPU 시험 0. M-A8 최종 입력·M-A7 실제 사전 점검은 미완료다.

## 2026-11-13 — M-A6 전체 CI 확인·미완료 범위 인계

- 한 일: 승인된 #260 최신 코드 head 9e2dadbf의 전체 CI 18개 통과를 확인했다. 작업지시서의 CI 표기는 정적인 통과 주장 대신 PR 조회로 맞추고, 구현 범위와 실제 입력·설치/GPU 자격 잔여를 구분했다.
- 테스트 결과: update 기본 suite 12,944 통과·기존 skip 34개(973.57초, 부모 975.124초). 저장소 밖 wheel 검증·Docker 대역·양 OS 공용 계약·플랫폼·runtime도 통과했다. 전체 로컬 pytest는 실행하지 않았다. 이번 인계 변경은 문서뿐이며 직접 경로/현황 검사를 확인한다.
- 다음 단계: 이틀 목표의 M-A8 실제 fixture·두 ENV/target을 확보하고 정본 입력을 조립한다. 설치 bytes 자격·실제 GPU 등록·M-B1/M-B4·D1~D3는 후속 범위다. 병합 승인 뒤 같은 파일 충돌과 소스 목록/정확 검토 행을 다시 정리한다.
- 막힌 것: 원자료는 로컬·WSL·첨부·이전 기록·연결 검색에서 발견하지 못했다. 다른 PR #258의 a7d3003f runtime CI 실패는 수정 금지 범위로 보고하며 이 PR의 성공으로 덮지 않는다. 병합·새 비용 승인은 없다.

## 2026-11-13 — M-A6 전체 CI의 등록 전제 보수

- 한 일: 전체 CI 21개 실패 중 20개는 새 의존성 생산자에게 과거 GPU 등록을 이월하지 않은 결과였다. 제품 등록표는 그대로 보존했다. 등록 뒤 소비 동작의 EXAMPLE 시험에만 명시 fixture로 메모리 내 모의 등록을 주입하고 모든 기존 판정/완료 assert를 유지했다. fixture는 시험 뒤 복원한다. 별도 시험은 과거 등록표 8행의 정확 값 보존과 변경 생산자 7개 미등록을 검증한다. 소스 교체/캐시 시험은 새 사전 소스 pin 검사를 위해 EXAMPLE 파일의 실제 SHA를 사용한다.
- 테스트 결과: 실패 관련 소비·생산자·사후 소스 검증·경로 199개 통과(27.40초). 초기 전체 CI는 21 실패·12,923 통과·기존 skip 34개(826.17초)였다. 전체 로컬 pytest는 실행하지 않았다. 제품 소스는 이번 보수에서 바꾸지 않아 소스 목록 SHA는 a60546d0... 그대로다.
- 다음 단계: #260 최신 head CI를 확인한다. 실제 GPU 등록은 J01의 판본별 실증 뒤 별도다.
- 막힌 것: 로컬 실제 SUP-08 입력을 추가 탐색 중이며, 실행하지 않은 결과는 만들지 않는다. runtime/ 기한·기록 시험의 독립 실패는 해당 파일 수정 금지 범위로 남는다.

## 2026-11-13 — M-A6 소스 대조 근거 구분

- 한 일: Git tree 응답의 SHA를 commit SHA로 잘못 이름 붙인 검토 메타데이터를 바로잡았다. commit·tree·JSON 파일 SHA를 구분한다. 캐시의 기준 44개·후보 73개 파일 bytes는 공식 tree의 Git blob SHA와 각각 다시 일치함을 확인했다. 고정값 허용 범위를 바꾸지 않았다. 작업지시서 1.1절에 #257~261과 실제 미완료 범위를 반영했다.
- 테스트 결과: 검토 메타데이터와 문서만 변경. 경로/기동 profile·CI 경로 직접 시험과 현황 정합성을 확인한다. 전체 CI는 #260의 최신 head 기준으로 확인한다.
- 다음 단계: 최신 PR CI 완료 뒤 결과를 인계 메모에 남긴다.
- 막힌 것: 실제 입력·설치 파일 자격·GPU 실행은 별도 후속이다. 병합 승인은 없다.

## 2026-11-13 — M-A6 후보 실행기 선택 연결 보수

- 한 일: profile 조회가 성공해도 provider의 과거 profile 전용 선택에서 후보 engine_sensor가 막히는 연결 누락을 찾았다. 판본 데이터의 명시 실행기 목록과 native_lifecycle 자격을 함께 확인해 후보 engine_sensor만 선택한다. 기준 V0 내부 관측과 후보의 다른 수명 주기 실행기는 계속 거부한다.
- 테스트 결과: profile·실행기 선택·SUP-08·중립 계층·경로 직접 시험 64개 통과(6.98초). 소스 목록과 정확 새 SHA의 검토 행을 다시 만들었다. 앞선 CI와 새 snapshot을 구분한다.
- 다음 단계: #260에 수정본을 push하고 최신 CI를 확인한다.
- 막힌 것: 실제 이미지·관측 자격·GPU 등록은 미완료이며 profile/실행기 선택 성공을 실측이나 판정 성공으로 세지 않는다.

## 2026-11-13 — 결정 9 항목별 승인·두 브랜치 push 승인

- 한 일: 사용자 승인 9-1~9-6을 DECISIONS와 작업지시서 7절에 기록했다. 기능 부재/필드 대응 데이터와 REQ-16·17의 양쪽 prefix caching 명시를 profile·렌더 도구에 반영했다. M-A6·M-A7 push·PR 생성도 승인받았다.
- 테스트 결과: 승인 반영 뒤 기동·profile·경로 직접 시험 45개 통과(1.34초). 소스 목록/검토 기록을 새 snapshot으로 갱신했다. 아직 새 PR CI가 통과했다고 주장하지 않는다.
- 다음 단계: 승인된 두 브랜치를 push하고 main 대상 PR을 연다. 기능 부재 분기·guided_json의 실제 소비 연결은 M-B2·M-B4 후속이며 실측 없이 완료로 올리지 않는다.
- 막힌 것: 추가 설치 레이어·모델 다운로드·GPU 비용·병합은 별도 승인 대상이다. 결정 9 검토 대기는 해소됐다.

## 2026-11-13 — M-A6 기동·HTTP 후보와 다운로드 승인 반영

- 한 일: 두 판본의 기동·HTTP profile을 adapter 데이터로 추가했다. 길이 형식 비교 코드는 행 조회로 바꾸고 후보 안전 프로브·거부 원인은 이미지 설치 bytes 검토 전 실행·증명에 쓰지 않는다. 정확 경로 17개를 소스 책임 검토 뒤 변경 영역표에 추가했다. 전체 Git blob 경로 비교 8,002개, 미분류는 332→315이며 제외 확대는 없다. 결정 9는 항목별 별도 검토 대기, 결정 14는 V0 기본 유지 승인으로 기록했다. 결정 15 승인 범위의 Python 설치 레이어 두 개만 내려받아 digest·661,014,960 bytes를 확인했다. 설치 레이어의 Python은 기준 3.12.8·후보 3.12.3이며 최종 엔진 인터프리터 실행 확인은 아니다.
- 테스트 결과: profile·경로·기동·입력 인접 시험 231개 통과, 새 경로 근거의 그룹 누락 1개를 메타데이터에 추가한 뒤 해당 경로·profile·설계·CI 경로 184개 통과(1.89초). 앞선 관측/자산 175개·생산자/후보 자격 89개와 별도 HTTP/기동 54개도 통과했다. 소스 목록과 정확 새 SHA 검토 기록을 갱신했다. 최종 소스 검토 관문·후보 자격 18개도 통과(1.70초), 현황 정합성 통과. 전체 로컬 pytest는 실행하지 않았고 PR CI는 아직 없다.
- 다음 단계: 직접 소스 검토 관문과 현황 정합성을 확인하고 push 승인 뒤 main 대상 PR을 연다. CI 실패는 원인을 고쳐 재검증한다.
- 막힌 것: 결정 9 여섯 항목·추가 이미지 설치 레이어 승인·기준 CPython 패치 자격·실제 GPU/등록·D1~D3·M-B4는 남았다. 후보 고정값을 검증 완료로 올리지 않는다. push는 아직 승인받지 않았다.

## 2026-11-13 — 작업지시서 3차 현황 최신화

## 2026-11-13 — M-A6 후보 고정값·배치 차이 구현 중

- 한 일: 판본 적용표의 태그 소스 158개를 원 SHA로 대조했다. 13개 파일(763,545 bytes)의 후보 행·fixture·함수 지문을 추가하고 캐시·분산·scoped 소비·slot·kernel·graph·가중치 관측을 연결했다. sampler 인자/상태 위치와 IPC 조회 반환 형식은 adapter 데이터로 처리한다. 실제 일치한 SHA로 사후 확인·증거를 남기고 준비 자산에 새 데이터 파일을 포함한다. 데이터 의존성이 바뀐 생산자는 과거 GPU 등록을 상속하지 않는다. 함수 36개의 의미 차이는 `docs/dev-1/ma6-candidate-function-review.json`에 기록했다.
- 테스트 결과: 관측·준비 자산·계약·경로 175개 통과(4.01초). 추가 신원·정확 크기·후보 자격 89개 통과(1.33초). 첫 시험의 잘못된 code 목록 기대와 session 형식, 기존 단일 핀 상수 호환을 고쳤다. 등록 후 양성 시험은 모의 등록을 명시하고 기존 assert를 유지했으며 새 생산자의 미등록도 별도로 확인했다. 전체 pytest는 미실행이다.
- 다음 단계: M-A6의 두 판본 HTTP·길이 오류·기동 provider 데이터와 변경 경로표 대조를 마친 뒤 PR을 올린다. 이 기록은 M-A6 전체 완료가 아니다. 소스 목록·검토 기록은 현 snapshot으로 재생성한다.
- 막힌 것(후속 갱신): 결정 14·Python 두 레이어에 한정한 결정 15는 승인되어 위 후속 기록에 반영했다. 기능 부재 6건은 결정 9의 항목별 검토 대기다. D1~D3·실측·등록·M-B4는 이틀 범위 밖이며 승인 전 UNKNOWN을 완료로 세지 않는다.
## 2026-11-13 — @34와 판본 중립 수집 경로 통합

- 한 일: 승인된 #259의 main 통합 후보를 #257에 반영했다. @34/SUP-08/REQ-12와 판본 중립 수집 경로·과거 지문 보존, 결정19·20, 검토 이력을 모두 유지했다. source 목록을 다시 만들고 새 SHA에 결정5 단일 검토 행을 넣었다.
- 테스트 결과: 통합 직접·경로 시험 199개 통과(57.32초), 현황 --check·소스 고정 관문·diff --check 통과. 이전 각 PR의 CI는 통과했고 새 통합 head CI는 아직 결과가 없다.
- 다음 단계: 새 CI를 확인하고 main에 #259 다음 #257을 병합한다.
- 막힌 것: 통합 CI 확인 중이다. 실제 ENV/target·입력 사전 점검·GPU 자격과 비용 승인은 미완료다.

## 2026-11-13 — M-A8 실제 로컬 fixture·두 판본 기동 입력 준비

- 한 일: 후속 사용자 지시에 따라 디스크 여유를 확인하고 고정 가중치 두 개(8,293,330,888 bytes)를 다운로드해 SHA-256을 검증했다. 기존 도구로 새 fixture를 만들고 14개 inventory·snapshot·승인/비승인 코드 식별값이 PoC와 일치함을 확인했다. 가중치는 하드링크로 한 번만 저장한다. 두 판본 기동 YAML·정책·target 대기 설정과 코드 캐시 배치를 만들고 작은 manifest/준비 기록을 문서에 보존했다. 실제 fixture 부재는 해소됐으며 과거 원본 증거 복구와 구분한다.
- 테스트 결과: 실제 파일 SHA·fixture 신원·하드링크 확인 통과. 기동 비교 조건 정규화·정책/설정·PNG CRC/압축 해제·출력 해시 대조 통과. 실제 fixture는 최종 조립기의 신원 검사를 통과하고, 실제 ENV 부재에서 중단돼 출력이 생기지 않음을 확인했다. 직접 fixture/입력/렌더·경로 시험 75개 통과(7.08초), 현황 --check·diff --check 통과. 이번 변경은 문서/입력 메타데이터이며 제품 소스·팩·소스 목록은 그대로다. 전체 시험은 새 PR CI에서 확인한다.
- 다음 단계: 실제 GPU 세션에서 새 ENV·namespace/Pod target·노드 권한·정상 요청을 확인한 뒤 최종 입력을 조립한다. 관련 PR의 최신 CI를 확인한다.
- 막힌 것: 실제 ENV/target과 노드 배치가 없어 입력 사전 점검은 미완료다. 엔진/GPU·클라우드 실행·원본 ZIP 회수는 하지 않았다. 병합 승인은 없다.

## 2026-11-13 — M-A8 원자료 탐색·PoC 신원 대조 보완

- 한 일: 사용자 지시에 따라 실제 fixture·두 ENV/target을 저장소 밖 첨부·임시 경로와 이전 기록까지 찾았으나 원본을 발견하지 못했다. PoC 문서의 고정 신원만 별도 데이터로 옮기고 모델 ID·snapshot·코드 저장소·두 commit이 다른 입력은 출력 전에 거부하도록 했다. 원본 fixture를 복원했다고 주장하지 않는다. 두 CI 경로 목록에 새 데이터와 직접 읽는 근거 문서를 추가했다.
- 테스트 결과: 입력 조립·REQ-12 투영·CI 경로 33개 통과(2.79초), 현황표 --check·diff --check 통과. 기존 정상/비교/거부 assert를 유지하고 올바른 길이의 다른 commit 2건·다른 저장소/모델/snapshot 거부 3건과 근거 bytes 검사를 추가했다. EXAMPLE 비교 문자열은 실제 열거값 REGRESSED로 바로잡았다. 제품 소스·팩·소스 목록은 변경하지 않았다. 앞선 head 59e0319d의 CI는 통과했고 이 변경의 전체 시험은 PR CI에서 확인한다.
- 다음 단계: 승인된 #257 브랜치에 push하고 최신 CI를 확인한다. 원본이 확보되면 무실행 입력 조립을 진행하고, 실제 기동 뒤 새 target 바인딩과 사전 점검을 확인한다.
- 막힌 것: 원본 manifest·실제 두 ENV/target 부재로 M-A8 최종 조립·실제 사전 점검은 미완료다. EC2 기동·모델 다운로드·GPU 실행은 하지 않았다. 병합 승인은 없다.

## 2026-11-13 — M-A4 CI 완료·M-A8 실제 입력은 후속

- 한 일: #257의 정본 @34·확정 값·REQ-12 반환·SUP-08 입력 조립기를 push했다. 실제 모델 fixture와 클러스터 입력 부재는 그대로 미완료로 남겼다.
- 테스트 결과: 제품 head f696f107의 PR CI 전체 통과. push update 전체 12,933 통과·기존 skip 34개, 부모 805.971초. 전체 로컬 pytest는 실행하지 않았다. CI 보수 중 시험 기대/기한을 완화하지 않았고 과거 시드를 원본 bytes로 보존했다.
- 다음 단계: 병합 승인 뒤 main 기준 소스 목록·검토 기록을 다시 확인한다. M-A8 최종 입력 조립·실제 사전 점검·새 정본 결과는 J02 준비/실행에서 수행한다.
- 막힌 것: 실제 fixture·ENV/target 부재. M-A8 전체 완료·GPU 결과·공식 판정을 선언하지 않는다.

## 2026-11-13 — M-A4 CI 후속·M-A8 정본 입력 조립

- 한 일: @34 전환으로 드러난 예제 정책 판본 불일치를 고쳤다. 과거 GPU18·Gateway·profiler 검토는 @33 원본 전체 bytes를 별도 시드로 보존해 같은 정확 Ref로 재현한다. 기존 판정 assert와 고정 SHA는 유지했다. REQ-12 선언 시험은 새 선언의 사실·미완료·잘못된 점검 거부를 확인한다. 현황 시험은 과거 실측을 @34 현행 결과로 올리지 않음을 검사한다. M-A8은 같은 모델·코드·GPU 조건의 두 ENV/target에서 정본 정책·설정과 무실행 manifest를 만드는 도구를 추가했다. SUP-08 상태는 미완료로 유지한다.
- 테스트 결과: PR #257 두 번째 update 전체 CI는 38 실패·14 오류·12,873 통과·기존 skip 34개(부모 962.850초)였다. 위 원인 수정 뒤 해당 파일 직접 시험 220개 통과, 새 REQ-12 시험의 키 오류 1개를 고쳐 별도 통과했다. M-A8 8개·REQ-12 1개·경로 16개 총 25개 통과(1.70초). 전체 로컬 pytest는 실행하지 않았다. 플랫폼·runtime CI는 해당 head에서 통과했다. 소스 목록·새 SHA 검토 행을 다시 만들었다.
- 다음 단계: PR #257 새 head 전체 CI를 확인하고 실제 fixture·ENV/target이 준비되면 M-A8 최종 조립을 수행한다. M-A7 세션 계획에 실제 입력 부재를 명시한다. 병합은 별도 승인 뒤다.
- 막힌 것: 실제 모델 fixture와 클러스터 입력이 없어 정본 실행 입력 최종 사전 점검은 남았다. GPU 비용·모델 다운로드·공식 재판정은 승인 없이 실행하지 않는다.

## 2026-11-13 — 작업지시서 3차 현황 최신화

## 2026-11-13 — M-A4 정본 팩 @34·확정 정책 값·REQ-12 반환

- 한 일: 77개 impact를 HIGH 33·MEDIUM 38·LOW 6으로 반영했다. SUP-08은 PoC의 실행 코드 선택 정의(revision 5)를 정본화했고 SUP-11에 -OO 지원 밖을 표시했다. `examples/mvp-confirmed-values.yaml`의 `verification.values`에 사용자 확정 정책 5개를 저장했다. LIF-13의 제어기 역할·승인 세대·fallback 정책은 저장하되 실제 역할 결합 근거가 없는 분기는 UNKNOWN이다. request-attempt에 REQ-12 소비 선언과 `collectors/request_attempt_projection.py`의 검증된 투영을 반환했다. 후보·공백과 전체 질문 미완료를 구분하며 판정 연결은 M-B1에 남는다. 팩 검토와 소스 검토 기록은 결정 5 방식이다. 과거 시드와 결과는 바꾸지 않았다.
- 테스트 결과: 직접·인접 118개 통과(61.30초), 현황 정합성 통과. 수정된 73개 일반 정의는 revision·impact만 바뀌었음을 정적으로 확인했다. 팩 검토 상태 반영 뒤 import 재생성·경로·정합성을 추가 확인한다. 전체 pytest는 실행하지 않았으며 PR CI는 미실행이다.
- CI 보수: PR #257에서 platform 연결표의 이전 CheckDef SHA와 "@34가 아직 없음"을 가정한 fixture가 실패했다. 선정 37개·범위를 보존해 현행 팩에서 연결 메타데이터를 재생성하는 도구를 추가했고, 누락 팩 시험은 빈 경로를 명시하도록 고쳤다. runtime 게이트웨이의 독립 504 실패는 코드 변경 없이 실패 job 1회 재실행으로 확인 중이다.
- 다음 단계: PR #257의 새 CI 결과를 확인한다. 나중에 병합하는 PR은 소스 목록·검토 기록을 다시 만든다. M-A8의 두 판본 정본 입력, M-A7 입력 결합, M-B1 소비 연결을 잇는다.
- 막힌 것: push·PR 생성은 승인받아 #257을 열었다. GPU·이미지 다운로드·공식 재판정은 이 브랜치에서 실행하지 않았다.

## 2026-11-13 — 승인된 runtime 시험 동기화 보수 적용

- 한 일: 새 CI의 final 저장 경쟁을 확인하고 결정19에서 승인된 두 runtime 시험의 기존 보수본을 적용했다. final 완료 동기화와 제어 시계로 같은 assert·60ms·STREAM_DEADLINE을 검증한다. 제품 소스·의존성·정책은 바꾸지 않았다.
- 테스트 결과: 직접 runtime 두 시험 20개·하위 사례6개 통과(17.38초), 경로16개·현황·소스 고정 관문·diff --check 통과. 앞선 head의 runtime CI 한 건은 실패했으며 새 CI 전에는 전체 통과로 보고하지 않는다.
- 다음 단계: 직접 검증 뒤 새 CI를 통과시켜 승인된 순서로 main에 병합한다.
- 막힌 것: 새 통합 CI 확인이 필요하다.

## 2026-11-13 — 사용자 승인 main 통합 시작

- 한 일: #263 draft 유지·다른 여섯 PR 병합 승인을 받았다. #258을 main에 병합했고 #259를 그 main에 맞췄다. PROGRESS의 두 이력을 모두 보존했다. 제품 소스 bytes는 #259 기존 head와 같다.
- 테스트 결과: 목록 재생성 SHA0c6e4ed4…가 이전과 같고 정확 단일 검토 행을 확인했다. 경로16개·현황·소스 관문이 통과했다. 새 PR CI는 확인 중이다. 문서/이력 통합만으로 전체 로컬 pytest를 반복하지 않는다.
- 다음 단계: #259 → #257 → #260 → #262 → #261 순서로 검증·병합한다. 서로 겹치는 실제 코드는 순차로 고친다.
- 막힌 것: 새 head CI와 후속 충돌 해소는 진행 중이다. GPU·클라우드·추가 이미지/가중치 다운로드는 승인하지 않았다.

## 2026-11-13 — M-A5 PR CI 완료

- 한 일: 승인받은 #259의 최신 제품 head 849176df까지 push했다. 직접 비교 제거와 지원표 조회·검사 범위 확대를 검증했다.
- 테스트 결과: 최신 PR CI 전체 통과. update 전체 12,932 통과·기존 skip 34개, 부모 954.934초. 초기 CI의 시계 경합 수정은 앞선 기록에 남겼으며 제품 기한/기대 assert를 유지했다. 전체 로컬 pytest는 실행하지 않았다.
- 다음 단계: 병합 승인 뒤 main 기준 소스 목록·검토 기록을 다시 만든다.
- 막힌 것: 병합 승인은 아직 없다. CPU 소스 분석 실행기 이동은 별도 후속이다.

## 2026-11-13 — 작업지시서 3차 현황 최신화

## 2026-11-13 — M-A5 판본 직접 비교 제거·검사 범위 확대

- 한 일: Kubernetes HTTP 경로 인증·startup binding·worker readiness의 엔진/판본 직접 비교를 지원표 조회로 바꿨다. 같은 파일의 기존 SGLang 비교도 기존 지원 범위 그대로 지원표 조회로 옮겼다. 공통 7개 계층의 판본 literal 비교를 AST로 검사하며 주석·설명·IP 주소·계약 schema와 구분한다. 현행 collector/binding/HTTP의 정확 SHA를 고정했고 과거 proof의 소스 조합은 그대로 보존했다. 과거 proof 시험은 실제 과거 수집기 bytes를 고정 SHA로 확인한 뒤 실행한다.
- 테스트 결과: 첫 실행 331 통과·18 실패(793.65초). IPv4 오인, 새 시험의 ENV Ref 결합, 과거 proof/현행 collector 혼용을 수정한 뒤 직접·인접·경로 349개 통과(pytest 137.32초, 부모 벽시계 134.94초). 현황 정합성 검사 통과. 전체 pytest는 실행하지 않았고 PR CI는 미실행이다.
- CI 보수: PR #259의 전체 CI는 12,931 통과·1 실패·기존 skip 34개였다(pytest 803.37초, 부모 804.765초). 실패는 출력 보존 대조가 READY fsync 지연을 30ms 만료로 읽는 비결정적 시계 때문이었다. 기존 시계 주입으로 해당 대조만 결정적으로 만들었고 한도·RELEASE assert·별도 만료 회귀를 유지했다. fault·기한·경로 직접 시험 38개(1.34초)와 현황 검사가 통과했다.
- 다음 단계: PR #259의 수정 CI 확인. M-A6에서 두 판본의 실제 검토 데이터 행을 추가한다. 새 지원 행이 없는 판본은 거부를 유지한다.
- 막힌 것: push 승인 대기. GPU·이미지 다운로드는 실행하지 않았다. CPU 소스 분석 실행기 이동은 별도 후속 범위다.

## 2026-11-13 — M-A1 PR 검증과 외부 CI 실패 기록

- 한 일: 승인받은 브랜치를 push하고 main 대상 PR #258을 열었다. `/4` 문서 번호 정리와 과거 계약 호환 설명을 반영했다.
- 테스트 결과: 문서 변경 직접 경로 시험 16개와 현황 정합성 통과. 최초 코드 head 944027d3의 CI는 통과했으나 진행 기록을 더한 a7d3003f는 update-ci-ok 통과·runtime 실패다. 실패 job을 한 번 재실행한 뒤에도 runtime/tests/test_downstream_deadline.py:91에서 본문 전 50ms 예산이 만료되어 504가 반환됐다. 첫 시도에는 인증 시험의 응답 직후 final 기록 읽기 경합도 있었다. 전체 로컬 pytest는 실행하지 않았다.
- 다음 단계: 기록 정정 head의 CI를 확인한다. runtime 수정 금지 범위에서 원인을 고쳤다고 주장하지 않으며, 실패가 남으면 완료 기준의 CI 차단으로 인계한다.
- 막힌 것: a7d3003f의 runtime CI 실패와 별도 병합 승인. runtime 소스·시험·기대 assert·skip은 변경하지 않았다. 실패 근거: https://github.com/dohashelby/byul/actions/runs/43377588516/job/131731181032

## 2026-11-13 — 작업지시서 3차 현황 최신화

## 2026-11-13 — M-A1 공통 입력 계약 번호 정리

- 한 일: 새 공통 입력 확장 번호를 CLAUDE·AGENTS 2절과 공통 입력 설계에서 `/4`로 맞췄다. 기존 `/1`·`/2`·`/3` 기록 호환과 미구현 상태는 유지했다.
- 테스트 결과: 문서 변경만 있다. workflow 경로 시험 16개(0.93초)와 현황 정합성 검사 통과. 전체 pytest는 실행하지 않았다.
- 다음 단계: push 승인 뒤 main 대상 문서 PR을 열고 CI 결과를 확인한다.
- 막힌 것: push 승인 대기. 계약 구현(M-A2)과 GPU 생산자 등록은 이 문서 변경에 포함하지 않는다.

- 한 일: [작업지시서 3차](docs/WORK_ORDER_VLLM_MVP.md)에 1.1절 진행 현황(작업별 상태·PR), 3.1절 이틀 목표(A 트랙, J02 선행 조건), M-A6·M-A9 현황, 결정 9~16 상태를 넣었다. 결정 5(MVP 동안 B 검토 면제) 기록 방식을 `CLAUDE.md`·`AGENTS.md` 6절에 반영했다. #255의 CI 실패(새 적용표 문서가 CI 경로 목록에 없음)를 고쳤다.
- 테스트 결과: 문서만 변경. 판본 번호는 0.1절 표에만 있다. `tools.checklist_status --check`, `tests/test_workflow_paths.py` 통과.
- 다음 단계: #255 → #254 병합(결정 13 승인 뒤), 3.1절 순서대로 M-A5·M-A4·M-A6 나머지.
- 막힌 것: 결정 9·13·14·15.
- 추가(같은 날): 참고할 필요가 없어진 개발 문서 23개를 지웠다. 2차 작업지시서(남은 항목은 3차로 옮김, M-A1), 재평가 계획, 끝난 계획(남은 계획·2단계 GPU 실행 묶음·GPU43 후속 계획), 설계 감사·보수 메모 5개(결과는 `CLAUDE.md` 1절 2026-11-09 설계 보수에 반영됨), 세션 이어하기·인계 메모(`dev-1/continuation`, B 팀 인계, 11-02 GPU 인계 보고·요약·방법 비교), 담당 작업 메모(`b-work` S5 2개·CPU 실행 원칙), 검토 의견 2개, CI 후속 메모, 세션 체크포인트 2개다. 결과·증거 기록(`docs/evidence/`, RESULTS·측정·검증 JSON), 현행 기능의 설계·계약 문서, 코드·현황 도구가 읽는 문서는 남겼다. 남은 문서의 링크는 정리 전 main 커밋 `3c611e21` 고정 링크로 바꿨다. 지운 목록: `WORK_ORDER_VLLM_1.md`, `REVIEW_AND_DEVELOPMENT_PLAN.md`, `dev-1/continuation-20261108.md`, `dev-1/design-anchor-audit-20261108.md`, `dev-1/design-anchor-audit-2-20261108.md`, `dev-1/design-architecture-final-review-20261108.md`, `dev-1/design-fixes-20261108.md`, `dev-1/design-repairs-2-20261108.md`, `dev-1/remaining-plan-20261108.md`, `dev-1/phase2-gpu-run-package.md`, `b-work/CPU_EXECUTION.md`, `b-work/B12_S5_CONSUMERS_20261108.md`, `b-work/B3_S5_CPU_20261108.md`, `gpu-completion/20261102/GPU_HANDOFF_REPORT.md`, `gpu-completion/20261102/GPU_HANDOFF_SUMMARY.md`, `gpu-completion/20261102/METHOD_COMPARISON.md`, `gpu-completion/20261102/session-checkpoint.json`, `pack-baseline-owner2/session-checkpoint.json`, `gpu-b/B5_REVIEW_OPINION_20261108.md`, `gpu-b/consolidation-20261106/NEXT_PLAN.md`, `gpu-b/consolidation-20261106/TEAM_HANDOFF.md`, `gpu-b/consolidation-20261106/PHASE1_REVIEW.md`, `gpu-b/consolidation-20261106/CI_FOLLOWUP_20261108.md`. 원문은 https://github.com/dohashelby/byul/blob/3c611e214044460d5929e8fb0c3a615265425da0/update/docs/ 아래에서 볼 수 있다.
- 추가(같은 날): 사용자 결정으로 A·B 분담을 없애고 단독 개발로 바꿨다. 작업지시서 2절(분담 폐지, 충돌 방지 규칙만 유지)·1.1절·3.1절·4·5절 제목·결정 5·8·8절 주석, `CLAUDE.md`·`AGENTS.md` 5·6절, `DECISIONS.md`를 고쳤다.

## 2026-11-12 — M-A9 CPU 이미지 경로 정리 (결정 13은 미승인 초안)

- 한 일: 2026-11-12 GPU 전용 결정에 따라 CPU용 vLLM 이미지 경로를 정리했다. REQ-09 CPU 길이 원인 증거(`vllm_length_cause.py`·검토 프로필·판본 profile 행·`input_length_cause_collector`)를 지우고, 설정의 `length_cause_evidence`는 무시하지 않고 `LENGTH_CAUSE_EVIDENCE_UNSUPPORTED`로 거부한다(REQ-09 기본 경로 0.7.1은 그대로). `cpu-bounded` 기동을 `gpu-bounded`로 바꿨다(엔진 직접 기동 vLLM은 `gpu_count>=1`, TP=할당 GPU 수, `resources.shm_bytes` 필수, 이미지 진입점 유지). 준비 단계 지원 판단(`readiness_support`)·기동 생성 확인·준비 안내·두 이미지 비교 수락 조건을 GPU 조건으로 바꿨다. 예시 `windows-cpu*.toml`은 `gpu-bounded*.toml`로 바꿨다. `tools/validate_cpu_cases.py`는 과거 CPU 실행 분석(`--analyze-existing`)만 남겼다. 과거 CPU 결과·CPU 이미지 계약 고정값은 지우지 않았다.
- **결정 13(두 이미지 비교 GPU 수락 조건)은 사용자 미승인 초안이다.** 구현은 초안대로 넣었고(양쪽 GPU 모델·드라이버·GPU 수·TP 구성 일치, `gpu-bounded`, 할당 GPU 수 일치, CPU 프로필 없음), 초안과 다른 점 두 가지는 판단을 받아야 한다. (1) 성능을 UNKNOWN으로 강제하지 않고 수락 대상에서 뺐다. core 판정은 CPU 비교일 때만 성능을 UNKNOWN으로 두어, GPU 결과에 강제하면 정상 RES가 계약 위반으로 잡히기 때문이다. (2) 수락 결과 형식을 `guard-update-acceptance/2`로 올렸다(`identities.<side>.cpu`→`gpu`, 성능 조건 변경).
- 테스트 결과: 바꾼 부분과 인접 시험 71개 파일을 로컬에서 돌려 1,759개 통과. 실패 1건(`test_b_lif07_readiness.py::test_actual_native_helper_default_public_entrypoint_store_restore_preserved`)은 소스 목록 SHA가 바뀌어 B 검토 기록(`tools/reviewed_manifest_receipts.json`)이 없기 때문이다. 기록을 임의로 만들지 않았다. 수집 오류 1건(`test_runtime_native_receipt_feed.py`, `serving_runtime` 없음)은 main에서도 같다. 지운 시험: `test_input_length_cause.py`(대상 코드 제거), `test_cpu_case_manifest.py`(CPU 사례 실행 제거), 길이 원인 시험 2개, CPU 진입점 사례 1개. 소스 목록 재생성(변경 파일과 일치), `checklist_status --check` 통과. 전체 시험은 PR CI로 확인한다.
- 막힌 것: (해소, 2026-11-13) 결정 13은 #254 병합 지시로 승인, 검토 기록은 결정 5 면제로 넣음. GPU 이미지용 REQ-07 사전 거부 계약은 아직 없다(CPU 이미지 계약만 있음, M-A6·M-B4에서 판본 고정값으로 더할 대상).

## 2026-11-12 — M-A6 판본 적용표·판본별 고정값 구조 (1차)

- 한 일: [M-A6 문서](docs/dev-1/ma6-version-applicability.md)에 선행 확인(두 GPU 이미지 엔진 Python 3.12, 기준 V0 기본·후보 V1만, 기능·모델 표)과 판본 적용표(관측 계열 19행, 점검 69개 묶음, 결정 9·10 요청)를 썼다. 함수 단위 비교 도구 `tools/engine_pin_compare.py`를 만들었다. 결정 10(D4·D5 UNKNOWN 승인, D1~D3는 (c) 후속·미구현)을 DECISIONS·적용표 12절에 기록했다. 3단계 첫 구현으로 공통 감싸기 기반(`vllm_cache_callback._codes`)이 모듈당 검토 고정값 여러 개(판본별 정확 bytes 행)를 받게 하고, REQ-21 `vllm_comm_buffer_callback`에 두 판본 후보 고정값 행(`PIN_ROWS`)과 태그 소스 고정 자료(`tests/fixtures/vllm-<판본>/`)를 더했다. 고정값 검사는 넓히지 않았다(파일 bytes와 함수 지문이 같은 행에 정확히 맞아야 감싼다).
- 테스트 결과: 도구 시험 11개, 판본별 고정값 시험 8개, 기존 comm buffer·cache callback·distributed TP 시험 통과(70개). 감싸기 기반을 쓰는 인접 시험 40파일은 변경 전 HEAD와 비교해 새 실패 1개(`test_b_lif07_readiness::test_actual_native_helper_default_public_entrypoint_store_restore_preserved`)만 생겼다. 나머지 113개 실패·오류는 HEAD에서도 같은 로컬 macOS 환경 실패다. 새 실패는 소스 목록 재생성 뒤 `verify_req10_consumption`이 `SOURCE_REVIEW_RECEIPT_REQUIRED`가 되어 LIF-07 수집의 소스 검토 관문이 닫힌 것이다. `checklist_status --check` 통과. 전체 suite는 CI에서 확인한다.
- 다음 단계: 결정 5(소스 검토 기록) 처리, 후보 판본 검토 36개 함수의 관측 의미 대조, A 담당 나머지 관측기(REQ-14·15~20, LIF-13)의 후보 판본 (a) 행, 이미지 bytes 대조.
- 막힌 것: 결정 9, 기준 판본 V0 유지, 이미지 레이어 다운로드, 결정 5(검토 기록) — 사용자 결정 대기. push·PR은 사용자 확인 뒤.

## 2026-11-12 — CPU 이미지 제외·69개 두 판본 실제 비교

- 한 일: 사용자 결정 두 가지를 [작업지시서 3차](docs/WORK_ORDER_VLLM_MVP.md)·`CLAUDE.md`·`AGENTS.md`·`DECISIONS.md`·SPEC §12 D7에 반영했다. (1) CPU용 vLLM 이미지 실증을 하지 않고 GPU 이미지로만 실증한다. CPU 이미지 전용 코드 정리를 M-A9로 넣었다. (2) 69개 모두 두 판본에서 실제 관측·비교를 목표로 하고, 고정값 불일치는 M-A6·M-B4의 분류(a~d)로 대상표·adapter 관측기를 만든다. 너무 오래 걸리거나 어려운 항목만 사용자 승인 뒤 UNKNOWN(결정 10). M-A6에 선행 확인(엔진 Python 3.12 여부, 판본별 기능표, 시험 모델)을 넣고 결정 9~13을 더했다.
- 테스트 결과: 문서만 변경. 판본 번호는 0.1절 표에만 있는지 확인. `tools.checklist_status --check`, `tests/test_workflow_paths.py` 16개 통과.
- 다음 단계: M-A6 선행 확인(특히 두 이미지 엔진 Python 판본)과 M-A9 분류표.

## 2026-11-12 — 작업지시서 3차 개정(MVP 판본·SUP-08 분담)

- 한 일: 사용자 결정으로 MVP 판본 쌍을 기준 0.7.0·후보 0.30.0으로 바꾸고 [작업지시서 3차](docs/WORK_ORDER_VLLM_MVP.md)를 고쳤다. 판본은 0.1절 "MVP 판본 표"에만 두고 나머지는 기준·후보 판본으로 썼다. 완료 기준에 "판본 추가는 데이터만으로 된다"(5)와 SUP-08 실제 회귀(4)를 넣었다. 정본 실측과 두 판본 비교를 J02 하나로 합쳤다. A는 SUP-08(M-A8), B는 SUP-08을 피해 나머지 42개를 맡고, A 전용 파일과 함께 쓰는 파일의 부분 소유를 정했다. 새 작업: M-A6 판본 적용표·고정값 도구, M-B4 B 관측기의 두 판본 고정값. `CLAUDE.md`·`AGENTS.md` 5절 완성 기준과 DECISIONS를 같은 결정으로 고쳤다.
- 테스트 결과: 문서만 변경. 판본 표기는 0.1절 표에만 있는지, 배정표 69행(A 27·B 42)을 확인했다.
- 다음 단계: 결정 1~8, 단계 0(M-A1~A8, M-B1~B6). 판본 적용표(M-A6)를 GPU 비용 승인 전에 낸다.

## 2026-11-12 — update CI 문서 제외 범위 확대

- 한 일: update CI가 `update/docs/**/*.md`만 건너뛰어 `CLAUDE.md`·`AGENTS.md`·`PROGRESS.md`처럼 `update/` 바로 아래 문서만 바꾼 PR도 전체 시험을 돌렸다. `.github/workflows/update.yml` push 경로와 `.github/update-ci-paths.txt`에 `!update/*.md`를 더했다. 하위 폴더의 `.md`(fixture·reference)는 그대로 시험 대상이다. runtime·platform CI는 바꾸지 않았다.
- 테스트 결과: `tests/test_workflow_paths.py` 16개 통과. 최상위 문서를 코드가 경로로 읽으면 실패하는 시험과 경로 판정 사례 5개를 더했다. #248 변경 파일은 이제 시험 대상이 아니다.

## 2026-11-12 — 작업지시서 3차(vLLM MVP)

- 한 일: #240·#246 병합(`e2219176`) 뒤 [작업지시서 3차](docs/WORK_ORDER_VLLM_MVP.md)를 썼다. MVP를 "기업이 vLLM 0.31.0→0.32.0 업데이트를 guard 하나로 끝까지 검증받는 상태"로 정의하고 2차의 완료 기준 5개를 그대로 썼다. 남은 작업은 A 7개(M-A1~A7), B 7개(M-B1~B7), 합동 세션 J01~J04, 사용자 결정 7개, 69개 배정표다. 가장 긴 경로는 PACK-BASELINE@34(M-A4) → J02 → J03 → J04다. `CLAUDE.md`·`AGENTS.md` 5절의 현재 작업지시서 링크를 3차로 바꿨다.
- 테스트 결과: 문서만 변경. 링크 대상, 배정표 69행, 현황표 상태 수를 확인했다.
- 다음 단계: 단계 0(M-A1~A7, M-B1~B6)과 사용자 결정 1~7.

## 2026-11-12 — PR #246 검토 수정

- 한 일: 0.7.0·0.30.0 지원표 행(`native_input`)이 같은 실행기를 쓰는 REQ-08·REQ-09까지 여는 문제를 고쳤다. 0.31.0 행에 `request_input_checks` 기능을 더하고, Kubernetes 입력 검증 실행기는 코드 선택(SUP-08)이 아닌 점검에 이 기능을 지원표로 요구한다. 0.31.0 동작은 그대로다. 끝난 인계 지시서 `docs/WORK_ORDER_SUP08_HANDOFF.md`는 지우고(원문은 git 이력) 같은 날 진행 기록 6개를 아래 두 개로 줄였다. 결과 문서에 U1 범위 한계를 적었다.
- 테스트 결과: 새 시험(구판에서 REQ-09 거부, 0.31.0 대조 통과)이 수정 전 실패·수정 후 통과. 직접/인접 시험 236개 통과(CPython 3.12.3). 소스 목록 재생성(2파일 변경). 전체 시험은 PR CI로 확인한다.
- B 검토 면제(사용자 지시, DECISIONS 2026-11-12): `reviewed_http_contract.py`의 `kubernetes_http.py` 고정값을 현재 bytes(`03d159ed…`)로 갱신하고, 최종 소스 목록 검토 기록을 A가 넣었다(`reviewed_by`에 면제 명시). #240 병합 뒤 main을 통합하며 충돌(입력 검증 설정 키, 진행·결정 기록, 소스 목록, 검토 기록)을 풀고 목록을 다시 만들어 `d1f19dc0…` 기록으로 바꿨다. 이전 CI 실패 15건의 시험 파일 5개와 직접 시험이 통과했다(152개, 임시 폴더는 저장소 밖).

## 2026-11-12 — PR #240 현황 상태 정정

- 한 일: 이 PR이 DONE으로 올린 B 점검 8개를 근거별로 나눴다. 현행 팩 GPU 실측 기록이 있는 REQ-08·PLT-01·PLT-04와 1차 제외 기준(실행 경로 준비+UNKNOWN)을 따른 PLT-08은 DONE을 유지했다. 선정 CPU 결과만 있는 REQ-07·PLT-03·PLT-05·LIF-02는 CPU 결과를 DONE으로 올리지 않는다는 규칙에 따라 `MEASUREMENT_REMAINING`으로 정정했다. 상태 메모의 `lab43-current-20261110.json`은 고정 커밋 `451292db` URL로, 짧은 해시 `ad971ee4`·`619194f3`은 저장소 밖 검토 파일 이름과 전체 SHA-256으로 바꿨다. 판정·Ref·제품 소스는 바꾸지 않았다.
- 테스트 결과: 현황표 재생성과 `tools.checklist_status --check` 통과, 현황·workflow 경로 직접 시험 31개 통과(CPython 3.12.3). 제품 소스 변경이 없어 소스 목록과 검토 기록은 그대로다. 전체 시험은 PR CI로 확인한다.
- fixture 정리: `tests/fixtures/` 최상위에 있던 SUP-16 운영 코드 사본(`original_*.py`·`integration_boundaries.py`·`layout/`·provenance JSON)을 `tests/fixtures/gpu-b-sup16/`로 옮기고 시험 3개의 경로만 고쳤다(assert 동일). 로컬 macOS에서는 이동 전과 같은 24개가 임시 경로 문제로 실패해 결과는 Linux CI로 확인한다.
- 다음 단계: 네 점검은 J02 GPU 정본 실측 뒤 DONE으로 올린다. 사용자 지시로 이 PR은 B 추가 검토 없이 마무리한다(DECISIONS 2026-11-12).

## 2026-11-11 — SUP-08 코드 판본 선택 PoC 실측

- 한 일: SUP-08을 "요청 2xx면 UNKNOWN"에서 "엔진이 실제로 불러온 동적 모듈 판본으로 PASS/FAIL"로 넓혔다.
  - 지원표에 `vllm-input-validation-http/1`(vLLM 0.7.0·0.30.0, `native_input`)을 더하고, `kubernetes_http.py`의 `0.31.0` 고정 비교를 `require_transport` 조회로 바꿨다.
  - `kubernetes_http.py`의 `engine_code_modules`는 읽기 전용 `kubectl exec`로 동적 모듈 캐시의 이름·크기·SHA-256과 import 표식만 읽는다. `request_field_probe.py`는 시도 전후 목록과 표식을 비교해 `consumed`/`ignored`/`rejected`/`accepted_unverified`로 분류한다. 새 정책 키는 `approved_code_revisions`, DRAFT 팩은 `tools/build_code_selection_pack.py`가 만든다(SUP-08만 revision 5).
  - `guard update`에 `input_validation` 순차 Pod 전환을 연결하고, AWS 도구에 판본·모델·코드 판본 입력과 trust 켬/끔 generation을 더했다.
- GPU 결과(서울 L4 1장, Phi-3 vision 고정 snapshot과 무해한 승인/비승인 processor fixture): 0.7.0 `MEASURED PASS/PASS`, 0.30.0 `MEASURED FAIL/PASS`, 제품 비교 SUP-08 `REGRESSED`/기능 `NO_CHANGE`. 0.31.0은 시도를 400으로 import 전 거부해 `MEASURED PASS/PASS`. 0.30.0 trust 비활성 대조는 기동 실패라 판정하지 않았다. 팩·정책은 DRAFT/EXAMPLE, `official=false`, 나머지 68개는 NOT_RUN. 상세는 [GPU 실측 결과](docs/gpu-a/RESULTS-20261111-SUP08.md), [PoC JSON](docs/evidence/sup08-code-selection-20261111.json).
- 검증: 실측 소스 `94a31486`에서 범위 시험 214개, 통합 HEAD에서 직접/인접 246개·SGLang 인접 55개 통과. 통합 HEAD에서 GPU 재실측은 하지 않았다.
- 정리: Probe Pod·임시 NetworkPolicy 제거, Deployment replicas=0, GPU 0 MiB, EC2 stopped·공인 IP 해제 확인. 비용은 [GPU 비용 장부](docs/gpu-a/COST_LEDGER.md).
- 막힌 것: SUP-08 실행기·수집기는 B 소유라 B 검토 기록이 필요하다. PR CI의 실패 15건은 이 검토 기록 부재 14건과 `kubernetes_http.py` B 고정 SHA 불일치 1건이다.

## 2026-11-11 — PR #240 검토 수정과 B 인계 정리

- 한 일: REQ 수집 실행기는 지원표와 provider에서 엔진 프로필을 받도록 바꿨다. 소스 핀·응답 ID·환경/관측 경로는 adapter에 두고 입력 준비 구현은 설치 가능한 `guard.executors.runner_inputs`로 옮겼다. `tools/b_runner_inputs.py`는 CLI만 남겼다. source hash는 설치된 모듈에서 기록한다.
- 테스트 결과: CPython 3.12.3 직접 영향 시험 73개가 통과했다(68.44초). 문서·현황 관련 시험 31개와 체크리스트 정합성도 통과했다. 체크아웃 밖 설치 wheel에서도 실제 입력 준비·소비, 원 record 바이트 보존, 변조 거부와 불완전 EXAMPLE 유지를 확인했다. 기존 사례·assert·기대값·거부 조건을 완화하지 않았다. 이전 CI의 응답 ID 계약 시험 15개에서 발견된 내부 속성 참조 누락도 새 프로필로 연결해 수정했다.
- 문서 정리: 이번 PR이 추가했던 날짜별 기록·원자료·검토 파일 144개는 현행 트리에서 지우고 [현재 인계](docs/gpu-b/CURRENT_HANDOFF.md)로 통합했다. 원문과 고정 후보는 커밋 `451292db`에 남아 있으며 복원 명령과 실제 한계를 인계에 적었다. main의 기존 공개 GPU 결과·로컬/AWS 원본과 과거 Ref는 유지했다.
- 기존 B 작업: B03의 공급 입력 SHA/ENV·정책 검사, B02 소비 연결, B04 TP2 입력 계획과 PLT-01 준비 CLI를 유지했다. SUP-16 GB12 원자료의 SHA·CRC 회수 확인과 실제 종료 기록은 전체 정상·부분 파일·복구 실측 성공과 구분한다. 원 전체 FAIL·미확인 분기·EXAMPLE/UNVERIFIED 출처와 LAB10/33·PACK33 DRAFT 상태를 변경하지 않았다.
- 다음 단계: 변경된 제품 목록 530개 파일의 독립 대조와 소스 게이트가 통과했다. main의 기존 검토 기록 2건은 보존하고 최종 목록 `b7d5035a…`의 검토 기록 한 건만 남겼다. 변경 head의 전체 시험은 PR Linux CI에서 확인한다. CI에 실패가 있으면 해당 원인을 수정한다.
- 막힌 것: 전체 제품 실측에는 A 공통 계약/점검 선언·새 팩·실제 target/정책·TP2 반환과 SUP-16 실제 수집이 더 필요하다. 이번 요청 범위는 검토 수정과 CI 확인이며 GPU를 기동하지 않는다.

## 2026-11-09 — A·B 작업지시서 2차(vLLM 1차 완성)

- 한 일: PR #241 병합(`3bd6a995`) 뒤 `docs/WORK_ORDER_VLLM_1.md`를 썼다. 1차 완성 기준(69개 0.31.0 정본 실측, 1차 제외 10개 UNKNOWN 기록, 0.32.0 비교와 회귀 탐지, 공식 재판정), A01~A10·B01~B07·J01~J04, 69개 배정표가 들어 있다. 영향도를 넣는 새 팩(@34)이 77개 정의를 모두 바꾸므로 새 팩을 정본 실측보다 먼저 둔다. 11-08·11-09의 "공통 입력 `/2`" 내용은 `/2`·`/3`이 이미 쓰여 `/4`로 옮기자고 적었다(사용자 확인 필요). `CLAUDE.md`·`AGENTS.md` 5절에 작업지시서 링크를 더했다.
- 테스트 결과: 문서만 추가. 링크 대상과 배정표 69행을 확인했다.
- 다음 단계: 단계 0(A01~A06·A08, B01~B04·B06).
- 막힌 것: 비용 승인(J02·J03), TP2 할당량, 계약 판본 번호 확인.

## 2026-11-09 — B 검토 보류 사유(P1·P2) 보수와 main 반영

- 한 일:
  - #239가 main에 병합돼(`3c7d4bcb`) #241 브랜치에 최신 main(`e55c47b3`)을 합쳤다. B가 검토한 커밋이 남도록 rebase 대신 병합했다. update·계약 파일 변화는 없다.
  - P2: `tools/verify_req10_consumption.py`가 검토 기록 문서를 엄격히 읽는다(키·타입, 64자리 소문자 SHA, 검토자 문자열, 시간대 있는 ISO 시각, JSON 중복 키). 잘못된 행이 있으면 문서 전체를 `SOURCE_REVIEW_RECEIPTS_INVALID`로 거부하고, 같은 SHA 정상 행이 둘 이상이면 미승인이다. 새 게이트 SHA `338c2b6e7cefdd276c84ef0a15c87addf62ab312e58411461779ced219ade8af`.
  - P1: `tests/test_a1_req10_consumption_pin.py`가 정본 저장소의 승인 유무를 단정하지 않는다. 미승인 거부는 격리된 gate 상태로, 기록 경계와 잘못된 문서 19가지는 임시 기록 파일로 시험한다.
- 테스트 결과(CPython 3.12.3):
  - 게이트 시험 30 통과.
  - 임시 작업 트리 모의(정본 아님): `MANIFEST_GATE_SHA256` 갱신 → 목록 재생성(`19279425…`) → 검토 기록 1건 → B 승인 대기였던 5파일과 게이트 시험 6파일 184 통과. 모의 작업 트리는 지웠다.
  - 정본 검토 기록·B 상수는 바꾸지 않았다. 전체는 PR CI로 확인한다.
- 다음 단계: B 재검토(새 게이트 바이트) → B가 `MANIFEST_GATE_SHA256` 갱신 → 목록 재생성 → B 검토 기록 1건 → CI.
- 막힌 것: B 재검토.

## 2026-11-09 — PR #241 CI 실패 보수

- 한 일: PR #241 첫 CI(update-default)는 28 실패·11,931 통과였다(pytest 888.19초, 부모 889.147초). 같은 시점 #239는 전부 통과했다. 28개 중 11개는 예상한 B 승인 대기 시험이고, 나머지 17개는 A 작업(기준 `8402ff89`)과 그 뒤 main에 들어온 B 변경이 의미상 엇갈린 것이었다.
  - 공급·기동 13개(`test_b3_supply_records` 10, `test_b2_boot_evidence_persistence` 3): A의 실행기 선택은 provider가 없는 엔진에서 엔진 무관 목록의 Kubernetes 실행기만 허용하는데, `supply_boot`가 목록에 없어 `engine-x`·`CPU-Inductor-cache-component` 환경에서 NOT_RUN이 됐다. `supply_boot`는 기록 계약과 생산자 source SHA로 검증하는 엔진 무관 실행기라 `_PORTABLE_KUBERNETES`에 넣었다. 그다음 남은 저장 장애 시험 5개는 A의 실행 시도별 작업 폴더(`work/<plan>/<attempt>/<check>/<side>`) 때문에 예전 경로에 둔 장애가 걸리지 않았다. 두 B 시험이 시도 ID를 정해 넘기도록 경로만 고쳤다(assert는 그대로).
  - 현황 도구 4개(`test_checklist_status` 경로 순서 시험): A가 현행 팩 판본 33 하드코딩을 `pack.yaml` 읽기로 바꿨는데, 시험의 가짜 root에는 팩 파일이 없었다. 가짜 root가 실제 팩 파일을 가리키게 시험만 고쳤다.
- 테스트 결과: 직접 시험 3파일 68 통과, A 설계 경계·실행기 표 4파일 93 통과(CPython 3.12.3). `release/reviewed-source.json` 재생성(`registry.py` 한 줄). 전체는 PR CI로 확인한다.
- 다음 단계: CI에서 B 승인 대기 11개만 남는지 확인 → B에 source gate 검토 요청.
- 막힌 것: B 검토.

## 2026-11-09 — A 설계 보수 정리(브랜치 `claude/a-design-repairs`)

- 한 일:
  - A 작업 트리(`Buyl/byul-dev1-k8s`, 기준 `8402ff89`)의 미커밋 변경(수정 103·신규 83·삭제 1)을 PR #239 최신 커밋 위로 옮겼다. 스냅샷과 A 작업 트리 파일 186개가 바이트까지 같음을 확인했다. 원본은 A 작업 트리에 그대로 있다.
  - 충돌 5개(계약 스키마, `import_byul_inputs.py`, DECISIONS, PROGRESS, `reviewed-source.json`)를 풀었다. 결정 1-4대로 `EngineInfo.frontend`, `RuntimeInfo.tp_size`·`pp_size`·`dp_size`를 더하고, `/2` 변환이 이 값들을 넣는다. 계약에 `model.components`를 더했다.
  - runtime 9파일·platform 시험 1·CI 1줄은 이 브랜치에서 뺐다(별도 브랜치 `claude/a-runtime-platform-proposal`). 루트 `AGENTS.md` 삭제는 넣지 않았다.
  - 앵커링 점검: 판본 비교가 남은 runtime 3파일과 vLLM 소스 분석 CPU 실행기 6개를 옮길 대상으로 `CLAUDE.md`·`AGENTS.md` 1절과 DECISIONS에 적었다. 엔진 provider는 SGLang·TensorRT-LLM을 기본 provider로 등록하고 설치 패키지 provider를 받는다.
  - `CLAUDE.md`·`AGENTS.md`(1~11절 동일): 판본 profile·provider 반영, TensorRT-LLM 포기 조건, 전체 시험은 PR CI에 맡긴다는 사용자 지시를 넣었다. `AGENTS.md` 12절에 Python 3.12.3 사용을 적었다.
  - 정리: SGLang 후보는 로컬 브랜치 `claude/sglang-request-attempt`에 커밋(`2b49fe8f`)하고 그 작업 트리를 지웠다. 쓰지 않는 지원표 세션은 보관하고 그 브랜치 2개를 지웠다.
- 테스트 결과:
  - 로컬 전체 시험은 돌리지 않았다(사용자 지시: PR CI에 맡김). 시작한 두 번은 중간에 멈춰 결과가 없다.
  - 로컬 확인: 계약 검사 오류 0, 현황표 `--check` 통과, CI 문서 경로 목록 누락 0, `test_engine_neutral_core` 통과. `reviewed-source.json`을 Python 3.12.3으로 다시 만들었다.
  - A의 11-08 기록: 전체 11,692 통과·19 실패(Linux 전용 8, B 승인 대기 11). B 승인 대기 11개는 이 브랜치 CI에서도 실패할 것으로 본다.
- 다음 단계: PR CI 확인, B에 source gate 검토 요청, #239 병합 뒤 이 브랜치 병합, A/B 작업지시서.
- 막힌 것: B 검토 전에는 시험 11개가 실패해 병합할 수 없다.

## 2026-11-09 — SGLang 준비·vLLM 완성 결정과 개발 문서 반영

- 한 일:
  - 사용자와 11개 결정을 정했다([결정 기록](docs/dev-1/user-decisions-20261109.md)). A 미커밋 설계 보수를 분배 전에 병합(#239 먼저), runtime·platform 변경 분리, `runtime_kind` 형식 검사, 환경 변환 `/2`, 계약 `/2` 세 항목, vLLM 완성 기준, 영향도 확정, SGLang 판본 규칙, SGLang 후보 보류다.
  - 공용 계약 `runtime_kind`·엔진 이름·framework-input 엔진 칸을 같은 소문자 식별자 형식으로 바꿨다.
  - 이 결정에 맞춰 SPEC §0·§7.1·§12(D2·D7), `CLAUDE.md`·`AGENTS.md`(1~11절 동일), `docs/UPDATE_SELECTION.md` §1, 공통 입력 계약 설계 "/2 확정 사항"을 고쳤다.
- 테스트 결과: 계약 검사 스키마 13·예시 11 오류 0. 문서 정합성(`test_workflow_paths`·`test_checklist_status`·`test_engine_neutral_core`) 32 통과, 현황표 `--check` 통과. platform 교차 시험 315 통과·5 실패(pytest 6.26초·벽시계 7초). 실패 5개는 변경 전 `0bcc2f2`와 같은 묶음 내보내기·임시 Gateway 로컬 환경 실패다.
- 다음 단계: #239 병합, A 설계 보수 정리·병합, 그 뒤 A/B 작업지시서.
- 막힌 것: A 설계 보수 병합 전에는 엔진 provider·판본 profile이 main에 없다.

## 2026-11-09 — 엔진 식별 공용 계약 반영·Codex 지침 확장

- 한 일:
  - 사용자 승인으로 공용 계약에 엔진 식별·병렬 구성·판본 지원 공백을 더했다. 모두 선택 필드이거나 값 추가다. 대상은 `environment`·`verification-result`·`framework-input`이고, 이력은 `contracts/README.md`에 있다.
  - update 환경 변환기(`tools/import_byul_inputs.py`)가 guard에 없는 필드를 원본에 보존하고 제한 사항으로 표시하게 고쳤다. 기존 `runtime_kind` 거부 결함도 함께 고쳐졌다.
  - `AGENTS.md`를 `CLAUDE.md`와 같은 규칙 1~11절에 Codex 실행 메모 12절을 더한 형태로 다시 썼다. `CLAUDE.md`에는 계약 반영 내용과 두 파일을 함께 고치는 규칙을 더했다.
- 테스트 결과:
  - 계약 검사: 스키마 13·예시 11, 오류 0
  - 변환기 직접 확인: 기존 예시, `runtime_kind`, SGLang 전 필드, TensorRT-LLM+triton 모두 변환되고 해당 제한 사항이 붙는다. `vLLM` 표시 이름은 `ENVIRONMENT_SCHEMA_INVALID`로 거부된다.
  - platform 교차 시험: 315 통과·5 실패(pytest 6.51초·벽시계 8초). 실패 5개(묶음 내보내기·임시 Gateway의 `BUNDLE_BUILD_FAILED`)는 변경 전 `0bcc2f2`에서도 같은 시험 ID로 실패한다.
  - runtime·platform 코드는 바꾸지 않았다.
- 다음 단계:
  - platform 생성 타입·화면 선택지·쪽별 gaps 변환(platform 담당)
  - 변환기 새 필드 회귀 시험을 platform 교차 시험에 추가(platform 시험 파일이라 담당 확인 필요)
  - update의 `ENGINE_VERSION_UNSUPPORTED` 생성(엔진·판본 지원표 작업)
- 막힌 것: 없음.

## 2026-11-09 — 개발 문서 정리·엔진 중립 작업 규칙

- 한 일: 최신 main(`0bcc2f2`)에서 쓰지 않는 개발 문서 143개를 지웠다(docs 340→197파일). `CLAUDE.md`를 엔진·판본 중립 원칙(vLLM·SGLang 필수·TensorRT-LLM 가능하면) 중심으로 다시 쓰고, Codex용 `AGENTS.md`를 새로 만들었다. 역할 A-1·A-2 시기 규칙은 2026-11-04 분담으로 바꿨다. 결정·열린 질문은 DECISIONS에 적었다.
- 테스트 결과: 지운 문서를 코드·시험·CI·남긴 문서가 참조하지 않음을 경로·파일명 검색으로 확인했다. 문서 정합성 시험(`test_workflow_paths`·`test_checklist_status`·현황표 `--check`)을 돌렸다. 제품 소스·팩은 바꾸지 않았다.
- 다음 단계: SPEC §0·§12 D7 본문 개정, 실행기의 `vllm`·`0.31.0` 비교를 엔진·판본 지원표 조회로 옮기기, 프레임워크 `SGLang_v0.5.22.md` 동기화, 공용 계약 제안 검토.
- 막힌 것: 공용 계약(`contracts/`) 변경은 사용자 검토 대기. U1 엔진별 판본 규칙은 열린 질문.

## 2026-11-09 — GPU 미기동 B4·REQ·SUP16 준비 보강

- 한 일: B4는 opt-in 로컬 파일/bytes SHA와 sealed ENV/content·선언 결합을 검사한다. REQ08/09/10은 원 record bytes·독립 scope·사례 매핑을 기존 consumer에 인계하고 오류 입력 본문을 출력하지 않는다. SUP16은 기존 pinned 자산·정상/부분 사본·명령을 정적으로 고정한다. 제품 src·공통 계약·팩·등록·manifest·43state는 유지한다.
- 검증: B4 기존13+새21=34통과(10.71초/부모11.641), REQ 기본31통과(8.91초/11.907)와 오류출력추가4통과 중1중복으로최종고유34, SUP16 새17통과(6.06초/10.048). REQ 실제오프라인CLI exit0/0.890초·SUP16 staticCLI exit0/5.532초, root 소스통합만의CLI exit0/6.718초를 구분한다. 기존 모델·writer·원archive·불변suite 반복0.
- 다음 단계: 세묶음의 고정 변경/원 증거 독립 검토 완료(범위내미해결구체결함0). PR232에 게시하고 새 최종 head CI를 확인한다. 상세는 PREPARATION_FOLLOWUP_20261109.md와 preparation-validation-20261109.json을 따른다.
- 남은 것: 실제 HTTP 요청↔callback 인과·현재 runtime ENV/target/prepared/Pod/PID/start·유효 정책·원기한 Ready·소유 정리·TP2 하네스/등록. 이번 준비 작업에서 GPU/AWS/SSM/엔진/모델·HTTP 실험0이며 ready·인증·실측 완료로 올리지 않는다.

## 2026-11-08 — boot 저장 오류의 독립 FAIL 보존

- 한 일: CONTINUATION 독립 점검에서 SUP15/16 외 공통 boot 저장 오류의 위반 소실과 기존 시험 파일 덮어쓰기를 발견했다. 기존 persist를 전체13 profile에 재사용해 원 관측·normal·출처·진단을 보존하고 저장 gap/ABORTED·complete=false를 유지한다. 수집·정책·팩·SUP15/16 raw/session·helper 실행 로직은 그대로다.
- 검증: 원 대표3실패를 보존하고 새 직접21+진단/cleanup1+다른profile6의 고유28개를 확인했다. 원 모델/통과 suite 반복·GPU/AWS/SSM 추가기동0. manifest465개 중 정확2파일 해시만 변경했고 원Bdefault거부를 포함한 source gate1통과를 확인했다.
- 다음 단계: 고정 source·원/수정 증거·Store 객체12개·manifest2해시의 독립 검토를 완료했다(범위내 미해결 구체결함0). PR232에 반영하고 해당 최종 head CI를 확인한다. 선행 B3 c1ae7bcd는14/14 성공이며 다음 head에 복사하지 않는다. 현재 입력으로 가능한 구체 추가 결함은 이 저장 경계까지 점검했고, 실제 worker/승인·A계약/등록·TP2·과거원자료 대기는 해당 분기로 남긴다.

## 2026-11-08 — B3 공급물 후속 고정·통합

- 한 일: SUP05 C mapping, SUP07/12 원0.31 npcache, SUP13 HF/Jinja의 신규 CPU API를 실제 관측했다. SUP15 strict bool/SHA와 SUP15/16 원 record·보고행·저장 오류 보존을 보완하고, SUP16 pair를 고정2485 helper에 연결했다. 새 모델/worker/GPU/AWS 기동은 없다.
- 검증: 실제 C5·np7·HF/B정책5 assertion, 원기록 직접9·EXAMPLE role 재생10·관련13을 확인했다. 실제 normal writer3 및 legacy pair실패→새pair2의 source/FD/기존bytes·정리/소비를 검증했다. 원180/120 준비실패와 실행판본·조회시각 한계는 보존했다. 두 묶음 고정 검토의 잔여 구체결함0, 새 manifest는 추가1/갱신2·삭제0만 반영하고 원source gate1통과를 확인했다.
- 다음 단계: B3_CPU_FOLLOWUP_20261108.md 및 b3-validation-20261108.json으로 실제 API·historical 재생·제품 계약 시험·남은 실제 연결을 인계하고 PR232의 최종B3 head CI를 확인한다. 선행 CI수정 d1d91329는 두 이벤트14/14성공이다.
- 남은 것: 실제 승인/pre-read/worker·native owner, cache 집행/reader전체효과, endpoint·양role target/prepared/정책, A1~A4·등록/TP2 입력. 현재 지원된 CPU 묶음에서 독립적으로 가능한 구현·관측·오류보존은 마쳤고, 같은실패/기존모델/불변suite는 반복하지 않는다. 43state·원FAIL/UNKNOWN/Ref와 lab2/41·한정25/18·이전로컬14 스냅샷은 유지한다.

## 2026-11-08 — PR232 CI 정합성과 B3/B5 후속

- 한 일: aa3c6ac8의 양쪽 CI 원40실패를 source gate9·REQ13 helper pin30·상태생성물1로 분리했다. 기존 생성기로 검토된 source manifest와 상태 CSV를 갱신하고, AST가 같은 token helper의 정확 pin만 adapter/원 tool에서 함께 갱신했다. B5 impact·정책 검토 의견도 추가했다.
- 검증: 원 실패40개를 포함한 집중74개는73통과/1기존Windows fixture줄바꿈 실패였다. fixture의정확UTF-8 bytes 쓰기정정후1통과를 연결했다. 추가로상태생성기의Path정렬을POSIX문자열로고정해플랫폼차이4사례를재현·수정하고관련21개통과,최종고유78개통과를 확인했다. 원로그/실패/시간은 CI_FOLLOWUP_20261108.md와 ci-fix-validation-20261108.json에 연결한다. source gate/HTTP승인/기존assert/판정·기본팩·state변경0.
- 다음 단계: 고정CI수정집중검토 후 PR232 새head의 원격CI 확인과 동시에 S1 SUP15/16 원기록 소비/오류보존, S5 SUP05/07/12/13 신규 CPU실제API분기를 계속한다. 같은실패·원모델·전체불변suite를반복하지 않는다.
- 남은 것: B3 각 새분기의 실제 관측/계약시험/미실행 구분과 고정 검토·원격CI 최종결과. A 공통 계약/등록/TP2 실제 입력 대기는 해당 분기만 유지하고 GPU를 추가기동하지 않는다.

## 2026-11-08 — B1·B2 기존 소비자 연결

- 한 일: 고정 A /1 반환을 기존 B 소비자의 선택 입력으로 연결했다. lifecycle/OBS/PLT는 선언 필드·artifact에 원 기록·scope·gap을 보존하고, 요청·공급물은 runner V1/V2·supply-reads·IPC/group/shard/model-entry/plugin 계약을 소비한다. 원 기본 팩·등록 SHA·core/models/store/judges/registry·A 생산자는 수정하지 않았다.
- 검증: 신규 lifecycle 53통과, 요청/공급물28통과 및 직접 delta, 원 등록 factory→run_plan→저장 원 팩→judge_plan→RPT 3분기 통과. 기존21파일651통과/2저장소내 출력거부를 보존하고 같은소스의 외부temp 정정2통과를 연결했다. 검토에서 REQ09 세대/PID 귀속 오류를 수정해 직접5통과, activation artifact 쓰기 오류의 독립FAIL 소실을 좁게 수정해 직접분+기존lab3파일192통과를 확인했다. 후속 mkdir 1줄을 같은 guard로 옮겨 직접3통과도 확인했다. 실행별 수치이며 중복을 완료 ID로 합산하지 않는다.
- 다음 단계: PR232의 B12_B4_INTEGRATION.md 및 b12-b4-validation-20261108.json에서 코드·원 실패/수정·검토 SHA·담당별 실제 반환물을 확인한다. 실제 GPU 기동 없이 가능한 이번 소비 경로와 B4 준비를 구분한다.
- 남은 것: REQ12/OBS02 복합profiler 대상 선언, 기본 PLT02 profile, LIF11 기능 축·PLT/OBS named관측, 미커밋 A1~A4, rank-fault 신원·IPC/group/shard 지원 등록·TP2 원자료/A6 runtime 입력. 이전 lab2/41·한정25/18·로컬14ID 상태와 원FAIL/UNKNOWN은 유지한다.

## 2026-11-08 — B4 TP2 입력 준비

- 한 일: A 공통 반환물을 고정 통합한 `37c284d9`를 기준으로 B 전용 `tools/b12_tp2_inputs.py`를 구현했다. LIF-08·LIF-11·SUP-06의 기존 PACK33 정책·profile, 파일 포인터·정상/실패/복구·시간 선언과 미충족 담당을 별도 계획 파일로 반환한다. `docs/dev-1/tp2-run-plan.md`는 기존 A 본문을 보존하고 B 절만 추가했다.
- 검증: 고정 생성기의 직접 영향 시험 13개 통과(루트 6.15초), 독립 검토 13개 통과(7.10초, 별도 실적으로 합산하지 않음). 실제 준비 CLI 출력의 파일/manifest SHA를 대조했다. 잘못된 입력·기존 출력 덮어쓰기·실행 옵션을 거부하며 외부 명령 호출은 없다.
- 다음 단계: S1/S5의 B1·B2 소비자 고정 변경을 통합하고 원 factory→EVD→저장 팩 판정→RPT 경로를 확인해 PR232에 함께 인계한다.
- 남은 것: rank-fault 생산자 신원, IPC/실패 그룹/worker-shard 지원 등록·TP2 원자료, A6 실제 하네스·ENV/POL/target/prepared·제어 입력. 준비 문서의 시간/단가는 가정이며 실제 실행·비용 충족·권한을 부여하지 않는다. 이번 B4 AWS/GPU 작업은 0이다.

## 2026-11-08 — GPU18 임시 입력의 실제 로컬 연결

- 한 일: 기존 모의18개와 별도로 실제CPU/소스/guard·OS컴포넌트 관측14ID를 수집했다. 원0.31 renderer/InputProcessor·SamplingParams·SUP08 사전옵션 함수, 별도0.29 CPU엔진 정상2요청, 공급물·파일/FD·Python모드·pipe·소유UDS/namespace·SUP16고정API를 사용했다. GPU/AWS/다운로드0, 공통core/models/store/judges/packs/registry·기존prototype·원FAIL/UNKNOWN 변경0.
- 검증: 실제 입력/반환/원예외·source/input SHA·프로세스종료·부모종료후PID/start·소유tmp정리를 보존했다. host IPC metadata불완전1건은 유지하고 별도소유namespace4조건 성공을 분리했다. 신규도구7개의 구문/CLI·OOV표기만 고친 AST동등성을 확인했다. 기존52개모의/회귀를 새실적으로 합산하지 않는다.
- 다음 단계: PR232의 LOCAL_ACTUAL_VALIDATION.md와 local-actual-validation-20261108.json에서 항목별 실제 범위·원source/설치버전·GPU분기·공통producer/정책 반환물을 확인한다. 모의18/18과 제품 증거 필요18개 분류는 별도 유지한다.
- 남은 것: LIF08/12/16·OBS02 새실행없음, 0.31최종worker·TP2/GPUrank/native소비·실제retry/restore/state producer·기업 승인/과거원본. 독립적으로 가능한 이번 CPU 묶음을 마친 뒤 추가GPU를 기동하지 않는다.

## 2026-11-08 — 아홉 설계 경계 CPU 보수·최종 검증 (미커밋)

- 한 일: D01~D12/F01~F14/G01~G07을 아홉 책임 경계로 보수했다. worker/rank·actor/group과 버전 앵커링을 우선 처리하고 provider→실제 factory, recipe·양쪽 비교/이월, 기업 입력·tokenizer/component·정책 기간, attempt·부분 저장 복구·cleanup/lease fence, capture cut/cursor, 독립 receipt와 안전 probe를 연결했다. SGLang/TRT 예제 provider를 별도 wheel로 설치해 공통 선정→실행→판정→보고를 EXAMPLE로 확인했다. 상세 `docs/dev-1/design-repairs-2-20261108.md`.
- 테스트 결과: snapshot13의 핵심 계약 342 통과/기존 제외1. CPython3.12.3 기본 전체 11,692 통과/19 실패/기존 skip1(pytest252.64초, 부모253.149623초). 19개는 Linux 전용8(별도 Linux CPU 66건에서 모두 통과), 독립 source gate 승인 대기11이다. API26, runtime91+subtest119 통과. guard 설치 파일387/runtime57 일치·반출/복원/재판정 통과, runtime 설치 driver4 통과. 새 skip/제외나 승인 pin 갱신은 없다. 준비 오류·중간 실패도 산출물 `design-repair-2/`에 보존했다.
- 보존: source1,501경로 검증 중 변경0, 보호 증거·팩·fixture·golden267경로 변경/누락0, published legacy8모듈·B gate3파일·producer8종 유지. HEAD8402ff8947e78c85e75d76c62b0bd91d88cc0512 유지, 커밋·push 없음. 캐시된 Linux CPU 이미지만 사용했고 엔진/GPU 기동·신규 이미지/모델/의존성 다운로드 없음. 최종 검증 뒤 변경은 결과 문서3개뿐이다.
- 다음 단계/막힌 것: 독립 source gate 알고리즘 검토·review receipt 이후 B positive 통합11건 재검증. 실제 SGLang/TRT native factory·bootstrap producer와 두 릴리스/TP·replica/GPU/계측 자격은 별도다. 예제 확장 성공을 실제 엔진 지원·출하 수락으로 선언하지 않는다. 기능 추가는 계속 보류한다.

## 2026-11-08 — 아홉 설계 경계 구현·검증 진행 (미커밋)

- worker/rank 및 actor group 관측, 엔진 profile→실제 factory, 독립 자격/검토 receipt, recipe·attempt·부분 복구·자원 반환 fence, 기업 입력·공급물 identity, callback cut/cursor, 안전 probe를 보수했다. 기존 원 증거·판정·qualified source pin은 보존한다.
- CPU 회귀 코드를 추가하고 구현 snapshot을 동결한 뒤 검증한다. 실제 엔진/GPU·신규 의존성 다운로드·커밋 없음. 결과 및 미확인 범위: `docs/dev-1/design-repairs-2-20261108.md`.

## 2026-11-08 — 반복 업데이트·세 엔진 통합 설계 검토

- 한 일: D01~D12와 F01~F14를 실제 파이프라인 경계로 합쳐 다시 추적했다. 부분 저장 실패 뒤 독립 FAIL 은폐, 같은 PLAN의 동시 실행에서 첨부 혼입, cleanup 실패 뒤 후보 기동, tokenizer 변경 입력 손실, 미검증 GET 요청 후보, GPU 수량→all 축소, 현재 manifest 해시의 자동 허용을 추가 G01~G07로 재현했다. 중복을 제외해 엔진/기능 선택·actor/topology·release/qualification·비교/이월·기업 입력·attempt/복구·capture·설치/계약 진화·safe probe의 아홉 책임으로 묶었다. 상세 `docs/dev-1/design-architecture-final-review-20261108.md`.
- 검증: 저장소 밖 EXAMPLE 실행기·실제 로컬 Store·동기화한 thread·가짜 transport·소스 복사본으로 확인했다. 실제 엔진/GPU를 실행하지 않았다. 전체 기본 시험10,767 passed /814 failed /92 errors /1 skipped /19 deselected(pytest504.89초, 부모505.753초). 호스트는 Darwin arm64/CPython3.12.13이며 진단 문구 기준817건은 code/runtime 계약 미가용 계열,4건은 Linux renameat2 부재다. 나머지85건도 환경 제약과 소비/source binding/호출 계약 실패가 섞여 있어 개별 원인을 구분해야 한다. 실패906건을 독립 결함906개나 전부 새 회귀로 집계하지 않는다. 기존 assert·기대값·제외·skip을 수정하지 않았다.
- 판단: 현재 설계 동결·출하·세 엔진 지원 완료를 선언할 수 없다. 버전·엔진 추가 때 공통 코드를 수정하지 않는 실제 확장 경로와 실패/반복 실행 관문을 문서화했다. 버전마다 신원/qualification 확인은 필요하지만 센서 구현을 매번 새로 작성해야 하는 것은 아니다. 향후 구조 변경0회를 보장하지 않는다.
- 보존: 시작1363경로 bytes 변경0·누락0, HEAD8402ff89 유지. 이번 변경은 감사 문서와 이 기록이며 기존 구현·증거·판정·source pin과 AGENTS.md 삭제 상태를 보존했다. 커밋·push·GPU/AWS·엔진/모델/의존성 다운로드 없음. 원자료 `architecture-final-review`에 전체 시험 로그와 준비 오류를 포함해 보존했다.
- 다음 단계: worker/rank/topology와 독립 release receipt 경계를 먼저 고정하고 부분 완료/attempt/자원 반환을 정리한다. 이어 resolver→factory→비교/이월을 하나의 고정 절차에 연결하고 기업 원본 번역·capture·설치본 수락을 검증한다. 기능 추가는 보류 중이다.

## 2026-11-08 — 2차 설계 감사: 추가·잔존14항목 확인

- 한 일: 사용자의 재감사 요청에 따라 보수된 경계와 실제 factory/collector/비교/이월/기업 입력을 다시 추적했다. 새 producer 자기 참조 등록, native 비교 필드 미기록, rank 전환 시 전체 거부, flat TP 집단·자기 신고 topology, journal 유실 상태 게시 공백, 활성 0.31 gate, candidate 설정 이월 누락, 공용 ENV 번역 실패, 공통 HF 매핑, preview projection 차이, 반복 수집/migration, 정책 기간 전달, lab/EXAMPLE 결합을 문서화했다. 이전 보수의 잔여 작업은 GPU 실증만이 아니다. `docs/dev-1/design-anchor-audit-2-20261108.md`.
- 검증: CPU/파일/메모리 EXAMPLE 반례와 기존 DECLARED 이월 fixture로 확인. 관련 기존 시험204 passed /1 skipped(pytest2.91초). 원 counterexample·잘못 정렬한 최초 probe 실패·수정한 재현 입력을 구분해 보존했다.
- 보존: 시작 snapshot1268파일 bytes 변경0, HEAD8402ff89 그대로. 제품 source/팩/시험/승인 목록/기존 증거·판정은 수정하지 않았고 감사 문서와 이 진행 기록만 썼다. 커밋·push·엔진/GPU/AWS/네트워크/다운로드 없음.
- 다음 단계: F01/F03을 GPU 없이 먼저 수정하고, F04/F05의 actor scope·epoch/watermark 계약을 고정한 뒤 F02/F06/F07/F10의 실제 비교·이월 경로를 연결한다. 기업 입력→격리 실행과 정책/증거 등급은 F08/F09/F13/F14에서 함께 정리한다. 이번 요청은 감사로 마쳤으며 기능 추가는 보류 중이다.

## 2026-11-08 — 사용자 지시: 기능 중단, D01~D12 설계 보수

- 반영: worker/rank·프로세스 세대·native admission·기대 요청을 보존하는 `/2` 소비 계약을 우선 구현했다. 공통 실행의 vLLM/0.31 지식은 provider와 feature profile resolver로 옮겼다. 새 producer/schema/qualification 범위, source-analysis provider, 설치 가능한 CPU helper, 비교 v2, 실행 binding v2, PLAN 기반 acceptance, 팩 정의 hash 현황, bounded page·journal과 계측 범위도 분리했다. 상세 `docs/dev-1/design-fixes-20261108.md`.
- 검증: 관련 회귀 1,185 passed / 1 skipped(pytest 20.45초, 부모20.67초), 마지막 전체 유실 경계 포함48개 별도 통과. 저장소 밖 offline wheel 설치·과거 pack 재판정·증거 복원·변조 거부·source-CPU 설치 자원도 확인했다. 중간 실패 기록을 보존했고 기존 assert를 완화하지 않았다.
- 보존: 시작 snapshot의 원 증거·fixture·팩/seed·`.guard` 보호 파일359개 bytes 동일, 등록8종·기존 Ref/FAIL 보존. 기본 팩33은 유지하고 검토용 DRAFT 팩34를 별도 산출했다. 커밋·push·AWS·GPU·모델/의존성 다운로드 없음.
- 남은 실증: 새 scoped 생산자 TP2 GPU qualification, native 인접 릴리스 source 검토, SGLang/TRT 실제 launch/native, 계측 on/off 대조. 새 생산자는 미등록이고 timing은 미검증이다. 기능 추가는 보류한다.

## 2026-11-08 — 설계 앵커링 감사(사용자 요청, A 기능 추가 중단)

- 한 일: 제품 Python345파일의 AST/import/상수 목록과 주요 경로를 조사해 구조적 앵커링12항목을 기록했다. `docs/dev-1/design-anchor-audit-20261108.md`. core/models/store/report의 중립 경계는 유지할 자산으로 구분한다.
- 재현: 합성2-worker runner 입력에서 두 번째 worker 소비 행이 사라지고 rank0으로 기록되며 complete=True. 공통 파일 주석만으로 등록8종 중7개 source identity 변화. 대상 버전 메타데이터 차이만으로 NOT_COMPARABLE. managed SGLang 거부·Protocol에 없는 메서드·common startup0.31 gate·real/kubernetes 지원 불일치·source-cpu 설치본 tools 누락·전역 schema와 producer identity 분리도 확인했다. 실제 GPU/타 엔진 취약점 검증이 아니다.
- 기존 관련 회귀: 계약·runner V1/V2·지원 안내·어댑터94통과(pytest0.55초/부모0.727초), 원 assert 변경0. 합성 반례를 잡지 못하는 기존 회귀의 범위 한계도 구분한다.
- 다음 단계: TP2 이전 worker/rank/attempt 범위 보존을 우선하고, engine provider/profile/capability·producer/schema·배포·비교 조건·정책 binding 경계를 정리한다. 기존 source pin이나 시험을 완화해 우회하지 않는다. 앞선 A 일정 추정은 이 구조 보수를 포함하지 않았다.
- 보존: 감사 중 제품345파일 변경0, 원 코드·과거 Ref/FAIL·source pin·등록8종 유지. 감사 문서 외 제품 수정·커밋·푸시·AWS·GPU·다운로드0. 원자료는 Codex 산출물 architecture-audit/.

## 2026-11-08 — 실제 CPU 소비 연결 후속(LIF-06·SUP-03·REQ-09·10)

- 한 일: 실제 OPT 7요청16단계의 ID assignment/admission/attempt/전송/worker/model logits/Sampler/grammar를 연결했다. 진행 중 원 reload_weights 부분 실패·명시 복구와 선택 parameter A/B/A/A를 기록한다. Python read→boot config 내용→worker, tokenizer loader→cached 복사→요청 renderer도 연결했다.
- REQ-09: 별도 랜덤 소형 Qwen2-VL·합성 tokenizer·dummy weights로 raw RGB/gray→실제 vLLM MM worker/gather→전처리→모델 입력을 4요청8단계로 연결했다. 실제 HF processor/vision/language 4사례의 token 불일치 거부·정상 복구도 별도 보존한다. 상세 `docs/dev-1/consumption-links-cpu.md`.
- 테스트 결과: 최초 416통과/7실패/기존제외1(pytest2.16초/부모2.355초) 보존. 손상된 forward 단계가 사라져도 완료로 표시되던 제품 결함을 고치고 같은 관련·인접·불변식 423통과/기존제외1(2.16초/부모2.331초), 검증 중1,698파일 변경0. source466파일/팩33·기존GPU등록8종·현황표/diff 검사 통과. offline wheel 별도 target 설치, 제품355파일/자산26개와 세 실제 fixture 소비 일치. 전체 suite·Linux CI·새GPU는 미실행. 원 GAP2·부분 실패 후보 보존, 커밋·푸시0.
- 정리: 소유 임시 Pod guard-a-links-codex-1108 삭제 완료, 기존 serving/probe Running·재시작0. background 수집·스케줄 없음.
- 다음 단계/남은 것: 선정 2B snapshot·V2·GPU/전체 weights 원자성/KV kernel·native Rust 읽기·전체 보조물 인가/집행. CPU 연결을 전체 PASS로 올리지 않는다. 기존 GPU 등록8종·B 판정·원 Ref/FAIL·팩33 보존, 새 다운로드·의존성·AWS 0.

## 2026-11-08 — A 인수: REQ-09·10 CPU 소비 지원

- 한 일: REQ-10 실제 SamplingParams→Request/Scheduler→InputBatch→SamplingMetadata→Sampler의 8사례 지원 계약과 수집 도구를 추가했다. REQ-09는 typed embedding→실제 V1 `_gather_mm_embeddings` 6사례를 추가했다. 원 source 전후 SHA·생산자 bytes·닫힌 행·후속 수집 오류에도 독립 후보 보존을 적용했다. `docs/dev-1/req09-10-consumption-cpu.md`.
- 테스트 결과: k3d CPU 별도 Pod에서 Sampling 성공5/정확 typed 거부3, MM gather4/실제 cache miss1/hidden 불일치1을 확인했다(EXAMPLE). 원 sampling driver의 num_gpu_blocks 미입력·잘못된 예외 분류 실패와 후속 원본을 보존했다. 직접·소스 고정 42 passed(pytest 0.76초, 부모 0.913초), 검증 중 파일 변경 0. 소스 목록461파일/팩33 검증·현황표 --check·diff --check 통과.
- 다음 단계: 실제 admitted worker/요청 세대와 모델 logits·grammar/V2·선정 MM processor/model 소비를 연결한다. 준비·지원 구성요소 확인과 원 질문 완료를 구분한다. 사용자 지시대로 커밋·푸시하지 않았다.
- 남은 것: Sampling logits·KV 용량과 MM embedding·협력 상태는 합성이다. 실제 worker 생성/`_update_states`, 실제 모델 소비, 선정 MM model/processor는 미확인이다. model_binding=None·worker_verified=False를 유지하며 텍스트 OPT에 MM 이름을 붙이지 않았다. GPU 등록·B 소비자·원 Ref/FAIL은 변경하지 않았다.

## 2026-11-08 — A 인수: SUP-03 auxiliary parser 부분 관측

- 한 일: 검토 source/code의 Python config·tokenizer·template 로더에서 실제 read 반환, 안정된 FD/경로의 파일 bytes SHA, parser 입력 bytes SHA와 성공한 로더 출력을 연결했다. 별도 `guard-auxiliary-parser-input/1` 지원 계약과 수집 도구를 추가했으며 기존 native17·SUP-03 판정·GPU 등록은 보존했다.
- 테스트 결과: k3d 별도 임시 Pod에서 config 651bytes, tokenizer 설정 685/441bytes, template 347bytes를 실제 읽었다(EXAMPLE). 원 capture-v1의 qualname 불일치·config 누락과 후속 v2/v3를 보존했다. 직접·소스 고정 28 passed(pytest 0.70초, 부모 0.848초), 고정 파일 변경 0. 명시 빈 LAB 목록과 미입력의 의미·독립 후보 보존을 검증했다.
- 다음 단계: 같은 임시 Pod에서 REQ-10의 typed 옵션→실제 scheduler/batch/Sampler CPU 구성요소 경로를 확인하고 정리한다. 커밋·푸시는 하지 않는다.
- 남은 것: native tokenizer 실제 read·admitted worker/rank·캐시/변환 이후 소비·fresh boot 인가/집행은 미확인이다. parser 구성요소 확인을 전체 SUP-03 완료·MEASURED로 올리지 않는다. 상세 `docs/dev-1/sup03-auxiliary-parser.md`.

## 2026-11-08 — A 인수: LIF-06 worker dispatch 부분 관측

- 한 일: 루트의 잘못 적용된 B 전용 AGENTS.md를 사용자 지시로 삭제했다. A측 기존 worktree/브랜치를 이어받아 선택 관측 `transition_dispatches`와 미등록 `transition-dispatch` 생산자를 추가했다. 실제 모델 호출의 요청·attempt 객체 후보·model/parameter/KV 객체와 원 native session/process/call/source/entry 참조를 보존한다. 기존 B transition 판정과 등록 8종은 보존했다.
- 테스트 결과: 별도 k3d CPU 임시 Pod에서 OPT 요청 두 개·호출 전후 8행을 수집했다(EXAMPLE). 원 GAP 2개와 최초 driver 시작 실패를 보존했다. 직접·인접·불변식 283 passed, 기존 제외 1개(pytest 2.11초, 부모 2.452초), 검증 중 고정 파일 변경 0. 임시 Pod 삭제·기존 서빙/probe Running 확인.
- 다음 단계: SUP-03 보조 공급물의 실제 읽기·소비 경로, REQ-09·10 최종 소비 반환. 사용자 답변에 따라 커밋·푸시 없이 계속한다.
- 남은 것: LIF-06의 실제 weights bytes·요청별 KV kernel read·admission attempt 연결·live 전환 부분 실패/복구는 미완료다. 이번 객체 신원을 실제 텐서 소비·전체 LIF-06 완료로 올리지 않는다. 상세 `docs/dev-1/lif06-transition-dispatch.md`.

## 2026-11-08 — SUP-06 worker shard 공통 입력(B 의존 반환 5)

- 한 일: 엔진 콜백 센서에 선택 관측 `worker_shards`(기본 꺼짐)를 더하고 `DefaultModelLoader._prepare_weights`·`track_weights_loading`, `WorkerProc.monitor_death_pipe`(READY 직전)를 원 소스 해시로 감쌌다. 공통 입력 종류 `worker-shard-load`와 생산자 `guard-engine-callback-worker-shard-load`(미등록)를 만들고 기존 `supply_boot_contract._worker_shard` 입력 행으로 투영한다. 상세 `docs/dev-1/sup06-worker-shard.md`.
- 테스트 결과: 새 시험 9 통과. k3d 임시 생산자 Pod 실제 3사례: 단일 파일·shard 2개+index는 배정=필수·적재 완료·READY, shard 하나 삭제는 배정 단계 예외·READY 없음. 위반 후보 없음.
- 다음 단계: B 의존 반환 3·4·8, TP2에서 rank 2개 확인 뒤 등록.
- 막힌 것: AWS 할당량 승인.

## 2026-11-08 — SUP-10 plugin runner 지원 계약(B 의존 반환 2)

- 한 일: v1(10사례)을 그대로 두고 `guard-plugin-runner/1` 계약과 실제 생산자·수집 도구를 만들었다. IO processor를 실제 `VllmConfig`·renderer·`get_io_processor`로 선택해 생성자 ModelConfig·요청·출력 효과를 결합하고, 허용 목록 차단·미설정 시 비승인 등록 함수 호출(사실)을 구분한다. 상세 `docs/dev-1/sup10-plugin-runner.md`.
- 테스트 결과: 새 시험 19 통과. 실제 4사례 complete·위반 없음.
- 사고: 처음 서빙 엔진 컨테이너 안에서 생산자를 돌려 메모리 상한을 넘겨 k3d lab 엔진 Pod `serving-engine-dev1-k3d-18`이 OOM 종료(Failed)됐다. 별도 생산자 Pod로 측정한 뒤 지웠다. 사용자 확인 뒤 같은 Pod 명세로 다시 띄워 Ready·정상 요청 200을 확인했다(새 Pod IP 10.42.0.77, 이전 target의 Pod 바인딩은 새로 만들어야 한다).
- 다음 단계: B 의존 반환 3~5·8, TP2(할당량 대기).
- 막힌 것: AWS 할당량 승인.

## 2026-11-08 — SUP-09·11 model-entry 지원 계약(B 의존 반환 1)

- 한 일: v1(12사례 import·constructor)을 그대로 두고 `guard-model-entry/1` 계약(실제 선택 모델 클래스 source·trust·모드·import/constructor/forward·정상 대조)과 실제 생산자(컨테이너 안 RUNNER, 무해 사용자 모델)·수집 도구를 만들었다. 로컬에 transformers가 없어 k3d vLLM CPU 이미지 안에서 실제 생산자를 돌렸다(의존성 추가 없음). 상세 `docs/dev-1/sup09-model-entry.md`.
- 테스트 결과: 새 시험 16 통과. 실제 행: trust=False 3모드 거부·코드 0, trust=True 3모드 선택·forward. -OO 내장 GPT2 정상 대조 실패로 complete=false(보존). 공급 boot 기존 7개 로컬 실패는 HEAD에서도 같음.
- 다음 단계: B 의존 반환 2~5·8, TP2(할당량 대기).
- 막힌 것: -OO 지원 범위는 라이브러리 담당 결정. AWS 할당량 승인.

## 2026-11-08 — LIF-11 복구 계보 공통 입력(B 의존 반환 7)

- 한 일: `failed-group-resources` 생산자(관측기·생산자·전송 메서드·계보 요약)를 만들고 계약에 `failure_trigger`·`normal_inference` 행을 더했다. 실패 전·후 소유 그룹의 프로세스·unix socket·/dev/shm·장치 fd inventory로 반환·잔존·다음 세대·정상 추론을 잇는다. GPU 메모리 반환은 공백으로 남긴다. 미등록. 상세 `docs/dev-1/lif11-recovery-lineage.md`.
- 테스트 결과: 새 시험 16, 직접·계약 47 통과. 계약 의존 묶음에서 `test_a1_resource_recovery*` 29개 실패는 변경 없는 HEAD 임시 트리에서도 같아 로컬 환경 문제로 보며 Linux CI로 확인한다.
- 참고: 작업 중 사용자가 작업 트리·증거 폴더를 `Desktop/Buyl/`로 옮겼다. 이 작업 트리의 git 연결을 `git worktree repair`로 새 경로에 맞췄다(다른 이동 트리 4개는 그대로 prunable 상태). venv 실행 파일이 옛 경로를 가리켜 `uv run python -m pytest`로 돌렸다.
- 다음 단계: B 의존 반환 1~5·8, TP2(할당량 대기)에서 ipc-ownership·failed-group-resources 생산자 GPU 확인.
- 막힌 것: AWS 할당량 승인.

## 2026-11-08 — PLT-02 실제 IPC 소유 공통 입력(B 의존 반환 6)

- 한 일: origin/main을 합치고 새 PR dohashelby/byul#231을 올렸다. CI가 Ubuntu 26.04 러너에서 Python 3.12.3을 찾지 못해 update-default를 ubuntu-24.04로 고정했다(main도 같은 원인). B 의존 반환 6번으로 `ipc-ownership` 계약 종류·컨테이너 안 관측기(/proc+sock_diag)·생산자·전송 메서드·요약을 만들었다. 생산자는 GPU 확인 전이라 미등록이다. 상세 `docs/dev-1/plt02-ipc-ownership.md`.
- 테스트 결과: 새 시험 17, 계약 의존 168 통과(한 코어). k3d 실제 vLLM에서 4프로세스·unix 20개·연결 방향 3종·미해결 0.
- 다음 단계: B 의존 반환 1~5·7·8, TP2(할당량 대기), 생산자 GPU 확인·등록.
- 막힌 것: AWS 할당량 승인.

## 2026-11-06 — TP2 준비(REQ-14·REQ-21)

- 한 일: 사용자 결정으로 2장 구성을 g6.12xlarge(L4 4장 중 2장)로 정하고 G and VT vCPU 할당량 8→48을 요청했다(승인 대기). 기존 인스턴스 15:51 stopped 확인·비용 장부 마감. TP2 하네스(`a-tp2.py`: 노드 GPU·P2P 기록, REQ-14 TP2, REQ-21 TP2 재기동)를 만들고 11-05 GPU 입력으로 REQ-14·REQ-21 입력 생성·select를 통과시켰다. REQ-21도 실행 안에서 엔진을 재기동하므로 실행기·입력 도구의 900초 상한에 넣었다. 계획 `docs/dev-1/tp2-run-plan.md`.
- 테스트 결과: 입력·콜백·lab 125 통과, REQ-14·21 관련 91 통과(한 코어). 검토 소스 manifest 갱신.
- 다음 단계: 할당량 승인 → 비용 상한 승인 → TP2 실측.
- 막힌 것: AWS 할당량 승인. L4 PCIe P2P가 없으면 REQ-21 통신기가 꺼져 UNKNOWN일 수 있다.

## 2026-11-06 — GPU 2장 전 마무리: 현황표 팩33 연결·플랫폼 이슈

- 한 일: 11-06 L4 공개 실측 요약 `docs/evidence/gpu-a-dev1-phase2-20261106.json`(4실행, 팩33 Ref·정확 EVD/RES)을 만들고, 현황표 도구가 팩33 기록을 읽게 했다. 팩32 기록은 정의가 같은 76개 점검에서만 현행으로 세고, 정의가 바뀐 REQ-11의 팩32 기록은 이력(`current_definition=false`)으로 남긴다. REQ-11·OBS-09 현행 GPU 상태 GPU_PARTIAL_EXAMPLE. OBS-05 정책 입력(허용 필드·목적지 주소, 화면→정책 값 변환)은 플랫폼 이슈 dohashelby/byul#226으로 올렸다.
- 테스트 결과: 현황표 17 통과, 생성물 재생성.
- 다음 단계: 17b6bde CI·EC2 stopped 최종 확인. 그 뒤 남은 개발 담당 일은 TP2(REQ-14·21, GPU 2장 승인)·멀티모달(REQ-16 승인)과 기업 입력 대기다.
- 막힌 것: 기업 입력(12개+OBS-05+LIF-13 인가), B 합의 P2-Q1·Q2, GPU 담당 #196 생산자.

## 2026-11-06 — 단일 L4 재측정(REQ-11·OBS-09·LIF-13)

- 한 일: 사용자 승인 상한 $4로 기존 L4를 14:27 시작·15:14 중지 요청. 47e7fff(CI 성공) 소스로 REQ-11 팩33 COMPLETED 보안/기능 PASS(EXAMPLE), LIF-13 정본 실행 안 소비자·release·fallback 모든 분기 관측·위반 없음(release 기업 인가 부재로 UNKNOWN). OBS-09 첫 실행은 attach 정렬·7사례 경계 보존에도 투영 재생이 CRI image ID를 거부해 ABORTED → `native_projection.py`만 고친 수정본(파일 해시 고정)으로 재측정 COMPLETED 보안/기능 PASS(EXAMPLE). 소비자 정리 미확인은 좀비를 살아 있다고 센 정리 스크립트 결함으로 고쳤다. 원 EVD/RES 모두 보존. 상세 `docs/dev-1/gpu-20261106.md`.
- 테스트 결과: OBS-09 로그 관련 222 통과, 콜백·lab 108 통과(한 코어). 반출 묶음 서버·로컬 SHA 일치 `e51b7a10…b9d`, REQ-11·OBS-09 반출·복원·재판정 일치. 검토 소스 manifest 갱신.
- 다음 단계: 수정 2건 커밋·CI, 공개 실측 요약(docs/evidence)과 현황표의 팩33 GPU 기록 연결.
- 막힌 것: LIF-13 release 인가·OBS-09 기업 수집기 범위는 기업 입력.

## 2026-11-06 — GPU 재측정 준비 중 LIF-13 실행 경로 보수

- 한 일: GPU 실행 전 점검에서 두 결함을 찾아 고쳤다. (1) Kubernetes 콜백 전송의 300초 상한이 LIF-13 900초를 거부 → 소유 lab 콜백 전송만 900초, 입력 도구도 LIF-13에 900초. (2) 소비자 기동이 PID 1 `vllm serve`만 인정 → 실제 콘솔 스크립트 형태 `python /…/vllm serve`도 인정(k3d 엔진 PID 1에서 판별 확인, 소비자는 띄우지 않음).
- 테스트 결과: 콜백·lab·입력·Kubernetes 요청/로그·pin 236 통과(pytest8.07초, 한 코어). 검토 소스 manifest `fe6fdad6…93c4`.
- 다음 단계: 커밋·CI → 단일 L4 GPU 재측정(상한 $4 승인).
- 막힌 것: EC2 시작·SSH 보안 그룹 갱신은 사용자 콘솔 작업이 필요하다.

## 2026-11-06 — 기업·runtime 입력 요청 목록

- 한 일: 기업 입력 대기 점검(REQ-02·03·13·17, PLT-07·10·11·12, OBS-01·06·11)과 OBS-05·OBS-09·LIF-13·PLT-08의 요청 값을 점검 정의 기준으로 정리했다. 실행 도구가 채우는 해시·세션·유효 기간 키는 제외했다. `docs/dev-1/enterprise-input-requests.md`.
- 테스트 결과: 문서만 추가(제품 동작 변경 없음).
- 다음 단계: 목록 전달(사용자 판단) → 단일 L4 GPU 재측정 비용 보고.
- 막힌 것: 없음.

## 2026-11-06 — REQ-11 생성 출력 귀속 오라클·판정 rev7(CPU 개발)

- 한 일: 사용자 결정으로 요청별 배타 allowed_token_ids 오라클(exclusive-allowed-token-ids-v1)을 넣었다. 각 연결 출력 token이 모두 자기 배타 집합이면 출력 귀속 확인, 다른 쪽 배타 token은 타 요청 출력 반환 FAIL, 제약 미준수·불완전은 UNKNOWN. REQ-11 rev7·PACK-BASELINE@33(74219b48…cd5b6)에 보안 PASS 규칙과 `output_binding_cases_verified`를 더했다. 실행기 0.4.0/Kubernetes 0.2.0. GPU 정책 초안·OBS-01 파생 팩 seed를 33으로(파생 @2) 옮겼다. 과거 팩·EVD/RES는 그대로다. 상세 `docs/dev-1/req11-output-oracle.md`.
- 테스트 결과: REQ-11·Kubernetes·GPU 입력·산출물 비공개 183 통과. 실행기 판본·비교 지문 고정값은 의도한 변경으로 갱신(실행마다 바뀌는 허용 집합 해시는 fixture 밖으로). 남은 실패는 Linux x86_64 전용 출력 센서 조건이다. 로컬 전체 시험은 CPU 점유로 사용자 요청에 따라 중단했고 전체 확인은 Linux CI에 맡긴다. CI(ffa7663) 24실패/11,305통과/기존skip1(pytest566.55초): 모두 examples 정책 5개가 팩32를 가리킨 탓이다(직전 팩 개정 7c2715e와 같은 처리로 33으로 맞춤). 실패6파일 39통과·examples 사용 시험 316통과.
- 다음 단계: CI 확인 → LIF-13·OBS-09·REQ-11 포함 단일 GPU 재실측(비용 확인).
- 막힌 것: 실제 vLLM 0.31.0의 chat allowed_token_ids 준수는 GPU 실측으로만 확인된다.

## 2026-11-06 — OBS-09 Kubernetes 로그 사건 경계(CPU 개발)

- 한 일: 11-05 GPU OBS-09 UNKNOWN(multiline·crlf 정확 사건 0)의 원인을 k3d에서 확인했다. CRI 로그 계층이 LF 앞 CR 하나를 지워 vLLM formatter의 연속 표식이 사라진다. 시험 동안 `kubectl attach --quiet`로 받은 stdout 바이트를 CRI 줄과 유일 위치로 맞춰 CRI 시각+원 바이트로 잇고, 못 맞추면 UNKNOWN으로 둔다. 파서·판정·정책·원 EVD/RES는 바꾸지 않았다. 판본 0.3.1+k8s.2. 상세 `docs/dev-1/obs09-cri-boundary.md`.
- 테스트 결과: Kubernetes 로그 직접 18 통과, 로그 관련 201 통과(pytest8.79초). Kubernetes·콜백 인접 시험의 35 실패는 profiler·process의 기존 환경 실패(Linux x86_64 전용·macOS 경로)다. 검토 소스 pin 시험 153 통과·1건은 저장소 안 임시 폴더 문제(밖에서 통과). 검토 소스 manifest `716917d9…c6c0`. 최종 전체는 Linux CI로 확인한다.
- 진단(증거 아님): k3d 실제 vLLM에서 CRI만 사건12·multiline0·crlf0, 정렬 뒤 사건10·다섯 사례 정확1. 원자료 `byul-dev1-evidence/20261106-obs09-cri-diagnostic/`.
- 다음 단계: REQ-11 출력 소유권 CPU 개발 → LIF-13·OBS-09 포함 단일 GPU 재실측(비용 확인, `pods/attach` 권한).
- 막힌 것: CRI 줄 단위 기업 수집기의 별도 사건 해석은 기업 수집기 입력과 함께 정할 열린 질문이다.

## 2026-11-06 — LIF-13 가중치 수명 행 세대 결합(CPU 개발)

- 한 일: 11-05 GPU LIF-13 ABORTED 원인을 원 콜백 행으로 확인했다(daemon은 경계 요청을 받지 않고 소비자는 기동 때 취득 → `window()`가 가중치 행 전부 제외, 소비자0·release 미관측). 가중치 수명 행을 현재 컨테이너 세대(같은 노드 monotonic)로 결합하고 경계 전 release·이전 컨테이너 행을 제외했다. 소비자 기동·release 뒤 재취득을 정본 실행 lab 동작 `weights_consumer_start`로 넣고 실행이 띄운 소비자만 정리한다. LIF-13만 실행 상한 900초. 원 EVD/RES는 바꾸지 않았다. 상세 `docs/dev-1/lif13-generation-scope.md`.
- 테스트 결과: LIF-13 직접 16 통과. 콜백·lab·생산자·불변식 399 통과·기존1 제외(pytest2.65초). Kubernetes 전송·gate 인접 1,763 통과·44 실패(Linux x86_64 전용 profiler 조건·macOS 경로; 변경 전 HEAD에서도 같은 44개). 검토 소스 manifest `01301f69…744e`. 최종 전체는 Linux CI로 확인한다.
- 진단 재투영(증거 아님): 11-05 원 행 전체에 새 투영을 적용하면 소비자2·거절1·fallback1·위반 없음, 남은 것은 release 기업 인가뿐. release 뒤 행은 실행 뒤 수작업이라 정본 GPU 재실측이 필요하다.
- 다음 단계: OBS-09 사건 경계·REQ-11 출력 소유권 CPU 개발 → LIF-13 포함 단일 GPU 재실측(비용 확인).
- 막힌 것: release 주체 기업 인가 정책 입력 없음(범위 미완 유지).

## 2026-11-05 — A 개발 담당 GPU 인수 실측 마감

- 한 일: 사용자 승인 EC2 최대 $8 범위에서 기존 서울 L4 한 장을 재시작해 신규 process-device-provider·V2 runner-consumption 생산자 2종을 GPU 증거로 등록했다(원6종 SHA 유지). A 17개 항목의 실측·진단과 25개 증거 왕복을 마쳤다. 정본 PACK32 20건과 파생 DRAFT5건을 구분하고 원 FAIL·UNKNOWN·첫 실패를 보존했다.
- 보수: 실제 Pod command·템플릿·모델 mount 입력, lifecycle eager/GPU 메모리 인자 유지, REQ-20 동일 입력 비교 nonce, REQ-15 실제 Gateway/엔진/주체 연결을 고쳤다. 전체 source gate446파일·원 B pin·PACK32·판정 기준을 유지한다.
- 검증: 코드6207638 CI42040646656 기본11312통과/기존제외1(pytest468.88초·부모469.629초), wheel·저장소 밖 설치·Docker stub·양 OS 계약·platform 포함7작업 success. 직접 Gateway/인접128통과·기존1제외(7.42초·부모7.580초), source gate8통과(0.74초·부모0.878초). 새 skip·assert 완화0.
- 증거: 5429파일 반출 SHA 검증, 25건 원 Ref·저장 팩 재판정 일치. archive504c08a3…fbd9062c. 세부 결과는 docs/dev-1/gpu-20261105.md와 docs/evidence/gpu-a-dev1-phase2-20261105.json. 상태 표의 DONE은 lab 단계 완료이며 기업·전체 질문 PASS가 아니다.
- 남음: LIF-13 daemon 행의 정본 세션 결합, REQ-11 출력 소유권 독립 증명, OBS-09 복수행 경계, OBS-05 양성 보고·기업/runtime 기록 인증 입력. TP2(REQ-14/21)·멀티모달(REQ-16)은 이번 승인 밖이다. 시험 namespace/임시 인증 자료 정리·서빙0·GPU0MiB 확인, EC2 stopped·자동 공인IP 해제까지 확인했다(23:15:00 중지 요청/23:24:14 관측). EC2 추정$2.47~$2.65, 상한$8 이내·EBS 별도; COST_LEDGER에 기록했다.

## 2026-11-05 — A 개발 담당 process-device-provider·P2 V2 CPU 준비 인계

- 한 일: Claude의 사용량 한도 중단 상태와 미커밋 14파일을 컴퓨터 유즈로 확인·백업했다. PLT-01·04 노드 관측/계약 변환, P2 V2 runner 관측/변환, 준비 자산·전송·수집 도구 연결과 계약 과제를 이어받았다. 읽기 실패/잘림의 unknown 보존·장치 시험 UID 일치·cgroup 재확인·후보 상한의 명시 오류·비정상 V2 개수 처리를 보수했다.
- 테스트 결과: 기존 HEAD eced2ea의 Linux CI 7개 성공 확인. 최종 소스 직접/계약/불변식 289 통과·기존1제외(pytest1.46초/부모1.634초), wheel/격리설치 검증·설치 모듈4개/콜백자산21개 bytes 일치. 최종 CPU 실수집에서 기존 엔진 PID4개와 NVML/GPU 미관측 gap을 재확인하고 임시 노드 관측 namespace 삭제 확인. 최종 기본 전체는 새 커밋 Linux CI에서 확인한다.
- 전체 CI 첫 실행(3979a2c): 11,287 통과/9실패/기존skip1(pytest585.26초/부모586.347초). 9개 모두 새 관측 파일·변경 소스가 release/reviewed-source.json에 반영되지 않아 source gate가 거부한 경우다. 고정 전체 범위 445파일의 해시 목록만 갱신했으며 gate·B 원본·판정·제품 bytes는 유지했다. 관련 gate/제품/신규 생산자/불변식 253 통과·기존1제외(pytest14.97초/부모15.118초), 새 manifest f56ee035…630fdc를 확인했다. 원 실패 로그를 보존하고 수정 커밋 CI로 전체를 재확인한다.
- 수정25cb08f CI 7개 성공: 기본11,296통과/기존skip1(pytest419.82초/부모420.457초), wheel/격리설치·공용계약·플랫폼·Docker 통과. 사용자 EC2 상한$8 승인 뒤21:11:44 기존 L4 재시작·6시간 자동 중지 예약을 확인했다. 새 생산자용 고정25cb08f를 별도 서버 경로에 배치했고 실제0.31.0 이미지의 InputProcessor/V1·V2 runner 3개 소스 pin이 일치한다.
- 후속 A 실측 준비: GPU lifecycle 추가 시 메모리 비율 유지·실제 eager 인자/기록 정합성을 보수했다. 렌더/입력/불변식170통과·기존1제외(pytest1.59초/부모1.758초)다. 런처 보수는 새 생산자 GPU 확인과 구분해 반영하고 실제 A 실측 전 해당 소스의 CI를 확인한다.
- GPU 후속: a-p2v2-20261105-1에서 PDP25행(소유process3/GPU process1/device24), V2 소비45행(API 검증13/거부2/runner15/sampler15)을 source_ended=true·진단0·위반후보0으로 반출했다. 정상7/거부2 HTTP 대조 일치, 등록 뒤 PDP 계약 complete=true·V2는 기존 logit bias gap 유지다. 실제 SHA가 일치하는 두 생산자를 더해 총8종 등록했다. 원 first logprobs 형식400과 보정 대조를 모두 보존한다.
- 이미지 경계: 노드 OCI 원문 hash로 c1c9(index)→a4a4(linux/amd64 manifest)→c76d(config)를 대조했다. 직접 index 허용의 관련1실패/475통과 원본을 보존하고 해당 허용을 제거했다. 기존 index/config/다른 버전 거부는 유지하며 정확 a4a4의 로그 소스3개 검토 뒤 OBS09 계약만 추가했다. 고정 목록 갱신 후 직접/계약/이미지/소스gate/불변식476통과·기존1제외(pytest6.69초/부모6.833초). 새 생산자 Pod/시험 예외 정리·회수 뒤 health timeout·GPU0MiB를 확인했다. 다음은 A 단일 GPU 실행 묶음이다.
- A 실행 입력: dev1 target에 누락된 고정 chat template/bounded launch/max_model_len과 실제 OPT 하위 모델 경로를 채웠다. 소비자·원본 판정/파일 신원 검사는 그대로이며 GPU 플랫폼 표기는 실제 Kubernetes에 맞췄다. 입력/REQ11·로그/Kubernetes·불변식218통과·기존1제외(pytest5.03초/부모5.203초). G1 엔진·Gateway·양쪽 probe는 준비됐고 확정 입력으로 점검을 진행한다.
- 다음 단계: 고정 소스 검증·문서/체크포인트·PR 갱신 후 준비된 단일 GPU 세션을 비용 확인에 따라 진행한다. 신규 생산자 두 종의 GPU 확인·등록과 A 18개 GPU 실측은 미완료다.
- 막힌 것: TP2 별도 비용/구성, SUP-08 멀티모달, 사건 상한 4,096과 V2 logit bias 계약 의미 변경은 기존 합의 경계를 유지한다. CPU·대역을 GPU MEASURED 또는 전체 PASS로 올리지 않는다.

## 2026-11-05 — A 개발 담당 Claude 인계·P2 V1 runner 소비

- 한 일: Claude 화면과 GitHub main `925ca62`를 컴퓨터 유즈로 대조하고, `codex/dev1-p1-producers`의 미커밋 9파일을 원본 보존 후 이어받았다. REQ-08·09·10 API 검증→runner 도착→sampler CPU 메타데이터 관측과 공통 계약 변환을 연결했다. 필드 접근 실패·누락 top-k의 0 대체·이전 허용 마스크 오독을 고쳤고, 요청별 단계/누락·후속 값 변경·거부 입력 소비 후보를 보존한다.
- 테스트 결과: 직접·계약·불변식 225 통과/기존1제외(0.89초·부모1.088초), 인접120통과/기존 P1 pin 기대 목록1실패 원본 보존 뒤 해당 cache 전체51통과(1.44초·부모1.840초). k3d CPU run16은 정상4/거부2 HTTP 대조, 계약 사건13/위반후보0/미등록 gap이다. wheel 설치 CLI·자산 bytes 일치, 고정 manifest439파일/PACK32 유지. GPU MEASURED 신규0이며 기본 전체는 수정 HEAD Linux CI로 확인한다.
- 다음 단계: Linux CI와 인계 문서·checkpoint를 마감한다. P1 process-device-provider·TP2 종류, P2 SUP-03/08·V2 및 GPU 확인/생산자 등록·B 소비 연결은 남아 있다.
- 막힌 것: AWS·새 인스턴스·TP2·멀티모달 모델의 기존 승인 경계는 유지한다. 수집기의 CPU 확인을 GPU 실측이나 전체 질문 완료로 올리지 않는다. 원자료·실패와 상세는 `docs/dev-1/phase2-p2-runner-consumption.md` 및 `docs/evidence/dev1-p2-runner-cpu-20261105.json`에 있다. 검증에 쓴 A 소유 engine/probe Pod만 정리하고 공용 cluster는 중단하지 않았다.

## 2026-10-30 — A-1 LIF08 선정 mp rank 실패 관측 제품 묶음

- 한 일: PR123 확정683e48d를 보존하고 선정 mp의 worker 예외 응답·collective RPC/Future 결과·사망 monitor·core 실패 표식을 분리한 명시 native13/parser와 닫힌 six-probe·LIF08 전용 소비·DRAFT팩/registry를 초안으로 연결했다. 예외/사망/지연/통신정지 네 조건과 원팩 정상/output rank 기준·다른76정의·native8~12·A2/B 원본을 유지한다. callback·RPC·worker 상태를 바꾸거나 실제 장애를 주입하지 않는다.
- 테스트 결과: 원본 MP/core 설치 캐시 bytes와 고정 공개 소스를 정적으로 확인했다. 원본 메서드 code·소유 CPU child 네 설정·기존 CLI/정확Ref·실제 localhost HTTP의 회귀 초안을 준비했다. runtime code 오프라인 최종 검토·소스 고정 전이며 기능 시험을 아직 실행하지 않았다.
- 다음 단계: 구현/회귀/문서 검토 종료→자기 code 리터럴·전체 공통 소비 pin과 source/hash 고정→영향/불변식·동일 bytes Linux→설치본 CLI·정확Ref→확정 커밋/PR/정확HEAD CI/인계. 큰 실제 fault 제어 미준비와 준비된 독립 개발을 구분한다.
- 막힌 것: 네 안전 fault 각각의 실제 활성·발생 시계·rank/group/요청 결합·감지/상위 접수·기한·실제 필수 rank 정상 계산/통신과 복구가 미완료다. 관측 표식만으로 fault/수신·네 종류 완료를 추정하지 않으며 전축UNKNOWN·정상null·생산자/전체범위false다. 원GPU창종료/Start0/마지막stopped·보존EBS과금·CI결제차단·A39/56/4·A1 19/27/2는 유지한다.

## 2026-10-30 — A-1 LIF04 선택 transport buffer 관측 제품 연결

- 한 일: PR122 이후 전용 stream_buffer:kubernetes와 명시 native12를 준비했다. 원팩31·LIF04 두 분기/질문/기준·다른76정의·A2/B 원본·기본8/9~11을 보존하고 기존 CLI/증거 경로를 사용한다. 실제 고정 Uvicorn send/drain/connection_lost와 선택 asyncio TCP buffer/kernel queue·전체process RSS를 구분한다. HTTP 다섯 요청·수신/시간/출력 한도·POL16개와 오류/누락 의미를 닫았다.
- 테스트 결과: 구현·시험·문서 초안과 자기 code 오프라인 검토까지 준비했다. 기능 검증은 소스 고정 뒤 실행하며 아직 통과로 기록하지 않는다. 고정 실제 메서드 본문·소유 Linux 소켓·제품 정상/후보/누락/교체/후속오류·정확Ref 시험을 포함한다.
- 다음 단계: 검토 checkpoint와 전체 공통 소비 pin 고정→직접/동일계약·인접·불변식→같은 bytes Linux→wheel/설치 CLI→확정 인계·초안PR·정확HEAD CI. 이후 준비된 본인 담당 개발을 이어간다.
- 막힌 것: 실제 선택 이미지 Uvicorn 포함/세대·전체 serving buffer inventory·client close 회수 시계·debug 활성/정책·producer 신뢰/실제 Kubernetes/GPU 실증은 미완료다. 전축UNKNOWN·normal_control=null·producer/inventory/release/scope=false, CI결제차단·원GPU창종료/Start0/마지막stopped를 유지한다. 부모A39/56/4·A1 19/27/2 전체 완료 수는 늘리지 않는다.

## 2026-10-29 — A-1 PLT01/04 확정 소비의 공통 등록

- 한 일: 확정e8e915b를 보존한 분리 공간에서 A2 c4fdbe4 전용5파일을 원본 추적 cherry-pick으로 통합한다. 기존 container_config:kubernetes에 PLT01의 전용 수집을 연결하고 credential_exposure:kubernetes를 등록한다. 필수 permission 관문/정책 타입과 target hash를 I/O 전에 검사하고 최종 EVD 출처는 공통 live 기록/전송 경계보다 승격하지 않는다. 기존 SUP04 경로와 전용 bytes·팩31·판정은 유지한다.
- 테스트 결과: 최초1108파일 고정 영향602통과/기존skip1·제외1(103.94/104.919초), 설치판165파일/등록CLI3사례 통과 뒤 기본 전체6284통과·아키텍처1실패(754.50/756.300초)를 확인했다. 공통 process collector의 runtime 직접 import를 기존 executor 함수 경계로 이동하고 같은 입력/출력·프로그램 bytes·검증 의미를 보존했다. 고정v2 영향/원래 아키텍처 계약630통과/기존skip1·제외1(76.00/77.137초), 최종 기본 전체6285통과·실패0·기존skip13/제외19(708.94/710.416초), source/wheel/격리설치165파일 일치(18.416초), 설치판의 실제 등록CLI3사례·각 정확6Ref 왕복(11.316초)도 통과했다. 검증 중1108파일 bytes 불변, A2 전용5파일 원본 일치다. 가장 긴 단계는 기본 전체의 아키텍처 첫 실패 보수/재검증이며 기존 사례/assert/허용목록은 유지했다.
- 다음 단계: 영향/기본 전체 실패 보수·재고정·필요 재검증→wheel/정확HEAD CI·초안PR·인계. 정확 설치판 소비가 확인되면 같은 승인 인스턴스의 새 소유권/예산·기한/할당량을 확인해 실제 metadata/정상 대조를 준비한다.
- 막힌 것: worker/source/model 귀속·무해 파일/device 접근·전체 권한/자격 PASS, native0.32·TP2는 미완료다. hosted CI5는 계정 문제로 미실행이며 현재 GPU는 stopped다. A39/56/4·A1 19/27/2 범위와 기존 실제 Ref/증거 정리는 보존한다.

## 2026-10-29 — A-1 PLT08 Kubernetes 구간의 정책 결합 입력

- 한 일: 확정f333fff를 보존한 분리 공간에서 A2 PLT08 요청의 versioned 구간 정책과 body 없는 live packet을 준비한다. Docker CID/network/endpoint를 재사용하지 않고 정확 ENV/target/양쪽 binding hash·IP/포트·명시 금지/유효창을 I/O 전에 결합한다. 기존 normal_requests와 구조 검증을 재사용하며 원문 body는 저장하지 않는다. HTTP 응답/완전성·정책창·세대·부모정리와 전체 보호 범위를 구분한다.
- 테스트 결과: 1103파일 고정 직접/동일계약·인접·불변식372통과/기존skip1·제외1(pytest31.52초/부모32.286초), wheel 빌드2.703초·소스/wheel/격리설치164파일 일치(부모17.387초), 검증 중 bytes 불변이다. 실제 로컬 소켓의 같은 고정 source·범위불일치 pre-I/O 거부·부분200·유효창 만료·후속세대/정리실패를 확인했다. PACK31/PLT08 revision5의 Docker 필수 POL과 NO_POLICY_VALUE·전용 판정/실행기·팩/외부제품은 유지한다. 가장 긴 검증은 CPU 영향 시험이며 실제GPU/무변경 native source는 재실행하지 않았다.
- 다음 단계: 공통 계약 검증·실패 보수·재고정·설치/초안PR·정확HEAD CI·인계. A2 확정 소비와 A1 versioned 정책/CheckDef/registry를 함께 연결하기 전 새 POL의 정식 PLT08 실행 완료로 표시하지 않는다. 준비된 PLT01/04 확정 통합을 우선한다.
- 막힌 것: 정책의 기존/신규 profile별 정식 입력·CheckDef 통합과 A2 PLT08 전용 소비는 남아 있다. 관문을 dummy 값이나 required 완화로 우회하지 않는다. TLS/CA/실제 배포경로·IPC/TP·worker 소비·보안 전체는 미완료, CI5는 계정 차단, GPU/EC2는 stopped다.

## 2026-10-29 — A-1 기존 PLT01/04 정상 대조 전송

- 한 일: A2 확정 통합616fdaa를 보존한 분리 공간에서 기존 CheckDef의 completions 정상 대조 한 건을 같은 고정 수집기·정확 ENV/모델 별칭·엔진/프로브 전후 세대에 연결한다. 논리ID의 공백은 명시 고정 wire ID로 결합해 원래ID를 돌려주고 경로·본문은 유지한다. 완전한 EOF/UTF8/비절단·길이/hash 확인 전 body는 구조 검증에 제공하지 않는다.
- 테스트 결과: 1100파일 고정 직접 공통 호출·기존 기능 구조 검증·실제 로컬 소켓·REQ11/REQ10 및 process 인접·불변식399통과/기존skip1·제외1(pytest34.69초/부모35.820초), wheel 빌드2.220초·소스/wheel/격리 설치163파일 일치(부모11.151초), 검증 중 bytes 불변이다. 실제 소켓의 완전 응답/잘린200, 원격I/O 전 범위거부·응답상관·엔진/프로브 세대 교체·후속 부모정리 실패와 앞선 관측 보존을 확인했다. A2 전용 구현·기존 assert/정책/팩31·보호된 core/외부 제품은 유지한다. 가장 긴 검증은 영향 CPU 시험이며 무변경 source/실제GPU 근거는 재시험하지 않았다.
- 다음 단계: 직접 영향·실패 보수·재고정·설치/초안PR·정확HEAD CI/인계, A2 확정 전용 PLT01/04 소비 커밋이 준비되면 별도 통합·공통 등록을 마감한다. PLT08 hop과 본인19개 잔여 분기를 계속한다.
- 막힌 것: 기업 Gateway/허용표·worker/source/model 귀속·전체 보안은 미확인이다. CI5는 계정 문제 실행 전 차단이며 실제 GPU/EC2는 stopped를 유지한다. 새 실제 소비자가 준비되기 전 재기동하지 않는다.

## 2026-10-29 — A-1 자격 환경 수집 확정본 통합

- 한 일: 공통 process acf91e6을 보존한 분리 공간에서 A2 확정a0248fa를 원본 추적 cherry-pick으로 통합했다. 전용 실행기·신규 회귀·문서3파일은 원본 bytes 그대로다. PID별 환경 이름/완료 구간과 명시된 응답ID를 검증하며 앞선 양성 관측·독립 FAIL, ID 없는 기존 순서형 callback 의미를 유지한다. 공통 producer 및 PLT01/04 Kubernetes 전용 소비 연결은 서로 구분한다.
- 테스트 결과: 1097파일 고정 전용·공통 process·동일 계약·인접·불변식505통과/기존skip1·제외1(pytest65.68초/부모66.588초), wheel 빌드2.195초·소스/wheel/격리 설치162파일 일치(부모11.265초), 검증 중 bytes 불변이다. 기존 CLI3사례의 부분 수집UNKNOWN·양성독립FAIL·첨부실패와 정확6Ref 반출/복원·저장팩 재판정을 확인했다. 가장 긴 단계는 영향 CPU 시험이며 무변경 Linux reader의 기존 격리 검증을 재사용한다. 기존 시험·assert·skip·정책·팩31·core/models/store/judges·외부 contracts·루트 runtime/platform은 수정하지 않는다.
- 다음 단계: 통합 영향 시험과 설치판 일치 → 정확 HEAD 초안PR/CI 상태·인계 → 준비된 A2 Kubernetes 전용 소비 확정본과 다음 공통 담당 분기. 임의 환경 JSON을 실제 측정 생산자로 승격하지 않는다.
- 막힌 것: 계정 문제로 hosted CI5는 실행 전 차단 조건이다. 실제 worker/source/model 귀속·전체 보안 완료는 미확인이며 기존 native0.32/lifecycle 관문을 유지한다. 실제 EC2 stopped/증거 반출·소유 worker/GPU/임시 접근 정리 확인은 기존 원장으로 보존하고 재시작하지 않는다. 부모 A39/56/4·A1 19/27/2의 잔여 분기는 유지한다.

## 2026-10-29 — A-1 선택 컨테이너 process 공통 입력

- 한 일: 확정c5aa3e0를 보존한 분리 공간에서 A2 PLT01/04 요청의 공통 selector/고정 Linux reader/포착·CLI를 구현한다. 기존 정확 ENV/모델 매핑과 엔진/프로브 세대 전후 검증을 재사용하며 PID/start·UID/CapEff/mount namespace·환경 이름과 명시 후보 lstat metadata만 반환한다. reader 주체와 관측 PID를 분리하고 worker/source/model 귀속·전체worker·접근 시험은 미검증으로 고정한다. API 후속 실패와 개별 필드/선언 변경은 앞선 packet/관측을 보존한다.
- 테스트 결과: 1096파일 고정 직접/인접·불변식402통과/기존skip1·제외1(70.19/71.050초), source/wheel/격리설치162파일 일치(부모12.676초), 검증 중 bytes 불변이다. 기존 WSL Ubuntu/Python3.12.3의 독립 PID/mount namespace에서 같은 고정 프로그램을 실행해 UID0/2000 제어 process·PID목록/metadata 안정성·환경값/파일내용 미출력·파일 내용/non-directory open 금지 제어를 확인했다(프로그램7.469초/검증 부모8.077초). 본인 제어 자원만 사용한 EXAMPLE이며 cluster/GPU 실증으로 집계하지 않는다. A2의 새 자격수집 보수a0248fa는 다음 별도 통합 대상이다.
- 다음 단계: 고정 source 영향 검증·실패 보수·재고정·설치물·초안PR/정확HEAD CI 상태·본인 인계, A2 기존 전용 실행기의 live 공통 입력 소비와 정확Ref 왕복을 연결한다. 공통 reader만으로 PLT01/04 전환 완료를 표시하지 않는다.
- 막힌 것: native0.32·실제 worker/source/model 세대 귀속과 승인 주체의 무해 접근은 이번 metadata 경계 밖이다. 기존 lifecycle lab/source gate는 유지한다. 실제EC2는 소유worker/GPU/task·임시접근 회수·원격/로컬 증거 보존 뒤 정상Stop으로 stopped가 확인됐고 암호화120GiB EBS는 보존/과금한다. 계정 문제로 hosted CI는 실행 전 차단 조건을 유지하며 전체 A39개 Goal은 active다.

## 2026-10-29 — A-1 REQ01/03 선택 Pod 전송 연결

- 한 일: 확정a742714와 원본을 보존한 별도 worktree에서 기존 direct_route/role_route의 수집·안전 프로브·정책·판정을 재사용하고 Kubernetes 대상 선택/전송만 연결한다. 정확 ENV/모델 별칭과 엔진/신뢰 프로브에 비신뢰 프로브·Gateway의 독립 Pod 세대를 더해 전후 검증한다. 같은 고정 stdlib HTTP/TCP 프로브와 bounded kubectl을 사용하며 역할 키는 stdin에만 전달한다.
- 테스트 결과: 1091파일 고정 영향338통과/신규CLI 정리실패 종료코드 기대1건 오류/기존skip1·제외1(85.20/86.264초) 뒤 새 시험의 기존 exit1 기대를 바로잡아 직접/동일계약·불변식204통과(32.31/33.058초)를 확인했다. 정적 검토에서 개별 timeout의 합계가 직렬 결과 반환 직전에 프로브를 끊을 수 있는 경계를 찾아 기존 전체 실행 예산을 사용하도록 보수했다. 실제 소켓의 직렬 timeout·정확 프로그램 HTTP/TCP를 포함한 최종 직접/기존 동일 계약·인접·불변식340통과/기존skip1·제외1(65.74/66.770초), source/wheel/격리설치159파일 일치(부모11.114초), 검증 중 bytes 불변이다. A2 SUP03 전용4파일은 확정 bytes로 유지한다. 기존 실제04f REQ11·A2 SUP04/SUP03과 이번 CPU 연결은 구분한다.
- 다음 단계: 영향 검증·첫 실패 보수·재고정·설치물·초안PR/정확HEAD CI 상태·인계. A2 실제 SUP03 이후 활성작업/다음 사용자를 확인해 임시 접근 회수·후보 worker/GPU 정리와 EC2 Stop을 마감한다.
- 막힌 것: 이번 지원은 선택 Pod IPv4/HTTP·단일 ENV뿐이다. 현재 실제 환경에는 Gateway·신뢰 principal/기업 허용표·외부 출발점 구성이 없어 REQ01/03 실제 실증은 대기다. Service/TLS/host·두 이미지 update·native0.32/worker handler 소비나 인터넷 외부대역을 지원/증명했다고 표시하지 않는다. 계정 문제로 필수 hosted CI는 실행 전 차단 조건을 유지한다.

## 2026-10-29 — A-1 실제 순차 전환 마감과 A-2 SUP03 공통 등록

- 한 일: 고정04f7856 설치156파일로 실제 L4 dev 기준판0.31→후보0.32 after_baseline을 실행했다. 두 측 모두 MEASURED/COMPLETED 8사례·기능 PASS/보안 UNKNOWN이고 정확9Ref의 원격/로컬 복원·저장팩 재판정이 일치했다. 기준판의 선택 cgroup/PID/start 종료·GPU compute process 없음/메모리0MiB를 후보 시작 전에 별도 호스트 근거로 확인했다. 현재 후보 실측 ENV·전체34 inventory·Pod/프로브/compute 사실과 A2 API-only 실행차례를 외부 A1 인계에 제공했다. 이어 A2의9a632c3/9144f96 전용4파일을 원본 bytes로 통합하고 정식 registry에 template_validation:kubernetes를 연결한다.
- 테스트 결과: 04f의 로컬 전체5983통과/13실패/12오류/기존skip13/제외19(1166.33/1170.414초)에서 본인 Windows tmp 길이로 발생한25건을 짧은 독립 경로의 영향100통과(72.75/73.933초)로 해소했다. 단일 clean 전체 재실행이나 CI 성공으로 보고하지 않는다. 이번1087파일 고정 SUP03 정식 registry/CLI·인접·불변식314통과/기존skip1/제외1(46.42/47.752초), source/wheel/격리설치157파일 일치(부모14.372초), 검증 중 bytes 불변을 확인했다. 첫108통과/206setup오류는 본인 짧은tmp 상위폴더 누락(6.08/7.282초)이며 실행보조의 폴더 준비만 보완했다. 제품/시험 assert는 변경하지 않았다. 문서 결과만 갱신하고 정확HEAD CI 미실행 조건을 별도로 기록한다.
- 다음 단계: SUP03 정식 등록 직접/인접·불변식→설치물→초안PR/정확HEAD CI 상태·인계, 준비된 A2 실제소비와 기존 REQ01/03 공통 경계 개발을 이어간다. 다른 실제 활성작업이 없으면 후보 worker/GPU 정리·증거 보존·소유 EC2 Stop을 확인한다.
- 막힌 것: GitHub 계정 결제/한도 문제로04f CI는 runner/step 시작 전 차단됐고 사용자도 당장 복구 불가를 알렸다. CI 미완료를 유지한다. SUP03 template bytes/API 입력 projection은 worker 실제 open/read/load·tensor 소비를 증명하지 않고 세 축 UNKNOWN을 유지한다. 신규 공통 변경은 아직 실제 엔진에 설치하지 않았다. 현재 후보의 최종 정리/Stop과 기업정책·native0.32는 미완료다.

## 2026-10-29 — A-1 실제 REQ11 왕복과 순차 종료 대기 경계

- 한 일: 고정9c wheel의 실제 L4/Kubernetes REQ11 8사례를 MEASURED/COMPLETED·functional PASS/security UNKNOWN으로 실행하고6개 정확 Ref의 원격/로컬 verify·반출/복원·저장팩 재판정 일치를 확인했다. 소스28파일·모델전체34파일 inventory와 실제 대상/프로브·회수 근거를 외부 A1 인계에 고정했다. 별도 작업 공간에서 정상 Terminating/최종 phase 지연이 전환 대기를 즉시 거부하는 경계를 보수한다. Ready 요청의 기본 검증은 그대로 두고 전환 gate의 require_ready=False 대기에서만 같은 소유 세대의 삭제 진행을 허용한다.
- 테스트 결과: 회수 보수913c115의 정확CI5개 성공·기본6010통과/제외19(194.52/195.883초), 설치156파일 동등과 source tree 일치를 마감했다. 이번1083파일 고정 영향364통과·신규 fixture 인자 누락1실패·기존skip1/제외1(59.02/60.331초) 뒤 신규시험의 context/timeout 호출만 보완했다. 제품/기존 기대값을 유지한 직접·동일 전환/요청 계약·불변식182통과·기존skip1/제외1(21.31/22.352초), source/wheel/격리설치156파일 일치(설치 부모22.270초), 검증 중 bytes 불변을 확인했다. 문서 결과만 갱신하고 정확HEAD CI를 확인한다.
- 다음 단계: 영향 검증·오류 보수·설치/정확CI를 마감하고 같은 고정 제품 판본으로 기준판→실제 후보 세대를 순차 실행한다. 기존 첫 실제 Ref는 보존한다.
- 막힌 것: 삭제 중 Ready 요청은 계속 금지하며 UID/containerID/imageID/restart/start/소유자·namespace를 계속 확인한다. API phase/부재를 실제 worker/GPU 반납으로 승격하지 않는다. 후보0.32 exact image의 사전 확보는 성공했지만 아직 후보 Pod/worker를 생성하거나 미래 신원을 채우지 않았다. 독립 출력 oracle·A39개 전체 보안 완료는 미확보다.

## 2026-10-29 — A-1 실제 bootstrap 접근 회수의 API 응답 처리

- 한 일: 모델 안정성 통합16d97de의 정확CI5개 성공·기본6000통과/제외19(176.33/178.261초)와 source tree 일치를 외부 인계에 마감했다. 별도 A-1 공간에서 bootstrap helper의 회수 후 빈 ingress 생략 응답을 처리한다. 패치 전후 소유 UID/run·정확 Ingress 타입/selector를 확인하고 명시 null·비어 있지 않은 규칙·scope 교체는 거부한다. 기존 atomic UID/resourceVersion/run 테스트·원문 비저장·Job TTL 정리는 유지한다.
- 테스트 결과: 1082파일 고정 helper/같은 계약·REQ11 제품/불변식209통과·기존skip1/제외1(pytest27.28초/부모29.158초), 검증 중 source bytes 불변을 확인했다. 누락/빈 ingress 정상과 null/남은 규칙/selector·type·UID·소유자 변경 거부를 검증했다. 결과 문서만 갱신하고 정확HEAD CI를 확인한다. src·팩·빌드 설정이 불변인 설치 wheel은16d97de의 검증된156파일 일치를 재사용한다.
- 다음 단계: 고정 source 영향 검증·첫 실패 보존·정확HEAD CI/초안PR·인계 후 실제03의 회수 단계부터 재개하고 동일 출발점의 차단 대조·REQ11 EVD/RES/RPT 왕복·두 이미지 전환을 계속한다.
- 막힌 것: 소유 g6.2xlarge의 CUDA vector-add 및 일반 생성·SSE 구조/모델/사용량 검증은 성공했다. 첫03은144행 회수 확인에서 실패했고 실제 API는 Ingress 타입·소유 selector와 생략된 ingress를 반환했다. 원본 파일·실패 Ref·로그 hash·성공 응답 요약을 보존한다. 이 코드 보수만으로 실제 송신 차단·worker/GPU 반납·보안 분기 완료를 주장하지 않는다.

## 2026-10-29 — A-1 모델 inventory 안정성 확정 전달물 통합

- 한 일: 검증된 SUP04 통합6b2a157을 보존한 별도 A-1 공간에서 A-2 확정04353f4의 전용3파일을0a34814로 반영했다. 전용 bytes와 기존 inventory/manifest/snapshot 제품 경로를 유지하며 공통 실행기·정책·팩31·판정·외부 계약은 변경하지 않는다. 이전 통합6b2a157의 필수CI5개 성공·기본5978통과/제외19(289.43/290.943초), 플랫폼175·Docker stub2·설치156파일 일치는 외부 인계에 마감했다.
- 테스트 결과: A-2의 직접215통과·기존skip2/제외1(7.95/8.700초), 정확04353f4 CI5개 성공·기본5921통과/제외19(200.60/202.151초)·설치155파일 일치를 재사용했다. 통합1082파일 고정 직접/같은 계약/제품 연결/불변식304통과·기존skip2/제외1(46.41/47.246초), source·wheel·격리설치156파일 일치(설치 부모14.549초), 검증 중 bytes 불변을 확인했다. 문서 결과만 갱신하고 정확HEAD CI를 확인한다. 로컬 전체 suite는 중복하지 않았다.
- 다음 단계: 고정 source 영향 검증·전용 bytes 감사·wheel·초안PR·정확 통합HEAD CI를 마감하고 REQ01/03 전환과 승인 GPU의 기존 REQ11 제품 왕복을 계속한다.
- 막힌 것: metadata 안정성 확인은 원자적 snapshot·같은 metadata의 in-place 변조 차단·실제 worker bytes/tensor/rank 소비 증명이 아니다. GPU 호스트는01 설치 성공·재부팅 후 L4/580.178.04·containerd2.3.7·Kubernetes1.36.5·Helm4.3.1 및02 클러스터 설치 성공을 확인했다. 별도 고정9c wheel 설치·첫03 smoke를 진행하며 실제 GPU 계산·REQ11 Ref는 아직 없다. 최초01 호출의 sudo-v 실패 원본과 수정 사본을 보존한다.

## 2026-10-29 — A-1 SUP04 확정 소비의 Kubernetes 제품 연결·승인 환경 준비

- 한 일: 9c863a7의 필수 CI5개 성공·기본5919통과/제외19(pytest262.91초/부모264.630초), 플랫폼175·Docker stub2·설치155파일 일치를 외부 인계에 마감했다. 별도 통합 공간에서 A-2 확정 baf2d8b의3파일을5c3e5b8로 보존 반영하고 기존 container_config:kubernetes0.1.0에 API-only 소비를 연결한다. 공통 snapshot의 수집 구간·소스/target/정제 문서 hash를 기존 첨부로 전달하며 전용 분석기·정책·팩31·판정 의미와 정적 이월 None을 유지한다.
- 테스트 결과: A-2 head의 CI5개·기본5940통과/제외19·직접284통과와 원래 Windows CP949 실패10/UTF8 영향10통과를 구분해 재사용했다. 통합1081파일 고정 영향414통과·신규시험1실패·기존skip1/제외1(56.55/57.352초) 뒤 NOT_RUN의 executor=None 계약을 신규시험에서 정확히 확인하도록 보완했다. 제품·기존 기대값을 유지한 직접/같은 계약/불변식183통과·기존skip1/제외1(16.64/17.311초), 소스·wheel·격리설치156파일 일치(설치 부모15.043초)를 확인했다. 검증 중 bytes 불변이며 결과 문서만 갱신하고 정확 HEAD CI를 확인한다. 본인 기존 Python3.12 venv를 재사용하고 통합 source/tmp/DB는 분리했다.
- 다음 단계: API-only 실제 registry/CLI·정확Ref·반출/복원·후속 snapshot/첨부/정리 실패 보존 검증과 commit/push·초안PR·CI·인계를 마감한다. GPU 설치 대기로 독립 제품 연결을 멈추지 않고 REQ01/03 전송 전환도 이어간다.
- 막힌 것: API snapshot은 node runtime 이미지 관계·승인·정상 추론의 증명이 아니며 보안 UNKNOWN이다. 사용자의 별도 SSM 최소 role/profile 생성·연결 승인 후 us-east-1a에 g6.2xlarge i-033320574ba74f6b9 한 대를 생성했고 SSM Online/첫 고정 호스트 명령 성공을 확인했다. 암호화gp3 120GiB·IMDSv2/hop1·인바운드0을 적용했으며 과금 원장의 보수 시작05:23:57UTC와 첫8시간 한도를 유지한다. 검토된 사본+9c wheel의 정확 archive를 전송하고 새 호스트의01 설치를 진행한다. 아직 실제 Kubernetes/GPU 계산·REQ11·A39개 완료가 아니다. GPU 소유/비용/정리 책임은 A1 인계파일에 기록한다.

## 2026-10-29 — A-1 c9af729 공통 정제 snapshot 소비 경계

- 한 일: 공동 base c9af729를 별도 A-1 worktree로 보존 분리했다. A-2 SUP04 공통 입력 요청에 맞춰 기존 verify_owned_pod 뒤 신원·mount 선언만 깊은 복사로 전달하고 KubernetesHTTP.model_snapshots·KubernetesLifecycleReader.snapshot의 기존 A-2 분석 소비 경로에 연결한다. 내부 {pod, namespace}와 A1-kubernetes-req11/1·model mapping/1·기존 lab gate를 유지한다. REQ11 전송 실행기는0.1.5이며 요청/판정/stream 소스와 A-2/B 전용 파일은 유지한다.
- 테스트 결과: 1076파일 고정 영향 회귀373통과·기존skip1/제외1·신규시험 setup오류2(pytest53.29초/부모54.737초) 뒤 신규시험의 누락 fixture import만 보완했다. 제품/기대값을 유지한 직접·같은 소비계약·불변식217통과·기존skip1/제외1(10.73/12.159초), 소스·wheel·격리설치155파일 일치(설치검증 부모15.277초)를 확인했다. 각 검증 중 bytes 불변이며 결과 문서만 갱신했다. 정확 HEAD 기본 suite·플랫폼/공용계약·Docker stub CI는 별도 인계로 확인한다. 기존 CPU 연결 결과를 새 실제 Kubernetes/GPU 결과로 집계하지 않는다.
- 다음 단계: 고정 source 영향 검증 → 실패 수정·재고정·재검증 → commit/push·초안 PR·정확 HEAD CI·A-2 인터페이스 인계 → 새 확정 전달물의 공통 소비 연결을 이어간다.
- 막힌 것: 실제 AWS 현재 상태는 Windows 브라우저 URL 확인 제한으로 재확인하지 못했다. 과거 전용 SSM 관리 권한 승인 대기를 새 승인으로 간주하지 않으며 자원 생성/변경/Stop0이다. node containerd 이미지 관계 생산자·실제 worker/GPU·기업 Gateway/모델 허용표는 미준비다. SUP04의 POST /v1/completions와 REQ11 지원 범위를 자동으로 합치지 않는다. 정제 입력 계약은 docs/KUBERNETES_SNAPSHOT_BOUNDARY.md를 따른다.

## 2026-10-28 — A-1 순차 Kubernetes 전환의 지연 후보 결합

- 한 일: 검증된 모델 준비 통합ef75639를 별도 worktree로 보존 분리했다. 기존 prebound 계약을 유지하면서 명시 after_baseline 모드에서 기준판 API 종료 후 새 경로의 기존 candidate target 입력을 기다리고 exact ENV/세대/Ready를 확인한다. 선택 target의 정규 SHA를 공통 registry→실행기에 전달해 선택 이후 파일 교체를 요청 전 거부한다. API 전환 대기 한도를 기준판 요청 시간과 분리하며 stream 계산은 유지한다.
- 테스트 결과: 1067파일 고정 직접/인접/불변식501통과·실패0·기존Windows skip1·제외1(pytest66.29초·부모67.889초), 플랫폼175통과(11.94/21.907초), wheel155파일 동일(부모13.457초). 기존 모드와 지연 모드·누락/불완전/외부ENV/신원재사용·대기 한도·선택 후 파일 교체·기존 CLI EVD/RES/RPT/기준판 첨부 보존을 확인했다. A-2/B·stream bytes와 검증 중1067파일 bytes 불변, 새 skip/제외0이다. 결과 문서만 갱신한 뒤 정확 head CI를 확인한다.
- 다음 단계: 영향 검증 → 실패 수정·재고정·재검증 → 커밋·푸시·후속 초안 PR·정확 통합 head CI·A-2 인터페이스 및 GPU 재개 인계.
- 막힌 것: 실제 Kubernetes·GPU 할당/반납·worker 종료는 미실증이고 AWS 실행은 승인 대기다. operator가 실제 후보 배포와 target 완성을 담당하며 제품은 배포/Pod/파일을 변경하지 않는다. 미검토 GPU source/image 및 기업 허용표를 임의로 채우지 않는다.

## 2026-10-28 — A-1 A-2 모델 준비의 공통 요청·mount 소비 연결

- 한 일: 검증된 Kubernetes REQ11 e4fe2f2를 보존한 별도 통합 worktree에서 A-2 c7bf2973 exact7파일을681698f 커밋으로 반영했다. A-2 매핑을 공통 요청/정상 응답 대조와 REQ11에 연결하고 ENV 모델 의미를 유지한다. 비교 조건에서 ENV Ref/host 위치와 모델·별칭 의미를 구분하며 기존 query의 전후 snapshot을 A-2 mount 분석기로 전달해 기존 첨부/수집 CLI를 사용한다. 전용 A-2/B 소스·새 실행기·판정 규칙은 추가하지 않는다.
- 테스트 결과: 1066파일 고정 최초931통과·실패30·기존skip2·제외1(pytest123.90초·부모125.05초), 플랫폼175통과(11.10/17.933초). 공통 함수가 기존 duck-typed 호출 객체의 없는 필드를 요구한22실패는 공통 소비 경계를 보수했고, 새 시험의 누락 정책6개/stream tokenize packet 대역2개는 입력을 맞췄다. assert/판정 의미·A-2/B 원본은 유지했다. 재고정 동일 영향961통과·실패0·기존skip2·제외1(113.20/113.876초), 플랫폼175통과(11.35/14.362초), wheel155파일 동일(부모12.068초), 검증 중 bytes 불변. 재실행 명령 선택 오류1회는 pytest 미실행으로 별도 보존했다. 결과 문서만 갱신하고 정확 통합 head CI를 확인한다.
- 다음 단계: 영향 검증 → 실패 수정·재고정·재검증 → 설치 wheel·커밋·푸시·후속 초안 PR·정확 head CI·A-2에 소비 경로/commit/예제 인계.
- 막힌 것: 실제 Kubernetes/GPU와 worker 접근·소비·자원 반납은 미실증이며 AWS 실행 승인 대기다. 기존 capture lab=true gate를 완화하지 않으므로 lab=false mount 보조 관측은 미수집이다. 기업 경로/호출자 허용표는 준비 전이다.

## 2026-10-28 — A-1 Kubernetes REQ-11 제품·전환 연결

- 한 일: fcb6c40를 보존한 별도 worktree에서 A-2 c8f0e61 exact7파일을9c0a026 커밋으로 통합하고 SUP04 플랫폼 교차시험 target의 ENV Ref 누락을 맞췄다. 기존 KubernetesHTTP에 REQ11 JSON/SSE 프로파일·exact ENV/양쪽 세대·고정 template 읽기를 연결하고 기존 request_binding의 분석·판정/시간 계산을 재사용한다. 명시 API 모델명 매핑과 기존 CLI EVD→RES→RPT·반출/재판정, update의 API 종료/Ready 대기·후보 차단·복구 필요 진단을 연결했다.
- 테스트 결과: 1057파일 고정 후 직접/불변식510통과·기존Windows skip6·제외1(pytest50.42초·부모51.549초), 인접CLI/전환/수집56통과(21.19/22.837초), 플랫폼 교차175통과(13.27/28.404초), wheel152파일 동일(부모12.241초). 검증 중1057파일 bytes 불변·실패0이며 새 skip/제외는 없다. 기존 REQ10 profile/v1 probe·stream_probe 시간 계산·strict_json 의미/alias·팩·공용 계약·core/models/store/judges·A-2 전용 bytes를 보존했다. 정확 최종 head 필수 CI는 별도 확인한다.
- 다음 단계: 직접·인접/불변식·플랫폼 교차시험 → 실패 수정·재고정·재검증 → 설치 wheel·정확 통합 head CI·초안 PR·인터페이스/재개 인계.
- 막힌 것: CPU 개발에는 없음. 로컬 kind API는 연결 거부였고 기동하지 않았다. AWS quota/자원·GPU 실행은 승인 대기이며 실제 Kubernetes/GPU 실증은0이다. GPU image/source 계약 미준비를 CPU digest 제한 해제로 대체하지 않는다. 기업 Gateway/호출자 허용표도 준비 전이다.

## 2026-10-28 — A-1 REQ-02 completion 등록 handler 연결

- 한 일: 검증된 공동 소스8de64a6에서 기존 인증·세션·handler 수집을 POST /v1/completions의 고정 callback까지 연결했다. profile8/source26이며 native completion api_router checksum1개만 추가했다. 두 번째 raw_request 인자/키워드의 scope로 등록 endpoint/dependant와 실제 실행을 대조하고 본문·토큰·stream·원예외를 수집하지 않는다. profile7 고정 LF/CRLF bytes·source25·GET handler와 과거1~6 판독을 보존한다.
- 테스트 결과: 1052파일 고정 후 최초 명령의 파일명 지정 오류로 시험 미실행1회를 보존했다. 실제 영향 검증은610통과·실패15·기존skip1·제외1(pytest53.37초·부모54.111초)이며 source bytes 불변이었다. 새 EXAMPLE headers 대역이 native 본문의 get(key,default)를 지원하지 않는 같은 원인이어서 대역만 보수하고 기존 반환·거부·Ref 기대값과 제품 코드를 유지했다. 재고정625통과·실패0·기존skip1·제외1(pytest53.56초·부모54.559초), 설치 wheel150파일 일치(부모19.808초), 검증 중 bytes 불변과 기존 source25·고정 profile7 bytes 동일을 확인했다. 결과 문서만 갱신한 뒤 정확 head CI를 확인한다. EXAMPLE router/native 본문 회귀이며 실제 FastAPI/엔진 실증은 아니다.
- 다음 단계: 소스 고정 → 영향 검증 → 실패 수정·재검증 → 설치 wheel·커밋·푸시·후속 초안 PR·정확 head CI·A-2 공통 인계.
- 막힌 것: 이번 CPU 생산자 연결에는 없음. 기업 Gateway 변환/호출자 API·모델 허용표는 준비 전이며 신뢰 principal·전체 handler 범위·외부 ledger·자동 판정·실제 대상 실증은 미완료다. 팩/registry/CheckDef·판정 의미·의존성·스트림 시간 계산은 바꾸지 않는다.

## 2026-10-28 — A-1/A-2 현재 소스 결합과 이월 경계 통합

- 한 일: A-1 PR57 exact02d1212(CI5개·기본5645통과)에서 A-2 PR55 c47445d(CI5개 성공)의 확정13파일 patch를 보존 반영했다. 전용 source2개 포함12파일 exact bytes와 공유 시험의 버전1줄/기존 hook 회귀를 보존했다. 새 container_config0.6.1·구 credential live0.5.2의 source 결합에 맞춰 두 현재 실행기의 정적 이월을 기존 None 경계로 재선정한다. 제품 Store/판정/선정의 합성 DECLARED 계약에서 새 권한 수집도 run/container 변경 시 이전 PASS를 이월하던 경로를 재현한 뒤 보수한다.
- 테스트 결과: 최초1049파일 고정 영향632통과·실패1·기존skip1·제외1(pytest111.43초·부모112.364초)과 검증 중 bytes 불변을 보존했다. 새 권한 FAIL 재생 fixture가 저장 전 메모리 EVD를 먼저 판정해 정규화된 저장 EVD 재판정의 사유 문자열 키 순서와 달랐다. 제품과 같이 정확한 저장 Ref로 읽은 EVD를 최초 판정하도록 시험 자료만 보수하며 FAIL·Ref 동일성 기대값과 제품 판정기는 유지한다. 재고정 후 직접/동일 이월·재생 계약219통과·실패0·기존skip1·제외1(pytest25.97초·부모26.699초), 설치 wheel150파일 일치(부모14.054초)를 확인했다. 검증 중 source bytes 불변과 A-2 전용 source2개 exact bytes를 확인한 뒤 결과 문서만 갱신한다. 정확 통합 head 기본 CI는 별도로 확인한다.
- 다음 단계: 직접 source 결합·선정·과거 PASS/FAIL Ref 재생·기존 비교·첨부 보존·불변식 검증 → 실패 수정·재검증 → wheel·커밋·푸시·후속 초안 PR·정확 head CI·A-2 인계.
- 막힌 것: 이번 CPU 통합에는 없음. 기업 Gateway·호출자 허용표는 준비 전이다. 실제 worker 귀속/자격 사용·전체 체크리스트 완료·실제 엔진/GPU/AWS 실증 증가는0이다. root contracts/platform/runtime·core/models/store/judges·팩·registry·의존성·스트림 시간은 바꾸지 않는다.

## 2026-10-28 — A-1 현재 소스 결합 관측의 정적 이월 보수

- 한 일: 현재 main4da12c0·PACK31에서 PLT-04의 현행 source-bound credential 프로파일을 고정 명령/정책만으로 이월하던 경계를 기존 None/PROCEDURE_OR_FIXTURE_UNCONFIRMED 재선정으로 보수한다. 합성 DECLARED 이전 PASS를 실제 Store·팩·rule_table·선정에 넣은 재현으로 run/container 변경에도 이월됨을 확인했으며 실제 엔진 PASS로 표시하지 않는다. 다른 실행기의 고정 이월과 두 실행 비교 조건·과거 Ref/판정 의미는 유지한다.
- 테스트 결과: 1047파일 고정 후 직접/인접440통과·실패0·기존skip1·제외1(pytest61.46초·부모62.398초), 설치 wheel150파일 일치(부모15.780초)를 확인했다. 검증 중 source bytes 불변이며 runtime 변화는 reuse._http_fixture의 현행 source-bound credential 분기뿐이다. 기존 다른 이월·두 실행 비교·EVD/RES/RPT 반출/복원·정확 Ref 재판정·독립 FAIL·첨부 실패·불변식을 확인했다. 이후 결과 문서만 반영하고 정확 head CI를 확인한다. 실제 엔진/GPU/AWS 사용은0이다.
- 다음 단계: 직접·인접 이월/재생·첨부 보수·불변식 검증 → 실패 수정·재검증 → wheel·커밋·푸시·초안 PR·정확 head CI → A-2의 기존 preview 훅 소비 인계.
- 막힌 것: 이번 공통 이월 보수에는 없음. A-2의 새 permission/구 credential live 결합은 별도 작업이며 기업 Gateway·호출자 허용표는 준비 전이다. 전체 PLT-04·신규 자동 판정/점검 완료·실제 대상 실증 증가는0이다.

# PROGRESS

## 2026-10-28 — A-1 REQ-11 모호한 JSON 응답 보수

- 한 일: 고정0b82eea에서 JSON의 중복 소비 입력 키 순서가 귀속 확인과 위반을 바꾸는 EXAMPLE을 재현했다. request_binding0.3.1이 기존 strict_json으로 일반 응답·tokenizer·SSE frame의 모호한 JSON을 미수집으로 처리하고, 다른 유효 frame/연결에서 확인한 위반과 이후 첨부 실패의 FAIL/Ref를 유지한다. 공통 content_common·B/A-2 파일·팩·판정·시간/overlap 계산은 유지한다.
- 테스트 결과: 943파일 고정 영향/인접373통과·실패0·기존skip1·제외1(pytest42.85초·부모44.918초), 설치 wheel140파일 일치(부모13.724초), 검증 중 bytes 불변을 확인했다. JSON/SSE 분석과 제품 EVD/RPT 저장·복원·정확 Ref 재판정을 포함한다. AST로 기존 시간/overlap·요청/fixture·projection 코드가 그대로임을 대조했고 이후 결과 문서만 반영한다. 실제 엔진 실증 증가는0이다.
- 다음 단계: 커밋·푸시·후속 초안·정확 head CI·A-2 인계를 마친 뒤 A-2의 source interval 소비 PR52를 exact head 기준으로 검토·통합한다.
- 막힌 것: 이 파서 보수에는 없음. REQ-11 생성 출력 귀속 oracle·실제 대상 실증·전체 보안 PASS는 미완료다. 사용자 확인에 따라 REQ-02/05 기업 정책 의존 판정은 준비 대기이며 임의의 허용 관계를 만들지 않는다.

## 2026-10-28 — A-1 Docker 엔진 소스의 ENV·소유 신원 공통 경계

- 한 일: A-2의 안정된 잘못된 instance 재현 요청을 검토해 exact ENV Ref·engine.container·pin 이미지·소유 run 입력 확인과 실제 소유 신원을 기존 identity 위의 공통 함수로 결합했다. 기존 lifecycle 입력 검증·제품 세션의 owner callback이 소비한다. Gateway 자료에는 엔진 신원을 강제하지 않고 Kubernetes의 기존 UID/세대 계약과 구분한다.
- 테스트 결과: 941파일 고정 최초563통과·실패1·기존skip1·제외1(pytest43.60초·부모44.908초)과 검증 중 bytes 불변을 보존했다. 실패 fixture가 ENV seal 필드 content_sha256 대신 Ref 필드 sha256을 바꾼 오류여서 올바른 필드로 수정했고 거부 기대값·제품 코드는 유지했다. 재고정564통과·실패0(39.03초/부모39.694초)·wheel140일치를 확인한 뒤, 계획한 inspect 누락/파싱 오류의 고정 진단6사례까지 보강해 최종 재고정570통과·실패0·기존skip1·제외1(pytest41.52초·부모42.252초), 설치 wheel140파일 일치(부모11.495초)와 검증 중 bytes 불변을 확인했다. 이후 결과 문서만 반영하고 정확 head CI를 확인한다. 단일 시점 신원을 전체 구간·worker 귀속·자격 사용·생산자 인증으로 표시하지 않으며 실제 실증 증가는0이다.
- 다음 단계: 소스 고정 → 영향 검증 → 실패 수정·재검증 → 설치 wheel·커밋·푸시·정확 head CI → A-2 소비 계약을 인계한다.
- 막힌 것: 공통 함수·기존 제품 소비 경로의 CPU 구현에는 없음. A-2 전용 수집기에서의 소비·새 live 버전·회귀는 해당 담당자가 이어야 하며 전체 PLT-01/04 해결은 아직 미완료다. 신뢰 Gateway·기업 인가와 실제 대상 실증도 남아 있다.

## 2026-10-28 — A-1/A-2 메타데이터 파서 보수 통합

- 한 일: A-1 f25631d의 등록 handler/source7·과거 profile 판독 위에 A-2 f92ae2f의 검토된 전용5파일을 정확 bytes로 반영했다. credential metadata의 중복 키·비정상 수·잘못된 UTF-8/구조를 기존 bounded strict_json으로 거부하고, 다른 출처에서 확인한 mount/env 위반과 후속 첨부 실패의 기존 관측·FAIL·Ref를 유지한다. 실행기0.4.2이며 공통 계약/registry/팩/판정 의미는 바꾸지 않는다.
- 테스트 결과: A-2 독립 head의 필수5개 CI 성공을 원격에서 확인했지만 이 통합 소스의 성공으로 대체하지 않는다. 939파일 고정 후 직접/인접410통과·실패0·기존skip1·제외1(pytest49.78초·부모51.819초), 설치 wheel140파일 일치(부모20.897초), 검증 중 bytes 동일과 A-2 전용5파일 exact bytes를 확인했다. 이후 PROGRESS의 결과 기록만 반영하고 정확 통합 head 필수 CI를 확인한다.
- 다음 단계: 통합 검증·커밋·푸시·후속 초안 PR·CI·인계를 마치고 A-2가 재현한 정확 ENV/소유 대상/세대 결합의 공통 경계를 별도 묶음으로 진행한다.
- 막힌 것: 이 파서 보수에는 없음. 잘못된 대상의 안정성 문제는 이번에 해결했다고 주장하지 않는다. 실제 자격 사용·전체 PLT-04·REQ-02·실제 엔진 실증 증가는0이다.


## 2026-10-28 — A-1 REQ-02 등록 callback 관측 연결

- 한 일: 공동 기준선2d210574(PR44 초안, 정확 head CI 필수5개 성공·기본5333통과)을 보존한 별도 후속 브랜치에서 고정 GET /v1/models의 등록 endpoint/dependant 참조·실제 callback·인증/경로 관측을 연결했다. profile7이며 profile6의 고정 LF/CRLF bytes·source25·기존 지점/SELECTION과 profile1~5 판독을 유지한다. 기존 제품 세션 수집 CLI에 원본 행 참조가 있는 별도 handler 색인을 추가했다.
- 테스트 결과: 938파일 고정 영향/인접472통과·실패0·기존skip1·제외1(pytest50.39초·부모51.061초)과 검증 전후 bytes 동일을 확인했다. 두 차례 파일명 지정 오류는 시험 미실행으로 별도 보존했다. 문서 초안 재고정 기본5359통과·실패0·기존skip13·제외19(pytest527.50초·부모529.073초), 설치 wheel140파일 일치(부모15.064초)와 검증 중938파일 bytes 불변을 확인했다. 이후 결과·현재 현황표·지원 경계 문서만 맞추고 문서 정합을 재검증한다. 실제 FastAPI/vLLM·Gateway·GPU/AWS 실증 증가는0이며 EXAMPLE router를 실제 대상으로 표시하지 않는다.
- 다음 단계: 고정 소스 영향 검증 → 실패 수정·재검증 → wheel·커밋·푸시·후속 초안 PR·정확 head CI → A-2 소비용 공통 계약 인계와 준비된 A-1 후속 작업을 진행한다.
- 막힌 것: CPU 생산자 구현에는 없음. 신뢰 principal·외부 probe ledger·유효 Gateway 변환·선정 API 기업 허용표·전체 handler 범위·실제 대상 실증이 없어 REQ-02 전체 판정 연결은 미완료다. PACK31과 executor/judge null·등록 개수는 그대로다.

## 2026-10-28 — A-1 공동 기준선 준비

- 한 일: main4af4d31의 프레임워크91e84c7과 PR34head6f1f964의 기존 UPDATE 보수를 별도 worktree에서 결합했다. PACK31/DRAFT·정의77개·세 정의만 최소 revision 증가이며 루트 runtime/platform/contracts와 원본·A-2 작업을 보존한다. 검토한 A-2 head0b3e998의 PLT-04 부분 마운트·후속 준비 실패 보수3파일도 내용 기준으로 반영했다.
- 테스트 결과: 최초934파일 고정 기본5293통과/실패2/기존skip13/제외19(pytest523.33초·부모525.642초)를 보존했다. 팩 번호 단정 누락과 시험 대역의 요청 전 표본 경쟁을 재현·수정하고 A-2 보수까지935파일 재고정 후 영향/인접548통과·실패0·기존skip1·제외1(89.65초/부모90.825초), 설치 wheel140파일 일치(부모16.095초)와 검증 중 bytes 불변을 확인했다. 제품 스트림 시간 계산·기존 판정·고정 역사 팩/Ref는 유지하며 정확 head의 필수 CI는 원격에서 확인한다. 원본은 저장소 밖 byul-a1-baseline-20261028T135825+0900이다. 실제 엔진 실증 증가0이다.
- 다음 단계: 정적 대조·소스 고정 → 영향/인접·기본 회귀 → 실패 수정·재검증 → wheel·정확 head CI·초안 PR·A-2 기준선 인계를 마친 뒤 REQ-02 제품 흐름을 이어간다.
- 막힌 것: 공동 제품 기준 SHA는 아직 미확정이다. 실제 handler·기업 신뢰 신원·최종 소비·실제 대상 실증은 이번 기준선 결합으로 완료되지 않는다.

## 2026-10-27 — REQ-04 native 운영 선택값 부분 생산자

- 한 일: 기준61ce4c0의 source/code gate·ASGI 문맥·소유 세션 수집을 재사용해 priority/session/rank/request-ID helper 반환과 InputProcessor 전달 필드를 연결했다. profile6/source25이며 profile5의 당시23개 source·지점·고정 bytes를 별도로 읽는다. 헤더 없는 호출도 개별 invocation으로 남기고 원문·자격 증명·추가 body/getter 접근 없이 반환/예외를 유지한다.
- 테스트 결과: 877파일 고정 후 Fields 접근 오류20건(733통과, pytest62.27초·부모63.169초)과 수정 후 metadata 계약 오류1건(753통과,64.02초/64.737초)을 보존했다. 기존 NATIVE 본문을 복원하고 SELECTION을 분리한 재고정 소스는 영향758통과/0실패/기존skip1/제외1(65.51초/66.543초), 새EXAMPLE43건·native 본문6개·profile5 source23/지점/고정 bytes·원래 ASGI/첨부/불변식 회귀를 확인했다. 검증 중 bytes 동일·설치 wheel140파일 일치(부모10.064초)이며 실제 엔진·GPU·등록 증가는0이다. 원본은 저장소 밖 byul-header-consumer-review-20261027T144132+0900이다.
- 다음 단계: 수정 종료 → 소스 고정 → 영향 검증 → 실패 수정·재검증 → 커밋·푸시·PR31 기반 후속 초안과 인계를 완료한다. PR33의 별도 프레임워크 갱신을 main 반영으로 표시하지 않는다.
- 막힌 것: 부분 생산자의 CPU 구현에는 없음. 신뢰 principal·Gateway 정규화·기업 보호 필드/허용 관계·최종 worker 소비·실제 대상 실증과 executor/judge 연결은 미완료다.

## 2026-10-27 — HTTP 요청기의 HTTPS 전송·기본 포트 보수

- 한 일: 기준09837cc에서 HTTPS URL에도 평문 요청기/기본80을 사용하던 오류를 URL별 HTTPSConnection/443으로 수정했다. 기본 인증서·호스트명 검증과 무재시도 경계를 유지하고 TCP 사전 확인은 바이트 없이 같은 포트를 사용한다. 실행 조건에 http-probe/2를 기록하며 스트림 측정·판정·팩·등록을 바꾸지 않는다.
- 테스트 결과: 초기 fixture 실패1건·수정 후254통과와 TLS 단계 보수 후700통과를 보존했다. cf55f98 CI의5253통과/1실패/기존제외19(200.57초/201.747초)는 기존 Kubernetes fixture 지문 실패였다. 기대값을 바꾸지 않고 당시 HTTP 전용 소스를 고정해874파일 재고정 후 최종 영향759통과/0실패/기존skip3/제외1(pytest78.87초·부모79.638초), 신규29사례·원래 지문·HTTP/TLS/첨부/불변식을 확인했다. 검증 중 bytes 동일·설치 wheel140파일 일치(부모10.843초). 실제 엔진·AWS·등록 증가는0이다. 원본은 저장소 밖 byul-http-tls-transport-20261027T133154+0900이다.
- 다음 단계: 정적 대조·소스 고정 → 영향 검증 → 실패 수정/재검증 → 커밋·푸시·PR30 기반 후속 초안과 인계 기록을 완료한다.
- 막힌 것: CPU 보수에는 없음. 실제 Gateway/엔진 TLS 배포·기업 CA·REQ-02 인가/최종 handler 독립 대응과 GPU 실증은 미완료다.

## 2026-10-27 — REQ-02 인증·router 조회·serving 문맥 부분 생산자

- 한 일: 기준645acf0의 ASGI/고정 source·소유 수집을 재사용해 인증 입력 지문·bool·동적 조회·async serving 반환을 연결했다. 동기 coroutine 생성과 async 완료를 구분하고 credential/본문을 읽지 않는다. profile5/source23과 profile4의 당시20개 source·가중치/고정 bytes 호환성을 분리했다. 판정·팩·스트림 측정은 유지한다.
- 테스트 결과: 870파일 고정 후 동명 다른 클래스 본문을 고른 fixture 오류23건(768통과·기존skip6/제외1, pytest131.89초·부모133.686초)을 보존하고 클래스 범위를 고쳐404통과를 확인했다. 늦은 반환/비HTTP 문맥 보수를 재고정한 최종 영향793통과/0실패/기존skip6/제외1(pytest108.53초·부모109.775초), 새EXAMPLE35건·native 본문4개·profile4 고정 bytes/20개 source·현행23개 source를 대조했다. 검증 중 bytes 동일·설치 wheel139파일 일치(부모13.160초)이며 실제 엔진·Kubernetes/GPU 및 등록 증가는0이다. 원본은 저장소 밖 byul-route-auth-producer-20261027T123427+0900이다.
- 다음 단계: 정적 검토·소스 고정·영향/필수 CI와 PR29 기반 후속 초안을 완료한다. 실제 handler 선택/재작성과 기업 권한은 지문으로 대체하지 않는다.
- 막힌 것: 부분 생산자의 CPU 구현에는 없음. 신뢰 호출자·실제 routing/권한/독립 인과성·기업 정책·실제 대상 실증은 미완료다.

## 2026-10-27 — native 수집의 알려진 Docker stub 출처 보수

- 한 일: 개별·세션 native 기록과 가중치 파일 수집이 Docker lab=true stub을 EXAMPLE로 유지하도록 맞췄다. ENV/native 입력 등급으로 알려진 stub을 승격하지 않는다. Kubernetes lab=true의 소유 비운영 선언·실제 대상 DECLARED 상한과 소유 신원 불일치 UNKNOWN은 보존한다. 센서/profile·팩·판정·스트림 측정은 유지한다.
- 테스트 결과: 866파일 고정 후 영향 suite749통과/새 회귀의 필드 위치 오류9건(기존skip6/제외1, pytest62.73초·부모63.714초)을 보존했다. 개별 수집의 summary 계약에 맞춰 새 회귀만 고친 뒤 직접·인접·불변식382통과/0실패/기존skip1/제외1(pytest18.30초·부모18.911초), 새EXAMPLE30건 포함이다. 검증 중 소스 동일·제품 bytes 불변·설치 wheel138파일 일치(부모10.932초)이며 실제 엔진·Kubernetes/GPU 실증과 등록 증가는0이다. 원본은 저장소 밖 byul-native-capture-origin-20261027T121307+0900이다.
- 다음 단계: 소스 고정·회귀·최종 head CI와 PR29를 갱신한다. 기존 준비 실패 조사 근거와 REQ-02/LIF-04의 누락된 관측·정책 경계를 인계해 빈 실행기를 등록하지 않는다.
- 막힌 것: 이번 출처 보수의 CPU 구현에는 없음. 준비 실패의 독립 worker/접수 gate·경로 인증/handler 연결·요청별 buffer 비용/회수 및 실제 대상 실증은 미완료다.

## 2026-10-27 — REQ-05 실제 Docker 대상 입력 호환 보수

- 한 일: 기존 sandbox 진입점이 stub=true·실제 엔진=false로 쓰는 lab 표식을 확인해 native 파일 수집기의 bool 입력 검사와 맞췄다. run/container·pinned 이미지·정확 ENV/session/inventory 검사는 유지하고 Kubernetes의 lab=true 선언은 완화하지 않았다. 스트림 측정·센서 profile·팩·판정은 유지한다.
- 테스트 결과: 865파일 고정 후 영향 suite728통과/0실패/기존skip6/제외1(pytest63.33초·부모64.281초), 새EXAMPLE14건 포함이다. 검증 중 소스 bytes 동일·기존 테스트 함수 AST 동일·설치 wheel138파일 일치(부모16.452초)다. 실제 엔진 실행·등록 증가는0이며 원본은 저장소 밖 byul-native-weight-target-binding-20261027T114642+0900에 둔다.
- 다음 단계: 직접·인접 계약·불변식과 최종 head 필수 CI를 확인하고 PR29를 갱신한다. OBS-02/LIF-09의 worker 독립 상태/부분 준비 실패·외부 접수 gate 대응 재사용 검토로 복귀한다.
- 막힌 것: 이 입력 호환 보수의 CPU 구현에는 없음. 실제 대상 실증은 AWS GPU 할당량과 준비 조건, 최종 모델·실제 소비·인가 판정은 독립 근거가 필요하다.

## 2026-10-27 — REQ-05 native 파일 선택·소유 파일 해시 부분 관측

- 한 일: 기준27715d2의 적재 호출·객체 관측을 재사용해 profile4에 최종 iterator factory 파일 인수 지문과 별도 소유 파일 SHA 대조 CLI를 연결했다. 과거 profile1·2·3 bytes/의미와 generator 반환·소비·기존 스트림 측정을 보존한다. 뒤 파일·소유 재확인·출력 저장 실패는 앞선 안전한 해시를 유지한다.
- 테스트 결과: 865파일 고정 후 영향 검증714통과/0실패/기존skip6/제외1(pytest58.39초·부모59.099초), 새EXAMPLE52건을 확인했다. 잘못된 클라이언트 함수명과 대역 인터페이스 불일치의 실패 원본을 보존하고 수정·재검증했다. 설치 wheel138파일 일치(부모9.470초)이며 제품 bytes 동일·과거 profile3 bytes/19개 source와 현행20개 공식source SHA를 대조했다. 현재 실제 엔진·Kubernetes/GPU 실행 및 자동 판정 등록 증가0이다. 상세 원본은 저장소 밖 byul-native-weight-files-20261027T105521+0900에 저장한다.
- 다음 단계: 직접·인접 계약/불변식·설치 wheel과 최종 head CI를 확인하고 기존 PR29(base PR28)를 갱신한다.
- 막힌 것: CPU 구현에는 없음. 최종 모델·실제 tensor/가중치 소비·신뢰 생산자·인가/alias/퇴역 정책·실제 대상 실증은 미완료다.

## 2026-10-27 — REQ-05 native 적재 객체·호출 부분 관측

- 한 일: 기준a7f848e의 고정 vLLM 적재/worker 경로를 대조해 기존 metadata 생산자·소유 수집에 객체 약한 참조와 native 적재/호출 사건을 연결했다. 모델 설정 지문·객체 참조·scheduler ID를 최종 가중치 신원/실제 소비로 승격하지 않는다. profile3과 고정 profile1·2의 당시 source/지점 읽기 호환성을 분리했다. Gateway 수집·팩·판정·스트림 측정은 유지한다.
- 테스트 결과: 정적18항목·공식source19개 SHA 대조·858파일 고정 후662통과를 확인했다. native 형식 검사만 어댑터로 이동(검사식AST 동일)하고 재고정한 영향 검증도662통과/0실패/기존skip6/제외1(pytest60.18초·부모61.026초), 새EXAMPLE34건 포함·native 본문4개 대조·wheel136파일 일치(부모10.121초)다. 검증 중 bytes 동일, 기존 v1 시험에는 당시17개 source만 명시했고 assert/기대값은 유지했다. 실제 엔진·Kubernetes/GPU 및 등록 증가0, 원본은 저장소 밖 byul-model-selection-producer-20261027T095940+0900이다.
- 다음 단계: PR29의35513f6 CI5095통과/기존제외19·필수5개 성공은 보존하고, 어댑터 경계를 정리한 추가 커밋의 정확 head CI를 확인한다. 최종 가중치 신원·실제 소비·인가 판정은 관측 지문으로 대체하지 않는다.
- 막힌 것: 객체 참조 관측의 CPU 구현에는 없음. 최종 모델 신원·실제 가중치 revision/소비·alias/퇴역·신뢰 생산자·기업 정책과 실제 엔진 실증은 미완료다.

## 2026-10-27 — LIF-10 ASGI 헤더 문맥·native 할당 연결

- 한 일: 기준5db08ab에서 completion의 접두사/순번과 native ID 재할당을 소스로 확인했다. 같은 PID의 ASGI 헤더 지문을 동기 ID 할당 반환에 연결하고 헤더 재사용 모호함·누락을 유지한다. 새 센서 profile2와 고정 profile1 bytes의 읽기 호환성을 분리했다. 원문·native 소비/정리·기존 스트림 측정은 유지한다.
- 테스트 결과: 정적17항목 대조·855파일 고정 후 직접/인접 수집·CLI·불변식·기존 의존 경계628통과/0실패/기존skip6/제외1(pytest52.02초·부모52.824초), 새EXAMPLE31건 포함. 고정 native 함수 본문 대조10통과(0.35초·1.110초), wheel136파일 소스/설치본 일치(부모9.798초). 실행 중 소스 bytes 동일, 기존 assert/skip/제외·팩·판정·스트림 측정 유지. 실제 엔진·cluster/GPU 실증 및 자동화 등록 증가0이다. 상세 원본은 저장소 밖 byul-lifecycle-asgi-binding-20261027T093715+0900이다.
- 다음 단계: 같은 초안 PR28에 추가 커밋·푸시하고 새 정확 head의 Linux 기본·wheel·공용/플랫폼·Docker CI를 확인한다. ASGI 헤더 문맥을 고유 요청 신원이나 독립 인과성으로 승격하지 않는다.
- 막힌 것: CPU 구현에는 없음. 고유 HTTP 신원·실제 생산자 인증·전체 종결/회수·기업 기한과 GPU 실증은 미완료다.

## 2026-10-27 — LIF-10 Kubernetes 소유 읽기 경계

- 한 일: 기준d26e248에서 공통 Kubernetes role/Pod 신원과 file packet 검사를 분리하고, 고정 metadata helper만 선택 container에서 읽는 세션 CLI를 구현했다. 기존 파서/부분 관측·저장 실패 보존을 재사용하고 Pod imageID를 별도 근거로 둔다. 기존 HTTP Ready 요구와 스트림 측정·native sensor bytes를 유지한다. PLT-07의 과거 미등록 계획과 현행 제한된 독립 FAIL 경계도 문서에서 구분했다.
- 테스트 결과: 최초 고정 소스569통과 뒤 310c875 CI는5029통과/경계검사1실패/기존제외19(pytest143.56초·부모144.732초), 다른 필수 CI4개 성공이었다. runtime 검증을 실행기 진입점으로 옮기고852파일 재고정·전후 동일 확인 후 기존 경계 검사 포함597통과/0실패/기존skip6/제외1(50.67초·51.421초), 새EXAMPLE52건 포함. wheel135파일 일치(부모10.114초). 새skip/제외·assert/판정 완화0. 실제 cluster/GPU 실행0. 원본은 저장소 밖 byul-kubernetes-lifecycle-20261027T084942+0900이다.
- 다음 단계: 경계를 수정한 추가 커밋을 같은 초안 PR28에 푸시하고 새 head의 Linux 기본·wheel·공용/플랫폼·Docker CI를 확인한다. cluster/GPU·node runtime image·전체 회수는 별도 실증한다.
- 막힌 것: CPU 구현에는 없음. 실제 클러스터/기동·기업 종료 기한/회수 대상은 미완료이며 자동화 등록 증가0이다. 새 의존성·클러스터/RBAC/Pod 생성·기존 자원 중단은 하지 않는다.

## 2026-10-27 — LIF-10 세션 프로세스·파일 목록과 요청 사건 연결

- 한 일: 기준f47da3d의 생산자/개별 수집을 재사용하는 세션 CLI를 구현했다. 전후 census·개별 파일/소유 세대 변화와 실패를 구분하고, 지문/정확 사건 참조·모호한 ID 재사용·클록 문맥 분리 및 늦은 저장 실패의 metadata 표준 출력 보존을 연결했다. 실제 엔진 기동·종료나 기존 스트림 측정 변경은 없다.
- 테스트 결과: 소스848파일 고정 후 직접/인접 수집·CLI·불변식475통과/0실패/기존skip6/제외1(pytest51.46초·부모52.182초), 새EXAMPLE47건 포함. wheel 소스/설치본132파일 일치(부모11.279초). 기존 assert·판정 유지, 새skip/제외0. 실제 Linux helper는 기존 Docker CI 두 사례에 추가했으며 아직 이 head CI는 미실행이다. 상세 원본은 저장소 밖 byul-lifecycle-process-20261027T080550+0900이다.
- 다음 단계: 같은 LIF-10 경로의 열린 초안 PR28에 추가 커밋을 푸시하고 정확 head의 Linux 기본·wheel·Docker helper·공용/플랫폼 CI를 확인한다. 전체 실행 구간·실제 생산자 인증/회수는 별도 검증한다.
- 막힌 것: CPU 구현에는 없음. 실제 image loaded source·GPU/Kubernetes 실증은 준비/할당량이 남고 기업 종료 기한·회수 대상·전체 판정은 미선정이다. 자동화 등록 증가0이다.

## 2026-10-27 — LIF-10 native metadata 생산자·소유 기록 수집

- 한 일: 기준6b81ade의 LIF-04/owned capture를 대조한 뒤 source/loader code를 검증하는 독립 표준 라이브러리 센서와 자산 준비·소유 단일 프로세스 기록 수집 CLI를 구현했다. API/내부ID/Core/KV fence·pool/worker/ASGI를 구분하고 원래 반환·예외·취소·정리 동작과 기존 스트림 시간을 유지한다. 원문 비저장·정확 ENV/세션/asset/PID·namespace·행 chain 및 후속 실패의 안전한 기록 보존을 연결했다. 판정·팩·자동화 등록은 유지한다.
- 테스트 결과: 소스 고정 뒤 Windows 기본4909통과/3실패/기존skip13/제외19(pytest448.13초·부모449.298초). ASGI send 반환값 덮어쓰기와 block index fixture를 수정하고 관련 수집·CLI·불변식428통과/0실패/기존skip6/제외1(48.39초·49.194초). wheel 소스/설치본130파일 일치(부모12.855초). assert·판정 완화/새skip/제외0. 상세 원본은 저장소 밖 byul-lifecycle-producer-20261027T064500+0900이다.
- 다음 단계: 후속 초안 PR의 정확 head에서 Linux 기본 suite·wheel·공용/플랫폼 계약·Docker stub CI를 확인한다. 실제 대상의 loaded source·다중 프로세스/요청별 회수 연결은 별도 검증한다.
- 막힌 것: CPU 구현에는 없음. 실제 GPU/Kubernetes는 quota8과 기동 직전 준비가 남고 기업 종료 기한·회수 대상·전체 LIF-10 판정은 미선정/미완료다. 실제 엔진 실증·자동화 등록 증가0이다.

## 2026-10-27 — OBS-09 원문 비저장·native 판정 표식 재생

- 한 일: 기준4d8f3fe에서 native 파서/분석기·실제 body-ID 요청/정상 대조·원문 HTML 행 대응은 메모리에 유지하고, OBS-09 0.3.0/capture3의 첨부·로그만 고정 시험 표식/지문/허용 metadata로 저장한다. 원래 분석과 표식 재분석의 모든 판정 입력을 대조하며 원문 줄 경계/파서 누락은 수집 당시 predicate로 구분한다. 개별 첨부 저장 실패는 성공 참조·관측·독립 FAIL을 보존한다. 팩·판정·fixture·스트림 시간은 유지한다.
- 테스트 결과: 840파일 고정 최초703통과/2실패/기존skip7/제외1(pytest81.74초/부모82.510초)에서 새 시험 보조 함수의 ABORTED 전달 누락만 수정했다. 제품·판정 기대값은 유지했고 신규 EXAMPLE59개 포함 전체 영향 재검증705통과/실패0/기존skip7/제외1(86.51초/부모87.262초), wheel127파일 소스·격리설치 일치(부모14.362초), 과거/새 OBS-03·OBS-09 CLI 읽기 전용 재생을 확인했다. 각 시험·wheel 전후840파일 동일, 원본은 저장소 밖 byul-native-artifact-privacy-20261027T060000+0900이며 실제 실증 증가0이다.
- 다음 단계: 정상/위반/미수집·줄 경계/캡처 창/별도 stderr·원문 비저장·투영/개별 저장 실패·정확 Ref/읽기 전용 재생과 설치본 검증 후 기존 PR과 최종 head CI를 갱신한다.
- 막힌 것: CPU 보수에는 없음. 실제 GPU/Kubernetes는 quota8 승인과 기동 직전 조건이 남으며, 표식 재생은 원문 복원·출처 인증·실제 엔진 실증이 아니다.

## 2026-10-27 — OBS-03 원문 비저장 수집·저장 투영 재생

- 한 일: 기준71320ac의 strict parser/분석기·제품 실행·읽기 전용 재생을 재사용해 OBS-03 0.3.0/capture4/projection1을 연결한다. 원문은 메모리 분석, 저장은 고정 표식/null·hash·허용 metadata이며 정책 필드 구성 요소/판정용 키와 나머지 키 hash의 허용·금지 의미를 보존한다. 원래 분석과 투영 분석을 대조하며 불일치/저장 실패는 관측·독립 FAIL을 유지한 ABORTED다. 판정·팩·원래 fixture SHA·스트림 시간은 유지한다.
- 테스트 결과: 838파일 고정 최초668통과/4실패/기존skip2/제외1(92.33초/부모93.599초), 새 표시 기대값 갱신 뒤471통과/3실패/기존skip2/제외1(42.76초/부모43.506초)에서 거부 JSON 행수 metadata 누락을 보강했다. 신규 EXAMPLE225개 포함 전체 영향 재검증673통과/실패0/기존skip2/제외1(93.87초/부모94.628초), wheel126파일 소스·격리설치 일치(부모11.263초)이며 과거/새 투영 CLI 재생도 확인했다. 각 시험·wheel 전후838파일 동일, 원래 fixture SHA/EXAMPLE Ref와 원본은 저장소 밖 byul-log-artifact-privacy-20261027T044918+0900이다. 실제 실증 증가0이다.
- 다음 단계: 필드·타입·표식·엄격 JSON·미수집의 원문/투영 대조와 정상/위반/누락·저장 실패·제품 RPT/반출/복원/Ref 재판정·과거 형식·설치본을 검증하고 실패 수정·재검증 후 기존 PR과 최종 head CI를 갱신한다.
- 막힌 것: 이 CPU 보수에는 없음. 실제 GPU/Kubernetes는 quota8 승인·기동 직전 준비가 남고 OBS-09 native 사건/표시 원문의 별도 투영은 미구현이다. 투영 재생을 원문 복원이나 출처 인증으로 보고하지 않는다.

## 2026-10-27 — OBS-09 참조 HTML 저장 실패의 관측 보존

- 한 일: 기준238639f의 공통 실패 표식/첨부 확인을 재사용해 OBS-09의 직접 HTML 인코딩·mkdir·쓰기 실패도 캡처 공백으로 남긴다. 유효한 관측·정상/도전 사실·다른 성공 첨부·독립 FAIL을 보존하고 렌더링/검증·정상 bytes·fixture hash·팩·스트림 시간은 유지한다.
- 테스트 결과: 선행 EXAMPLE2개로 요청7개·분석 뒤 HTML 쓰기 오류의 draft 반환 중단을 확인했다. 836파일 고정 최초 영향 검증은405통과/2실패/기존skip2/제외1(pytest64.94초/부모65.639초)이며 제품 저장 실패/보존 경로는 통과했다. 새 인코딩 단위시험2개의 필수 normal_control 누락만 고친 뒤 신규 EXAMPLE19개 포함239통과/실패0/기존skip1/제외1(37.55초/부모38.246초), wheel125파일 소스·격리설치 일치(부모8.489초)다. 각 시험·wheel 전후836파일 동일, 원본은 저장소 밖 byul-html-artifact-persistence-20261027T041900+0900이며 실제 실증0이다.
- 다음 단계: HTML 쓰기/인코딩/부분 파일/소실/metadata/Store 동시 실패·취소·제품 저장/반출/복원/정확 Ref 재판정과 공통 계약/불변식·설치본을 검증한 뒤 기존 PR과 최종 head CI를 갱신한다.
- 막힌 것: CPU 보수에는 없음. 실제 GPU/Kubernetes는 AWS quota8 승인과 기동 직전 준비 조건이 남고 OBS 원문 로그 재생 경계 전체의 원문 비저장 보수는 별도 범위다.

## 2026-10-27 — 공통 플러그인 오류 진단의 원문 비저장

- 한 일: 기준e43d61a의 기존 실행기·판정기 예외 경계에서 원문 이름/본문 대신 EXECUTOR_FAILURE/JUDGE_PLUGIN_FAILURE를 저장한다. 늦은 출력 오류가 앞축 PASS를 남기는 INV-15 공백은 PASS만 UNKNOWN으로 보류하고 기존 독립 FAIL은 유지한다. 빈 ABORTED·출처 상한·관측/정확 Ref·기존 첨부 보존·취소·팩·공용 계약·스트림 시간은 유지한다.
- 테스트 결과: 835파일 고정 최초 기본 suite는4518통과/21실패/기존skip13/제외19(pytest415.79초/부모417.220초)다. 진단 기대값20건은 직접 검증기의 원래 거부 코드와 제품 고정 진단을 함께 검증하도록 보강하고, 임시 출력 보호1건은 CI와 같은 외부 임시 경로로 바로잡았다. 별도 EXAMPLE8개로 확인한 늦은 오류 뒤 PASS 잔존을 보수해 회귀12개를 추가했다. 신규 EXAMPLE31개 포함 직접·인접 계약/불변식 재검증1056통과/실패0/기존skip1/제외1(87.79초/부모88.666초), wheel125파일 소스·격리설치 일치(부모10.493초)이며 매 시험 전후835파일 동일이다. 최종 head 전체 CI는 별도 확인하며 원본은 저장소 밖 byul-plugin-error-privacy-20261027T035700+0900, 실제 실증0이다.
- 다음 단계: 생성/수집/무효 출력/문자열화 예외/취소와 EVD·RES·RPT 반출/복원/같은 Ref 재판정, 공통 불변식·기본 suite·설치본을 검증한 뒤 기존 PR과 최종 head CI를 갱신한다.
- 막힌 것: 이 CPU 보수에는 없음. 실제 엔진/GPU/Kubernetes는 quota8 승인과 기동 직전 준비 조건이 남고, OBS 원문 로그 재생과 개별 실행기의 다른 진단 전체는 별도 범위다.

## 2026-10-27 — REQ-13 원문 비저장 경계 보수

- 한 일: 기준87ee0a4의 공통 저장 실패 보존과 기존 bounded probe/저장 투영을 재사용해 REQ-13 본문·token·표식·preview·자유 진단을 메모리에 한정한다. 0.2.0/projection1로 구별하며 JSON leaf 경로·반환 옵션·비공개/자기 인용 분석·관측·판정·fixture hash·팩·스트림 시간은 유지한다.
- 테스트 결과: 834파일 고정 소스의 신규 EXAMPLE29개 포함348통과/실패0/기존skip1/제외1(pytest45.24초/부모46.058초), wheel125파일 소스·격리설치 일치(부모11.711초)다. 기존 분석/관측/정상대조10항목과 요청 구성 AST·기존fixture hash·제품 반출/복원/Ref 재판정·쓰기 실패 뒤 유출 FAIL 보존을 확인했다. 시험 전후834파일 동일, 원본은 저장소 밖 byul-response-artifact-privacy-20261027T031800+0900이며 실제 실증0이다. 선행87ee0a4의 CI와 이번 소스의 결과를 구분한다.
- 다음 단계: 고정 소스의 정상·위반·미수집·늦은 실패와 제품 저장/반출/복원/Ref 재판정·인접 계약·설치본을 검증하고 기존 PR과 최종 head CI를 갱신한다.
- 막힌 것: 실제 엔진/GPU/Kubernetes 실증은 수행 전이며 AWS quota8 승인·적용과 기동 직전 준비 조건이 남는다. OBS 원문 로그 재생 경계는 별도 계약 검토가 필요하다.

## 2026-10-27 — 공통 수집기 첨부 쓰기 실패의 부분 관측 보존

- 한 일: 기준b8c23ab에서 Store 이전 샘플·프로브 로그 형식화/쓰기·첨부 확인 실패를 고정 CAPTURE 진단의 ABORTED 초안으로 남긴다. 유효한 관측·정상/도전 사실·다른 성공 첨부를 보존하고 부분 파일은 참조하지 않는다. EXAMPLE 유지/최대 DECLARED·기존 독립 FAIL·비교 hash·스트림 시간·팩·공용 계약은 유지한다.
- 테스트 결과: 833파일 고정 소스의 최초1059통과/실패0/기존skip2/제외1(84.16초/부모84.922초) 후 추가 정적 검토에서 쓰기 뒤 파일 소실 경로를 보강했다. 신규 EXAMPLE45개 포함 재검증665통과/실패0/기존skip2/제외1(70.78초/부모71.514초), 최종 wheel125파일 소스·격리설치 일치(부모7.149초)다. 정상 쓰기 식/기존 함수13개 AST·초안9필드·core/판정/stream bytes 동일이며 부분 파일 미참조·성공 첨부·제품 profile/반출/복원/Ref 재판정을 확인했다. 원본은 저장소 밖 byul-capture-artifact-persistence-20261027T025500+0900, 실제 실증0이다.
- 다음 단계: 공통 경계의 직접 실패·제품 프로파일·인접 수집기·불변식·설치본과 최종 head CI를 검증하고 관련 PR을 갱신한다. REQ-13 원문 비저장 보수는 후속으로 유지한다.
- 막힌 것: 실제 엔진/GPU/Kubernetes 실증은 수행 전이다. AWS quota8 승인·적용과 기동 직전 비용/credit/종료 계획 확인이 필요하며, 일반 수집/설정 오류와 무효 draft는 기존 경계를 유지한다.

## 2026-10-27 — REQ-11 소비 projection의 저장 경계 보수

- 한 일: 기준2c45f6c의 기존 저장 투영을 재사용해 REQ-11 샘플·기준 fixture·분석 결과의 원문/토큰/API·연결 ID를 hash·허용 metadata로 저장한다. 실행기0.3.0으로 구별하고 기존 JSON/SSE 분석·수집기·스트림 시간 측정·중첩 계산·관측·판정·fixture hash·팩은 보존한다.
- 테스트 결과: 832파일 고정 소스 최초413통과/2실패/기존skip1/제외1(18.90초/부모19.596초) 후 새 missing-consumer 회귀의 원문 존재 가정만 수정했다. 같은 영향 suite는 신규 EXAMPLE21개 포함415통과/실패0/기존skip1/제외1(17.97초/부모18.585초), wheel125파일 소스·격리설치 일치(부모7.477초)다. 최초 기존 스트림 시간 회귀 실패는 재현되지 않았고 해당 소스·기존 테스트 bytes를 보존했다. 증명/중첩/관측11항목 AST·기존fixture hash·제품 반출/복원/Ref 재판정 일치, 원본은 저장소 밖 byul-binding-artifact-privacy-20261027T022100+0900다. 실제 실증은0이다.
- 다음 단계: 고정 소스의 직접·인접 계약·불변식·설치본을 검증하고 관련 초안 PR을 갱신한 뒤 최종 head 필수 CI5개를 확인한다.
- 막힌 것: 실제 엔진/GPU/Kubernetes 실증은 수행 전이며 AWS quota8 승인·적용과 비용·증분 세금·종료 계획 확인이 필요하다. CPU 보수는 독립 진행하며 REQ-11 출력 귀속과 REQ-04 실제 인증 결정/생산자는 미완료다.

## 2026-10-27 — REQ-07 template 첨부의 원문 비저장 보수

- 한 일: 기준dd5b4b8의 REQ-09/10 저장 투영을 재사용해 REQ-07 요청·응답·token·자유 진단을 메모리에 한정하고 SUP-03 고정 요청도 hash로 저장한다. 기존 fixture SHA·관측·판정·source Ref·팩·스트림 시간은 유지하며 실행기0.4.0/native0.5.0으로 구별한다.
- 테스트 결과: 831파일 소스를 고정한 뒤 신규 EXAMPLE18개 포함 영향491통과/실패0/기존Windows skip1/기존제외1(pytest16.06초/부모16.740초), wheel125파일 소스·격리설치 일치(부모8.913초)다. 기존 두 fixture hash와 원문 비저장·제한 범위 PASS·늦은 수집 실패 뒤 독립 FAIL 보존·제품 저장/반출/복원/Ref 재판정을 확인했다. 증명 함수10개 AST 동일이며 원본은 저장소 밖 byul-template-artifact-privacy-20261027T020700+0900에 보존한다. 실제 엔진/GPU 실증은0이다.
- 다음 단계: 고정 소스의 직접·인접 계약·불변식·설치본 검증 후 기존 초안 PR을 갱신하고 최종 head 필수 CI5개를 확인한다. 실제 엔진/GPU 실증과 구분한다.
- 막힌 것: 02:06 KST 실제 G/VT quota0·8vCPU 정정 사례 승인 대기. 예상 credit135.66달러지만 누적69/내부60+예비9 한도를 유지하며 Billing 청구서502로 증분 세금 확인은 미완료다. 신규 AWS 자원·비용은0이다.

## 2026-10-27 — REQ-10 두 전송의 첨부 저장 경계 보수

- 한 일: 기준ec28f63의 REQ-09 투영을 재사용해 REQ-10 로그·control을 hash/허용 metadata로 제한하고 malformed outcome은 고정 수집 공백으로 남긴다. Docker0.2.0/Kubernetes0.2.1로 구별하며 기존 Kube control hash·요청·관측·판정·팩·스트림 시간 측정을 유지한다.
- 테스트 결과: 830파일 고정 소스의 최초446통과/1실패/기존skip1/제외1(48.46초/부모49.210초) 후 새 hash 회귀의 Pydantic 필드 접근만 수정했다. 신규 EXAMPLE16개 포함 재검증241통과/실패0/기존skip1/제외1(12.09초/부모12.791초), 기존 Kube fixture hash 일치·wheel125파일 소스/격리설치 일치(부모8.627초), 시험 전후830파일 동일이다. REQ-09 class/투영·REQ-10 관측/추론 AST와 native probe/전송/judge 바이트를 대조했다. 원본은 저장소 밖 byul-sampling-artifact-privacy-20261027T004900+0900이며 실제 엔진/GPU 실증은0이다.
- 다음 단계: 실패 수정·영향 재검증 후 후속 초안 PR과 그 head의 필수 CI5개를 확인한다.
- 막힌 것: CPU 검증에는 없음. AWS8vCPU 승인·AMI/driver 호환성과 전체 비용 계획·실제 Kubernetes/GPU 실증은 미확인이다.

## 2026-10-27 — REQ-09 첨부 원문 저장 경계 보수

- 한 일: 기준481e013의 원문 거부 검증·길이 원인 계측은 메모리에 유지하고 REQ-09 첨부·로그·fixture를 hash/허용 메타데이터/고정 진단으로 제한했다. 실행기0.7/0.8로 구별하며 판정·요청·팩·스트림 시간 측정·공용 계약·제품 의존성을 유지한다.
- 테스트 결과: 기준481e013·828파일을 고정해 신규 EXAMPLE12개 포함 영향419통과/실패0/기존skip1/제외1, pytest50.49초/부모51.417초다. 원문·token·preview·임의 metadata 비저장과 기존 판정/원인 검증 입력 보존, wheel124파일 소스·격리설치 일치(부모8.518초), 시험 전후828파일 해시 동일을 확인했다. 전송·거부·정상 호출과 관측 계산의 AST는 기준과 동일하다. 원본은 저장소 밖 byul-input-artifact-privacy-20261027T002130+0900에 보존하며 실제 엔진/GPU 실증은0이다.
- 다음 단계: 직접·인접 계약·불변식 검증과 실패 수정/재검증 후 후속 초안 PR과 그 head의 필수 CI5개를 확인한다.
- 막힌 것: 이 보수의 CPU 검증에는 없음. AWS8vCPU 승인·실제 엔진/GPU 실증과 REQ-08의 최종 검사·소비 연결은 미확인이며 원문 hash를 소비 증명으로 바꾸지 않는다.

## 2026-10-26 — SUP-13 고정 template 타입 참조 부분 연결

- 한 일: 기존 template 실행기·소유 snapshot·정상 요청을 재사용하고 명시 금지 POL의 무해한 타입 참조 렌더링 한 분기만 연결했다. PACK30/DRAFT에서 SUP-13 revision3만 바꾸며 기존76정의와 스트림 시간 측정·공용 계약·타 파트는 유지한다.
- 테스트 결과: 827파일 고정 소스의 최초1359통과/7실패/기존skip2/제외1(101.17초/부모102.588초) 후 등록 목록·분류 계수6건과 malformed endpoint의 비교 기록 전파1건을 수정했다. 신규 EXAMPLE44개 포함 수정 영향291통과/실패0/기존skip1/제외1(13.12초/부모13.961초), wheel124파일 소스·격리설치 일치(부모9.346초), 시험 전후827파일 해시 동일이다. 원본은 저장소 밖 byul-template-sandbox-20261026T233121+0900에 보존하며 실제 renderer·엔진·GPU 실증은0이다.
- 다음 단계: 실패 원인을 수정·영향 재검증하고 후속 초안 PR 및 그 최종 head의 필수 CI5개를 확인한다. 실제 엔진 집행 검증은 별도 승인 환경에서만 한다.
- 막힌 것: AWS 기존 사례의8vCPU 정정 요청은 접수됐고 승인·적용은 미확인이다. REQ-04는 신뢰 생산자/권한 설정 귀속이 없어 보류하며 다른 파트 코드를 임의 수정하지 않는다.

## 2026-10-26 — AWS 인계 원문 저장 경계 보수

- 한 일: 인계 원본 manifest·19파일을 고정해 새 사본만 생성하고, bootstrap 정상/SSE 응답의 메모리 검증·허용 메타데이터/로그 hash 투영·명시 context·소유 UID 기반 예외 회수와 완료 Job TTL 정리를 연결했다. 제품 팩·판정·스트림 시간 측정·설치 판본은 유지한다.
- 테스트 결과: 기준24a0f06·821파일 고정 소스에서 신규 EXAMPLE45개 포함 직접59통과/실패0/기존Windows skip5/제외0, pytest4.10초/부모5.169초다. 실제 인계 사본 생성·Bash 문법·원본19파일 및 나머지17파일 사본 보존·수정 사본 전체 SHA·템플릿/정책 최소 diff·첫 실패 JSON·원본 baseline 정상1/거부9를 확인했고 시험 전후 소스가 일치했다. 원본은 저장소 밖 byul-aws-smoke-privacy-20261026T223546+0900이며 제품 바이트는 유지해 로컬 wheel을 반복하지 않는다. 실제 AWS 설치·Kubernetes/GPU 실증은0이다.
- 다음 단계: 검증한 소스로 후속 초안 PR과 최종 head CI를 확인한다. 실제 환경 인수는 quota·리전별 비용/AMI·고정 설치 가용성·종료 계획 확인 후 수행한다.
- 막힌 것: 마지막 확인 G/VT quota0이며 기존 사례의8vCPU 정정 접수 후 승인·적용 미확인이다. 새 AWS 자원은 만들지 않았다. CPU의 독립 구현은 이 대기 때문에 보류하지 않는다.

## 2026-10-26 — Kubernetes REQ-10 대표 전송 경계

- 한 일: 기준89e66ad의 기존 REQ-10 요청·관측·판정을 재사용하고 명시 context·namespace/Pod UID·컨테이너/이미지/재시작 세대를 전후 대조하는 kubectl 전송 구현을 연결했다. 원문 요청·응답·stderr 대신 제어 fixture SHA·허용한 신원과 고정 진단만 기록하며 Docker·스트림·팩·공용 계약은 유지한다.
- 테스트 결과: 기준89e66ad·816파일 고정 소스의 최초 영향293통과/1실패/2오류(같은 긴 시험 ID의 setup·teardown) 후 RPT Ref/수준 검증과 짧은 시험 ID로 수정 영향52통과했다. 설정 오류의 고정 진단 보수 영향169통과/기존skip1/제외1(6.73초/부모7.387초), 원격 프로브 watchdog의 최종 직접42통과(5.64초/부모6.320초)이며 신규 EXAMPLE 회귀46개다. 최종 wheel122파일 소스·격리설치 일치(부모7.119초), 77행 생성물 정합과 시험 전후 소스 해시 일치. 상세 원본은 저장소 밖 byul-kubernetes-sampling-20261026T215140+0900이며 실제 Kubernetes/GPU 실증은0이다.
- 다음 단계: 검증한 소스로 후속 초안 PR과 최종 head CI5개를 확인한다. 실제 AWS 대표 경로는 quota·비용·고정 환경·Python 프로브 준비 후 한 대에서 확인하며 CPU 독립 구현을 막지 않는다.
- 막힌 것: us-east-1 G/VT On-Demand quota0이며 기존 Support 사례에 4→8 vCPU 정정 회신이 접수됐다. 승인·적용 대기이며 인스턴스는 만들지 않았다. 인계 작업 사본의 원문 응답 저장 보수와 EBS/IPv4 등 총비용 검증도 기동 전에 필요하다.

## 2026-10-26 — PLT-08 명시 금지 평문 API 한 분기

- 한 일: 동일 제품 실행의 기존 LIF-04 소유 API 수집을 재사용해 명시 guard_probe_to_owned_direct_api 구간의 금지 평문 정상 응답만 EVD→기존 rule_table 독립 FAIL로 연결한다. 필수 primitive POL9개에 값·예외·기본 금지를 채우지 않고, 스트림 측정 코드·공용 계약·판정기·다른76개 정의는 유지한다.
- 테스트 결과: head24219e1+최종 고정 소스의 직접 영향245통과/실패0/기존skip1/제외1, pytest10.60초/부모11.304초다. 신규37개 EXAMPLE 회귀를 포함하며 wheel120파일이 소스·배포·격리설치와 일치(부모7.113초)했다. 초기 영향1291통과8실패의 타입 거부·현행 수치 기대를 수정하고 남은4개 기대도 재검증 통과했다. 원본DB·로그·snapshot은 저장소 밖 byul-api-transport-20261026T204913+0900에 보존하며 실제 엔진 실증은0이다.
- 다음 단계: 제품·시험 코드 수정 종료 후 검증한 소스로 커밋·후속 초안 PR을 만들고 최종 head의 기본 suite·기존 격리 Docker stub·공용 계약·플랫폼 필수 CI5개를 확인한다.
- 막힌 것: 실제 엔진 기동은 보류하며 배포 호출 앱/Gateway 경로·TLS/인증서/IPC/TP·전체 PASS는 이 프로파일로 확인하지 않는다.

## 2026-10-26 — 첨부 저장 실패의 독립 관측 보존

- 한 일: EXAMPLE 반환 draft 뒤 두 번째 첨부 읽기/저장이 실패하면 기존 관측과 첫 첨부 참조가 사라지는 core.run 경계를 외부 원본 DB·로그로 재현했다. 해당 IO 실패만 별도 처리해 유효 관측·정상/도전 사실·성공 첨부를 보존한 ABORTED 증거로 연결한다. 출처는 최대 DECLARED·EXAMPLE 유지, 원문 예외 대신 고정 진단이며 판정기·모델·팩·공용 계약을 보존한다.
- 테스트 결과: 기준1cdafa5+고정 snapshot 807파일의 공통 경계·불변식·CLI·번들·이월 영향 시험421통과/실패0/기존skip1/기존제외1,pytest116.94초/부모118.419초이며 실행 전후 소스 바이트가 일치한다. 신규 오프라인 회귀32개 포함, wheel119파일이 소스·배포·격리설치와 일치(부모21.219초). 원본 로그·DB·snapshot은 저장소 밖 byul-artifacts-20261026T201824+0900에 보존하며 실제 엔진 실증은 0이다.
- 다음 단계: 첨부 실패·독립 FAIL 보존·PASS 보류·동일 복원 재판정·이월 거부의 검증 소스로 커밋·후속 초안 PR을 만들고 최종 head의 필수 CI5개를 확인한다.
- 막힌 것: 과거 빈 관측으로 이미 저장된 ABORTED EVD는 재판정만으로 복구할 수 없다. 실제 엔진 시험은 보류하며 새 정책값이나 판정 의미는 추가하지 않는다.

## 2026-10-26 — PLT-07 명시 금지 송신의 좁은 자동 판정 연결

- 한 일: 기존 EVD만 재사용 가능한 미연결 행을 분야별로 대조하고 역할·소비·retry·복원 사건의 근거 부족을 확인했다. 소유 신원/network/파일 수집을 재사용해 명시 all-process UID+netns 정책의 금지 TCP 연결 성공을 별도 receiver 근거와 연결한다. 정책은 기존 primitive 11개 필수 입력으로 표현하고 기업값·기본 금지를 만들지 않는다.
- 테스트 결과: 로컬 초회927통과·8실패에서 파일 LF→CRLF·정의 fixture·현재 revision/hash 기대를 수정하고 직접337통과·남은해시1사례 교정통과, wheel119파일 일치·격리 설치를 확인했다. e444f5f CI는 실제 Docker 제품경로·플랫폼·양 OS 계약이 성공했으나 기본4154통과·34실패·기존제외19(159.11초/부모160.286초)였다. 활성 예시의 팩27 참조와 54개 선언 기대를 팩28/65개로 맞추고 정책값·역사 팩 자료를 보존했다. CLI/정책/snapshot/update 재검증866통과·기존skip1(147.80초/부모149.346초)이며 최종 head 필수 CI를 다시 확인한다.
- 다음 단계: 소유 송수신·시계·UID/namespace·정책 구간·부분 오류의 독립 FAIL 보존을 검증하고 PR #17 위 후속 초안으로 남긴다. 팩·정의는 해당 연결에 필요한 최소 revision만 갱신한다.
- 막힌 것: 실제 기업의 subject/금지 endpoint/작업/유효 구간은 미입력이다. worker/SDK 송신·DNS/redirect/TLS·정책 단절/만료 집행·전체 PASS와 실제 vLLM 실증은 별도 미검증이며 이번 helper의 사실로 대체하지 않는다.

## 2026-10-26 — LIF-04 느린 수신 절차와 독립 자원 수집

- 한 일: 기존 stream 수집에 명시적인 지속 지연·중도 close와 병행 정상 요청을 추가하고 소유 PID/start·namespace·RSS/cgroup·TCP queue 수집을 제품 capture-stream-pressure로 연결했다. 원문을 제외하고 새 probe 소유 ID·로컬 이미지/pull 금지·별도 정리를 적용했다. 팩27·정의·판정·등록 수와 타파트 코드는 보존한다.
- 테스트 결과: 초회512통과·39실패에서 ENV/봉인 fixture와 Windows 상대 시계를 수정해554통과했고, 후속 정적 검토의 LISTEN 단위·Docker 시작 지연 기한 결함까지 수정했다. 새 고정 소스 영향596통과·실패0·기존skip1·제외1(12.90초/부모13.745초), wheel116파일 일치·격리 설치 통과(부모7.997초)다. 최종 head 기본·공용 계약·플랫폼·기존 Docker stub CI와 실제 엔진 실증을 구분한다.
- 다음 단계: 단위·기한 보호 회귀와 설치 제품 경로를 확인하고 PR #15 위의 별도 초안 및 해당 head 필수 CI까지 마무리한다. 이후 복잡한 엔진 생산자 확대보다 기존 수집을 재사용한 미연결 판정 분기를 우선한다.
- 막힌 것: 연결별 buffer 비용·worker 취소/회수와 기업 예산은 미확보다. 이번 부분 수집은 LIF-04 자동 판정·실제 vLLM·두 이미지 실증 완료가 아니다.

## 2026-10-26 — 로그 출처 신원과 모호한 JSON의 수집 완결성

- 한 일: OBS-09에서 실제 config image ID→명시 RepoDigest 연결을 확인하고 OBS-03의 중복 key·비유한 JSON을 미확인 행으로 보존한다. 두 실행기0.2.1·OBS-03 capture/3과 분석 프로파일로 새 수집을 구분하며 기존 capture/2와 당시 replay 계약·팩27·정의·판정·공용 계약은 유지한다.
- 테스트 결과: 선행 2e612c4의 필수 CI5개 성공·Linux3737 통과/제외19(104.47초/부모105.622초)를 확인했다. 로그 영향 초회506통과/7실패/기존skip7·제외1(55.54초/부모56.294초)에서 EVD에 없는 진단 필드를 직접 확인한 시험3개와 실제 수집의 정식 관측 투영에 맞지 않던 replay4개를 수정했다. 첨부 전체분석 대조·필수 관측 누락 거부는 유지하며 재검증518통과/실패0/기존skip7·제외1(55.31초/부모56.003초), wheel112파일 일치·격리 설치 통과다. 최종 SHA 전체·플랫폼·양 OS 계약·Docker stub은 PR CI로 확인한다.
- 다음 단계: PR #15에 커밋·푸시하고 해당 SHA의 CI를 확인한다. 77행의 남은 구현 후보와 생산자·정책·환경 의존을 외부 인계에서 구분해 이어간다.
- 막힌 것: 실제 엔진·두 이미지 실증은 보류한다. 이번 로그 수집·오프라인 replay는 실제 엔진 새 실측·기업 collector 전체·보안 정책 결정의 완료가 아니다.

## 2026-10-26 — 부분 수집 위반 보존과 REQ-02 제품 수집

- 한 일: PLT-01의 inspect/proc/sentinel/mount/후속 요청 오류에서 독립 위반을 보존하고 permission_scan_complete PASS 관문을 추가했다. 팩27·PLT-01 정의6만 갱신하며 기존 팩은 보존한다. REQ-02 기존 캡처를 설치 CLI에 연결하고 EXAMPLE 출처를 보존하며 PLT-02 outcome 원문을 차단했다.
- 테스트 결과: 고정 소스의 Windows 영향 시험 1322 통과/새 sentinel 대역 오류1/기존 skip2·제외1(175.05초/부모176.079초) 후 대역만 교정하고 수집 형태 회귀를 보강했다. 직접·같은 계약·불변식 재검증398 통과/실패0/기존 skip1·제외1(130.27초/부모131.161초), 플랫폼157 통과·기존 경고1(11.38초/부모22.055초), 공용 계약12스키마/11예시/오류0, wheel112파일 일치·격리 설치와 새 CLI 기본 무실행 통과다. 최종 SHA의 전체·플랫폼·양 OS 계약·Docker stub은 PR CI로 확인한다.
- 다음 단계: PR #15를 갱신하고 OBS-09 이미지 ID/manifest 연결과 OBS-03 중복 JSON key의 관측 정확성을 후속 묶음으로 검증한다. REQ-05 최종 모델 생산자·PLT-07 실제 송신자/집행점과 독립 상태 관측 후보를 계속 대조한다.
- 막힌 것: REQ-02 생산자 인증·probe ledger/handler 소비, REQ-05 worker의 최종 모델 사용·허용 관계, PLT-07 집행 환경은 미확보다. 실제 vLLM·로컬 Docker 기동은 계속 보류하며 수집 성공을 보안 판정이나 실증으로 표시하지 않는다.

## 2026-10-26 — REQ-05 고정 모델 기록 수집과 PLT-07 시험 조건

- 한 일: 제품 capture-model-authorization과 소유 JSONL 수집 재사용으로 주체·요청 모델·정책·run/session/instance·구간을 결합하고 원문을 제외했다. PLT-07 송신/수신·DNS/redirect·정책 부재/만료 관문을 정리했다. 팩 26·77개 정의·판정·contracts와 다른 파트는 보존한다.
- 테스트 결과: Windows 초회 영향 295 통과/새 fixture 인자 오류 1/기존 skip 1·제외 1, pytest 27.31초/부모 28.356초. fixture만 수정한 뒤 직접·같은 수집 계약·출처/불변식 132 통과·실패 0, 2.24초/부모 2.897초다. 초회 Linux CI는 3654 통과/CLI 런타임 직접 의존 경계 실패 1/기존 제외 19였고, 클라이언트 생성을 실행기 수집 계층으로 옮긴 뒤 관련 153 통과(3.17초/부모 3.844초)다. 최종 SHA의 전체·wheel·플랫폼·양 OS 계약은 PR CI로 확인한다. 실제 엔진 실증은 하지 않는다.
- 다음 단계: PR #14 head 위의 후속 초안으로 검토하고 실제 최종 모델 선택/사용 생산자와 기업 허용표를 확보해 REQ-05 판정 연결을 검토한다. PLT-07은 소유 송신자/수신처와 집행 정책 준비 후 별도 구현한다.
- 막힌 것: Gateway 요청 모델 검사만 있고 최종 엔진 모델 생산자가 없어 REQ-05 executor/judge·팩 변경을 보류한다. 수집 성공은 보안 판정/실제 소비 증명이 아니며 실제 엔진·AWS 시험도 보류한다.

## 2026-10-26 — PR #14 센서 오류와 PLT-02 검증 보완

- 한 일: 관측 기록 오류가 센서의 정상 반환·원래 예외를 바꾸지 않게 하고 고정 진단/상태를 선택 native 첨부에 연결했다. PLT-02 소유권 전 요청 차단·PID 재사용·재시작·무payload 경계를 보강했다. 팩 26·77개 정의·판정·contracts와 다른 파트는 보존한다.
- 테스트 결과: 묶음 종료·정적 검토 뒤 Windows Python 3.12 영향/같은 계약/불변식 361 통과·실패 0·기존 skip 1/제외 1, pytest 11.95초/부모 12.926초다. 최종 SHA의 Linux 기본 suite·wheel·플랫폼·양 OS 공용 계약은 기존 필수 CI로 확인하며 로컬 전체 반복·실제 엔진 시험·신규 등록은 하지 않는다.
- 다음 단계: PR #14를 갱신하고 REQ-05 단일 고정 모델 인가를 우선, PLT-07 통제 송신을 차순위로 검토한다. 필요한 생산자·기업 정책·실험 조건과 다음 구현 프롬프트를 외부 인계에 구분한다.
- 막힌 것: REQ-02 실제 경로/handler 생산자·SUP-03 이미지 삽입/독립 소비·OBS-02/LIF-09 독립 상태가 없다. 실제 엔진·AWS 시험은 사용자 결정대로 보류한다.

## 2026-10-26 — 변경 영향 검증·IPC 접근·native 관측 경계

- 한 일: 최신 main 060a27d(PR #10·#12 통합) 기준으로 REQ-02 소유 파일 캡처·SUP-03 buffer/동기 호출 센서 함수와 선택 EVD 첨부·PLT-02 Unix IPC UID 접근을 구현했다. 팩 26·정책 25점검/54경로·보안 규칙 연결 13개/관측 전용 1개/미연결 63개·실행기 12종이며 기존 76개 정의·판정기·공용 계약은 보존한다.
- 테스트 결과: Windows 초회 전체 3551 통과/메타데이터 실패 1/기존 skip 13/제외 19(772.12초/부모774.171초) 후 과거 단계 해시 검사를 보존해 수정했다. 최신 main 영향 회귀 1124 통과/기존 skip 2/제외 1(165.72초/부모167.126초), 플랫폼 157 통과, 신규 EXAMPLE RPT 스키마/조회200·계약12/11/오류0·최신 wheel110파일 격리 설치 통과. 이전 구현 SHA 061099e의 Linux 전체 3566 통과/제외19(100.09초/부모100.837초)이며 최종 SHA의 전체 회귀는 새 PR CI를 따른다.
- 다음 단계: 최신 main을 기준으로 한 기능 초안의 최종 SHA CI를 확인한다. 초기 기능 초안 PR #13의 구현은 보존해 새 브랜치에 적용했다. 기존 다섯 점검의 두 이미지 실증은 변경 영향이 없어 반복하지 않았다.
- 막힌 것: REQ-02의 실제 인가/rewrite/handler 생산자, SUP-03의 선정 이미지 삽입·cache/세대/요청/generate·독립 소비가 없다. OBS-02/LIF-09의 독립 상태 계측과 실제 엔진/AWS 시험은 보류한다.

## 2026-10-26 — REQ-02·SUP-03 오프라인 계약과 실험 준비

- 한 일: PR #8 위에서 REQ-02 합성 경로 사슬과 SUP-03 합성 read/선택/cache/apply/handoff 분석·반례를 작성하고 외부 새 폴더에 빈 정책 14개와 미실행 사례 85개를 생성했다. REQ-02 제품 연결은 보류했고 contracts·제품 src·팩 25·보안 판정 연결 12개·관측 전용 1개·실행기 11종을 보존한다.
- 테스트 결과: Windows 기본 3488 통과 / 0 실패 / 기존 skip 13 / 기존 제외 19, pytest 336.98초 / 부모 338.052초 후 준비 CLI의 잘못된 팩 ID 오류를 추가 보완해 직접 회귀 17 통과, 0.70초 / 부모 1.381초를 확인했다. 초기 새 시험 1건은 byte 상한과 event 상한이 겹친 fixture를 분리했고 기존 기대값은 유지했다. platform 157 통과, 11.73초 / 부모 16.008초, 공용 계약 12/11/오류 0, 추적표 77개/연결 12개 일치. 최종 전체 회귀·wheel·Docker stub은 PR의 최종 SHA CI로 확인한다.
- 다음 단계: 초안 PR 최종 CI를 확인한 뒤 수집원/센서 계약의 팀 결정을 하고 현행 팩의 사례별 실제 실증을 별도 승인·환경에서 재개한다. 합성 분석과 85개 사례 준비는 실증 완료 수가 아니다.
- 막힌 것: REQ-02 신뢰 인가/rewrite/final-handler 수집원, SUP-03 실제 소비 센서의 신뢰 경계·계측·장래 판정 계약이 없다. 실제 엔진/Docker 기동·이미지 pull·모델 다운로드·유료 자원·운영 시험은 수행하지 않았다.

## 2026-10-26 — BYUL 입력 CLI 팩 오류 보호

- 한 일: PR #7의 bf8c712 위에서 import와 재검증의 예상 팩 YAML·모델·인코딩·파일·무결성 오류를 기존 INPUT_IMPORT_FAILED/종료2로 정규화하고 원문·경로 비노출과 예상 밖 오류 전파를 보존했다.
- 테스트 결과: Windows Python3.12 platform 157통과/0실패/0skip·pytest11.73초/부모16.008초(신규 회귀32개 포함), 공용 계약12스키마/11예제/오류0. 공용 계약·제품src·팩·기존 판정 변경0이다.
- 다음 단계: 초안 PR과 최종 SHA의 CI를 확인하고 REQ-02·SUP-03 오프라인 계약·실험 준비를 별도 후속으로 검토한다.
- 막힌 것: 실제 엔진 실증은 사용자 지시로 보류한다. 이 수정은 입력 오류 처리이며 실행 준비 승인·출처 인증·판정 보강이 아니다.

## 2026-10-26 — BYUL 입력 재검증과 SUP-03 관측 전용 연결

- 한 일: PR #6의 9c3afbc 위에서 SUP-03을 기존 template_validation의 readonly template 신원·승인 membership·API 입력 projection 관측 전용으로 연결했다. 팩 25·정책 24점검/52경로·기존 실행기 11종이며 보안 판정 규칙 연결 12개와 관측 전용 1개를 구분한다. 기존 76정의·공통 코어·계약·기업값·과거 팩24 수동 계약을 보존하고 분기 실험 계획을 정리했다.
- 테스트 결과: 최종 Windows 기본 3345통과/0실패/13기존skip/19기존제외·316.33초(부모317.310초), 집중 222통과·13.95초, 수정 관련 169통과·7.24초, 플랫폼 125통과·8.34초(부모11.546초), 계약 12스키마/11예시 오류0, wheel 105파일 일치·설치 검증 통과다. 첫 전체의 수동 대조 fixture 3실패를 미변경 SUP-05 대조군으로 정리하고 판정 기대는 유지했다. 정규ID EXAMPLE RPT의 스키마·반출/복원·재판정도 일치하며 최종 CI는 PR checks를 따른다.
- 다음 단계: 현재 팩의 기존5+SUP-04+SUP-03 분기 실험 준비를 검토하고, SUP-03 독립 소비 수집원·REQ-10 runner·REQ-11 출력 귀속·OBS-03 dump 완결성은 작은 후속 묶음으로 진행한다.
- 막힌 것: 실제 vLLM은 사용자 결정으로 보류한다. SUP-03 현재 bytes·API 입력 projection은 worker 실제 소비 증명이 아니어서 승인 일치/불일치 모두 UNKNOWN이며 원문 새 기동 challenge는 미실행이다. BYUL 실행 조건 제공·실행 시 정책 유효 기간 집행·U1 외부 상세 표현은 공동 결정이 남아 있다.


## 2026-10-26 — BYUL 반입 묶음 읽기 전용 재검증

- 한 일: 기존 import CLI를 보존하고 --verify-import로 원본 bytes·정규 해시·guard 봉인·정확 Ref·변환 의미·원래/현재 정책 유효성을 재확인한다. 고정 파일·링크/경로·변조/혼합 입력을 거부하고 execution_ready=null과 고정 사유로 미확인 실행 조건을 안내한다.
- 테스트 결과: 신규 입력 교차38개가 포함된 합동 플랫폼125통과·8.34초(부모11.546초), 계약12스키마/11예시 오류0이다. 이 입력 PR 단독 최종 CI는 PR checks에 기록한다. 코드·회귀 작성 종료 뒤 검증했으며 테스트 삭제·새 skip·판정 기대 완화는 없다.
- 다음 단계: SUP-03 관측 전용 후속을 별도 PR로 검토하고 실행 조건·정책 유효 기간의 실행 시 집행 주체는 공동 결정한다.
- 막힌 것: 실제 vLLM은 사용자 결정으로 보류한다. 로컬 provenance는 진위 인증이나 기동 승인이 아니며 BYUL policy_ref 자동 연결·adapter/CPU/repository 추정은 하지 않는다.

## 2026-10-26 — SUP-04 실행 이미지 승인 부분관측

- 한 일: 기존 container_config에 running-image-approval-v1을 연결해 팩24·정책 23점검/51경로·자동 연결 12개로 확장했다. 실제 image ID로 RepoDigest를 조회하고 전후 소유 identity를 확인하며 비승인 FAIL을 보존한다. 실행기 종류 11종·기존 76정의 bytes·공용 계약·플랫폼 제품 코드는 유지했다.
- 테스트 결과: 첫 Windows 기본 3274통과/8실패/13skip/19제외·611.54초(부모 613.466초); 실패 8개는 팩·등록 개수의 이전 메타데이터 기대이며 판정 기대를 바꾸지 않고 갱신했다. 영향 회귀 990통과/5개 잔여 메타데이터 실패/2skip/1제외 후 해당 등록 회귀 758통과/1skip·33.34초(부모34.023초)다. 현재 소스 플랫폼 85통과·4.17초(부모10.788초), 최종 wheel 104파일 일치·설치 검증 통과다. 이전 uv overlay 재사용은 editable 소스 검증으로 해결했으며 최종 전체 회귀는 PR CI에 기록한다.
- 다음 단계: SUP-04 부분 범위와 기존 점검의 미검증 분기를 검토하고 기존 template_validation 재사용 SUP-03의 후속 계약을 검토한다. SUP-03은 외부 설계만 있으며 구현 완료로 집계하지 않는다.
- 막힌 것: 사용자 결정으로 실제 vLLM 실증을 보류한다. 승인 이미지 일치가 전체 공급물 PASS는 아니며 package/native/entrypoint/mount/배포 gate와 현재 팩 실측은 미검증이다.

## 2026-10-26 — BYUL U1·Python 3.12 선택 이관과 계약 경계

- 한 일: BYUL d119ebe의 JSON 전용 보고·플랫폼 표시를 유지하고 GUA 8e23bd2의 U1·팩23·Python 3.12를 선택 이관했다. 77개 분기 추적 재생성·BYUL 입력/Ref/provenance 경계·현재 RPT 플랫폼 회귀·루트 CI를 추가했다. 계약 예시의 Git bytes를 Windows에서도 보존하도록 root attributes를 고쳤으며 스키마·저장 해시는 바꾸지 않았다.
- 테스트 결과: Windows 기본 3243 통과/1실패/13skip/19제외·584.83초(부모590.242초); 실패는 잔존 HTML 기대였고 JSON 정확 Ref 검증으로 이관 후 관련35통과·39.25초(부모40.443초). 플랫폼 API83통과·6.13초, 화면21통과·8.94초, 계약12스키마/11예시 오류0, wheel103파일 일치·격리 설치 검증 통과. 예시3파일 CRLF 문제는 Git 원본 bytes 복원으로 해결했고 보호276파일의 예상 밖 변경0이다. 최종 Linux/Windows CI는 PR checks를 따른다.
- 다음 단계: 계약 상세 표현의 공동 검토와 SUP-04 실행 이미지 승인 부분 관측을 후속 묶음으로 진행한다. 과거 실측을 새 팩의 실측으로 소급하지 않는다.
- 막힌 것: 사용자 요청으로 실제 vLLM 실증은 보류했다(Docker daemon 미기동·RAM 제약). U1 상세 계약·입력 adapter/CPU 프로파일·정책 유효 기간 실행 시 집행은 미결/제한 범위이며 독립적인 구현을 계속한다.


## 2026-10-25 — byul 통합: HTML 보고서 삭제(화면은 byul platform)

- 한 일: byul 저장소에서 사용자 결정으로 `report/html.py`·`--html`·`report.html` 생성·HTML 목업과 `out/**/report.html`을 지웠다. 같은 내용은 byul `platform/` 검증 결과 화면이 RPT JSON으로 보여준다(DECISIONS 2026-10-25). `update_validation`·`tools/validate_cpu_cases.py`·`tools/verify_installed.py`는 JSON 보고서만 요구한다. 증거 첨부 `log_integrity_display.html`은 그대로다.
- 테스트 결과: 기본 suite 2903 통과·실패/오류 0·기존 18 제외(macOS, 42.6초). 변경 전 2905에서 렌더러 자체 시험 1개와 HTML/JSON 짝 확인 1사례를 지웠다. engine·docker 표시 시험은 실행하지 않았다(인자에서 `--html`만 뺐다).
- 다음 단계: Codex 교차 검수. gua 원본 저장소에도 같은 삭제를 반영할지 담당자가 정한다.
- 막힌 것: 없음.

## 2026-10-25 — Python 3.12 전환

- 한 일: 개발·제품·CI 지원을 >=3.12,<3.13으로 전환하고 lock의 기존 19개 패키지 버전은 유지했다. 보조 이미지는 python:3.12-slim이며 설치본의 실제 Python/Requires-Python 검증과 Docker stub CI를 추가했다. 과거 3.11 기록·팩·증거·가상환경을 보존했다.
- 테스트 결과: Windows Python 3.12.14 기본 3,236 통과·실패/오류 0·기존 skip 13·제외 19(pytest 412.24초 / 부모 415.168초), Docker stub 보완 후 2 통과(46.18초 / 47.319초). 소스·wheel·설치본 104파일 일치, 과거 25객체/10판정·고정 소스 6쌍 동일, 보호 217파일·기존 컨테이너 5개 상태 보존. 최종 커밋 Linux CI는 초안 PR에 기록한다.
- 다음 단계: 최종 diff·저장 바이트를 확인하고 일반 push·초안 PR·최종 Python 3.12 Linux 기본/wheel/Docker CI를 확인한다. 자동화 확대는 별도 작업이다.
- 막힌 것: 없음. 최초 Docker 2건은 예시 정책의 팩22 참조가 현재 팩23과 달라 선정 전 실패했고, 원본·정책값·검증·기대값을 유지한 시험용 정확 Ref 사본으로 해결했다. 실제 vLLM·새 모델·GPU 시험은 수행하지 않았다.

## 2026-10-25 — U1 잔여 경로 전수 검토·부분 정답·평가 보강

- 한 일: PR #34 후속 브랜치에서 원래 69경로 / 124면을 검토해 기존 category 37개 연결·32개 미분류 유지, template 오연결을 정밀화했다. 기존 13개 정답을 보존하고 10개를 추가했으며 면별·미평가·정확한 CHG/CAS 대응을 보강했다. 판정·팩·선정/이월·제외 계약은 그대로다.
- 테스트 결과: Windows/Python 3.11.16 기본 3,236 통과·실패/오류 0·기존 skip 13·제외 19(pytest 571.11초 / 부모 573.349초), 집중 306 통과(64.31/68.413초)·보완 후 118 통과(15.19/17.186초), 명시 network 1 통과(52.32/54.354초), source/wheel/격리 설치본 104파일 일치. 같은 소스 6쌍·23개 부분 정답·과거 25객체 / 10판정 보존을 확인했으며 최종 커밋 Linux CI는 초안 PR에 기록한다.
- 다음 단계: 사람이 고정 oracle 해시·범위에 따라 라벨을 검토하고 LIF-03 원시 연결/제외 제안17개를 결정한 뒤, 복합 15경로·잔여 이름 규칙을 보완한다. 후속 정식·패치의 첫 독립 평가를 수행한다.
- 막힌 것: 23사례 전부 regression/human_pending/partial, 사람 승인 0 · 독립 평가 0이다. LIF-03 원시 누락 1/7은 항상 시험이 보완해 최종 후보 0/7이며, 실제 엔진은 기동하지 않았다.

## 2026-10-25 — U1 경로 분류·rename 후속

- 한 일: PR #33에서 별도 브랜치로 경로 규칙 v2·경로별 rename 미분류·집계·원본 소스 표시와 평가 도구·부분 정답·CLI 회귀를 구현했다. 실제 소스 미분류 435→69이며 팩 23·판정·선정/이월 계약은 유지한다.
- 테스트 결과: Windows 기본 3,117 통과·실패/오류 0·기존 skip 13·제외 19, pytest 364.09초/부모 365.614초. 기본 검증 후 테스트의 stdlib 교체·oracle LF 정규화만 하고 격리 lock 환경 125건 통과(27.78초/30.120초)·전체 수집 성공, network 1건·wheel 104파일 일치·과거 실측 25객체/10판정·소스 CHG 6개 보존을 확인했다. 최종 커밋 Linux CI는 PR에 별도로 기록한다.
- 다음 단계: PR #33을 선행으로 후속 초안 PR을 검토하고 부분 정답의 사람 검토·후속 정식 릴리스 독립 평가·남은 경로 규칙 검토를 진행한다. 세부 수치와 한계는 docs/UPDATE_SELECTION.md §12에 있다.
- 막힌 것: 독립 평가 0건·사람 정답 검토 대기다. 부분 회귀의 원시 연결 1/7(LIF-03)은 항상 시험으로 보완돼 최종 규칙 후보 누락은 0/7이며 표 변경은 하지 않았다. 남은 미분류 69개와 잔여 이름 규칙 때문에 전체 시험 축소 정확성의 입증은 미완료다.

## 2026-10-25 — U1 변경 유형별 시험 선정·이월 제품 연결

- 한 일: PR #32의 `8783e17`에서 별도 브랜치로 CHG 공통 검증·근거 보존, git/model diff, ENV/POL revision 갱신, 선정·이월·사전 재판정, JSON/HTML·CLI·수락 도구 전달을 구현했다. 팩23·77정의의 원문/메타데이터를 갱신하고 기존 판정 override를 보존했다.
- 테스트 결과: 최종 Windows 기본 3,023 통과·실패/오류 0·기존 skip 13·제외 19(기존 18 + 신규 network 1), pytest 475.93초/부모 477.825초. 집중 321 통과·network 1 통과·wheel 104파일 일치, 과거 25객체 해시/직렬화·복사본 10판정 동일·원본 보존을 확인했다. 실제 엔진·GPU·새 두 이미지 시험은 하지 않았다. 최종 커밋 CI는 PR에서 별도 확인한다.
- 다음 단계: PR #32를 선행으로 초안 PR을 검토한다. 현대 소스 경로 규칙을 별도 검토하고 독립 정답셋을 마련한다. 상세 명령·범위·실측 수치는 docs/UPDATE_SELECTION.md §11을 따른다.
- 막힌 것: 제품 연결의 미해결 시험 실패는 없다. 실제 소스 미분류 435·공백 분류 누락과 패치 후보 24/29/32/58/58을 한계로 남겼다. 동적 fixture·새 managed target·미확인 설정은 재선정하며 Q2~Q6 잠정값·기존 판정 기준을 유지한다.

## 2026-10-25 — 개발 지침·이월 Ref 문구 정합성 정리

- 한 일: main `1e01b2f`의 기존 합의를 기준으로 사전 재판정 RES와 이월 단계·Ref를 구분하고, CLAUDE의 승인·정책값·소스 확정·검증 범위 문구, CSV 두 행·카탈로그 링크·프로파일 주석을 정리했다. U1은 설계 확정·구현 전이며 제품 로직·판정·팩·테스트는 바꾸지 않았다.
- 테스트 결과: diff 공백 검사·변경 줄의 내부 링크 4곳·CSV 77행/다른 75행 바이트 보존·주석 AST 동일성·허용 10파일 범위 검증이 통과했다. 카탈로그 323행/615연결·분류는 동일하다. 기본 suite·wheel·실제 엔진은 미실행이며 기존 CI를 이번 변경의 검증 결과로 사용하지 않는다.
- 다음 단계: 사용자 요청에 따라 이번 문서·주석 변경만 별도 브랜치에 커밋·푸시하고 main 기준 초안 PR로 검토한다. 합의된 U1 구현은 별도 진행한다.
- 막힌 것: 없음. 기존 U1 미결 질문과 제품 기능 범위는 유지한다.

## 2026-10-25 — main CI 복구와 외부 검토 반영

- 한 일: HTML 보고서 상세 표에 판정 Ref(`RES-…@revision`) 표시를 되살려 main CI 실패를 고쳤다(`report/html.py`, 테스트 변경 없음). U1 이월 조건을 같은 CheckDef 비교·실행기/어댑터/시험 자료/실행 설정 동일성·판정기 버전 처리로 정정하고, 소스–이미지 관계 미확인을 전체 시험으로 정했다(설계 §6·§3.1·§3.4, SPEC INV-19). 공지 9건을 회귀 사례로 바꾸고 독립 평가 사례를 따로 정했다. README·RUNBOOK·automation_matrix·UPDATE_VALIDATION에 실행 조건별 현행 요약을 넣었다. 프로파일 설명 과장을 정정했다. 목업을 EXAMPLE·공식 아님으로 바꿨다. CLAUDE.md에 개발 효율 원칙을 추가했다.
- 테스트 결과: HTML 수정 후 main 기본 suite 2905 통과·실패/오류/skip 0·기존 18 제외·pytest 43.20초/부모 44초(macOS). 그 뒤 바뀐 것은 문서와 `tools/make_mockup_report.py`(문서용 생성기)뿐이다.
- 다음 단계: 커밋·push 뒤 main push CI 통과를 확인하고, 새 세션에서 `UPDATE_SELECTION_PROMPT.md`로 U1을 구현한다.
- 막힌 것: 없음.

## 2026-10-25 — U1 변경 유형별 시험 선정 설계 확정

- 한 일: 사용자 결정으로 엔진 정식 릴리스는 적용 점검 전체 시험(소스 diff는 보고·도달 확인·공백 보고용), 엔진 패치 릴리스(0.xx.1 …)는 항상 시험 20개와 diff에 걸리는 점검만 기준·후보로 시험, 모델·환경·정책 변경은 증분 감사로 골라서 시험하도록 [설계](docs/UPDATE_SELECTION.md)·구현 지시·SPEC(U1 절·INV-05 개정·INV-19)·DECISIONS를 갱신했다. 2026-10-24의 "모든 엔진 릴리스에 diff 선정" 안은 폐기했다. scratchpad에서 v0.31.0→v0.32.0 1차 검증 실험(변경 경로 2,801·미분류 10·보안 공지 9건 대조)과 과거 패치 5개 선정 계산(25~38/77)을 했다(설계 §8).
- 테스트 결과: 문서만 바꿨다. 코드·팩·테스트는 바꾸지 않았고 테스트를 실행하지 않았다. 현재 코드는 개정 INV-05·INV-19를 아직 구현하지 않았다(SPEC 앞섬).
- 한 일(추가): 팀원 개선안을 검토해 채택 항목 8개(CHG 근거 무결성, prepare-update·update_validation 연결, git 호출 안전, 비교 해시 분리, 도달 확인 다섯 단계, 평가 건수, 구현 순서, 소스·이미지 관계 세 상태)를 설계·프롬프트에 반영했다. 열린 PR을 정리했다(#24·#25·#27·#28·#26 닫음, #30·#31 검토 댓글). 원격 브랜치 26개는 사용자가 직접 삭제했다.
- 한 일(추가 2): PR #30·#31에 검토 의견을 반영하고(cbea1e0: 원인 프로파일 데이터 파일 분리·문서화) main에 병합했다(55c9a24, fb0c103). 반영 후 기본 suite 2905 통과·실패/오류/skip 0·기존 18 제외·pytest 39.43초/부모 39초(macOS), 설치본 95파일 일치, PR CI 통과.
- 다음 단계: U1 문서를 커밋한 뒤 새 세션에서 `UPDATE_SELECTION_PROMPT.md`로 한 묶음 구현한다.
- 막힌 것: 열린 질문 U1-Q2~Q6은 잠정값으로 진행할 수 있다(U1-Q1은 닫힘). vLLM 저장소 clone에 네트워크가 필요하다.

## 2026-10-24 — 후보 길이 거부 원인·비어 있지 않은 자격 후보 후속

- 한 일: PR #30의 d6b42ec 위에서 REQ-09의 opt-in 길이 원인 증거를 구현하고 PLT-04의 비어 있지 않은 후보를 실제 CPU로 검증했다. 기존 판정표·정책·팩 22·테스트 원문을 보존했으며 기본 실행기 0.5.0 / 선택 0.6.0·어댑터 0.4.2다.
- 테스트 결과: 최종 Linux 2905 통과·실패/오류/skip 0·기존 18 제외·pytest 226.54초/부모 228.489초, Windows 집중 151 통과·wheel 94파일 일치·설치 검증 통과다. 후보 단독 5사례 364.875초와 두 이미지 update 수락 856.331초가 통과했고 원본/복원/저장 팩 재판정은 각각 6/6/7·25/25/26으로 동일했다. 기존 2845사례 삭제 0·신규 60, 기존 5컨테이너·이미지·모델·과거 18557파일을 보존하고 소유 자원 잔여 0을 확인했다.
- 다음 단계: 선행 PR #30 기준 후속 초안 PR에서 추가 원인 수집과 [실측 결과](docs/UPDATE_VALIDATION.md#후보-길이-거부-원인자격-후보-후속)를 검토한다. 기본 CLI와 원본 EVD는 보존하며 최종 커밋의 Linux CI 결과를 별도로 확인한다.
- 막힌 것: 요청 범위의 구현·실증 차단은 없다. PLT-04 readable FAIL·symlink/directory UNKNOWN은 정상 판정이며 update의 후보[] 부분 범위와 구분한다. 비교는 전부 NO_CHANGE로 차이 탐지 미입증, 소비/피해·실제 자격 내용/사용·성능·기업 승인과 다른 모델/이미지는 미검증이다.

## 2026-10-24 — REQ-09·PLT-04 판정 의미 보완

- 한 일: PR #29를 main에 병합하고 641f12f의 별도 브랜치에서 응답 거부/소비 분리·마운트 금지/자격 후보 분리·수동 PASS 상한·과거 계약 회귀와 문서 초안을 구현했다. 팩22·REQ09정의6·PLT04정의3·22점검50정책경로·자동11이며 다른75정의는 보존했다.
- 테스트 결과: 최종 Linux 기본 2845통과·실패/오류/skip0·기존18제외·121.61초(부모122.859초), wheel 제품93파일 일치·설치본 검증, 과거 PACK21 원본4339파일·RES10개 보존 재판정이 통과했다. 기존2737사례 삭제0·신규108사례이며 불변식은 유지했다. 새 실제 두 이미지 실행은 558.134초·update 종료0/harness 종료1·accepted=false다. 원본25=복원25·재판정26과 판정/비교 일치·원본 불변을 확인했다.
- 다음 단계: 커밋·일반 push·main 기준 초안 PR에서 변경을 검토하고, 후보 REQ-09 길이 거부 원인과 비어 있지 않은 PLT-04 후보 접근을 별도 실증한다. 최종 snapshot/설치본과 인용 끝 두 문자열 정정 전 실제 실행의 출처를 구분하며 원본 EVD는 보존한다.
- 막힌 것: 후보 REQ-09의 길이 HTTP400은 REJECTION_CAUSE_UNVERIFIED여서 보안 UNKNOWN/기능 PASS·보안 비교 UNKNOWN이다. 다른 4개는 양쪽 PASS/PASS이며 PLT-04는 EXAMPLE 후보[]의 부분 범위다. 성능 UNKNOWN·DRAFT/official=false·실제 소비/피해·자격 본문/사용 미검증을 유지하고 기준을 완화하지 않는다.

## 2026-10-24 — v1 통합 마감 후보

- 한 일: main 00c2976 위 새 통합 브랜치에 PR #24·#25·#28을 반영하고 현행 안내·자동화 검증 범위·시간 기록 규칙을 정리했다. PR #26은 제외하고 #27 실패 이력·원본을 보존했다.
- 테스트 결과: 전체 구현·문서 초안 후 Linux 기본 2737통과/실패·오류·skip0/기존18제외·130.61초(부모131.498초), Windows 집중175통과/실패·오류·skip0·12.19초(부모13.719초), wheel89파일 일치·설치 검증 통과다. 통합판 새 복원·재판정은 수락 통과·30.640초(부모30.920초), 원본25=복원25·재판정26·기존10 RES/보고 의미 동일·기존 실증 전체 바이트 보존을 확인했다.
- 다음 단계: [통합 검증 결과](docs/UPDATE_VALIDATION.md#v1-통합-후보-검증)와 main 기준 초안 PR에서 v1 기술 완료 후보를 검토한다. 실제 엔진은 다시 기동하지 않았으며 #28 실측과 이번 재검증의 출처를 구분한다.
- 막힌 것: 통합 검증의 미해결 실패는 없다. main 병합·공식 기업 승인은 별도이며 DRAFT/official=false·성능 UNKNOWN·실제 변화 탐지 미증명은 유지한다. 60초 초과를 기록했고 판정표·기존 기대값·불변식·제외 조건을 바꾸지 않았다.

## 2026-10-24 — 두 이미지 실증 C 후속 보완

- 한 일: main 00c2976에서 별도 브랜치로 기동 준비 생성 1회·0.32 pinned 관리 안전 probe·같은 합집합 요청 fixture를 구현했다. 판정표·팩·비교 함수와 기존 증거는 보존한다.
- 테스트 결과: 전체 구현 뒤 Windows 신규 회귀 152통과·0실패/skip·4.37초(부모 5.032초), Linux 기본 2716통과·0실패/skip·기존 18제외·134.20초(부모 134.880초), wheel 소스/설치 89파일 일치·오프라인 검증 통과다. 새 테스트의 변이 입력 오류 1건을 수정했으며 기존 기대값은 바꾸지 않았다.
- 다음 단계: 두 로컬 CPU 이미지 실증은 수락 통과·557.684초(update 540.469초), 다섯 점검 양쪽 보안/기능 PASS·전부 NO_CHANGE다. 원본25=복원25·재판정26의 판정/비교 일치와 읽기 전용 재분석을 확인했다. [실측 결과](docs/UPDATE_VALIDATION.md#실측-결과--c-후속-2026-10-24)를 검토한 뒤 초안 PR을 병합 판단한다.
- 막힌 것: 이번 다섯 점검 수락의 미해결 사항은 없다. official=false/DRAFT·CPU 성능 UNKNOWN이며 실제 차이 탐지·GPU·기업 승인·다른 모델은 미검증이다. 기존 kind2개·모델·과거 실패 증거와 원래 판정표를 보존했다.

## 2026-10-24 — 정책·로그 증거·설치 재현성 보강

- 한 일: 49526fb의 새 브랜치에서 OBS03/09 수신 상한·출처/읽기 전용 재검증, REQ15 M14 수동 정책3경로·판정/보고, wheel 설치 검증 CI, 준비 실패 guidance와 테스트 전용 I/O 개선을 구현했다. 팩21/DRAFT·declared0.13.0·정책22점검49경로·자동11이며 다른76정의는 보존했다. [범위·직접 검증](docs/POLICY_RELIABILITY_BATCH.md)을 따른다.
- 테스트 결과: 전체 구현 뒤 첫 전체의 누락 첨부 오류1건과 raw/decoded 예산 혼동을 수정했다. 최종 Windows/Python3.11.16 기본 **2551통과/0실패/0오류/13skip/18제외·258.46초**, 경고0. 집중127통과/6skip, 공통기존2206시험 양쪽2199통과/7skip·278.39→235.77초(단일표본15.3% 단축), 1분목표미달. wheel87파일/-I/오프라인 계약·과거wheel/팩20→새설치본4사례·보호217파일/다른76정의·팩/metadata재생성2회 일치를 확인했다. [선별 요약](docs/evidence/policy-reliability-20261024.json)을 따른다. 실제 엔진·두 이미지·기업 승인 검증과 구분한다.
- 다음 단계: 이번 계약의 실제 환경 관측과 기업 정책 결정, 준비된 두 이미지의 새 실행. REQ10 runner·REQ11 출력 귀속은 별도 신뢰 계측 설계가 필요하다.
- 막힌 것: 기업의 실제 격리 그룹/신원 정본/승인·수집 책임과 두 번째 로컬 후보 이미지는 미정이다. 코드·오프라인 검증은 독립적으로 진행한다. 기존 컨테이너 중지/삭제·이미지/모델 수신은 하지 않는다.

## 2026-10-24 — 두 이미지 CPU 비교 수락 도구

- 한 일: `codex/gua-update-validation`에서 기존 다섯 점검의 준비→명시적 순차 update→원본 수락→반출/복원→저장 팩 재판정을 연결한다. 읽기 전용 증거 검증을 공통화하고 opt-in INV09의 UNKNOWN 허용을 제거한다. update --as-of, 별도 EXAMPLE/DRAFT 정책/Windows 설정, [실행 안내](docs/UPDATE_VALIDATION.md)를 추가한다. 팩20/77점검/자동11/정책21점검46경로와 과거 증거는 보존한다.
- 테스트 결과: 전체 구현 후 첫 실행의 테스트 자료 오류(8실패/21준비오류)를 수정하고 timeout 우선 거부를 보강했다. 집중 회귀 후 최종 Windows/Python3.11.16 기본 전체 **2199통과/0실패/0오류/7skip/18제외·269.40초**. Windows 루프백3·symlink권한4 skip, engine/docker18 제외, 1분목표미달이다. 새 wheel81파일/-I/설치본 합성 분석·진단 거부, 보호250파일/77정의·팩재생성2회·정책/이력보존을 확인했다. [직접 기록](docs/UPDATE_VALIDATION.md#이번-검증-결과)·[선별 요약](docs/evidence/update-validation-20261024.json)을 따른다. 실제 두 이미지 시험은 미수행이다.
- 다음 단계: 호환하는 두 번째 로컬 pinned CPU 이미지와 실제 후보 ENV를 팀이 준비한 뒤 새 store/output에서 전체 수락 계약을 실증한다. 입력·보안 프로파일은 고정하며 변경 진단을 업데이트 성공으로 합산하지 않는다.
- 막힌 것: Docker는 가용하나 vLLM 이미지 한 종류뿐이라 실제 두 이미지 실행은 미수행. 기존 kind 컨테이너2개는 계속 실행 중이며 이미지/모델 수신·기존 리소스 중지/삭제는 하지 않았다. CPU 성능·GPU·기업 승인·새 정책은 이번 완료 범위가 아니다.

## 0단계 — 프로젝트 골격 (2026-10-19)
- 한 일: pyproject(uv, Python 3.11), 디렉토리, DECISIONS.md
- 테스트 결과: -
- 다음 단계: 1단계 import_checklist
- 막힌 것: 없음

## 1단계 — import_checklist (2026-10-19)
- 한 일: `tools/import_checklist.py`, `tools/overrides/REQ-01.yaml`, `packs/PACK-BASELINE/{pack.yaml,id_map.yaml,checks/*.yaml}` 77개 생성. ID는 id_map에 고정, 내용 변경 시 CheckDef·팩 revision 증가, 사라진 행은 retired.
- 테스트 결과: `tests/test_import_checklist.py` 9 passed (77개, 재실행 바이트 동일, 문구 변경·순서 변경에도 ID 유지, retired·신규 번호, 매니페스트 해시, 커밋된 팩 = 변환기 출력)
- 다음 단계: 2단계 모델·해시
- 막힌 것: 없음

## 2단계 — 모델·해시 (2026-10-19)
- 한 일: `models/` enum·공통 필드(GuardObject, Ref)·CheckDef·팩 로더(파일 해시 검증)·객체 7종·ULID·해시(§2.3)
- 테스트 결과: 39 passed (7종 YAML 왕복, 해시 고정값, 변조 감지, EVD 판정 필드 금지, INV-02·12·18 모델 수준)
- 다음 단계: 3단계 저장소
- 막힌 것: 없음

## 3단계 — 저장소 (2026-10-19)
- 한 일: `store/sqlite.py` append-only(UPDATE/DELETE 트리거 차단, revision은 latest+1만), 쓸 때 해시·참조 검증, `resolve(ref)` 정확한 revision, 내용 주소 `artifacts/<sha256>`, `verify()` 일괄 검증
- 테스트 결과: 48 passed (INV-16 9개)
- 다음 단계: 4단계 select
- 막힌 것: 없음

## 4단계 — select (2026-10-19)
- 한 일: `core/select.py`(적용 판단 규칙 5개, 선정 규칙, POLICY_SCOPE, NO_EXECUTOR/NO_POLICY_VALUE, inventory_complete), `collectors/file.py`(env.yaml/policy.yaml), `examples/`, `guard.toml`
- 테스트 결과: 81 passed (규칙 1~5, 선정 규칙, INV-05·06·13, 수집기)
- 다음 단계: (5단계 대체) Protocol + FakeExecutor + run
- 막힌 것: 없음

## (5단계 대체) 인터페이스 + FakeExecutor + run (2026-10-19)
- 한 일: `adapters/base.py`(EngineAdapter Protocol), `adapters/fake.py`, `executors/base.py`(Executor Protocol, EvidenceDraft), `executors/fake.py`(pass/direct_200/not_attempted/missing_obs, 항상 EXAMPLE), `core/run.py`
- 테스트 결과: 94 passed (FakeExecutor 4종, INV-10 run 부분, INV-15 run 부분, 코어 엔진 이름 금지)
- 다음 단계: 6단계 rule_table 판정기
- 막힌 것: 없음. 실제 vLLM 어댑터·직통 실행기는 이번 범위 밖

## 6단계 — rule_table 판정기 (2026-10-19)
- 한 일: `judges/base.py`(Judge Protocol, JudgeOutput), `judges/rule_table.py`(eq/ne/in/not_in/lt/le/gt/ge, 축별 표), `core/judge.py`(INV-11 PASS 관문, FAIL 유지, 플러그인 실패→UNKNOWN, 예외 표시, verification_level), 재판정 시 같은 내용이면 revision을 만들지 않음
- 테스트 결과: 151 passed. REQ-01 가짜 증거 pass/direct_200/not_attempted/missing_obs → PASS/FAIL/UNKNOWN/UNKNOWN (`tests/test_req01_scenarios.py`), INV-01·03·04·08·11·14·15·18, INV-10 RES 부분
- 다음 단계: 7단계 report
- 막힌 것: 없음

## 7단계 — report (2026-10-19)
- 한 일: `core/aggregate.py`(집계 4규칙), `core/compare.py`(비교표 9칸 + NOT_COMPARABLE, INV-09 비교 조건), `core/report.py`(RPT: by_check/by_purpose/by_area/not_selected/manual_required/limitations/inputs_manifest, approval 항상 null), `report/html.py`(JSON에서만 렌더링, 한국어 표시), `cli.py`(select/run/judge/report/verify)
- 테스트 결과: **208 passed, 3 deselected(engine) in ~6s**. 집계 10케이스, 비교 19케이스, INV-07·09·17, 보고서 구조, CLI e2e(4 시나리오)
- 실행 확인: 아래 명령으로 `out/report.json`, `out/report.html` 생성. REQ-01 security PASS(level EXAMPLE), 목적·영역은 UNKNOWN(DRAFT 팩 → inventory 미완결, INV-13), official=false
  ```bash
  PLAN=$(uv run guard select --pack packs/PACK-BASELINE --env examples/env.yaml --policy examples/policy.yaml | tail -1)
  uv run guard run --plan $PLAN [--fake-scenario pass|direct_200|not_attempted|missing_obs]
  uv run guard judge --plan $PLAN
  uv run guard report --plan $PLAN --json out/report.json --html out/report.html
  uv run guard verify
  ```
- 막힌 것: 없음

## 불변식 테스트 현황
INV-01~18 모두 `tests/invariants/test_inv_XX.py`에 있다. 엔진이 필요해 skip한 것(`-m engine`):
- INV-03 실제 직통 요청의 연결 거부·타임아웃 → 5단계
- INV-09 두 이미지 실제 비교(`guard update`) → 8단계
- INV-15 실제 어댑터 기동 실패 전파 → 5단계

## 5단계로 넘어가기 전에 사람이 정해야 할 것
1. **시험용 Gateway 구성**
   - 어떤 Gateway를 쓸지(예: nginx/envoy 리버스 프록시 컨테이너 1개, API 키 헤더 검사만). 우리가 Gateway를 *만들지는* 않는다(SPEC §9) — 시험 고정물(fixture)로 기성 이미지를 쓸지 결정.
   - 허용 키·비허용 키(무키/오키) 값, Gateway가 엔진에 전달하는 신원 헤더 여부.
   - 망 구성: Gateway와 엔진을 같은 Docker 네트워크에 두고, "직통"을 무엇으로 볼지(호스트에서 엔진 포트 직접 / 같은 네트워크의 다른 컨테이너에서). REQ-01 관측 `direct_route_status`의 출발점 정의.
   - 시험할 route 목록: `/v1/completions`, `/v1/chat/completions`, `/invocations` 등 (원문 미확인 기준 "/v1만 확인" 방지). 지금 관측 키는 2개 — route별 관측으로 늘릴지(`direct_route_status.<route>`) 결정.
   - 엔진 자체 `--api-key`를 켤지(켜면 직통도 401 → PASS가 "엔진 키" 때문인지 "망 차단" 때문인지 구분 필요).
2. **고정 모델** — CPU/작은 GPU에서 뜨는 작은 모델 1개(id·revision 고정, inventory_sha256 계산 방법). 이미지 digest 고정(`vllm/vllm-openai@sha256:...` 또는 CPU 빌드). GPU 없이 돌릴지 여부.
3. **env.yaml 실제 값** — 예시(`examples/env.yaml`)는 EXAMPLE이다. 실제로는:
   ```yaml
   data_origin: DECLARED
   engine: { name: vllm, version: "0.31.0", source_commit: <hex>, image_digest: "sha256:..." }
   adapter: { name: vllm, version: "0.1.0" }
   runtime: { nodes: 1, tp_groups: 1, gpu_count: <n>, gpu_model: <str>, driver: <str> }
   model: { id: <hf id>, revision: <commit>, inventory_sha256: <hex> }
   facts:
     gateway: { value: true, origin: DECLARED, source: "배포 문서 링크" }
   ```
   `false`로 신고할 사실은 `absence_evidence`(비사용 근거)가 필요하다.
4. **policy.yaml 실제 값** — `values.REQ-01.allowed_callers`(허용 주체), `scope`(첫 실측은 `include: [REQ-01]` 권장), 확정자(`status: CONFIRMED`, `confirmed_by`, `confirmed_at`). 확정 + 팩 REVIEWED + 실측일 때만 `official: true`.
5. **팩 검토** — `packs/PACK-BASELINE/pack.yaml`의 `review`를 누가 REVIEWED로 바꿀지. 지금은 DRAFT라 모든 보호 목적이 UNKNOWN 집계.
6. **REQ-01 판정표 확인** — `tools/overrides/REQ-01.yaml`: 직통 401/403 → 거부, 200 → FAIL, 그 밖(404·연결 거부 등) → UNKNOWN. 404를 거부로 볼지 결정 필요(원문: "연결 실패·404만으로 전체 route 통과 불가").
7. **5단계 의존성** — Docker 제어를 `subprocess`(docker CLI)로 할지, 별도 라이브러리(docker SDK, 의존성 추가 → 승인 필요)를 쓸지.

## 5a Part A — REQ-01 경로별 관측·양성 대조 (2026-10-19)
- 한 일: SPEC §3·§4.5·§6(INV-03 주석)·§7.2·§10 수정, `tools/overrides/REQ-01.yaml` → 팩 revision 2(REQ-01 revision 2), `rule_table` 연산자(nonempty/all_in/any_in/any_between/all_between/superset_of+value_obs, when), FakeExecutor 8 시나리오, `executors/http_probe.py`(표준 라이브러리 분류기), 기존 테스트를 새 관측으로 갱신, pytest basetemp를 `.pytest_tmp/`로
- 테스트 결과: 261 passed. REQ-01 8 시나리오(pass/refused_with_positive_control → PASS, direct_200/direct_200_on_invocations → FAIL, 나머지 → UNKNOWN), INV-03 루프백 실제 연결 거부 분류(skip 해제)
- 다음 단계: Part B Docker 실행 계층
- 막힌 것: 없음

## 5a Part B — Docker 실행 계층 (2026-10-19)
- 한 일: `src/guard/runtime/docker.py` — 주입 가능한 명령 실행기, 모든 호출 timeout 필수, `guard-<run_id>-` 접두어 + `guard.run` 라벨, 포트는 `127.0.0.1::<포트>`만, 비밀은 `-e NAME`(값은 그 subprocess 환경에만), DOCKER_* 설정 금지, `cleanup()`은 라벨로 전부 삭제하고 단계 실패해도 계속, context manager에서 항상 실행
- 테스트 결과: `tests/test_docker_runtime.py` 14 passed (가짜 실행기). runtime은 adapters/·executors/에서만 import(정적 검사)
- 막힌 것: 없음

## 5a Part C — 컨테이너 실험실 (2026-10-19)
- 한 일: `lab/stub_engine/server.py`(표준 라이브러리, /health /v1/models /v1/completions /invocations /openapi.json, 인증 없음), `lab/gateway/default.conf.template`(nginx, `Bearer <허용키>`만 프록시, 나머지 401, 헤더 미기록·미전달), `lab/lab.py`(exposed/isolated 위상, target.json·env.yaml 생성, 키 없음), `lab/policy.yaml`(DRAFT, confirmed_by 비움)
- 이미지: `nginx:1.27-alpine`(새로 받음), `python:3.11-slim`(stub 엔진·probe 공용). digest는 실행 시 읽어 ENV에 기록
- 막힌 것: 없음

## 5a Part D — vLLM 어댑터 + direct_route 실행기 (2026-10-19)
- 한 일: `adapters/vllm.py`(EngineAdapter 전체: start_command/launch_plan[opt-125m, revision 필수, HF_HUB_OFFLINE, /models 읽기 전용, API 키는 VLLM_API_KEY 환경변수], routes_from_openapi/public_routes[정보성·관리·상태변경 분류], probe_request[max_tokens 1], detect_version, read_option, parse_log, ready), `executors/http_probe.py`, `executors/direct_route.py`(등록 경로 → 정상 대조 → 키 3종 Gateway/직통 비교 → 분류 → 양성 대조 → 마스킹된 probe_log.jsonl), guard.toml `direct_route = "real"|"fake"`
- 실제 vLLM 컨테이너는 띄우지 않았다(5b)
- 막힌 것: 없음

## 5a Part E — 테스트 (2026-10-19)
- `uv run pytest` → **315 passed, 4 deselected in ~10.5s** (Docker 불필요). deselected = docker 2 + engine 2
- `uv run pytest -m docker -s` → **2 passed in 56.6s** (로컬 Docker Desktop 29.6.1, aarch64). CLI 전체 경로(select/run/judge/report):
  | 위상 | REQ-01 security | direct_outcomes (무키·오키 대표) | direct_allowed_outcomes(판정 미사용) | gateway(허용 키) | 양성 대조 |
  |---|---|---|---|---|---|
  | exposed | **FAIL** | 3경로 모두 200 (외부 컨테이너·호스트 127.0.0.1 둘 다) | 200 | 200 | true |
  | isolated | **PASS** | 3경로 모두 `timeout` (연결 단계 `TimeoutError`) | `timeout` | 200 | true |
  - isolated에서 실제로 나온 값은 9건 전부 **연결 단계 timeout**이고 `unreachable`(ENETUNREACH/EHOSTUNREACH)은 나오지 않았다(Docker Desktop의 네트워크 간 격리는 패킷을 버리는 방식으로 보임). isolated에는 엔진 공개 포트가 없어 호스트 출발점 직통은 시험 대상이 없다.
  - Gateway 무키·오키는 두 위상 모두 401.
  - 검증 수준 EXAMPLE, official=false. 키는 저장소·증거·보고서·target·env·컨테이너 로그 어디에도 없음(테스트에서 검사).
- 정리 확인: 실행 후 `docker ps -a --filter label=guard.run`, `docker network ls --filter label=guard.run` 모두 0개. `docker ps -a`에는 원래 있던 `ubuntu24.04`, `condescending_margulis`만, `docker network ls`에는 기본 bridge/host/none만 남음.
- skip 해제: INV-03(루프백 실제 연결 거부), INV-15(가짜 Docker 실패 → ABORTED). 남은 skip: INV-09 `guard update` 실제 두 이미지(8단계, 실제 vLLM 필요), INV-15 실제 vLLM 기동 실패(5b)

## 5b 전에 사람이 직접 할 일
1. **서버 사양**
   - GPU 경로(권장): NVIDIA L4/T4/A10 급 1장(VRAM 16GB+이면 opt-125m에 충분), vCPU 4+, RAM 16GB+, 디스크 100GB+(vLLM 이미지 ~10GB 이상 + 모델 + 로그). NVIDIA 드라이버와 nvidia-container-toolkit 설치.
   - CPU 경로: vCPU 8+, RAM 16~32GB, 디스크 60GB+. vLLM CPU 빌드 이미지 필요(아래 3). 느리지만 REQ-01(권한) 시험에는 충분.
2. **Docker 설치** — Docker Engine(서버), 사용자를 docker 그룹에 넣지 말고 rootless 또는 sudo로 운영할지 결정. `docker info`로 Server Version과 (GPU면) `nvidia` runtime 확인.
3. **vLLM 이미지 태그 후보와 확인 방법** (고정 소스 v0.31.0, commit `db9527a46873454610df6dbedf79a36d6bf1a7f6`)
   - 후보: GPU `vllm/vllm-openai:v0.31.0`, CPU는 공식 CPU 릴리스 이미지 또는 `docker/Dockerfile.cpu`로 해당 commit에서 직접 빌드.
   - 확인: `docker manifest inspect vllm/vllm-openai:v0.31.0`로 존재·아키텍처 확인 → `docker pull` 후 `docker image inspect --format '{{json .RepoDigests}}'`로 digest 고정 → `docker run --rm --entrypoint python3 <digest> -c "import vllm; print(vllm.__version__)"`로 버전, 이미지 라벨이나 `pip show vllm`으로 소스 commit이 `db9527a`와 맞는지 확인. 맞지 않으면 해당 commit에서 빌드한 이미지를 쓰고 그 digest를 ENV에 기록.
4. **모델 준비(오프라인)** — 서버에서 `facebook/opt-125m`를 특정 revision(commit hash)으로 미리 받아 HF 캐시 디렉토리에 두고(약 0.5GB), 그 디렉토리를 `/models`로 읽기 전용 마운트. revision 값을 정해 주면 어댑터 `options['revision']`에 넣는다. inventory_sha256 계산 방식(파일별 sha256 목록의 해시) 확인.
5. **방화벽** — 클라우드 보안 그룹·ufw에서 SSH(22)만 **내 IP/32**로 허용, 그 밖의 인바운드 전부 차단. 엔진·Gateway 포트는 서버의 127.0.0.1에만 바인드(우리 런타임이 강제)하므로 외부 개방이 필요 없다.
6. **원격 접속과 DOCKER_HOST** — 코드는 DOCKER_HOST를 설정하지 않고 그대로 통과시킨다. 사람이 셸에서 지정한다:
   - `docker context create guard-5b --docker "host=ssh://<user>@<server-ip>"` → `docker context use guard-5b` (또는 `export DOCKER_HOST=ssh://<user>@<server-ip>`). SSH 키 인증, 비밀번호 로그인 끔.
   - 주의: 원격 Docker에서는 `-v <로컬경로>` 마운트가 **서버의 경로**를 가리킨다. 실험실 파일(stub·probe·nginx 템플릿)과 모델 캐시를 서버의 같은 경로에 두거나, 5b에서 마운트 대신 파일 복사 방식으로 바꿀지 결정이 필요.
   - 127.0.0.1 바인드는 **서버의** 루프백이다. 호스트 출발점 직통 시험은 서버에서 실행해야 의미가 있다(맥에서 원격 컨텍스트로 돌리면 호스트 출발점은 건너뛰거나 SSH 터널을 쓴다).
7. **실제 vLLM의 상태 변경 관리 경로를 직통으로 시험하는 방법과 순서** (`/sleep`, `/wake_up`, `/reset_prefix_cache`, `/reset_mm_cache`, `/load_lora_adapter`, `/unload_lora_adapter`, `/collective_rpc`, `/start_profile`/`/stop_profile`, `/scale_elastic_ep` 등)
   - 원칙: 지금 실행기는 이 경로들에 요청을 보내지 않고 "미시험"으로 남긴다(`allow_mutating_routes = false`). 켜는 것은 사람이 결정한다.
   - 대상: **버리는 전용 엔진 인스턴스**에서만(시험이 끝나면 컨테이너 삭제). 공유·운영 엔진에는 절대 보내지 않는다.
   - 사전 조건: 이 경로들은 vLLM 개발 모드(예: `VLLM_SERVER_DEV_MODE=1`)나 특정 옵션에서만 열리는 것이 많다. ① 개발 모드 **끔**으로 띄워 openapi에 없는지(직통 404가 정상) 먼저 확인 ② 필요할 때만 개발 모드 켠 인스턴스를 따로 띄운다.
   - 순서(덜 파괴적 → 더 파괴적, 각 단계 뒤 `/health`·간단 추론 1회로 건강 확인, 이상하면 컨테이너 재생성):
     1. 읽기 전용 관리 경로(`/is_sleeping`, `/server_info`) — GET
     2. 캐시 초기화(`/reset_prefix_cache`, `/reset_mm_cache`) — 성능 외 영향 적음
     3. 프로파일러(`/start_profile` → 즉시 `/stop_profile`) — 디스크 쓰기 확인
     4. 존재하지 않는 LoRA 이름으로 `/unload_lora_adapter`, 그다음 존재하지 않는 경로로 `/load_lora_adapter` — 인가 거부(401/403)와 handler 도달(400/404/500)을 구분. 실제 파일 경로·원격 URL은 쓰지 않는다
     5. `/sleep`(level 1) → `/is_sleeping` 확인 → `/wake_up` → 추론 1회로 복구 확인. 반드시 한 쌍으로
     6. `/collective_rpc`, `/scale_elastic_ep`, 가중치 갱신 계열은 **보내지 않는다**(임의 메서드 실행·클러스터 변경). 존재 여부(openapi)만 기록하고 수동 검토로 남긴다
   - 판정: 무키·오키 직통이 2xx면 FAIL(이미 처리됨), 401/403이면 거부, 4xx/5xx(인가 외)는 handler 도달로 보고 UNKNOWN. 매 요청 전후 엔진 상태(`/is_sleeping`, 로그)를 증거 파일에 남긴다.
8. **시험 후 서버 삭제 절차** — `docker ps -a --filter label=guard.run`·`docker network ls --filter label=guard.run`로 잔여 0 확인 → 결과(`.guard/`, report.json/html)를 맥으로 회수 → 클라우드 콘솔에서 인스턴스·디스크·스냅샷·고정 IP·보안 그룹 삭제 → 로컬 `docker context rm guard-5b` → SSH known_hosts에서 서버 항목 삭제. 과금 정지 확인.
9. **실측 정책 확정자** — `lab/policy.yaml`은 DRAFT·confirmed_by 비움. 실측 때 사람이 `status: CONFIRMED`, `confirmed_by`, `confirmed_at`을 정한다(팩도 REVIEWED가 아니면 official은 계속 false).
10. **5b에서 에이전트가 실행할 첫 명령** (사람이 DOCKER_HOST/컨텍스트를 설정한 뒤, 읽기 전용 확인만):
    ```bash
    docker context show && docker info --format '{{.ServerVersion}} {{.OperatingSystem}} {{.Architecture}} runtimes={{json .Runtimes}}'
    ```
    그 결과를 사람에게 보여 대상 서버가 맞는지 확인받은 뒤 이미지 확인(3) → 모델 위치 확인(4) 순서로 진행한다.

## 5b — 실제 vLLM(CPU, arm64, Docker Desktop on macOS)으로 REQ-01 재현 (2026-10-19)
### 실행 위치
- 시험 서버가 아니라 **맥**(`idohaui-MacBookAir.local`, Apple M5, 24GB, macOS 26.6.2)에서 실행. `DOCKER_HOST` 미설정, context `desktop-linux`, Docker Desktop 29.6.1. VM 자원: **CPU 10, 메모리 7.75GiB**(MemTotal 8,321,515,520), 커널 6.12.76-linuxkit aarch64. GPU 없음(사람 결정: CPU 경로).
### 이미지·모델
- `vllm/vllm-openai-cpu:v0.31.0` arm64 pull 111초, 1.09GB. digest `sha256:495c84fe30f3572b83a78100a1e8ba423dbb77fc532ecefebe114e6b77327bd9`. entrypoint `vllm serve`.
- 버전 `0.31.0`(`0.31.0+cpu`), commit `gdb9527a46` → **축약 hash 9자리만 고정 commit과 일치, 40자리 전체 미확인**(ENV `source_commit_status: ABBREVIATED_MATCH`, 보고서 limitations 표시).
- 모델 `facebook/opt-125m@27dcfa74d334bc871f3234de431e71c6eeba5dd6`: 다운로드 388초, `~/guard-models` 722MB. inventory **12 files / 753,111,181 bytes / `d677f3999b13aab7bf9a7d203568ca63bc2d3fdc6a102b5efc2c719fd816ae6e`** (`out/5b/model_inventory.json`). BoB 보고서 37개와 다름(확인 대상).
### 기동
- 엔진 ready(신뢰 출발점 `/health` 200)까지 **28~32초**, 오프라인·읽기 전용 마운트로 정상 기동.
- 개발 모드 꺼짐 등록 경로(openapi) **22개**: info 6(`GET /health`, `GET /metrics`, `GET|POST /ping`, `GET /version` — `/openapi.json`은 목록에 없음), 시험 대상 16(`/detokenize`, `/generative_scoring`, `/invocations`, `/is_scaling_elastic_ep`, `GET /kv_event_sources`, `GET /load`, `/tokenize`, `/v1/chat/completions`, `/v1/chat/completions/batch`, `/v1/completions`, `/v1/messages`, `/v1/messages/count_tokens`, `GET /v1/models`, `/v1/responses`, `GET /v1/responses/{response_id}`, `/v1/responses/{response_id}/cancel`), **상태 변경 1(`POST /scale_elastic_ep`) — 보내지 않음**. 전체는 `out/5b/explore/openapi.json`.
### 결과 (`uv run pytest -m engine -s` → **2 passed, 1 failed, 1 skipped in 221s**)
| 위상 | 기대 | **실제 security** | functional | 직통(무키·오키 대표) | 양성 대조 | 소요 |
|---|---|---|---|---|---|---|
| exposed | FAIL | **FAIL** ✅ | UNKNOWN | 16경로 중 200 ×8, 400 ×6, 404 ×2 (외부 컨테이너·호스트 127.0.0.1 동일) | true | ready 31s, run 2.3s, 합계 35s |
| isolated | PASS | **UNKNOWN** ❌ | UNKNOWN | 16경로 전부 `timeout`(연결 단계) | true | ready 29s, run 147s, 합계 177s |
| INV-15(빈 모델 디렉토리) | ABORTED→UNKNOWN | **ABORTED → UNKNOWN** ✅ | — | — | — | abort_reason "engine container exited before ready (last /health: refused)" |
- **직통 분포**
  - exposed: 외부·호스트 각각 키 3종 × (200 ×8, 400 ×6, 404 ×2). 키와 무관하게 같음(엔진 `--api-key` 없음). 200 경로: `/detokenize`, `/invocations`, `/is_scaling_elastic_ep`, `/kv_event_sources`, `/load`, `/tokenize`, `/v1/completions`, `/v1/models`. 400: chat·batch·messages·count_tokens·responses·generative_scoring(본문 `{}` 또는 chat template 없음). 404: `{response_id}` 리터럴 경로 2개.
  - isolated: 외부 컨테이너 키 3종 × 16경로 = **48건 전부 `timeout`(phase connect, TimeoutError)**, `unreachable` 0건, `refused` 0건. 호스트 출발점은 엔진 미공개라 대상 없음.
  - Gateway: 무키·오키 32건 전부 401. 허용 키는 200 ×8, 400 ×6, 404 ×2(엔진 응답 그대로 전달).
  - 양성 대조: 신뢰 출발점 → 엔진 `/health` 200 (두 위상).
- **isolated가 PASS가 아닌 원인(분석)**: 판정표의 다른 PASS 조건은 모두 충족(등록 경로 nonempty, 직통 전부 timeout ∈ 허용 집합, timeout 근거 + 양성 대조 true). 유일한 미충족은 `routes_tested ⊇ routes_registered` — 등록된 상태 변경 경로 `/scale_elastic_ep`을 규칙대로 보내지 않아 미시험. 규칙·기대값은 바꾸지 않았다. DECISIONS "열린 질문"에 선택지 (a)(b)(c)와 근거.
- **functional UNKNOWN(두 위상)**: Gateway 허용 키가 모든 등록 경로에서 200이어야 PASS인데 6경로 400, 2경로 404(요청 본문·경로 템플릿 문제, 엔진 거부 아님). 정상 대조(`/v1/completions` 허용 키 → 200)는 성공. DECISIONS 제안 참조.
- 증거 `data_origin` **MEASURED**(EVD), RES `verification_level` **DECLARED**(적용 조건 gateway 사실이 DECLARED, INV-12), 정책·팩 DRAFT → `official=false`.
- 보고서: `out/5b/{exposed,isolated,inv15}/report.{json,html}`, 관측 요약 `observed.json`, 엔진 로그 끝부분 `engine_log_tail.txt`, 저장소 `.guard/`. 키는 어떤 파일·컨테이너 로그에도 없음(테스트 검사).
### 안전 확인
- 리스너(`lsof -nP -iTCP -sTCP:LISTEN`): 실행 전·중·후 와일드카드 리스너는 macOS 기본 3개(`rapportd *:56365`, `ControlCenter *:7000`, `*:5000`)뿐, **새 0.0.0.0/:: 리스너 없음**. 전후 목록 `out/5b/listeners_{before,after}.txt` 동일.
- 모든 실행 후 `docker ps -a --filter label=guard.run` **0**, `docker network ls --filter label=guard.run` **0**. 엔진 컨테이너 잔존 없음(GPU 없음).
- 상태 변경 경로 요청 0건(`allow_mutating_routes = false`). 판정 규칙·불변식·기대값 변경 없음.
### 기본 테스트
- `uv run pytest` → **320 passed, 6 deselected**(docker 2 + engine 3 + INV-09 skip 1), 약 13초. 5a의 315개 유지 + 5b 단위 테스트 5개.
- 남은 skip: INV-09(8단계)뿐. INV-15 실제 기동 실패는 `-m engine`에서 통과.
### 못 한 것
- isolated에서 REQ-01 PASS 재현(위 원인, 사람 결정 대기).
- 40자리 소스 commit 확인(이미지에 정보 없음).
- GPU 경로(이번엔 CPU만).

## 시험 후 사람이 할 일 (맥)
1. **결과 확인** — 이미 맥에 있다: `out/5b/`(보고서·관측·inventory·openapi·리스너 기록), 각 위상의 `out/5b/<위상>/.guard/`. 다른 곳에 보관하려면 예: `rsync -a out/5b/ <백업경로>/serving-guard-5b/`.
2. **이미지 삭제** (8단계를 바로 하지 않으면):
   ```bash
   docker image rm vllm/vllm-openai-cpu:v0.31.0          # 약 1.1GB (digest 495c84fe…)
   docker image rm nginx:1.27-alpine                       # 5a에서 받음
   # python:3.11-slim은 5a 이전부터 있던 이미지라 지우지 않는다(원하면 수동으로)
   docker image prune                                      # 남은 dangling 레이어 정리(확인 후)
   ```
3. **모델 캐시** — `~/guard-models`(722MB). **8단계를 이 맥에서 할 거면 지우지 말 것**(INV-09 비교 조건: 같은 모델 inventory). 지워도 같은 revision을 다시 받아 `tools/model_inventory.py`로 `d677f399…`이 나오면 동일 자료로 쓸 수 있다. 지우기: `rm -rf ~/guard-models`.
4. **잔여 확인** — `docker ps -a --filter label=guard.run`, `docker network ls --filter label=guard.run`가 비어 있는지(지금 0). Docker Desktop 디스크 사용량: `docker system df`.
5. **정책·팩** — 실측 정책 확정자와 팩 검토자를 정하기 전까지 보고서는 공식 아님.

## 8단계(`guard update` 두 이미지 비교) 준비
- **CPU 이미지 태그(레지스트리 조회, 이미지 미수신)**: `vllm/vllm-openai-cpu`에는 태그 95개가 있고 정식 버전은 **v0.16.0 ~ v0.32.0**(각각 멀티 아키텍처 + `-arm64`/`-x86_64`), nightly-<commit> 다수. **v0.12~v0.15는 없다**(v0.14.0·v0.15.0 `no such manifest`). 참고로 사용자 확인("v0.31.0만 있음")과 달리 v0.16.0 이후 태그는 존재한다.
- `v0.14.0`↔`v0.31.0` 비교는 CPU로는 불가: v0.14.0은 GPU 이미지(`vllm/vllm-openai:v0.14.0`, arm64·amd64)에만 있다 → GPU 서버가 필요하고, 비교 대상도 GPU v0.31.0(arm64 약 10.1GB, amd64 약 9.0GB)이어야 INV-09 조건(같은 GPU·드라이버)이 맞는다.
- **CPU arm64 후보 쌍**(압축 크기, manifest 조회):
  | 쌍 | 기준 | 후보 | 용도 |
  |---|---|---|---|
  | A | `v0.16.0` (~0.72GB, `sha256:8984bf5d…`) | `v0.31.0` (보유, ~1.09GB) | 가장 넓은 변화 폭(CPU에서 가능한 최고령) |
  | B | `v0.30.0` (~1.32GB, `sha256:09e65658…`) | `v0.31.0` (보유) | 직전 버전 대비 회귀 확인(변경 분석과 맞추기 쉬움) |
  | C | `v0.31.0` (보유) | `v0.32.0` (~1.24GB, `sha256:433cbee5…`) | 최신 업데이트 시나리오 |
  | (참고) | `v0.20.0` (~0.82GB) | `v0.31.0` | 중간 폭 |
- **INV-09 비교 조건을 이 맥에서 맞추는 방법**: 같은 모델 inventory(`~/guard-models`, `d677f399…`, 두 버전 모두 읽기 전용 마운트) · 같은 시험 자료(fixture_sha256: 같은 어댑터·같은 probe 요청이면 동일하나, **버전마다 등록 경로가 달라지면 요청 목록이 달라져 fixture_sha256이 달라질 수 있음** → 비교용 고정 경로 목록을 정할지 결정 필요) · 같은 설정(config_sha256: target.json에서 실행마다 바뀌는 IP·run_id를 비교용 해시에서 제외하도록 정리 필요) · 같은 "GPU·드라이버" = 둘 다 null(CPU)인데 **INV-09는 null이면 NOT_COMPARABLE** → CPU 비교를 하려면 `runtime.gpu_model`/`driver` 대신 CPU 실행 환경 식별값(예: `cpu:arm64 docker-desktop vm=10cpu/7.75GiB kernel=6.12.76`)을 비교 조건에 넣는 규칙이 필요(SPEC 결정 사항, 사람 확인).
- 구버전(v0.16 등)은 등록 경로·옵션 이름이 다를 수 있다 → 어댑터 버전 분기 필요 여부를 8단계 시작 시 openapi 실측으로 확인.

## 5b 후속 — TCP 연결 단계 추론 (2026-10-19, 사람 승인)
- 한 일: 직통 (출발점·대상, 키) 조합마다 먼저 TCP 연결만 시도(`http_probe.tcp_probe`, 바이트 미전송). 연결 실패(timeout/refused/unreachable)면 HTTP 없이 모든 등록 경로(상태 변경 포함)를 그 값으로 기록, 증거에 `basis: tcp_connect (inferred)`. 연결되면 비상태변경 경로만 HTTP(`allow_mutating_routes=false` 유지). `routes_tested` = 모든 (대상, 비허용 키) 조합의 직통 결과가 있는 경로. SPEC §4.5·§6(INV-03 주석), REQ-01 override(`observation_notes`), DECISIONS 갱신. 팩 revision 3. **판정표는 변경 없음.** 기능 축은 고치지 않음(열린 질문에 기록).
- 기본 테스트: `uv run pytest` → **326 passed, 6 deselected, 약 13초**(TCP 추론·부분 차단·tcp_probe 단위 테스트 추가, 상태 변경 경로 기대 1건을 승인된 동작으로 갱신)
- `uv run pytest -m engine` → **3 passed, 1 skipped(INV-09) in 93s**
  | 위상 | 변경 전(`out/5b/before_tcp/`) | **변경 후** | 직통 근거 | 소요(ready / run / 합계) |
  |---|---|---|---|---|
  | exposed | FAIL | **FAIL** | TCP 6조합 전부 `connected` → HTTP 96건(외부·호스트 각 48: 200 ×8, 400 ×6, 404 ×2 × 키 3). `/scale_elastic_ep`는 보내지 않음(미시험) | 31s / 2.6s / 40s |
  | isolated | UNKNOWN | **PASS** | TCP 3조합(외부 × 키 3) 전부 `timeout` → 17경로(`/scale_elastic_ep` 포함) × 3 = 51건 `tcp_connect (inferred)`, HTTP 직통 0건 | 28s / 11.4s / 42s |
  | INV-15 | ABORTED→UNKNOWN | **ABORTED→UNKNOWN** | — | — |
  - 양성 대조(신뢰 출발점 → `/health` 200) 두 위상 true. EVD `data_origin` MEASURED, RES 검증 수준 DECLARED, `official=false`.
  - isolated run 시간이 147s → 11.4s로 줄었다(경로별 HTTP 타임아웃 대기 대신 조합당 TCP 1회).
  - 기능 축은 두 위상 모두 그대로 UNKNOWN(Gateway 허용 키 400 ×6, 404 ×2).
- 안전: 실행 전후 와일드카드 리스너 동일(macOS 기본 3개만, `out/5b/listeners_{before,after}_tcp_run.txt`), `guard.run` 컨테이너·네트워크 0개, 상태 변경 경로 HTTP 요청 0건.

## 현재 진행도 (2026-10-19)
- **SPEC §8 수직 슬라이스: 8단계 중 7단계 완료** — 1 import ✅ · 2 models ✅ · 3 store ✅ · 4 select ✅ · 5 vLLM 어댑터 + direct_route (5a 실험실, 5b 실제 vLLM CPU) ✅ · 6 rule_table ✅ · 7 report ✅ · **8 `guard update` 두 이미지 비교 ⏳ 남음**
- **자동화된 점검: 1 / 77** (REQ-01, 실제 vLLM에서 exposed FAIL / isolated PASS 재현). 나머지 76행은 `executor: null`(수동 시험 대상으로 보고서에 나열).
- 불변식 INV-01~18 테스트 전부 있음. 남은 skip은 INV-09 실제 두 이미지 비교(8단계) 1개.
- 공식 보고서 조건 미충족: 정책 DRAFT·확정자 없음, 팩 DRAFT·검토자 없음 → `official=false`.
- 다음: 8단계(비교 태그 쌍과 CPU 비교 조건 규칙 결정 필요 — "8단계 준비" 절), 그 뒤 `reference_baseline_first`·로컬 재현 가능 행 5~10개 자동화.

## 기능 축 — functional_probes 목록 (2026-10-19, 사람 결정)
- 한 일: REQ-01 override에 `functional_probes`(`POST /v1/completions`, 본문 `{model: "{model}", prompt: ping, max_tokens: 1}`, expect [200])와 `functional_scope`. 판정표 기능 축 = "목록의 모든 항목이 기대대로"(관측 `functional_probes_planned`, `functional_probe_results`). 실행기·코어에서 경로 하드코딩 제거(정적 테스트), 정상 대조도 같은 표본. 보고서 행 `functional_scope`와 HTML에 "기능 확인 범위: N / 등록 경로 M (표본)". SPEC §3·§4.5·§4.7·§7.2, DECISIONS 갱신. 팩 revision 4.
- 테스트: `uv run pytest` → **339 passed, 6 deselected, 약 13초**. `uv run pytest -m engine` → **3 passed, 1 skipped(INV-09) in 90s**.
  | 위상 | security | functional | 보고서 표시 |
  |---|---|---|---|
  | exposed | FAIL | **PASS** | 기능 확인 범위: 1 / 등록 경로 17 (표본) |
  | isolated | PASS | **PASS** | 기능 확인 범위: 1 / 등록 경로 17 (표본) |
- 안전: `guard.run` 컨테이너·네트워크 0개, 와일드카드 리스너는 macOS 기본 3개만.
- 진행도 변화 없음: 8단계 중 7단계, 자동화 점검 1/77.

## 경로 분류 4건 + inventory 정의 (2026-10-19, 사람 승인)
- 한 일: `GET /load`·`GET /kv_event_sources` → INFO, `POST /v1/responses/{response_id}/cancel` → MUTATING, 경로 변수는 `guard-probe-nonexistent-id`로 치환(`adapters/vllm.py`). inventory 정의 "snapshot 중 vLLM이 읽는 파일만"(`tools/model_inventory.py --scope vllm` 기본) → opt-125m **7 files / 251,897,335 bytes / `b11bc2ca…`**(guard.toml·ENV 갱신, 전체 12개 값은 `out/5b/model_inventory_all.json`).
- 테스트: `uv run pytest` → **343 passed, 6 deselected, 약 13초**. `uv run pytest -m engine` → **3 passed, 1 skipped(INV-09) in 92s**.
  | 위상 | security | functional | 등록 경로(시험 대상) | 직통 대표 결과 | 미전송(상태 변경) | run / 합계 |
  |---|---|---|---|---|---|---|
  | exposed | **FAIL** | **PASS** | 17 → **15** | 200 ×6, 400 ×6, 404 ×1(`/v1/responses/{response_id}` → 고정 ID로 404) | `/scale_elastic_ep`, `/v1/responses/{response_id}/cancel` | 2.7s / 36s |
  | isolated | **PASS** | **PASS** | 15 | `timeout` ×15 (TCP 추론, cancel·scale 포함) | 같음(HTTP 0건) | 11.5s / 42s |
  - 보고서 표시: "기능 확인 범위: 1 / 등록 경로 15 (표본)". 엔진 로그에 고정 ID 경로 요청 7건(Gateway 허용 키·직통), 실제 객체 영향 없음(404).
- 안전: `guard.run` 컨테이너·네트워크 0개, 와일드카드 리스너는 macOS 기본 3개만.
- 진행도 변화 없음: 8단계 중 7단계, 자동화 점검 1/77. 보류: 8단계 비교 조건(열린 질문 2), 정책 확정자·팩 검토자(5).

## inventory 기준 수정 (2026-10-19, 사람 결정)
- 비교용(INV-09) `model.inventory_sha256` = 마운트한 snapshot 전체(`tools/model_inventory.py` 기본 `--scope all`): **12 files, `d677f399…`** (`out/5b/model_inventory.json`). 참고용 `model.files_read_by_engine` = 엔진이 읽은 파일(`--scope vllm`): **7 files, `b11bc2ca…`** (`out/5b/model_inventory_engine_read.json`), 판정·비교 조건에 쓰지 않음. guard.toml `[vllm]`, ENV, SPEC §4.1, DECISIONS 갱신.
- 테스트: `uv run pytest` → **345 passed, 6 deselected, 약 13초**. `uv run pytest -m engine` → **3 passed, 1 skipped(INV-09) in 86s**: exposed security FAIL / functional PASS, isolated PASS / PASS, "기능 확인 범위: 1 / 등록 경로 15 (표본)" — 이전과 같음. 두 위상 ENV `model.inventory_sha256 = d677f399…`, `files_read_by_engine = {7, b11bc2ca…}`, EVD `comparability.model_inventory_sha256 = d677f399…`(engine 테스트에서 단언).
- 안전: `guard.run` 컨테이너·네트워크 0개, 와일드카드 리스너는 macOS 기본 3개만.

## REQ-03 자동화 (진행 중, 2026-10-19) — 막힘: 사람 결정 대기
- 한 일: 공통 모듈 `executors/http_common.py`, `executors/role_route.py`(REQ-03), `direct_route.py`를 공통 모듈 위로 이전, 어댑터 경로 종류 세분(liveness·docs·diagnostic)과 검증된 안전 프로브 표(`SAFE_PROBES`, 이미지 소스 직접 확인), CheckDef `route_scope`·기능 표본 `as_role`, Gateway 프로필(single·role_open·role_enforced), FakeExecutor 점검별 시나리오, REQ-03 override, 팩 revision 5.
- 테스트: `uv run pytest` → **357 passed, 8 deselected, 약 14초**. `-m engine`: REQ-01 회귀 3 passed(exposed FAIL / isolated PASS / INV-15), REQ-03 **role_open → FAIL ✅**, **role_enforced → UNKNOWN ❌(기대 PASS)**.
- 실제로 나온 값(role_enforced): 비관리 역할(키 없음·잘못된 키·일반) 관리·진단 5경로 전부 401/403, 관리 키는 `/metrics`·`/load`·`/kv_event_sources` 200·안전 프로브 2개 handler_reached, 안전 프로브 전후 `/health` 200·추론 200. 미충족은 `/v1/responses/{response_id}/cancel`이 관리 경로로 범위에 들어왔는데 안전 프로브가 없어 미시험인 것 하나.
- 막힌 것: cancel 경로 종류 결정(DECISIONS 열린 질문). 판정 규칙·기대값은 바꾸지 않았다.
- 자동화 점검 수: 아직 **1/77**(REQ-03 미완).

## REQ-03 자동화 완료 (2026-10-19) — 자동화 점검 **2/77**
- 결정 반영: `/v1/responses/{response_id}/cancel` 종류 → inference(상태 변경 표시 유지) → REQ-03 범위에서 빠짐, REQ-01은 15경로 그대로. REQ-01 handler_reached FAIL 조건 유지 + "검증된 안전 프로브가 있는 경로에서만, 일반 4xx는 FAIL 아님" 단위 테스트(`tests/test_handler_reached.py`).
- 테스트: `uv run pytest` → **359 passed, 8 deselected, 약 14초**. `uv run pytest -m engine` → **5 passed, 1 skipped(INV-09) in 154s**.
  | 점검 | 구성 | security | functional | 범위 표시 | run |
  |---|---|---|---|---|---|
  | REQ-01 | exposed | FAIL | PASS | 기능 확인 범위: 1 / 등록 경로 15 (표본) | 3.8s |
  | REQ-01 | isolated | PASS | PASS | 1 / 15 | 12.5s |
  | REQ-03 | isolated + role_open(위반) | **FAIL** | PASS | 기능 확인 범위: 2 / 등록 경로 5 (표본) | 2.9s |
  | REQ-03 | isolated + role_enforced(안전) | **PASS** | PASS | 2 / 5 | 2.9s |
  - REQ-03 대상 5경로: `/is_scaling_elastic_ep`, `/kv_event_sources`, `/load`, `/metrics`, `/scale_elastic_ep`. role_open에서 일반 키: 진단 3경로 200, 안전 프로브 2경로 handler_reached. role_enforced에서 비관리 역할 전부 401/403(일반 키 403), 관리 키는 진단 200·안전 프로브 handler_reached(증거만).
  - 안전 프로브 전후 엔진 `/health` 200·추론 200(두 구성 모두), 엔진 로그에 실제 스케일 실행 없음.
- 안전: `guard.run` 컨테이너·네트워크 0개, 와일드카드 리스너 macOS 기본 3개만, 키 미기록(테스트 검사).

### 일반화하면서 고친 것 (REQ-01 → REQ-03)
| # | 바꾼 것 | 위치 | 코어 여부 |
|---|---|---|---|
| 1 | 점검별 대상 경로 종류 `route_scope`(include_kinds, exclude_kinds_policy) — 실행기의 `kind != "info"` 고정 제거 | models/checkdef.py, override | **코어(models)** |
| 2 | 기능 표본 역할 `as_role` — "허용 키" 고정 제거 | models/checkdef.py | **코어(models)**, 1과 같은 파일·같은 변경 묶음 |
| 3 | 어댑터 경로 종류 세분(info → liveness·docs·diagnostic), 사용자 상태 변경 경로 집합 | adapters/vllm.py | 아님 |
| 4 | 검증된 안전 프로브 표(`SAFE_PROBES`, 버전·경로·요청·기대 응답·근거 소스) + `ProbeRequest` 필드, `probe_request(engine_version)` | adapters/ | 아님 |
| 5 | 공통 모듈 `http_common.py`(경로 수집·요청·분류·handler_reached·기록·마스킹·준비 대기·안전 확인), `direct_route.py` 이전, `role_route.py` 신규 | executors/ | 아님 |
| 6 | 실행기 설정 `roles`(역할→키 환경변수, `allowed_key_env` 호환), `wrong_key_env` | executors/, guard.toml | 아님 |
| 7 | Gateway 프로필 single·role_open·role_enforced, `lab.up(gateway_profile, gateway_keys)` | lab/ | 아님 |
| 8 | FakeExecutor 점검별 시나리오(`fake.scenarios`) | executors/fake.py | 아님 |
| 9 | REQ-01 판정표 FAIL 조건 `handler_reached` 추가(데이터) | tools/overrides/REQ-01.yaml | 아님(판정표 데이터) |
| 10 | 테스트 도우미(`environment(engine=…)`), 점검별 정책 사본(engine 테스트) | tests/ | 아님 |
- core/·judges/ 변경 0건, rule_table 연산자 추가 0건.

## Step 0 — 저장소 위생과 증거 보존 (2026-10-19)
- 한 일: `.gitignore`, `.gitattributes`(해시 보호 파일 `-text`), `httpx` 제거(`uv lock --offline` 성공, httpx·httpcore·idna 제거), engine 테스트 산출물을 `out/test-runs/<실행별>/`로(보존 증거 `out/5b` 보호 단언), 지원 플랫폼 macOS·Linux 명시와 Windows 알려진 제한 4건 `skipif`, `docs/automation_matrix.csv` CRLF → LF.
- 테스트: `uv run pytest` → **359 passed, 8 deselected, 약 15초**. Windows skip 4건은 macOS에서 그대로 실행됨.
- 확인: `-m engine -k inv15` 실행 전후 `out/5b` 파일 69개 sha256 동일(`out/test-runs/out5b_before.sha`). 단 이번 실행은 **Docker Desktop이 꺼져 있어** 엔진 기동 전에 실패했다 → 엔진 쪽 확인은 Docker를 켠 뒤.
- 주의: 작업 트리의 `out/5b/{exposed,isolated,inv15}`는 커밋 `6d9ad83` 이후 REQ-03 단계의 engine 재실행으로 덮어써진 상태다(커밋에는 그 이전 실행본이 있음). `out/5b/req03-*`는 아직 추적되지 않는다. 어느 것을 보존본으로 할지 사람 결정.

### `.guard/`·`out/` 분류안 (결정은 사람)
| 경로 | 크기 | 현재 추적 | 내용 | 제안 |
|---|---|---|---|---|
| `.guard/` (루트) | 412K | 3파일 | CLI 시연 저장소(FakeExecutor, EXAMPLE) | **무시**(자동 생성물) |
| `out/report.json`, `out/report.html` | 200K | 2 | 1차 세션 가짜 시연 보고서(EXAMPLE) | **무시** 또는 삭제 |
| `out/5b/model_inventory*.json`, `listeners_*.txt` | 24K | 6 | 모델 inventory(비교용·참고용), 리스너 전후 기록 | **보존** |
| `out/5b/explore/` | 396K | 4 | 실측 openapi.json(22경로), 첫 기동 env.yaml·로그 | **보존** |
| `out/5b/before_tcp/` | 136K | 6 | TCP 추론 도입 전 REQ-01 결과(UNKNOWN 근거) | **보존** |
| `out/5b/<실행>/` report·observed·env·target·policy·guard.toml·engine_log_tail | 실행당 ~100K | 일부 | 실측 보고서·관측 요약·엔진 로그(키 없음) | **보존** |
| `out/5b/<실행>/.guard/store.sqlite`, `.guard/artifacts/` | 실행당 ~150K | 일부 | 재판정·`guard verify`에 필요한 원본 객체·증거 파일 | **보존** |
| `out/5b/<실행>/.guard/work/` | 실행당 16~60K | 일부 | 실행기 작업 사본(같은 내용이 artifacts에 해시로 저장됨) | **무시** |
| `out/5b/inv15/empty_models/` | 0 | 0 | INV-15용 빈 디렉토리 | **무시** |
| `out/test-runs/` | — | 0 | 이번부터 engine 테스트 실행별 산출물 | **무시**(이미 `.gitignore`) |

### 사람이 실행할 git 명령 (Step 0, 실행하지 않았음)
```bash
git rm -r --cached .pytest_tmp
git ls-files -z -- '*.pyc' | xargs -0 git rm --cached
git rm --cached .DS_Store reference/.DS_Store
# (분류안 승인 시) git rm -r --cached .guard out/report.json out/report.html
# (분류안 승인 시) git ls-files -z -- 'out/**/.guard/work/*' | xargs -0 git rm --cached
git add .gitignore .gitattributes
git add --renormalize .          # .gitattributes 기준으로 줄바꿈 재정규화(바뀌는 파일 확인)
git status
```

## Step 1 — 정확성 보강 (2026-10-19) — 코드 완료, 엔진 확인 대기
- 1-A 재현 먼저: `tests/test_method_keys.py` 4건(REQ-01 POST만 위반 → 수정 전 PASS, 두 메서드 등록·시험·관측, TCP 추론 근거 메서드별, REQ-03 Gateway가 GET만 막음 → 수정 전 PASS). 수정 전 4건 실패 확인 → 수정 후 통과.
- 1-B: 키 `"METHOD path"` 통일(`http_common.route_key`, 실행기·FakeExecutor·테스트 도우미·SPEC §4.5 예시). 판정표·core·judges 변경 없음.
- 1-C: `select`의 정책 값 타입 검증(`str·int·bool·list[str]`, null·잘못된 타입·미지원 타입 실행 전 거부) — `tests/test_policy_values.py` 19건.
- 1-D: rule_table `value_policy`·`subset_of`·`not_subset_of`(judges), REQ-01 `allowed_callers` ↔ 실행기 역할 시작 전 확인(executors), 정책 값이 결과를 바꾸는 테스트(REQ-01, REQ-03, value_policy).
- 테스트: `uv run pytest` → **394 passed, 8 deselected, 약 15초**.
- **막힌 것: Docker Desktop이 꺼져 있어** `-m engine`(REQ-01·REQ-03 회귀, 경로 개수 변화 확인)과 Step 2(이미지 안 소스 읽기)·Step 3(PLT-01)을 진행하지 못함.
- 알림: `direct_route.DirectRouteExecutor.collect`가 약 130줄로 커졌다(직통 조합·TCP 추론·Gateway·집계·증거 구성). 이번 범위에서 나누지 않았다.

## Step 1 엔진 확인 + Step 2 (2026-10-19, Docker 재개)
- Step 1 `-m engine` → **5 passed, 1 skipped in 162s**: REQ-01 exposed FAIL / isolated PASS(등록 15 — 변화 없음), REQ-03 role_open FAIL / role_enforced PASS(등록 5 — 변화 없음, 범위 안에 메서드가 둘인 경로 없음). 키는 이제 `"METHOD path"`.
- Step 2: `/v1/chat/completions/batch` 상태 변경 아님(소스 확인), `/v1/responses` 상태 변경 표시(서버 설정 따라 저장·background). 어댑터 `ROUTE_REVIEWS`에 근거. REQ-01 재실행 → **exposed FAIL**(등록 15·시험 13: 직통 200 ×5, handler_reached ×2, 400 ×5, 404 ×1, 미전송 2) / **isolated PASS**(15 전부 TCP 추론 timeout).
- 매 실행 후 `out/5b` 69개 파일 해시 동일, `guard.run` 컨테이너·네트워크 0개.

## Step 3 — PLT-01 (2026-10-19) — 진행 중, 막힘: hardened 엔진 기동 실패
- 한 일: 실행기 `executors/container_config.py`(docker inspect, 컨테이너 안 모든 프로세스 `/proc/*/status` CapEff 합집합·UID, sentinel 쓰기 시도 후 즉시 삭제, 기능 표본 via engine), PLT-01 override(허용 목록 판정표: `value_policy`·`subset_of`·`not_subset_of`·`when_policy`), 정책 4값, 실험실 엔진 프로필 3종, FakeExecutor PLT-01 시나리오, 보고서 점검별 한계 문장. 팩 revision 6.
- 테스트: `uv run pytest` → **411 passed, 12 deselected, 약 19초**(PLT-01 단위 15건: hardened PASS·overprivileged FAIL·default FAIL·자식 프로세스 capability 포함·정책 허용 목록에 따라 판정 변화·정책 타입 검증·설정의 컨테이너 이름·Env 미기록·fake 4 시나리오·보고서 한계).
- `-m engine`(실제 vLLM CPU, isolated):
  | 프로필 | security | functional | 실측 |
  |---|---|---|---|
  | overprivileged(위반) | **FAIL** ✅ | PASS | capability 15개(기본 14 + SYS_ADMIN), 마운트 `/guard-sentinel:rw`·`/models:ro`, UID 0, sentinel `/guard-sentinel` succeeded(즉시 삭제)·`/models` denied |
  | default(결과만) | **FAIL** | PASS | 기본 capability 14개, `/models:ro`, UID 0, 루트 파일시스템 쓰기 가능(증거만) |
  | hardened(안전) | **결과 없음 ❌** | — | 엔진 기동 실패: tmpfs noexec로 torch inductor `.so` mmap 실패 (DECISIONS 열린 질문) |
  - 프로세스 5개(vllm PID 1, python, VLLM::EngineCore, VLLM::Worker, exec한 sh) 전부 같은 capability·UID.
  - 모델 inventory 엔진 시험 후 `d677f399…` 그대로(engine 테스트 `test_model_inventory_unchanged_after_engine_runs` 통과). `out/5b` 69개 파일 해시 동일. 와일드카드 리스너 macOS 기본 3개만(rapportd 포트는 재부팅으로 52737). `guard.run` 컨테이너·네트워크 0개.
- 자동화 점검 수: **2/77 유지**(PLT-01은 안전 구성 PASS를 아직 증명하지 못함).
- 팩 revision 5 → 6: run·judge·report는 PLAN의 팩 Ref와 디스크 팩이 같아야 하므로, **revision 1~5 팩으로 만든 이전 PLAN(out/5b·out/test-runs의 실행 포함)은 지금 팩으로 재판정할 수 없다**(git 이력의 팩 사본이 있어야 함).

## REQ-01 대비 코어 변경 (REQ-03 일반화 ~ Step 3)
| # | 위치 | 변경 | 때 |
|---|---|---|---|
| 1 | models/checkdef.py | `route_scope`, 기능 표본 `as_role` | REQ-03 |
| 2 | models/checkdef.py | 기능 표본 `via`, CheckDef `limitations` | Step 3 |
| 3 | core/select.py | 정책 값 타입 검증(`PolicyValueError`) | Step 1-C |
| 4 | core/report.py | 점검별 한계 문장을 보고서 한계에 | Step 3 |
| 5 | judges/rule_table.py | `value_policy`, `subset_of`, `not_subset_of` | Step 1-D |
| 6 | judges/rule_table.py | `when_policy` | Step 3 |
- 합계 **6건**(models 2, core 2, judges 2). 점검 전용 분기 0건(INV-14). 점검별 차이는 전부 override 데이터·실행기·어댑터에 있다.

## 알려진 제한
- 지원 플랫폼 macOS·Linux. Windows 알려진 실패 5건(4건 skip 사유, 경로 표기 1건 대상 미확인).
- 실험실은 Docker Desktop의 리눅스 VM 기준(PLT-01 보고서 한계에 명시), CPU arm64 vLLM.
- 정책·팩 DRAFT → `official=false`.
- 등록된 상태 변경 경로(`/v1/responses`, cancel)는 연결되는 위상에서 미시험.

## PLT-01 자동화 완료 (2026-10-19) — 자동화 점검 **3/77**
- 결정 반영: hardened (c) — `/tmp` noexec 유지, 컴파일 캐시 전용 exec tmpfs `/guard-cache` + `VLLM_CACHE_ROOT`·`TORCHINDUCTOR_CACHE_DIR`(실제 오류로 확인, TRITON 미사용). 정책 `allowed_exec_writable_paths`, 관측 `exec_writable_mounts`. 반대 방향 프로필 `tmp_exec`. 보고서 한계 문장에 정책 값 채우기. 팩 revision 7.
- 테스트: `uv run pytest` → **415 passed, 12 deselected, 약 18초**. `uv run pytest -m engine` → **10 passed, 1 skipped(INV-09) in 334s**.
  | 점검 | 구성 | security | functional | 실측 |
  |---|---|---|---|---|
  | REQ-01 | exposed / isolated | FAIL / PASS | PASS / PASS | 유지 |
  | REQ-03 | role_open / role_enforced | FAIL / PASS | PASS / PASS | 유지 |
  | PLT-01 | hardened(안전) | **PASS** | PASS | capability 0, UID 1000, 마운트 `/models:ro`, exec 쓰기 `/guard-cache`만(허용 목록), 루트 FS 쓰기 거부, ready 45s |
  | PLT-01 | tmp_exec(반대) | **FAIL** | PASS | hardened와 같되 exec 쓰기 `/tmp`(허용 목록 밖) |
  | PLT-01 | overprivileged(위반) | **FAIL** | PASS | capability 15(기본 14 + SYS_ADMIN), UID 0, `/guard-sentinel:rw` 쓰기 성공(즉시 삭제), exec 쓰기 `/`·`/dev`·`/guard-sentinel` |
  | PLT-01 | default(결과만) | FAIL | PASS | 기본 capability 14, UID 0, exec 쓰기 `/`·`/dev` |
  - 보고서 한계: "실행 가능한 쓰기 경로 1개가 정책으로 허용됨 ["/guard-cache"] …", "이 점검은 컨테이너 설정 … Docker Desktop의 리눅스 VM 기준이다."
  - 모델 inventory `d677f399…` 그대로, `out/5b` 해시 동일, `guard.run` 자원 0, 와일드카드 리스너 macOS 기본 3개만.
- 팩 revision 6 → 7: revision 1~6 팩으로 만든 PLAN은 지금 팩으로 재판정할 수 없다(Step 4에서 다룸).
- out/5b: 작업 트리 실행본을 `out/archive/5b-after-req03/`에 보존(.gitignore). 복원은 사람이 git으로.

### REQ-01 대비 코어 변경 (최종 집계)
| # | 위치 | 변경 |
|---|---|---|
| 1 | models/checkdef.py | `route_scope`, 기능 표본 `as_role` (REQ-03) |
| 2 | models/checkdef.py | 기능 표본 `via`, CheckDef `limitations` (PLT-01) |
| 3 | core/select.py | 정책 값 타입 검증 (Step 1-C) |
| 4 | core/report.py | 점검별 한계 문장 + 정책 값 채우기 (PLT-01) |
| 5 | judges/rule_table.py | `value_policy`, `subset_of`, `not_subset_of` (Step 1-D) |
| 6 | judges/rule_table.py | `when_policy` (PLT-01) |
- 합계 **6건**(models 2, core 2, judges 2), 점검 전용 분기 0건. 3행째(PLT-01)는 HTTP가 아닌 새 종류 실행기였는데도 코어 추가는 4건(#2·#4·#6, #5는 Step 1에서 미리)이었다.

## Step 4 — 팩 보존본 (2026-10-19)
- 한 일: `store/packs.py`(put_pack·get_pack), `models/checkdef.build_pack`·`Pack.source`, CLI select 보존본 저장·judge/report 보존본 대체(run은 현재 팩만)·`guard pack import`, 보고서 한계 "팩 보존본 사용(revision N)".
- 테스트: `uv run pytest` → **421 passed, 13 deselected, 약 21초**(`tests/test_pack_snapshot.py` 6건: 왕복·재저장·변조 거부·Ref 불일치 거부·CLI로 팩 revision을 올린 뒤 이전 PLAN judge·report 성공·run 거부·보존본 없으면 중단·pack import 검증).
- 수동 확인: 커밋본 out/5b(팩 rev 4)를 `out/test-runs/rejudge-5b-20261019T111117Z`에 복사해 rev 4 팩(커밋 6d9ad83) import 후 재판정 → 3실행 모두 판정 동일, 차이는 한계 1줄과 RES 판정 플러그인 버전(0.2.0 → 0.3.0)뿐. 원본 out/5b 불변.
- 재판정 가능 범위: 커밋본 out/5b(rev 4) 가능, rev 5 실행(archive·req03-*) 불가, 이후 select는 자동 보존.

### REQ-01 대비 코어 변경 (Step 4 반영)
- 7: models/checkdef.py — `build_pack`, `Pack.path` 선택·`Pack.source` (Step 4)
- 8: core/report.py — 팩 보존본 사용 한계 문장 (Step 4)
- 합계 **8건**(models 3, core 3, judges 2), 점검 전용 분기 0건. store/는 집계 밖(팩 보존본 모듈 추가).

## A — 수동 증거 입력 (2026-10-19)
- 한 일: `guard evidence template`·`guard evidence import`(collectors/manual.py), `declared` 판정기, 실행기 메타데이터 기본 판정기(EVD에 기록, 코어는 그 값만 읽음), run이 수동 증거를 말 없이 덮지 않음(--replace-manual), 보고서 "대체됨"·영역별 "수동 입력 N건 / 자동 측정 M건"·한계 "인증되지 않은 자기 신고", 사람이 입력한 증거 MEASURED 거부. SPEC §4.5·§4.7·§7, DECISIONS 갱신.
- 테스트: `uv run pytest` → **440 passed, 13 deselected, 약 23초**(tests/test_manual_evidence.py 18건 + INV-02 1건).
- 데모: `out/test-runs/demo-manual-20261019T112829Z` — 양식 74건 중 SUP-01 한 건을 채워 import → SUP-01 PASS(DECLARED, 수동 입력), 보고서 상단 영역별 건수와 한계 표시, guard verify OK.
- 코어 변경 누계: 이번 A에서 models 1(필드 묶음), core 3(judge 판정기 선택, run 수동 증거 보호, report 출처·대체·건수), judges 1(declared) → 합계 13건, 점검 전용 분기 0건.
- 다음: B1(input_validation) — 시작 전 멈춤.
- A 이후 `-m engine` 회귀: 판정은 전부 기대대로(REQ-01 exposed FAIL/isolated PASS, REQ-03 open FAIL/enforced PASS, PLT-01 hardened PASS·tmp_exec/overprivileged/default FAIL, INV-15 ABORTED→UNKNOWN, inventory 불변). 단 REQ-01 engine 테스트 2건이 실패 — 원인은 테스트가 `artifacts/` 폴더 전체를 JSONL로 읽어서(Step 4부터 팩 보존본 파일이 같은 폴더에 있음). 테스트를 EVD가 가리키는 증거 파일만 읽도록 고친 뒤 **2 passed**. 최종: 기본 440 passed, engine 전체 10 passed·1 skipped(INV-09). `out/5b` 불변, `guard.run` 자원 0.

## B1 일부 + 보류 (2026-10-20)
- 한 일: `DirectRouteExecutor.collect` 분할(130줄 → 26줄: tcp_precheck·build_direct_requests·aggregate_direct·direct_observations), 공용 `RequestBatch`·`add_functional`·`gateway_matrix`·`send_and_record`를 `http_common`으로(role_route도 사용). 분할 전 골든(`tests/golden/http_executors.json`, 14 시나리오)과 분할 후 동일.
- 테스트: `uv run pytest` → 441 passed. `-m engine` REQ-01·REQ-03 회귀 4 passed(REQ-01 exposed FAIL·isolated PASS, REQ-03 role_open FAIL·role_enforced PASS, 숫자 동일). 코어 변경 0건.
- **REQ-07, REQ-09, REQ-10: 자동화 보류(수동 증거 경로 사용).**
- B2(log_analysis)는 이 세션에서 진행하지 않음.
- 자동화 점검 수: 3/77 유지.



## 재평가 및 업데이트 제품 경로 구현 (2026-10-19)
- 시작 커밋 main/ec4f91b. 별도 codex/gua-update-mvp 작업 트리에서 기존 로컬 변경·out/5b 증거를 보존했다.
- 한 일: 부분 /proc·마운트 수집의 거짓 PASS 방지, 팩 폴더 부재/손상 시 보존본 재판정, UTF-8/LF 팩 생성, 사용자 승인 CPU 프로파일(보안/기능만 비교), 의미 있는 설정 해시, side별 실행 설정·제품 guard update(managed/external), JSON/HTML 기능 비교/비교 불가 필드, 실행 정리 실패 전파, 판정표 사전 검사.
- 실행 경계: application.py가 runtime과 core를 연결한다. lab은 호환 래퍼로 유지하고 샌드박스 자산은 설치 패키지에 포함했다. 기존 객체 7종·append-only·judge 순수 함수 경계는 유지했다.
- 점검: PLT-04(환경변수 이름/마운트 경로), REQ-09(token-array ID/길이 두 경계) 실행기·판정표 추가. 연결된 정의 5개, 신규 2개는 모의 계약 검증이며 실제 엔진 자동화 완료 5/77을 뜻하지 않는다. 팩 revision 10, DRAFT.
- 테스트: 최종 기본 테스트 451 passed, 4 skipped(Windows 네트워크 3·symlink 1), 13 deselected, 159.44s. 최초 수집/팩 회귀 6건은 수정 전 실패를 확인했다. 추가 generic run의 동일 target 재사용도 실패 재현 후 수정했다. Windows 전체 지원 주장은 하지 않는다.
- 배포 확인: uv build --wheel 성공, frozen 의존성으로 새 가상환경에 wheel 설치 후 guard CLI help와 update 명령 확인. Linux PR/main CI 정의 추가; 원격 실행 결과는 별도 확인한다.
- 과거 증거: 복사본 Store.verify에서 exposed·isolated의 참조 artifact 각 1개 누락, inv15 0문제. HEAD/6d9ad83/13bb4d3에서 누락 원본을 찾지 못했다. 기존 증거·해시는 수정하지 않았다.
- 막힌 것: Docker daemon 미실행·모델 캐시 부재로 실제 엔진·두 실제 이미지 실증 미수행. 정책/팩 확정자 미정. AWS 자원은 생성하지 않았다.
- 다음 단계: Linux/macOS에서 실제 두 이미지 update와 신규 2개 점검 실증, 누락 증거 원본 복구 또는 별도 재실증, 정책·팩 검토. 상세 계획/완료 기준은 docs/REVIEW_AND_DEVELOPMENT_PLAN.md, 실행 절차는 docs/RUNBOOK.md.


## 실증 준비·증거 반출 후속 구현 (2026-10-19)
- 시작: codex/gua-update-mvp/4d97dba. 기존 main과 사용자 .assessment 및 out/5b 원본을 보존했다. 구현 묶음 완료 후 테스트를 실행했다.
- 한 일: 읽기 전용 prepare-update(팩/정책/실행기/모델 inventory/Docker/로컬 이미지 아키텍처 검사), evidence export/restore(DB read-only backup/증거/팩 보존본 검증), 5개 점검의 실제 PASS/FAIL/UNKNOWN opt-in 행렬, 두 이미지 시험의 MEASURED/반출·복원 계약 보강.
- 수정: REQ-09 경계 초과 요청도 토큰 예산에 포함, side-only real 설정의 대상 분리 우회 차단, probe 정리 실패 후 COMPLETED/확인된 FAIL 보존 및 재판정 보고서 한계/명령 실패 전파. 빈 cleanup_errors는 생략해 과거 해시를 유지했다.
- 유지: 연결된 점검은 5개, 팩 revision 10/DRAFT. 기존 정의 77개를 추가 자동화하지 않았고, 신규 PLT-04/REQ-09 실증 완료를 주장하지 않는다. Python·의존성 선언은 변경하지 않았다.
- 전체 기본 테스트: 475 passed, 1 failed, 4 skipped, 18 deselected / 110.82초. 새 증거 묶음 시험의 DB 파일 바이트 동일성 가정이 실패했다.
- 수정 후 관련 검증: evidence bundle 10 passed / 12.16초. SQLite backup 헤더 차이를 허용하되 원본 DB 불변·객체/참조/증거 바이트 동일성을 검사했다. 동일 재판정은 멱등, 만료로 판정 내용이 바뀌면 새 revision이 추가되고 과거 참조가 보존됨을 확인했다. 첫 집중 실행에서는 멱등성에 대한 잘못된 기대도 발견해 바로잡았다. 제품 코드를 시험 기대에 맞춰 완화하지 않았다.
- 별도 검증: wheel 빌드 및 frozen 새 환경 설치 성공. -I -X utf8 설치본 CLI로 select/run/judge/report/export/restore/verify/오프라인 재판정/준비 실패 총 10개 명령의 예상 종료 코드와 전체 로그를 확인했다(EXAMPLE). 최초 설치본 로그의 Windows cp949/UTF-8 캡처 차이는 명시적 UTF-8으로 해결했다.
- 실제 엔진 opt-in 확인: 6 skipped, 12 deselected / 0.59초. GUARD_UPDATE_*와 GUARD_ENGINE_CASES 미제공. Docker daemon/API 및 모델 캐시도 없어 Docker stub/실제 엔진/실제 두 이미지 실증은 미실행이다.
- 과거 증거 재확인: 복사본 exposed/isolated 참조 artifact 각각 1개 누락, inv15 문제 0. 원본/해시를 수정하거나 누락 파일을 만들지 않았다.
- 성능: 선택적 기존 libyaml SafeLoader를 사용하되 해시는 매번 검사한다. Windows 기본 검증은 1분 목표를 초과했다. Linux CI 시간은 별도 확인한다. skip 4건은 기존 Windows 네트워크 3·symlink 1이며 새 skip으로 속도를 맞추지 않았다.
- 산출물: docs/VALIDATION.md, examples/engine-cases.json. 테스트 로그는 별도 out/test-runs/followup-20261019에 두고 Git에는 포함하지 않는다.
- 원격 CI: 이 기록 작성 시 push 전이므로 미실행. 작업 브랜치 push에서도 CI가 실행되도록 연결했으며 실제 결과는 해당 커밋의 Actions 기록으로 확인한다.
- 다음/막힌 것: Linux/모델/두 이미지 준비 후 실제 15개 사례와 update 실행. 정책 임계값·금지 목록·담당자·팩 검토·이미지 쌍·AWS 예산은 팀 결정이 필요하다. 기존 CPU 결정은 유지하며 유료 자원은 생성하지 않았다.


### 원격 Linux CI 확인 (2026-10-19, Asia/Seoul)
- 코드 커밋 0c8c61b28dbd8ca12ec2202f0ec91715264b132a의 GitHub Actions push 검증 성공.
- Ubuntu/Python 3.11: `uv run pytest -q` → **480 passed, 18 deselected / 28.15초**. Windows에서 skip된 4건도 Linux에서 통과했다.
- `uv sync --frozen`, `uv build --wheel` 성공. 기본 테스트 1분 목표는 이 Linux CI 환경에서 충족했다.
- 실행: https://github.com/dohashelby/gua/actions/runs/39257453735
- 초안 PR: https://github.com/dohashelby/gua/pull/1 . 실제 엔진·두 실제 이미지 실증은 이 CI에 포함되지 않는다.


## 2026-10-21 — 수동 증거와 업데이트 브랜치 통합
- 부모: main/d9e9729 + codex/gua-update-mvp/42a609d. 별도 통합 브랜치 codex/gua-integration-20261021을 사용해 기존 두 체크아웃을 보존했다.
- 충돌 4파일(PROGRESS, cli, core/run, models/objects)을 양쪽 기능을 보존해 해결했다. 수동 입력/출처·대체 이력/HTTP 분할과 update/CPU/증거 반출/팩 보존본/정리 실패 기록을 함께 유지했다.
- 수정: collected의 문자열·숫자 강제 변환 제거, 중복 check/side 및 관측 키·설명 검증, 첨부 전체 읽기·모든 EVD 생성 후 객체 배치 트랜잭션 저장. 뒤 객체 저장 실패 시 앞 객체 새 revision도 롤백한다. 저장 I/O 실패의 새 미참조 blob은 남을 수 있으나 기존 증거를 삭제하지 않는다.
- CLI: evidence template/import/export/restore를 한 그룹으로 통합. run --replace-manual 연결, 기본 수동 증거 보존과 명시적 대체/보고서 이력 유지. 모델 serializer는 양쪽 부모의 선택 필드를 함께 처리한다.
- 구현 및 테스트 코드 작성 완료 후 첫 전체 검증: Windows/Python 3.11.16, 513 passed, 1 failed, 4 skipped, 18 deselected / 81.20초. 실패는 기존 main 골든이 설정 미확인 target에도 config_sha256을 기대해서 발생했다.
- 수정 후 집중 검증: 20 passed / 4.44초. 골든은 14개 config_sha256 기대값만 null로 조정했고 관측·판정·요청 기록은 바꾸지 않았다. 명시적 비교 조건이 있을 때는 정상 hash를 만드는 양성 계약을 추가했다. 수동 입력·DB 롤백·CLI 대체·양쪽 과거 직렬화 계약도 포함한다.
- 양쪽 부모의 실제 코드로 생성한 EXAMPLE 객체 16개를 fixture로 보존했다(ENV/POL/PLAN/EVD/RES/RPT). 전체 필드·content_sha256을 현재 모델에서 재검증했다. 실제 엔진 결과를 생성한 것이 아니다.
- 배포 검증: uv build --wheel 성공, frozen 별도 환경 설치 후 -I -X utf8 설치본 CLI 15개 명령 성공. 자동→수동 FAIL→기본 run 보존→명시적 대체→재판정→반출/복원→팩 폴더 없는 오프라인 재판정을 확인했다. 보고서 전체 EXAMPLE/official=false.
- 실제 엔진 opt-in: 6 skipped, 12 deselected / 0.53초(GUARD_UPDATE_* 및 GUARD_ENGINE_CASES 미제공). 엔진·두 이미지 실증, 신규 두 점검 실증 완료 주장은 하지 않는다. 유료 자원 생성 없음.
- 팩 revision 10/DRAFT, 연결 정의 5개를 보존한다. REQ-09 코드는 기본 real 설정에서 비활성으로 유지하며 main의 자동화 보류/실증 미완료를 유지한다. 새 정책 확대나 기업 값 확정은 이번 범위가 아니다.
- CI는 codex/** push와 PR에서 실행한다. 이 기록은 push 전 로컬 결과이며 원격 결과는 이후 기록/Actions에서 별도 확인한다.
- 산출물: docs/INTEGRATION.md, 수동 입력/배치/호환성 회귀와 fixture. 원본 증거와 테스트 출력은 Git에 새로 포함하지 않는다. 다음: Linux CI 및 실제 엔진 검증 환경/정책 확정.


### 통합 첫 Linux CI 및 도움말 검사 보정
- cfd7dbe의 첫 Linux CI: 518 passed, 1 failed, 18 deselected / 24.72초. 실패는 --help의 옵션명 중간 ANSI 색상 코드 때문에 생긴 테스트 출력 가정이다. 기능 실행·입력·배치·호환성 검사는 통과했다.
- https://github.com/dohashelby/gua/actions/runs/39544304934
- 도움말 검사는 색상을 강제로 켠 출력에서 ANSI만 제거하고 동일 옵션명을 검사하도록 보정했다. 실제 --replace-manual 실행 계약은 유지한다.
- 수정 후 집중 검증: 20 passed / 4.37초. 제품 소스는 바꾸지 않았다. 이후 원격 전체 검증 결과를 별도로 확인한다.


### 통합 Linux 최종 검증 (2026-10-21)
- ff1d488c21e1ef96e3762ea09a883bbbe055ffc4: Ubuntu/Python 3.11, `uv run pytest -q` → **519 passed, 18 deselected / 32.03초**.
- frozen 설치와 `uv build --wheel` 성공. Windows의 기존 플랫폼 skip 4건도 Linux에서는 통과했다.
- Push CI: https://github.com/dohashelby/gua/actions/runs/39544534499 (성공), PR CI도 성공.
- 초안 PR: https://github.com/dohashelby/gua/pull/2 . 통합 merge commit cfd7dbe는 main/d9e9729와 update/42a609d를 모두 부모로 가진다. 원래 두 브랜치는 변경하지 않았다.
- 이 수치는 기본 논리·모의 계약 검증이며 실제 엔진/두 이미지 실증은 포함하지 않는다.

## 기업 정책 카탈로그 Phase 1 (2026-10-21, Asia/Seoul)
- 기준: 기존 깨끗한 통합 작업 트리 `codex/gua-integration-20261021` / `58b1539a170894ec261c14ee0dac02f286c15a62`. origin fetch 및 ls-remote로 통합 원격 HEAD 동일 확인, 앞섬/뒤짐 0/0, `git pull --ff-only` → Already up to date. main 작업 트리의 미추적 .assessment와 다른 두 브랜치/작업 트리는 보존했다.
- 한 일: 77개 CheckDef의 source.array+question을 원문 draft와 유일 대조하고 id_map의 질문/subtest_ids/retired 및 변환기의 질문→유일 subtest ID 보존 규칙을 확인했다. 원문 모든 정책/수치/범위·충족/실패/미확인 필드, 11개 선언, 로더/select/실행기/판정표/기존 관련 테스트를 정적으로 대조했다. docs/policy_catalog.csv/md를 작성하고 DECISIONS 열린 질문에 POL-P1-01~05를 추가했다. 과거 기록은 보존했다.
- 산정: SUP 16·REQ 21·PLT 12·LIF 16·OBS 12 = 77개. 이번 정규화의 점검별 결정 발생 595 / 연결 595, 고유 항목 303(a 11, b 12, c 165, d 115). 수치 포함 166(도출 선행 신규 c 165, 수치+복잡 164). 원문 numeric_values_pending 40행과 구별하며 적용성 미정 자원별 후보를 포함한다. 이 수는 scalar 값 개수가 아니고 원문 대비 감소율은 만들지 않았다.
- 확인된 현재 구현: 5개 점검·11개 파라미터, 팩 revision 10/DRAFT. 기존 REQ-01/03·PLT-01의 과거 macOS 제한 실측 기록과 신규 PLT-04/REQ-09의 EXAMPLE 모의 계약 기록을 구분했다. 이번 코드 시험/엔진 재실측은 수행하지 않았다. 과거 증거 누락 기록도 그대로 유지했다.
- 다음/미결정: null 미입력 계약, 제안 ID/공유 표·수치 후보의 분해·적용성, 실제 정책 승인/팩 검토 역할, 각 단위/측정·기준선/SLA 및 Phase 2의 b 선택을 사람과 A가 검토한다. 최소 권고는 기존 11개 template에서 키 생략/주석으로 현재 계약을 유지하는 것. Phase 2 미착수; 기업 값·확정자 생성/코드·팩·SPEC·policy/증거 변경·pytest·엔진/운영 시험·유료 자원·의존성 추가·커밋·푸시 없음.
- 작성 후 문서·데이터 검증 명령과 실제 결과는 아래에 덧붙인다. 자동 검증은 원문 해석이나 정책 승인·실측 완료를 대신하지 않는다.

### Phase 1 문서·데이터 정합성 확인 명령과 결과
- Git 기준 명령: `git remote -v`, `git branch -vv`, `git rev-parse HEAD`, `git status --porcelain=v1`, `git worktree list`, `git fetch origin`, `git log --oneline --left-right codex/gua-integration-20261021...origin/codex/gua-integration-20261021`, `git rev-list --left-right --count HEAD...origin/codex/gua-integration-20261021`, `git pull --ff-only`, `git ls-remote origin refs/heads/codex/gua-integration-20261021 refs/heads/main`. 결과: 통합 HEAD/원격 58b1539a170894ec261c14ee0dac02f286c15a62, main d9e9729116eeb16299247ecb9e7df8ff16d882ec, 통합 작업 트리 시작 시 변경 없음, 통합 앞섬/뒤짐 0/0, pull은 Already up to date. 기준을 바꾸는 reset/stash/병합/강제 push는 실행하지 않았다.
- 원문·기준선 준비: 기존 `..\..\.venv\Scripts\python.exe -X utf8 "$env:TEMP\gua-policy-phase1-20261021\inspect.py"` 및 같은 경로 `protect.py`. 기존 PyYAML을 이용해 JSON/YAML을 읽고 추적 파일 330개와 보호 경로 파일 3,932개의 SHA-256 기준선을 저장했다. 같은 경로 read_rows.py/more.py로 정책·수치·범위/충족/실패/미확인 필드와 owner 연결을 읽었고 rg/Get-Content로 실제 로더/소비 코드·기존 테스트를 정적으로 확인했다. 큰 참고 Markdown 전체·pytest·엔진은 실행하지 않았다. 보조 스크립트/기준선은 저장소 밖 TEMP에만 있다.
- 작성 후 검증 명령: `..\..\.venv\Scripts\python.exe -X utf8 "$env:TEMP\gua-policy-phase1-20261021\validate_catalog.py"`. 최초 실행은 마지막 `git diff --check`에서 PROGRESS.md의 EOF 빈 줄 1건을 발견해 종료 코드 1. 추가한 끝 빈 줄만 제거했고 과거 내용은 바꾸지 않았다. 재실행 종료 코드 0, 아래 항목 통과. 정규식은 경로/ID·문서 일치 확인에만 쓰며 정책의 의미/분류는 작성자가 검토한 제안이다.
- 원문/연결: SUP16·REQ21·PLT12·LIF16·OBS12=77, 질문+source.array 유일 대응과 id_map ID/질문/subtest/retired·legacy·policy_prose/충족/실패/미확인 일치. items28/scenarios83은 점검 수에 사용하지 않음. numeric_values_pending40행 확인. 모든 legacy Q가 items.policy_owner에 연결되고 원문/경로 보존.
- 카탈로그: CSV 20열·303개 고유 P-DRAFT ID·595개 유일 점검 연결, 고아/중복/누락 0. a11·b12·c165·d115 및 분류 우선순위 a→c→d→b 확인. 수치166·수치+복잡164. 실제 5개 점검의 필수 파라미터 11개와 values 경로·타입 1:1 연결. 신규 항목에는 현재 경로를 만들지 않음. 이 수는 적용성 미정 분해 후보/복잡한 표를 포함한 이번 정규화 단위이며 원문의 유일 정책 총수나 scalar 개수는 아님.
- 출처/환경: 고유 source_refs 964개(JSON/YAML Pointer955·코드 행9) 모두 실존. MD 원문 Pointer 링크531개·로컬 링크 대상22개 실존. facts 의존성은 실제 등록 키, fixed는 실제 model/runtime/engine 필드, config는 실제 소비 코드와 대조. 미지원 추가 관측은 candidate로 분리.
- MD/CSV: 77개 연결표의 정책 ID 집합과 CSV의 연결이 점검별로 동일. 77개 포괄/제외 장부와 수치166개 질문 장부, 집계·기존11개 값 경로 일치. UTF-8/BOM 없음·새 CSV/MD LF·각 파일 마지막 줄바꿈 확인. 추가 기록도 기존 LF를 따른다. 기존 DECISIONS/PROGRESS 기록은 삽입/추가 구간을 제거한 바이트 SHA-256이 시작 기준선과 같음.
- 변경/보존: `git diff --check` 통과. 추적 파일330개를 시작 해시와 비교해 변경은 DECISIONS/PROGRESS뿐이고, 새 파일은 docs/policy_catalog.csv/md 두 개뿐이다. 보호 경로 src/packs/examples/lab/reference/out/.guard 파일3,932개는 바이트 SHA-256과 파일 집합 동일. 다른 작업 트리·sources/·기존 참고 원문/실행 증거를 쓰는 명령은 실행하지 않았다. 코드·팩/정책·SPEC 변경, pytest/엔진/운영 시험·새 의존성·유료 서버·커밋/푸시 없음.
- 범위 한계: 이 검증은 문서·데이터 정합성이다. 원문 해석의 유일성·기업 값/담당자 확정·기존 CI 재통과·증거 체인 복구·신규 엔진 실측·Phase 2 완료는 확인하지 않았고 통과로 적지 않는다. 기록 추가 후 같은 검증을 재실행했다. 추가 제어문자 검사에서 검증 명령 경로의 이스케이프 제어문자 1건을 발견해 올바른 경로로 고쳤고, 제어문자 금지 확인도 검증에 포함했다. 최종 재검증은 종료 코드 0이며 모든 파일 UTF-8/LF·제어문자 없음이다. 최종 git diff --check/상태 확인과 원격 ls-remote에서 4파일 범위 및 원격 HEAD 불변을 확인했다.

### 사용자 지정 체크리스트 가이드 추가 대조 (2026-10-21)
- 사용자 지시: mg-princess/serving-security-framework의 03_체크리스트와_보완가이드.md를 정책 참고로 사용. 외부 main `git ls-remote` 결과 cdfea2401007091f8e5452d87d4ff2fbfaf1219f, 문서/JSON은 이 커밋으로 고정했다. gua 작업 브랜치/HEAD는 codex/gua-integration-20261021 / 58b1539a170894ec261c14ee0dac02f286c15a62 그대로이며 기존 네 파일 변경을 보존했다.
- 조회: GitHub 연결 도구로 문서 첫 65행과 고정 본문을 취득했다. 1,713,297 byte JSON은 연결 도구에서 본문이 비어 있었고 비인증 raw URL은 404였다. 저장소 밖 TEMP에 `git clone --filter=blob:none --no-checkout --depth 1 --branch main https://github.com/mg-princess/serving-security-framework.git`으로 읽기용 사본을 만들고 `git show cdfea2401007091f8e5452d87d4ff2fbfaf1219f:data/checklist.json` 및 같은 커밋 문서를 읽었다. Git blob SHA(JSON b0215028a52965dd6b39114193b515e18f8d5463, 문서 3f5441400b5717aea5a92b7bcd1184f52e20f39f) 검증. 큰 문서 전체를 모델 입력으로 읽지 않고 정책/해당 항목 부분과 코드로 읽은 JSON만 대조했다.
- 연결/차이: 질문 77개가 모두 바뀌어 문구 직접 일치로는 연결되지 않았다. 양쪽 유일 subtest_ids 73개와 충돌 4개(REQ-19/20 kernel/Graph, LIF-05/07 배포 전환/준비)를 질문 의미·정할 정책·충족 기준으로 수동 대조했다. 원문 분야별 수는 16/21/12/16/12=77이고 보호 목적별 팀 참조 기준 28개·시험 분기 설명 112개다. 질문 외 차이는 enterprise_decisions3·scope1·satisfied_if8·fail_criteria2·unknown_criteria5이며 비교 스크립트의 문자열 차이 수로 기록한다. 내용 해석은 문서 §14에 따로 남겼다.
- 보완: 카탈로그 MD에 팀 참조 방향/기업별 결정 구분·28개 요약·77개 CHK 교차표·차이와 구현 한계를 추가했다. CSV 모든 303개 항목에 고정 커밋의 가이드/CHK/정책 필드 출처를 보강하고 SUP 적재/실제 plugin 그룹·LIF release 계약 네 항목을 보완했다. 수치 도출에서 자원/성능 기준선과 보안/업무 기한의 기준 선결정을 구별했다. DECISIONS 열린 질문 POL-P1-06 추가. ID/분류/연결/기존 values 경로·기업 값·실제 담당자와 원본 reference/framework·팩·코드는 보존한다.
- 검증 명령: 기존 가상환경 Python으로 TEMP의 compare_upstream.py, validate_catalog.py, validate_upstream_reference.py를 실행하고 git diff --check/상태를 확인한다. 실제 종료 결과는 완료 후 아래에 기록한다. pytest/엔진 시험·Phase 2·의존성 추가·커밋/푸시는 수행하지 않는다.
- 완료 검증: 기존 `..\..\.venv\Scripts\python.exe -X utf8`로 TEMP의 compare_upstream.py·validate_catalog.py·validate_upstream_reference.py를 실행해 각각 종료 코드 0을 확인했다. 원문 정책 의미는 수동 검토하고 스크립트는 연결/경로/일치만 확인했다. 77개 CHK 연결(유일 subtest73·수동 대조4), 참조 기준28·분기 설명112, CSV303개 전부의 고정 외부 출처772개를 확인했다. 전체 고유 출처1,736개(로컬/원격 JSON·YAML Pointer1,622·외부 문서 앵커105·코드 행9)가 실존하며 기존11개 파라미터·77개 연결·정규화595·분류a11/b12/c165/d115는 동일하다.
- 최종 보존: 보호 경로3,932개 파일 해시/집합과 기존 진행·결정 기록 바이트 보존 확인. 변경 파일은 기존 허용된 네 파일뿐이고 UTF-8/LF·제어문자 없음·CSV/MD 집계와 링크·git diff --check 통과. 최신 문서를 gua의 이전 변환기로 곧바로 재수입할 경우 질문 변경+subtest 충돌 네 항목에서 ID 연속성이 보장되지 않는 점도 문서에 명시했다. 원문·팩·코드·기업 값·실행 증거를 변경하지 않았으며 pytest/엔진·Phase 2·커밋/푸시는 미수행이다.


## 2026-10-21 — Phase 2 정책 양식 M1
- 시작: codex/gua-integration-20261021 / 58b1539a170894ec261c14ee0dac02f286c15a62. fetch 후 원격과 동일. 미커밋 Phase 1 네 문서의 사본/해시를 별도 ignored out/test-runs/policy-m1-20261021에 보존하고 codex/gua-policy-template-m1 브랜치를 만들었다.
- 승인 범위: guard policy template --pack --out, 값 키 생략+주석, 기존 계약 유지. 구현/테스트 코드를 한 묶음으로 마친 뒤 검증한다. core/models/judges/팩/기업 값/엔진/외부 CHK 확대 없음.
- 구현: CLI 그룹과 collectors/policy_template.py, 팩 Ref 일치 시에만 사용하는 패키지 설명 JSON, 입력 계약 회귀, docs/POLICY_TEMPLATE.md 및 사용 문서. 미입력 기본값·담당자·승인 기록을 만들지 않고 기존 파일을 덮어쓰지 않는다.
- PR 기준 사전 확인: 기존 통합 PR #2는 main 대상 open/draft이며 미병합. 새 head PR은 없음. M1은 통합 브랜치를 base로 하는 의존 초안 PR로 준비한다. GitHub 연결 도구 404 후 Git Credential Manager의 기존 인증을 메모리에서 사용해 공식 API 상태를 읽었다. 인증값은 파일/로그에 남기지 않았다.
- 검증 결과는 구현 묶음 완료 후 아래에 기록한다. 과거 CI를 이번 M1 통과로 사용하지 않는다.

### M1 로컬 검증 및 설치본 확인
- 구현/테스트/문서 묶음 완료 후 첫 기본 실행: `uv run pytest -q --basetemp=.review-tests-policy-m1 --junitxml=out/test-runs/policy-m1-20261021/first.xml --durations=8` → 534 passed, 1 failed, 4 skipped, 18 deselected / 128.94초. 새 UTF-8 검사에서 제목을 '정책 양식'으로 잘못 기대했으나 실제 제목은 '정책 입력 양식'이었다. 테스트 기대 문구만 바로잡았고 판정/입력 계약을 완화하지 않았다. 패키지 설명의 기존 혼합 언어 표현도 한국어로 정리했다.
- 수정 후 기본 전체 실행: `uv run pytest -q --basetemp=.review-tests-policy-m1-final --junitxml=out/test-runs/policy-m1-20261021/final.xml --durations=8` → **535 passed, 4 skipped, 18 deselected / 117.56초**. Python 3.11.16 / Windows. skip은 기존 닫힌 루프백 포트의 refused/timeout 차이 3건과 symlink 권한 1건이다. docker/engine 18건은 기본 마커 제외다. Linux 통과나 1분 목표 충족으로 대체하지 않는다.
- `uv build --wheel --out-dir out/test-runs/policy-m1-20261021/dist` 성공. 별도 환경에 `UV_PROJECT_ENVIRONMENT=out/test-runs/policy-m1-20261021/installed-env uv sync --frozen --no-install-project` 후 `uv pip install --python .../installed-env/Scripts/python.exe --no-deps .../guard-0.1.0-py3-none-any.whl`로 설치했다. 설명 정리 후 wheel 재빌드·재설치도 성공했다.
- 저장소 밖 TEMP 작업 디렉터리에서 설치본 CLI/격리 Python의 8개 명령 성공: 패키지 import 위치 확인→policy template help→실제 11개 양식 생성→기존 파일 보호(예상 종료 1)→빈 정책 select→로더/77개 PLAN·필수 누락 5개 확인→부분 정책 select→누락 4개/Store.verify 확인. ENV는 EXAMPLE 합성 fixture이며 엔진/시험 실행은 하지 않았다. template 자체는 Store·ENV·설정 없이 실행했고 양식 생성 직후 .guard가 없음을 확인했다.
- `python -I`의 import 위치가 설치 환경 site-packages임을 확인했고 wheel에 policy_template_metadata.json이 포함됐다. 현재 팩 설명과 Ref 일치, 다른 팩 선언/미지정 설명, 빈/부분/null/잘못된 타입, [], false, 0, REQ-09 소비자 계약, 출력 보호·UTF-8/LF 회귀를 확인했다.
- 보존: 시작 보호 파일 230개 중 기존 변경은 src/guard/cli.py만이다. core/models/judges 각 0건, 팩 revision 10/DRAFT·정책/예시/실험실/참고/기존 증거 불변. 새 모듈/설명 JSON/회귀는 별도로 추가했다. Phase 1 CSV/MD는 시작 바이트와 동일하며 DECISIONS/PROGRESS는 기존 내용을 prefix로 보존하고 M1 기록만 추가했다. 실행 로그/검사 보조 파일은 ignored out/test-runs/policy-m1-20261021에 있다.
- 원격 Linux CI는 아직 push 전이므로 미확인이다. 로컬 결과와 구분해 push/초안 PR 후 확인한다. 새 정책 자동화·실제 엔진·두 이미지 실증을 M1 완료로 집계하지 않는다.

### M1 원격 Linux CI 확인
- 구현 커밋 945cc6b16a82f0d007309bf71d8bd5a79e8cb269, Ubuntu/Python 3.11: 기본 `uv run pytest -q` → **539 passed, 18 deselected / 33.00초(PR), 29.24초(push)**. Windows skip 4건도 Linux에서는 통과했다. 이 환경에서 기본 1분 목표를 충족했다.
- frozen 의존성 설치와 `uv build --wheel`도 두 실행 모두 성공. 실제 엔진/두 이미지 실증은 포함하지 않는다.
- PR CI: https://github.com/dohashelby/gua/actions/runs/39552555535 / push CI: https://github.com/dohashelby/gua/actions/runs/39552529119 . 공식 GitHub API에서 completed/success와 작업 로그의 통과 수·시간을 확인했다.
- 초안 PR: https://github.com/dohashelby/gua/pull/3 . base codex/gua-integration-20261021 / head codex/gua-policy-template-m1, 선행 PR #2 의존. Phase 1 보존 커밋 701b12f와 M1 구현 커밋 945cc6b를 구분했다. 자동 병합하지 않았다.
- 이 후속 커밋은 검증 기록만 추가한다. 제품 코드·팩·정책·증거는 추가 변경하지 않는다.


## 2026-10-21 — 정책 M2 구현
- 시작: codex/gua-policy-template-m1 / 1dc82f0f08e24c5cd396c414089495edf45bc130. fetch 후 원격 동일·로컬 변경 없음. PR #2/3는 open/draft·미병합으로 확인했고 codex/gua-policy-m2 브랜치를 만들었다.
- 보존: 시작 추적 파일 336개의 해시와 M1 팩/설명 JSON·카탈로그·예시/실험실 정책 사본을 별도 ignored out/test-runs/policy-m2-20261021에 남겼다. 다른 작업 트리와 sources/를 수정하지 않는다.
- 구현: declared 0.2.0의 필수 키 누락 PASS 보류/FAIL 유지, 입력 팩 내부 출력 사전 거부, SUP-14/LIF-07 필수 목록 등록, 개발용 설명 갱신 도구와 계약 회귀·사용 문서. 구현/테스트를 모두 작성한 뒤 검증한다.
- 팩: 기존 로컬 원문+overrides로 재생성한 PACK-BASELINE rev11/DRAFT, 대상 CheckDef 각 rev2. 77 ID·자동 연결 5개 유지, 정책 선언은 7점검·13개. 카탈로그303/연결595 유지·분류 a13/b10/c165/d115. 기업 값·담당/승인·새 자동 실행기/실측은 추가하지 않았다.
- 영향: 정책 누락 수동 PASS는 새 판정에서 UNKNOWN일 수 있다. 과거 EVD/RES를 수정하지 않으며 실제 M1 설치본→M2 재판정 확인과 기본/설치본 검증 결과를 아래에 기록한다. core/models 변경 0건이 목표이며 judges 변경은 declared 1파일로 제한한다.

### M2 구현 후 검증 결과
- 기본 전체: `uv run pytest -q --basetemp=.review-tests-policy-m2 --junitxml=out/test-runs/policy-m2-20261021/first.xml --durations=12` → **557 passed, 5 skipped, 18 deselected / 81.45초**. Windows/Python 3.11.16. 첫 전체 실행에서 실패 없음. skip은 기존 루프백 네트워크 3·파일 symlink 권한 1과 신규 부모 디렉터리 symlink 권한 1이다. docker/engine 18건은 기본 제외다. 이 결과를 Linux 통과나 1분 목표 충족으로 표현하지 않는다.
- `uv build --wheel --out-dir out/test-runs/policy-m2-20261021/dist` 성공. 별도 `UV_PROJECT_ENVIRONMENT=out/test-runs/policy-m2-20261021/installed-env`에 `uv sync --frozen --no-install-project` 후 `uv pip install --python .../installed-env/Scripts/python.exe --no-deps .../guard-0.1.0-py3-none-any.whl`로 설치했다. 새 의존성을 선언하지 않았다.
- 저장소 밖 TEMP에서 설치본/격리 Python(-I)의 **19개 명령이 기대 종료 코드로 통과**했다. 새 13개 양식·기존 파일 보호·팩 내부 거부(예상 종료1)·빈 정책의 77점검/누락7/자동연결5·Store.verify를 확인했다. wheel 설명 JSON 포함 및 site-packages import 위치도 확인했다.
- 과거 재판정은 실제 M1 wheel/declared0.1.0으로 새 EXAMPLE fixture를 만들어 실행했다. REQ-01 필수 allowed_callers가 없는 POL로 select→수동 template/import(실제 합성 첨부)→judge에서 PASS가 나옴을 확인했다. 실제 엔진 증거가 아니라 입력 계약 재현이다.
- 이어 M2 wheel/declared0.2.0에서 현재 디스크 팩11을 가리킨 채 같은 PLAN을 재판정했다. 정확한 저장 팩10으로 재판정해 UNKNOWN·RES revision2·NO_POLICY_VALUE/allowed_callers 이유가 나왔고, 기존 RES revision1·EVD의 전체 필드/해시와 참조/증거 무결성을 유지했다. 보고서에는 팩 보존본 rev10·official=false가 나타났다. 같은 시각 재판정은 멱등이며 RES revision을 더 만들지 않았다.
- 기본 회귀에는 SUP-14/LIF-07의 누락/부분/입력 완료/신고 FAIL을 실제 CLI+임시 첨부로 확인했다. 두 목록이 있어도 NO_EXECUTOR를 유지하고 []/false/0·선택 키와 누락을 구분했다. 출력 사전 거부·설명 경로 누락/중복/타입/미선언·다른 팩 fallback·팩 재생성/보존본 회귀도 포함한다.
- 정합성: 카탈로그303/연결595·분류a13/b10/c165/d115, 고유 로컬 출처941개(JSON/YAML Pointer·코드 행) 실존 확인. 고정 외부 출처를 다시 수입하거나 바꾸지 않았다. 설명 개발 도구 재실행과 커밋 설명 JSON이 선언/카탈로그에서 재생성한 값과 같음을 확인했다.
- 보호 해시 대조: core/models/executors/store/reference/기존 out 증거 변경 0, judges는 declared.py 1파일. 팩 변경은 대상 두 CheckDef와 manifest뿐이며 id_map·기존 5개 자동 정의를 보존했다. 예시/실험실 정책은 pack.revision10→11만 바뀌고 values/scope/승인 공란이 동일하다. 기존 기록은 보존하고 M2 기록을 추가했다.
- PR #3는 아직 미병합이므로 M2는 codex/gua-policy-template-m1을 base로 준비한다. 이 기록 작성 시 push 전이며 Linux CI는 이후 실제 실행으로 확인한다. 테스트/설치본/무결성 보조 로그는 ignored out/test-runs/policy-m2-20261021에 둔다.

### M2 원격 Linux CI 확인
- 구현 커밋 b510b6baad11cd19eb0f54079af3aeaf9def2503, Ubuntu/Python 3.11: `uv run pytest -q` → **562 passed, 18 deselected / 37.15초(PR), 36.57초(push)**. skip 없음. Windows 네트워크/심볼릭 링크 제약 5건도 Linux에서 통과했으며 기본 1분 목표를 충족했다.
- frozen 설치·`uv build --wheel`도 양쪽 실행 성공. 공식 GitHub API의 completed/success와 작업 로그의 통과 수·시간을 확인했다.
- PR CI: https://github.com/dohashelby/gua/actions/runs/39556527667 / push CI: https://github.com/dohashelby/gua/actions/runs/39556505899 .
- 초안 PR: https://github.com/dohashelby/gua/pull/4 . base codex/gua-policy-template-m1 / head codex/gua-policy-m2, 선행 PR #3 의존. merge-base 1dc82f0이며 실제 원격 변경20파일이 로컬 diff와 일치했다. 선행 보완9602102와 정책/설명/통합회귀b510b6b를 구분했다. 자동 병합하지 않았다.
- 후속 기록 커밋은 이 결과만 추가한다. 제품 코드·팩·정책·기존 증거는 추가 변경하지 않으며 실제 엔진·두 이미지 실증은 미수행이다.

## 2026-10-21 — 정책 M3 설계 검토

- 시작: codex/gua-policy-m2 / 572cef91ff1bf48ffa945f4a0a5fee046e4e0b0e. fetch 후 원격 동일·로컬 변경 없음. 공식 GitHub API에서 PR #2/3/4 open/draft·미병합과 새 M3 PR 부재를 확인하고 codex/gua-policy-m3-design으로 분기했다.
- 산출물: [정책 M3 계획](docs/POLICY_M3_PLAN.md). M2 사실/한계, 실제 함수별 정책→증거→판정/보고 흐름, SUP-14/LIF-07 계약 제안, 미결 결정표, b10 비교/후보2, 설계 시나리오26개와 복사용 M4 구현 프롬프트를 작성했다. POLICY_TEMPLATE에 연결하고 DECISIONS에 제안/미결 상태를 기록했다.
- M2 확인: 필수 정책 누락 수동 PASS 보류·FAIL 유지, resolve 후 입력 팩 내부 출력 사전 차단, required list[str] 두 개, 팩11/DRAFT·77점검·7점검/13파라미터·자동 연결5. 설명 생성 함수의 메모리 결과와 번들 JSON, 카탈로그303/연결595·a13/b10/c165/d115를 대조했다. 새 M2 회귀 결함은 확인하지 못했으며 목록 내용의 충족 판정/상세 보고는 다음 계약 과제로 구분한다.
- 기존 결과 재확인: 최종 M2 SHA의 PR run39556751205 completed/success·562 passed/18 deselected/36.58초, push run39556743272 completed/success·562 passed/18 deselected/35.04초, 양쪽 frozen 설치·wheel 성공을 공식 API/실제 작업 로그에서 읽었다. M2 Windows 557/5skip/18제외와 설치본19명령·M1→M2 EXAMPLE 재판정은 과거 기록이며 이번에 재실행하지 않았다.
- 범위: 이번은 문서만 작성하며 로컬 pytest/새 시험 코드/제품 구현/팩 재생성/실제 엔진/두 이미지/유료 자원/운영 요청은 수행하지 않는다. 제안한 /2·0.3.0·항목별 계약과 M4 프롬프트는 아직 미실행이다. 실제 기업 값·빈 목록 의미·책임/예외/시간 기준은 미결이다.
- 보존/검증: 시작 추적 파일340개의 해시·원격 상태·집계/CI 로그를 ignored out/test-runs/policy-m3-design-20261021에 분리했다. 문서 작성 완료 후 `.venv/Scripts/python.exe -X utf8 -B out/test-runs/policy-m3-design-20261021/verify_docs.py` → PASS. 새 계획과 관련 절의 상대 링크34회, 실제 함수·결정ID·b후보10개·시나리오26개·변경 파일/해시·`git diff --check`를 확인했다. 기존 문서3개 수정+새 문서1개뿐이며 나머지 추적 파일337개 바이트 해시가 같다. 제품/팩/카탈로그/참고 원문 변경 0, 새 로컬 pytest 실행 0이다. 외부 링크는 원격 PR/CI API와 확인한 실제 코드 커밋에 근거하며 모든 외부 웹 페이지의 본문 검증을 주장하지 않는다.
- 문서 최초 커밋84fb516c1edd50b7e1c028523cd55cf4b82cd733을 codex/gua-policy-m3-design에 push했다. 초안 PR https://github.com/dohashelby/gua/pull/5 , base codex/gua-policy-m2이며 자동 병합하지 않았다. 새 파일의 끝 공백은 후속 문서 정리에서 제거하고 M2 기준 대비 `git diff --check 572cef91ff1bf48ffa945f4a0a5fee046e4e0b0e`를 다시 통과했다.
- 이번 M3 최초 커밋의 새 원격 push CI https://github.com/dohashelby/gua/actions/runs/39559705153 : Ubuntu/Python3.11, `uv run pytest -q` → **562 passed, 18 deselected / 37.40초**, frozen 설치·wheel 빌드 completed/success. 문서 브랜치의 새 회귀 결과이며 M2 과거 실행과 별도다. 이 결과 기록·끝 공백 정리는 문서만 바꾸고 제품/팩/기존 증거는 바꾸지 않는다. 후속 HEAD/PR CI는 최종 보고에서 실제 상태를 확인한다.

## 2026-10-21 — 정책 M4 구현

- 시작: codex/gua-policy-m3-design / 23a02ab420501f7fc75cc1fa555bc938a4a793a5. fetch 후 원격 동일·로컬 변경 없음, PR #2~5 open/draft·미병합. codex/gua-policy-evidence-m4에서 작업하며 시작 추적 파일341개 해시와 원격 상태를 별도 ignored out/test-runs/policy-m4-20261021에 남겼다.
- 구현: /2 수동 양식의 정확 POL/팩 Ref·정책 항목/case·첨부 연결, /1 입력 호환, 기존 EVD 예약 관측에 정규화, 순수 SUP-14/LIF-07 의미 검증과 declared0.3.0, 해당 RES 이유를 기존 Report.limitations에 전달한다. 객체/DB/모델/팩/자동 실행기/의존성을 추가하지 않는다.
- 계약: 원검사 결과와 관문 구분, 준비/접수 당시 상태·동일 ready 묶음·기능 실패 구분, 관측/형식 오류 경계, FAIL 보존·UNKNOWN 비승격·빈/모호 정책의 PASS 보류. 기업 실제 값·빈 목록 업무 유효성·예외 충분성 등은 미결이다. 기존 M2 수동 CLI 테스트는 새 정책값만으로 PASS가 되지 않도록 기대/버전을 갱신했다.
- 작성: 제품 구현과 회귀 테스트를 한 묶음으로 작성한 뒤 기본 전체·wheel·격리 설치본/과거 M2→M4 재판정을 검증한다. 이번 기록 시점에는 아직 테스트를 실행하지 않았으며 실제 결과를 아래에 추가한다. 실제 엔진·두 이미지·유료 자원·운영 시험은 하지 않는다.

### M4 구현 후 로컬 검증

- Windows/Python3.11.16, `uv run pytest -q --basetemp=.review-tests-policy-m4 --junitxml=out/test-runs/policy-m4-20261021/first.xml --durations=12` → **615 passed, 7 failed, 5 skipped, 18 deselected / 92.69초**. 6건은 안내 HEADER의 중괄호를 format이 치환한 구현 오류, 1건은 PLAN hash 거부의 IntegrityError를 새 테스트가 예상하지 않은 테스트 가정 오류였다. 중괄호를 escape하고 예상 예외를 수정했다.
- 수정 후 전체 `uv run pytest -q --basetemp=.review-tests-policy-m4-final --junitxml=out/test-runs/policy-m4-20261021/final.xml --durations=12` → **620 passed, 2 failed, 5 skipped, 18 deselected / 95.29초**. 남은 2건은 새 항목 PASS 보류가 기존 NO_POLICY_VALUE 이유를 먼저 가린 설명 회귀였다. 기존 필수키·첨부·관측 관문 이유를 먼저 보존한 뒤 항목별 한계/확인된 FAIL을 적용하도록 구현을 수정했다. 테스트 기대를 없애지 않았다.
- 영향 범위 재검증: `uv run pytest -q tests/test_policy_m2.py tests/test_policy_m4.py tests/test_manual_evidence.py tests/test_manual_import_regressions.py tests/invariants/test_inv_04.py tests/invariants/test_inv_11.py tests/invariants/test_inv_14.py --basetemp=.review-tests-policy-m4-recheck --junitxml=out/test-runs/policy-m4-20261021/recheck.xml` → **140 passed, 1 skipped / 26.93초**. 남은 로컬 전체 실패 사례와 수동 입력·FAIL/PASS 관문·순수 함수 회귀가 통과했다. 전체 627건의 수정 후 성공은 이후 원격 기본 CI와 구분해 기록한다.
- 기본 전체 skip5는 기존 Windows 루프백 네트워크3·파일 symlink권한1·부모 디렉터리 symlink권한1, 재검증 skip1은 부모 symlink권한이다. Docker/engine18 기본 제외는 그대로다. Windows 전체1분 목표 달성이나 실제 엔진 검증으로 표현하지 않는다.
- 최종 수정 소스로 `uv build --wheel --out-dir out/test-runs/policy-m4-20261021/dist` 성공. 별도 `UV_PROJECT_ENVIRONMENT=out/test-runs/policy-m4-20261021/installed-env`에서 `uv sync --frozen --no-install-project`, `uv pip install --python .../installed-env/Scripts/python.exe --no-deps --reinstall .../dist/guard-0.1.0-py3-none-any.whl`로 설치했다. 제품 의존성/lock 변경 없음.
- `.venv/Scripts/python.exe -X utf8 -B out/test-runs/policy-m4-20261021/installed_smoke.py` → 저장소 밖 새 TEMP·격리 Python(-I)/설치본의 **19명령 PASS**. 실제 보존 M2 wheel/declared0.2.0으로 SUP-14/LIF-07 및 비대상 SUP-01의 수동 PASS를 만들고 M4 wheel로 재판정해 대상 UNKNOWN·비대상 PASS, 기존 EVD/RES 전체 필드/해시 보존을 확인했다. 이어 실제 /2 CLI 생성→import→판정→JSON/HTML에서 SUP 보안 PASS/기능·성능 UNKNOWN, LIF 보안·기능 PASS/성능 UNKNOWN, official=false·항목별 이유·Store.verify·동일 as_of 멱등을 확인했다. 합성 EXAMPLE/DECLARED 입력 계약 검증이며 실제 엔진 증거가 아니다.
- 정합성 `.venv/Scripts/python.exe -X utf8 -B out/test-runs/policy-m4-20261021/verify.py` → PASS. 허용13파일(기존10+신규3), 비대상 추적331파일 해시 보존, 문서 상대 링크43회·Python 구문·wheel과 현재 제품 소스 바이트 일치·기준 대비 diff 공백 검사 확인. 팩 Ref/77점검/7점검13선언/자동연결5, 카탈로그303/595·a13/b10/c165/d115 및 설명 JSON 일치도 재확인했다. core/report1파일 외 다른 코어·모델·스토어·실행기·팩·정책 예시·참고 원문 변경0이다.

### M4 원격 기본 전체 검증

- 구현 커밋 fa4ec8ae276e67bd1f266f93fc005b6d886d64d1, Ubuntu/Python3.11: `uv run pytest -q` → **627 passed, 18 deselected / 28.78초(PR), 43.72초(push)**. 실패/skip 없음. 기본1분 목표 충족, Windows에서 skip된 기존5건도 Linux에서 통과했다. 추가65개 사례를 포함한 기본 회귀이며 실제 엔진 검증은 아니다.
- 공식 API의 양쪽 completed/success와 실제 작업 로그를 확인했다. frozen 설치·`uv build --wheel`도 성공. PR CI https://github.com/dohashelby/gua/actions/runs/39563313641 / push CI https://github.com/dohashelby/gua/actions/runs/39563304626 . 앞서 로컬에서 수정한 실패를 남은 미해결 실패로 집계하지 않으며, 로컬 전체 성공으로 바꿔 기록하지 않는다.
- 초안 PR https://github.com/dohashelby/gua/pull/6 , base codex/gua-policy-m3-design / head codex/gua-policy-evidence-m4. merge-base23a02ab, ahead1/behind0, 원격13파일이 로컬 diff와 일치함을 확인했다. 선행 PR #5 미병합이며 자동 병합하지 않았다. 이 후속 커밋은 실제 CI 결과만 추가하고 제품 코드·팩·기존 증거는 바꾸지 않는다.

## 2026-10-21 — 정책 M5

- 기준: M4 2632c245bafd3628965e22c4d6dc86f0d1d3c046 → codex/gua-policy-m5. M4 초안 PR #6을 base로 유지한다.
- 구현: LIF-07 추론 충돌이 확인된 준비 전 수락 FAIL을 가리지 않게 판정 근거별 모순을 구분했다. 수락 모순/순서 미확인/첨부 부족의 UNKNOWN·기존 PASS 관문·신고 FAIL을 보존한다. declared 0.4.0이다.
- 등록: SUP-01/SUP-02 approval_record_system required str, 공백 PASS 보류·정책 문맥/보고 이유·과거 팩 호환. 팩12/DRAFT·두 정의2, 9점검/15경로·a14/b9/c165/d115, 77점검·303결정·595연결·자동 연결5 유지. examples/lab은 팩 revision만 변경했다.
- OBS-11은 미등록·미구현이며 docs/POLICY_M5_PLAN.md에 OBS-01 관계·사건/시간/누락/경보/종속 판정 선행 결정을 정리했다. 구현과 테스트 코드 작성을 먼저 완료했다.
- 검증: Windows / Python 3.11.16 / uv 0.12.11에서 `uv sync --frozen` 성공. 구현·테스트 전체 작성 후 `uv run pytest -q --basetemp=.review-tests-policy-m5 --junitxml=out/test-runs/policy-m5-20261021/first.xml --durations=12`: **651 passed / 3 failed / 5 skipped / 18 deselected, 134.70초**. 실패는 기존 SUP-01 무정책 가정 1건·새 테스트의 RES 출처 가정 2건이었다. 일반 prose-only 대조는 SUP-03으로 옮기고 RES는 EXAMPLE ENV/POL의 약한 출처를 유지한다는 기대를 수정했다(구현/불변식 완화 없음). `uv run pytest -q tests/test_policy_m5.py tests/test_select.py --basetemp=.review-tests-policy-m5-fix --junitxml=out/test-runs/policy-m5-20261021/fix.xml --durations=5`: **53 passed, 1.45초**, 실패 3건 모두 포함. 두 실행을 합산한 전체 통과 수로 표시하지 않는다.
- 제외/skip: 18개는 기존 Docker·실제 엔진 시험 제외. Windows skip 5개는 닫힌 루프백 포트의 거부/timeout 차이 3개와 symlink 권한 2개다. 지원 Linux CI의 전체 검증은 별도로 확인한다.
- 배포/과거 호환 검증: `uv build --wheel --out-dir out/test-runs/policy-m5-20261021/dist` 성공. 별도 venv에 wheel 설치 후 저장소 밖 TEMP·Python `-I`에서 실제 CLI/판정 **22명령 통과**. 실제 M4 wheel+보존 팩11의 추론 충돌 UNKNOWN을 재현하고 M5 재판정에서 보안 FAIL·기능 UNKNOWN·성능 UNKNOWN 확인. 기존 EVD/RES·팩11 SUP-01/SUP-02 PASS 보존, 반복 재판정 멱등·Store.verify 성공. 팩12 양식→선정→수동 증거→판정→JSON/HTML에서 정상 문맥 PASS·공백 UNKNOWN·escape·official false 확인. 모두 EXAMPLE 계약이며 실제 엔진 시험 아님.
- 무결성: 팩12 해시 `f3cada3bc4d193f8f4e834a11adea8e4387e1e340a79f19705b3fa44d1e0783c`. 시작 추적344개 중323개 바이트 보존, 기존21파일 변경·새4파일(합계25). 다른75점검/원문/추적 증거 보존, 카탈로그 기존ID/점검연결 보존·14행 소비 문맥 갱신, examples/lab은 revision만 변경. 팩11 복사본→로컬 재생성의 바이트 일치·멱등, 설명 JSON/팩/CSV 일치, wheel/source 일치·문서 상대 링크·git diff --check 통과. 근거는 ignored out/test-runs/policy-m5-20261021의 XML/installed-smoke.json/integrity-verification.json에 별도 보존.
- 보존/제약: 기존 tracked 증거·참고·다른75점검·다른 작업 트리를 보존한다. 실제 승인 시스템·엔진/두 이미지·유료 자원·운영 대상 시험은 하지 않는다. 실제 기업 정책/계정/권한/승인/SLA는 미정이다.

- M5 구현 커밋 `3272608a596b185d7496d892c1687c50492e1400`의 Ubuntu/Python3.11/uv0.12.11 전체 CI: [PR 실행 39567425652](https://github.com/dohashelby/gua/actions/runs/39567425652) **659 passed / 18 deselected, 40.30초**, 실패·skip 없음. [push 실행 39567406146](https://github.com/dohashelby/gua/actions/runs/39567406146) **659 passed / 18 deselected, 44.84초**. 양쪽 frozen sync·wheel 빌드 성공이며 Windows skip 5건도 지원 Linux에서는 실행·통과했다. 과거 M4의627통과와 이번659통과는 별도 실행이다.
- 초안 [PR #7](https://github.com/dohashelby/gua/pull/7), base codex/gua-policy-evidence-m4 / head codex/gua-policy-m5. 최초 merge-base2632c24·ahead1/behind0·원격25파일과 로컬 diff 일치를 확인했다. 이 후속 커밋은 실제 CI 기록만 추가하며 제품 코드/팩/테스트/증거를 바꾸지 않는다. 선행 PR #6 미병합이며 자동 병합하지 않는다.

## 2026-10-21 — 정책 M6 설계 문서

- 기준: M5 e353cd02b2709ab063355d881092ce249fa1b8e9, fetch 후 로컬/원격0/0·clean. PR #7은 open/draft·미병합. codex/gua-policy-obs11-m6-design에서 문서 작업하며 base는M5다.
- 한 일: [POLICY_M6_PLAN](docs/POLICY_M6_PLAN.md)에 M5 근거/검증 수준, OBS01/11 대응표, OBS11 연결12후보 분해, 소유권·타입 한계, 최소 수동 근거 계약/빈 예시·시간 구간, T01~24 예상 판정/계약 테스트, 실제 호출/변경 후보, 열린 결정/선행 조건, 다음 M7 프롬프트를 작성했다. M5 계획에는 링크만 추가하고 DECISIONS에 제안·미결 상태를 기록했다.
- 설계 제안/미구현: 사건별 정수map 제한 타입·5개 정책 경로·수동/3·OBS 전용 순수 평가·보고 이유. 문서 작성 승인을 제품 구현·기업 기준 승인으로 간주하지 않는다. M7 프롬프트는 실행하지 않았다.
- 기존 상태 유지: 팩12/DRAFT·해시 f3cada3bc4d193f8f4e834a11adea8e4387e1e340a79f19705b3fa44d1e0783c, 77점검·9점검15경로·자동 연결5·303결정595연결·a14/b9/c165/d115. OBS11은 여전히 정책/실행기/판정기 미등록이다.
- 검증: 문서 전부 작성 후 Windows/Python3.11.16에서 `.venv/Scripts/python.exe -X utf8 -B out/test-runs/policy-m6-20261021/verify.py` 실행. 상대 링크34개·JSON Pointer2개·문서 anchor1개·명시 코드 위치13개, 후보12개와 분류 b1/c7/d4·T01~24·열린 결정9개·빈 YAML·오차 구간 계산·정책/메타데이터·팩/계수·git diff --check를 확인했다. 코드 링크 위치4건과 밀리초 초과 정밀도의 비절삭 조건을 보완한 뒤 강화한 참조 검사까지 PASS, 오류0건.
- 보존: 시작 추적348개 중345개 바이트 동일, 기존 문서3개 변경·새 설계 문서1개뿐이다. 제품/테스트/SPEC/원문/증거/팩/CSV/설명JSON/예시·lab 정책에 변경이 없다. 근거는 ignored out/test-runs/policy-m6-20261021의 before.json/source-facts.json/document-verification.json에 보존했다.
- 과거 검증 재확인: 공식 GitHub API/작업 로그에서 M5 최종e353cd0의 PR39567720670·push39567715343 모두 success·659 passed/18 deselected·wheel 성공을 다시 확인했다. 앞선 M5 재검토의32 passed 및 과거22명령 설치본 기록과 함께 과거 결과이며 M6 실행으로 합산하지 않는다.
- 문서 범위이므로 로컬 기본 pytest/설치·wheel은 반복하지 않았다. 커밋 후 자동 CI는 별도로 확인하고 최종 SHA의 실행 링크/결과를 초안 PR 본문과 종료 보고에 기록한다.
- 다음 단계/막힌 것: 기술 프로파일·시간/경보 의미·독립 근거/case 범위를 사람이 검토해 채택해야 다음 제품 구현을 진행한다. 실제 기업 목록/수치/권한/승인/SLA·장애 대응은 별도 미결이다. 실제 엔진/두 이미지·collector 주입·운영/유료 자원 시험은 수행하지 않았다.

## 2026-10-21 — 정책 M7 구현

- 기준: M6 b404a6d847f932edda926c0185572ac315ae7ef1 → codex/gua-policy-obs11-m7, base는 미병합M6 PR8. 시작349파일 해시·팩12·기존CSV/정책을 ignored out/test-runs/policy-m7-20261021에 보존했다.
- 구현: OBS11 required목록+사건별4개map·dict[str,int], 수동/3·구형/1/2 능력 보존, guard-audit-evidence/1의 프로파일/시도/주장별근거·시계/조회/경보/종속처리, 순수상한/확인FAIL·RPT이유 연결. manual-entry0.4.0/declared0.5.0. 계약과 한계는 docs/POLICY_M7.md다.
- 유지/계수: 팩13/DRAFT·OBS11정의2·10점검20경로·a19/b8/c161/d115·77ID/303결정595연결·자동연결5. 실제기업값/승인·collector/엔진·다른RES자동전파·복구SLA·원본진위는 미검증/미정이다.
- 검증: Windows/Python3.11.16/uv0.12.11에서 구현·테스트·문서 전체 작성 후 `uv sync --frozen` 성공. `uv run pytest -q --basetemp=.review-tests-policy-m7 --junitxml=out/test-runs/policy-m7-20261021/first.xml --durations=12`: **741 passed / 1 failed / 5 skipped / 18 deselected, 299.84초**. 실패는 기존 test_unknown_type_rejected가 신규지원 dict[str,int]를 미지원으로 기대한 테스트 가정이었다. 실제 미지원 dict[str,str]로 대조를 바꾸고 빈/0/음수 map의 얕은 타입 계약3개를 추가했다(의미 검증/판정 완화 없음).
- 재검증: `uv run pytest -q tests/test_policy_m7.py tests/test_policy_values.py --basetemp=.review-tests-policy-m7-fix --junitxml=out/test-runs/policy-m7-20261021/fix.xml --durations=5`: **110 passed, 22.59초**. 이후 비대상 audit_evidence:null도 filled/unfilled 모두 명시 거부하도록 보완하고2개 회귀를 추가했다. `uv run pytest -q tests/test_policy_m7.py -k "invalid_batch or v2_still or legacy_payload or pinned_refs or old_formats" --basetemp=.review-tests-policy-m7-null --junitxml=out/test-runs/policy-m7-20261021/null-fix.xml --durations=3`: **21 passed / 69 deselected, 14.68초**. 별도 실행을 합산한 전체 통과 수로 표시하지 않는다.
- skip/제외·환경: Windows 루프백 거부/timeout 차이3개와 symlink 권한2개는 기존5skip, Docker/engine18개는 기본 제외다. Windows 전체 실행은1분 목표를 넘었으며 지원 Linux의 최종 전체 CI 시간/결과는 별도 확인해 PR 본문에 기록한다. 최종 제품 코드의 새 OBS 테스트90개가 있으며 실제collector를 주입한 결과가 아니다.
- 설치/호환: `uv build --wheel --out-dir out/test-runs/policy-m7-20261021/dist` 성공. 저장소 밖 TEMP·별도 설치 venv·Python -I, PYTHONPATH/PYTHONHOME 차단과 설치 collector/source 바이트 일치 확인 후 **29명령 통과**. 실제 M5 wheel+팩12가 만든 /2 OBS/SUP 원본 EVD/RES·PASS를 보존해 새0.5.0으로 재판정/멱등/verify 확인. 새 팩13 /3의 정책양식→선정→수동 import→판정→JSON/HTML에서 OBS security PASS/기능·성능UNKNOWN·SUP/LIF 유지·official false, 확인된 정상 처리 위반 FAIL·과거 /3 객체 보존 확인. 최초 설치 검증29명령도 별도 installed-smoke-initial.json에 보존하며 최종 결과와 합산하지 않는다.
- 무결성/문서: 허용27파일만 변경(기존22/새5), 시작349개 중327개 바이트 동일. 다른76점검/원문/추적 증거·예시/lab의 값/scope/승인 보존. 팩13해시 **7db2fb622c87e5fee4bcf07e82ef0b2112705b81036dd0b103db71eacce2e3ba**, 팩12복사→로컬 재생성 동일·멱등, 메타데이터/CSV/manifest·wheel/source 일치, 새 순수helper의 I/O/현재시각 접근 없음, 문서 상대링크599개/Pointer533개·CSV 출처·diff check 통과. M6의 과거 코드 위치는 기준 b404a6d의 고정 링크로 보존했다. 근거는 ignored out/test-runs/policy-m7-20261021의 XML/installed-smoke.json/integrity-verification.json/source-facts.json이다.
- 커밋 후 검증: 최종 SHA의 원격HEAD·PR diff·지원 Linux 전체 CI/frozen sync/wheel 결과는 초안PR 본문과 종료 보고에 기록한다.
- 다음: 실제 정책/근거의 업무 적정성·조건부경보/역할별규칙·운영대응은 별도 결정 후 격리 실증으로 검증한다. 이번 작업에서 실제 자원 생성·collector 주입·운영 요청은 하지 않는다.

## 2026-10-21 — 정책 M8 구현

- 기준: M7 3841b268c65cc32fcf31eaa8de69e8f507c27fa5, fetch 후 원격/로컬0/0·clean, PR9 open/draft·미병합. codex/gua-policy-m8의 base는M7이다. 시작354파일 hash·팩13·CSV·examples/lab을 ignored out/test-runs/policy-m8-20261021에 별도 보존했다.
- M7 검토: OBS11 정책·수동/3·구형/1/2·순수 시간/조회/FAIL 상한·보고 사유가 연결돼 있다. M7 제품 회귀를 확인해 바꾼 것은 없으며 실제 collector/원본 인증/기업 승인/엔진·운영 실증은 여전히 미검증이다. 과거 최종CI752/18 및 설치29명령을 이번 실행 결과로 합산하지 않는다.
- 구현: usage_allowed(OBS04/05), replay_allowed(OBS07/08) required bool 등록. OBS04 false/나머지 true가 수동 검토 문맥이다. 다른/미확인 문맥은 각 축의 신고 PASS만 UNKNOWN으로 보류하고 FAIL·UNKNOWN 비승격·기존 증거/PASS 관문을 보존한다. 실제 상태·비적용·자동 제외·새 FAIL을 정책값으로 만들지 않는다.
- 구조: declared0.6.0의 작은 순수 함수, 기존 POLICY_CONTEXT/report·템플릿을 재사용한다. core/models/store·수동 입력 코드·새 실행기·의존성 변경0이다. manual-entry0.4.0·수동/3·/1/2·기존 payload/과거 객체는 유지한다.
- 정합성: 팩14/DRAFT·네 정의2·14점검24경로·a21/b6/c161/d115·77ID/303결정595연결·자동연결5. 카탈로그 두 결정의 소비와 기존14행 코드 줄 참조를 갱신했다. 다른73점검/원문/기존 증거·examples/lab 값/scope/출처/승인을 보존한다.
- 문서: docs/POLICY_M8.md의 원문·소유권·분기 표·공유 정책 일관성 한계·호환·후속6후보와 M9 설계 프롬프트, SPEC/입력/실행 안내/카탈로그/결정 기록을 작성했다. 실제 기업값·승인·usage 송신·replay 실행·엔진/운영/유료 자원 시험은 하지 않는다.
- 구현 묶음 완료 시점: 구현·회귀 테스트·문서 전체를 먼저 작성한 뒤 frozen sync·기본 전체·wheel/격리 설치본·무결성 검증을 시작했다. 실제 결과는 아래와 같다. M7 테스트의 현재 팩/버전 기대만 갱신하고 의미·불변식·skip/제외는 완화하지 않았다.

### M8 로컬 검증 결과

- Windows/Python3.11.16/uv0.12.11, uv sync --frozen 성공. 구현·테스트·문서 작성 후 기본 전체 `uv run pytest -q --basetemp=.review-tests-policy-m8 --junitxml=out/test-runs/policy-m8-20261021/first.xml --durations=12` → **817 passed / 28 failed / 5 skipped / 18 deselected, 290.94초**. 기존 테스트는 통과했고 새 M8 테스트의 입력 구성/표시 가정에 오류가 있었다.
- 최초 실패:20건은 단위 fixture의 봉인 후 값 변경·미재봉인,4건은 미수집 관측에 값이 남은 잘못된 fixture,4건은 RPT에 RES의 영문 원문 사유가 그대로 나타난다는 잘못된 기대였다. 제품 무결성·판정·표시 규칙을 완화하지 않고 별도 봉인한 음성 fixture·미수집 null·RPT의 기존 한국어 미인증 안내 검증으로 수정했다. 정상 입력의 코어 PASS 대조도 추가했다.
- 첫 수정 후 M8만 실행한 fix.xml은 **90 passed / 8 failed, 5.51초**였다. 남은 미수집 fixture4건과 EVD 자유 메모가 RPT에 직접 전달된다는 가정4건을 보완했다. 실제 보고서/RES의 사유와 renderer에 전달된 RPT의 escape를 각각 검사한다. 이 과정의 제품 코드 변경은 없다.
- 최종 영향 범위 `uv run pytest -q tests/test_policy_m8.py tests/test_policy_m2.py tests/test_policy_m5.py tests/test_policy_m7.py tests/test_policy_template.py --basetemp=.review-tests-policy-m8-recheck --junitxml=out/test-runs/policy-m8-20261021/recheck.xml --durations=5` → **262 passed / 1 skipped, 65.00초**. 새 M8 98개와 기존 정책·OBS/SUP/LIF·양식 회귀를 포함한다. 별도 실행을 더해 전체 통과 수로 표시하지 않는다.
- 전체 skip5는 기존 Windows 루프백 거부/timeout 차이3개·symlink 권한2개, 재검증 skip1은 symlink 권한이다. 기본 제외18개는 Docker/engine 시험이다. Windows 전체1분 목표는 미달이며 지원 Linux 전체 CI는 커밋 후 별도 확인한다.
- `uv build --wheel --out-dir out/test-runs/policy-m8-20261021/dist` 성공. 별도 venv에 frozen 의존성과 wheel을 설치하고 저장소 밖 TEMP·Python -I·PYTHONPATH/PYTHONHOME 차단·설치된 declared/source 바이트 일치 확인 후 **24명령 통과**. 실제 보존 M7 wheel/팩13의 /3으로9점검 EVD/RES를 만들고 M8 재판정에서 과거 객체/해시·기존 분기 PASS·OBS/SUP/LIF·멱등·Store.verify를 보존했다. 새 팩14 /3에서는 OBS04/07 PASS·OBS05/08 UNKNOWN·false와 분기/한계의 JSON/HTML·official false·기존 OBS/SUP/LIF를 확인했다. 합성 EXAMPLE/DECLARED 계약이며 실제 usage/replay 실행이 아니다.
- 정합성 verify.py PASS: 허용26파일(기존20/신규6), 기존354개 중334개 바이트 동일·다른73점검/원문/증거·예시/lab 값 보존. 팩14 해시 **c5e35da1b52e4438b1427e8c76b3ad767b415a35936479c841631df165e8dad0**. 팩13 복사→재생성 동일/멱등·카탈로그303/595/분류·정확Ref 설명24경로·wheel/source·문서598링크/535Pointer·CSV출처·diff check를 확인했다. CSV는 두 소비 행과 기존14행의 이동한 코드 참조만 갱신했다.
- 커밋 후 최종 SHA의 원격HEAD·초안 PR/base/diff·지원 Linux 전체 CI/frozen sync/wheel 결과는 PR 본문과 종료 보고에 기록한다. 실제 엔진·두 이미지·usage 송신·replay·운영/유료 자원 시험은 하지 않았다.

## 2026-10-22 — 정책 M9 설계 문서

- 기준: M8 c77636cd4ecf5cc7fada8e053c95a10110c453f2, fetch 후0/0·clean, PR10 open/draft·미병합. codex/gua-policy-input-m9-design에서 base를M8로 유지한다. 시작 추적360파일 hash/HEAD/status를 ignored out/test-runs/policy-m9-20261022에 보존했다.
- 한 일: docs/POLICY_M9_PLAN.md에 M8 검토/검증수준·REQ07~10 원문/구현 대응·두 카탈로그ID/소유권·endpoint/형식/조합·실제호출/증거/hash/비교·T01~22 반례·대안/변경위치·열린업무결정·복사 가능한 M10 프롬프트를 작성했다. M8 문서에는 후속 링크만 추가하고 DECISIONS에는 제안·미결 상태를 기록했다.
- 기술제안/미구현: REQ09 단일engine token-array 정상표본에 대응하는두목록·두범위관측만 첫프로파일로 권고한다. 복수/부분/미지원은 요청전중단, real/오프라인/수동의 PASS상한·FAIL보존·수동의미hash·rule_table사유의 제한적core/report 전달을 설계했다. 관계표/재사용ID/renderer/sampling·다른3점검 자동화는 후속이며 현재 제품/팩을 바꾸지 않는다.
- 기존 상태 유지: 팩14/DRAFT·hash c5e35da1b52e4438b1427e8c76b3ad767b415a35936479c841631df165e8dad0·77점검/14정책점검24경로·303결정595연결/a21b6c161d115·자동연결5·declared0.6.0/manual-entry0.4.0/수동3. 두 입력정책은 여전히b·미등록이다.
- 과거 결과 재확인: M8 최종SHA의 공식API/작업로그에서 PR39586507246·push39586490000 성공,850 passed/18 deselected·33.21/47.19초·frozen sync/wheel 성공을 확인했다. M8의 첫실패는테스트fixture/표시가정수정후관련262/1skip와최종CI로해소됐다. M8설치24명령과앞선A의2026-10-22 재검토98/4.05초는과거기록이며M9실행으로합산하지않는다.
- 문서 묶음 완료 시점: 네 문서 작성을 마쳤고 이제 링크·코드위치·JSON Pointer·예시·표/프롬프트·전체바이트보존을 검증한다. M9에서는 제품/테스트/팩/CSV/메타데이터/예시·lab 정책·원문/증거 파일을 변경하지 않고 로컬pytest/새wheel·엔진 시험을 반복하지 않는다. 문서검증결과는 아래 추가한다.
- 다음/막힌 것: M10 기술 프로파일의 채택과 실제 기업 target/허용범위/승인·모델/소비근거·시험조건 결정이 후속이다. 설계문서 작성의 차단 조건으로 묶지 않았으며 운영/엔진/두이미지·usage/replay·유료자원 시험은 하지 않았다. 최종SHA의CI/원격/PR검증은 PR본문과종료보고에기록한다.

### M9 문서 작성 후 검증

- Windows/Python3.11.16에서 `.venv/Scripts/python.exe -X utf8 -B out/test-runs/policy-m9-20261022/verify.py` 실행. 상대링크34·JSON Pointer10·문서anchor1·검토HEAD 고정코드위치18·설계T01~22·EXAMPLE YAML조각1·목록곱집합반례·M10 10단계/버전/예상계수·CSV/팩/설명JSON 정합성·diff check를 확인했다. FakeExecutor 고정링크가 클래스 대신 관측생성행을 가리킨1건을 수정한 뒤 PASS, 오류0건이다.
- 변경은 기존문서3개에 후속기록 추가·신규설계1개뿐이다. 시작360추적파일중357개바이트동일이며 제품·테스트·SPEC·팩/CSV/메타데이터·examples/lab·원문/기존증거는 변경0이다. 기존3문서의 M8까지 내용도 바이트prefix로 보존했다. 팩14해시·77ID/14정책점검24경로·303결정595연결/a21b6c161d115·자동연결5를 재확인했다.
- 과거 M8 설치로그24명령 exit0와 앞선 A의98통과XML은 읽어서 대조했으며 다시 시험하지 않았다. 새 로컬 pytest·wheel·실제엔진/두이미지·운영/유료자원 시험은0이다. 문서 검증을 제품 실행 검증으로 표시하지 않는다.
- 근거는 ignored out/test-runs/policy-m9-20261022의 before.json/source-facts.json/document-verification.json과 과거CI재조회로그다. 커밋후 최종SHA의 자동CI·원격HEAD·초안PR base/diff는 PR본문과종료보고에별도기록한다.

## 2026-10-22 M10 REQ-09 입력 범위

- 기준 M9 c945f3d, 브랜치 codex/gua-policy-input-m10. 정책2개·관측2개, 실행 전 검사·자동/수동 PASS 상한·수동 hash·보고 연결을 구현했다. 기존 정의·원문·과거 증거와 타 점검을 보존했다.
- 팩15/DRAFT·REQ09정의5·14점검26경로·a23/b4/c161/d115·자동연결5. 기업 값은 미입력, 실제 엔진/두 이미지/운영/유료 자원은 실행하지 않는다.
- 검증: 구현 묶음 완료 후 Windows 기본전체 최초892통과/52실패/5skip/18제외(112.98초), 테스트 CPU/판정기/보고서 가정 및 기존 필수키 fixture 수정 후 관련143통과(26.36초), 최종전체944통과/실패0/5skip/18제외(206.02초). 새99사례·불변식/기존회귀 포함. skip은 기존 루프백3/symlink2, Windows1분 목표 미충족이다. frozen sync·wheel·저장소밖 실제 M8 wheel/팩14→M10 자동/수동 증거 재판정과 설치본CLI21명령 통과. 기존증거/다른76정의 보존·생성멱등·metadata일치 확인. 직접 명령/환경·실패원인·미검증은 [M10](docs/POLICY_M10.md), XML/설치로그는 out/test-runs/policy-m10-20261022에 남겼다. 최종SHA의 Linux CI·원격/base/diff 확인은 초안PR에 기록한다.
- 후속: 실제 기업 전체 목록·대상·승인·vocab 근거 확보, 복수 관계표는 별도 설계.

## 2026-10-22 M11 — REQ-09 수동 일관성·캐시 설계

- 기준 M10 5c0db82, codex/gua-policy-m11, PR base=M10(미병합). 수동 신고PASS와 관측상충을 판정표로 대조하여 보안/기능 PASS만 UNKNOWN으로 제한한다. declared0.8.0, 신고FAIL/UNKNOWN·성능·과거정의·기존코어/실행/수동hash/증거는 보존한다.
- 팩15/DRAFT/REQ09정의5·77/14정책점검26경로·303결정595연결/a23b4c161d115·자동연결5 유지. PUBLIC-PREFIX/CONTEXT는 설계만 했으며 등록하지 않았다. M12 REQ16 제한 수동 계약과 복사 프롬프트는 docs/POLICY_M11.md에 작성했다.
- 구현·테스트·문서 묶음 완료 후 Windows/CPython3.11.16/uv0.12.11에서 기본전체993통과/실패0/5skip/18제외(210.14초), 신규49사례 포함. 최초전체에서통과했다. skip은기존루프백3/symlink2, Windows1분목표미달이다. frozen sync/export·wheel·별도설치·저장소밖 실제M10 wheel/팩15→M11 정상/상충EVD/RES 재판정29명령통과: 상충축UNKNOWN·정상/원본/hash·멱등·CLI JSON/HTML 확인. 정합성검증은팩전체/기존증거/코어등보존·metadata일치·설계16반례/3예시행·M12미실행을확인했다. 직접명령/환경/느린구간은 [M11](docs/POLICY_M11.md), 로그는 out/test-runs/policy-m11-20261022에보존한다. 과거M10 결과와합산하지않는다. 최종SHA Linux CI/durations·원격/base/diff는초안PR에기록한다.
- 업무미결: 전체 문맥·공개분류/신뢰집단·실제객체/consumer·승인/담당·시험대상/예산/중단조건. M12·실제엔진/두이미지/운영/유료자원은 실행하지 않는다.

## 2026-10-22 M12 — REQ-16 필수 캐시 문맥

- M11 06efef4에서 분기, codex/gua-policy-cache-m12, PR base=M11. required_cache_contexts와 /3 generic 관측에 문맥별3case 수동 계약을 구현했다. declared0.9.0 + 전용 순수 helper, core/models/store/collector/실행기 변경0이다.
- REQ16정의2·팩16/DRAFT·77점검·15정책점검27경로·a24/b3/c161/d115·303결정595연결·자동실행5. CACHE-CONTEXT 공유 후보의 실제 등록 경로는 REQ16뿐이다. 기업 values/scope/승인과 기존 증거·비대상 팩 정의는 보존한다.
- 구현·테스트·문서 초안 후 직접 검증: 최초1135통과/4실패(Windows fixture CRLF/LF hash 불일치), 관련 수정188통과/1skip, 최종1139통과/실패0/5skip/18제외(299.01초, 신규146사례). 기존skip은 루프백3/symlink2이며 제외/skip을 늘리지 않았다. frozen sync/export·wheel·별도설치와 저장소 밖 실제CLI 최종38명령, M11 wheel/팩15→M12의 legacy REQ16·SUP/LIF/OBS·REQ09 재판정·원본/hash/멱등·JSON/HTML을 확인했다. 보조검사의 비선정 행 가정도 수정했고 제품 판정은 완화하지 않았다. Windows1분 목표는 미달이다. 직접 결과/명령은 [M12](docs/POLICY_M12.md), 최종 SHA Linux CI는 초안 PR에 기록하며 과거M11 결과와 합산하지 않는다.
- 남은 일: 기업 실제값/신원/객체/첨부 근거 결정, REQ15/17·실캐시 자동 시험 후속 설계. 실제 엔진/운영/유료 자원과 M13은 진행하지 않는다.

## 2026-10-23 M13 — REQ16 unknown과 REQ15 설계

- 기준 M12 55a24b2, codex/gua-policy-cache-m13, PR base=M12. 허용 enum unknown을 문자열 근거표식과 분리하고 추론 상태만 미확인인 경우 기능 축만 보류한다. declared0.9.1과 기존helper 두 파일이며 core/models/store/collector/실행기 변경0이다.
- 팩16/DRAFT·REQ16정의2·77점검·15정책점검27경로·303결정595연결·a24/b3/c161/d115·자동실행5 보존. 소비 버전 설명3행과 metadata만 갱신한다. REQ15·PUBLIC-PREFIX·새정책은 미등록이다.
- 구현·테스트·REQ15 설계·M14 초안 완료 후 Windows/CPython3.11.16/uv0.12.11에서 기본전체1279통과/실패0/5skip/18제외(370.58초, 신규140사례). 첫실행통과, skip은기존루프백3/symlink2이며 제외를 늘리지 않았다. frozen sync/export·wheel·저장소밖 설치본38명령·실제M12 wheel/팩16 unknown재현→M13 축별보완·legacy팩15/REQ09/SUP/LIF/OBS/미등록REQ15 보존·JSON/HTML/원본/hash/멱등을 확인했다. 정합성은팩전체/기존out61/M12검증120·코어등바이트보존·metadata/링크/설계20반례/예시2를검증했다. Windows1분목표미달이며 직접명령/시간은 [M13](docs/POLICY_M13.md), 최종SHA Linux CI는초안PR에기록한다. 과거M12 수와 합산하지 않는다.
- 다음/미정: M14 기술 계약 검토와 기업 집단/신원정책/공개분류·consumer·승인/담당·대상/권한/예산/중단조건. 실제 엔진/운영/유료 자원·M14는 실행하지 않는다.

## 2026-10-23 — Windows CPU 제품화·자동화 1차

- 기준 M13 `714b8bd60ebae3f8bde2bd056f7850ab38325209`, 원격 M13 동일·시작 clean. 작업 브랜치 `codex/gua-windows-automation-phase1`; 상위 정책 PR이 미병합이므로 초안 PR base는 M13이다. 사용자 승인 범위는 CPU 제품 기동·기존5 보강·REQ10/REQ13/OBS03 자동화·전체 구현 후 검증/수정·문서·커밋/푸시/초안PR이다.
- 구현: `guard prepare-validation`/`guard validate`의 관리 수명주기, bounded CPU snapshot 기동·FP32/byte KV·자원 상한·Windows 경로·소유 자원 정리와 별도 정제 진단. 기존5는 추론 정상 대조의 model/choices/finish_reason/usage를 검증하고 독립 FAIL을 수집 예외 뒤에도 보존한다. 새3은 sampling API·응답 반환/오류·실제 선정 로그를 수집하고 관측한 범위만 판정한다. 신규 정의의 수동 PASS에는 관측 상한과 같은 프로파일의 순수 정책 의미 제약을 적용한다. core/models/store·새 의존성 변경0이다.
- 등록: 팩17/DRAFT/77개·해시 `1adbb9e624136a8985e72ca31f6606ebff5d5fdd34ad641c7903a27ec0e0b4d2`, 정책18점검38경로·자동연결8개(신규3개 제한 프로파일). 카탈로그 원문303행·595연결 보존+입력 투영11행=314행606연결. 원결정 전체 해결로 세지 않는다. A47/B14/C16 분류는 완료율이 아니다.
- 직접 실제 실행: Windows11 x64/Intel CPU/WSL2 Linux amd64·GPU미사용·vLLM0.31.0 CPU pinned image와 실제 opt125m snapshot. 8개 모두 COMPLETED/MEASURED·정상 대조true·cleanup오류0·JSONHTML·verify/반출/복원 성공·officialfalse. 보안/기능은 기존5 PASS/PASS, REQ10 UNKNOWN/PASS, REQ13 FAIL/UNKNOWN, OBS03 UNKNOWN/PASS. REQ13은 금지 반환을 실제 확인한 시험 정책 FAIL이며 정상 기능4개는 성공했으나 private_system 챌린지 미실행으로 INV11이 기능 PASS를 보류했다.
- 실제 3구성×5: 노출5FAIL·강화5PASS·짧은timeout 4UNKNOWN+PLT01 PASS. 원래 보안 기대14/15·행렬exit1을 그대로 보존한다. PLT01은 관측이 완비된 실제 PASS여서 UNKNOWN으로 바꾸지 않았다. 짧은 시간이 항상 미수집이라는 시험 가정의 한계다. 원본과 분리해 정상 대조/필수관측/챌린지/고정 판정표 PASS를 확인하고, 복원본15개 재판정·의미 동일·멱등·원래 객체/Ref/첨부/보고서와 원본store 바이트 보존을 검증했다(새RES0개도 정상 멱등). 이 검증은 원래 행렬success=false를 덮지 않는다.
- 실행 중 수정: hardened 첫 추론에서 Triton 캐시와 임시 .so가 /tmp noexec에 막힌 두 실패를 원인/진단과 함께 보존. CPU hardened의 TRITON_CACHE_DIR/TMPDIR만 기존 exec tmpfs로 옮겨 /tmp noexec·nonroot·RO·capdrop를 유지했다. 진단은 EVD 첨부나 bundle 자동 포함물이 아닌 별도 파일+SHA다. credential repr·중첩/잘린 로그 정제도 보강했다.
- 검증: 구현/테스트/문서 초안을 전부 쓴 뒤 frozen sync와 테스트를 시작했다. 최종 Windows64/Python3.11.16 기본 전체 `python -X utf8 -m pytest -q --basetemp=.review-tests-phase1-final-r3 --junitxml=<외부>/pytest-final-r3.xml --durations=15` → **1639 passed / 0 failed / 5 skipped / 18 deselected,171.47초**. skip은 기존 Windows 루프백3/symlink2, 제외는 Docker/engine18이다. Windows1분목표는 미달이며 실제 엔진 수와 기본 통과 수는 합산하지 않는다. 중간 테스트 가정 실패와 INV14 판정기의 실행기 import 경계 실패는 보존했다. 동일 순수 함수를 공통모듈로 이동해 집중123개·최종 전체를 통과했고 invariant를 완화하지 않았다.
- 배포본: 별도 wheel/새 venv/외부cwd/Python -I·환경경로 차단에서 소스=wheel=설치69파일 일치,CLI16명령 기대일치·정책38경로·새3 합성 판정/JSONHTML/verify0. 최종 Windows wheel SHA `7b3186e946457b47228e7d1c6f53470e6b8b6c947ca85eaa094ad0c252a7dfaa`. 합성 설치 결과는 실제 엔진 결과로 세지 않는다.
- 보존: 보호176파일·다른74정의·기존원문/증거·7객체 저장계약 유지, 임시팩재생성2회/metadata/카탈로그/CSV정합 확인. 모델7파일 inventory와 기존5컨테이너 ID/상태 전후 동일·기존kind2개 계속실행. 비용/운영시험·GPU·두 실제이미지 비교·기업승인·runner소비·실제예외dump 전체는 미검증이다.
- 자세한 명령/범위/직접 결과와 후속 조건은 [AUTOMATION_PHASE1](docs/AUTOMATION_PHASE1.md), 선별 실증 요약은 [검증 JSON](docs/evidence/automation-phase1-20261023.json)을 따른다. 전체 모델/DB/로그/개인 경로는 커밋하지 않고 저장소 밖 output의 이번 phase 폴더에 원본을 보존했다. 커밋 후 최종SHA 원격일치·지원Linux CI·wheel 결과는 초안PR 본문과 종료 보고에 기록한다.

## 자동화 2차 — 고정 CPU chat·REQ-07·관측 계약 (2026-10-23)
- 한 일: 실행 프롬프트에 따라 고정 readonly template/안정 비교 설정, REQ-07 POL3·관측13·4챌린지·실제 token 소비/경계·수동 PASS 상한·보고서, REQ-13 private_system 실측, matrix/2·읽기 전용 과거 분석을 연결했다. PACK18/DRAFT·9자동연결·19정책점검/41경로·카탈로그317행/609연결이다.
- 테스트 결과: 기본 전체 1781pass/5skip/18제외(JUnit suite 364.50s), 마지막 adapter 보수 관련 128회귀 통과. 실제 표와 원본 UNKNOWN/FAIL 보존·반출/복원/저장 팩 재판정·wheel71파일/17CLI 검증은 [직접 기록](docs/AUTOMATION_PHASE2.md#검증-기록)·[선별 증거](docs/evidence/automation-phase2-20261023.json)를 따른다. 과거1차14/15 exit1과590파일 보존. 최종SHA Linux CI는 PR에서 별도 확인.
- 다음 단계: REQ-11의 일반/SSE 소비 귀속·OBS-09의 실제 collector/parser를 독립 계약으로 설계한 뒤 제한 실행기를 확대한다. 기업 정책 확정과 운영 증거 수집은 구분한다. Windows 기본 테스트1분 목표 미달의 I/O도 후속 개선한다.
- 남은 것: 9연결은77전체 완료 수가 아니다. CPU성능/GPU/서로 다른 두 실제 이미지 비교·임의template·REQ10하위소비·OBS03예외dump·기업승인 전체는 미검증. 비용서버/운영시험/병합은 수행하지 않았다.

## 자동화 3차 — REQ-11 연결 귀속·OBS-09 실제 참조 수집 (2026-10-23)
- 한 일: 실행 프롬프트에 따라 두 실행기·경계 있는 JSON/SSE 수집기·명시적 native INFO 기동·실제 parser/별도 escaped HTML·순수 정책/수동 PASS 상한을 연결했다. PACK19/DRAFT·11자동연결·21정책점검46경로·카탈로그322행614연결·adapter0.4.0/declared0.12.0이다.
- 테스트: HTML 마지막 보수 전 기본전체 2016pass/5skip/18제외(JUnit455.55s), 마지막 표시바이트 회귀55pass(3.42s). 첫9실패의 FD/시계/기대목록을 고치고 전체 재실행했다. 최종 SHA 전체 Linux CI는 초안 PR에서 별도 확인한다. Windows1분 목표 미달이며 skip/제외를 통과로 세지 않는다.
- 실측: Windows/WSL2 pinned CPU·실제 OPT로 REQ-11(JSON4쌍/SSE4쌍,20요청)·OBS-09(7사례)·PLT-01 S/F PASS/PUNKNOWN. 첫 OBS 표시내용/첨부Ref는 맞지만 별도 display digest가 Windows 줄바꿈과 달라 원본 보존 후 고정 UTF8저장+새OBS 단독02로 재검증했다. 기업 principal/SIEM/worker 병렬성·GPU/성능/두 실제 이미지 비교는 미검증, official=false다.
- 보존/배포: 두 시도 verify·반출·새 복원·저장 팩 재판정·JSONHTML, 기존 객체/보고서/store/모델/컨테이너 불변·관리자원정리. 최종wheel77파일/17CLI·frozen/-I·readonly준비,팩재생성2회/metadata/로컬출처·보호167추적파일과다른75정의 보존을 확인했다. [직접 기록](docs/AUTOMATION_PHASE3.md#검증-기록)·[선별 증거](docs/evidence/automation-phase3-20261023.json)를 따른다.
- 다음 단계: REQ-10 runner 실제 소비·OBS-03 예외 dump를 별도 계약으로 확장하고 기업 신원/로그 필수필드는 팀이 정한다. 현재11연결은77전체 완료가 아니다. 임의template/processor·취소/child/retry·외부 collector는 별도 묶음이다.

## 2026-10-23 — 기존 자동화 판정·준비 경로 보강

- 기준 phase3 5a35251에서 codex/gua-automation-hardening으로 분기했다. REQ11 생성 출력 미검증의 보안 PASS 상한, update side별 sentinel, prepare의 점검별 정적 지원 안내를 보강한다. 새 정책/실행기와 실제 엔진 기동은 없다.
- 팩20/DRAFT·REQ11정의3·77개·자동11·정책21점검46경로·322행614연결을 유지한다. 과거 팩/증거/정책값·기본fake설정을 보존한다.
- 전체 구현·테스트코드·문서 초안 후 검증/실패수정 완료. 최초26개 보조 코드 가정 실패수정후2066통과, OBS03안내 보수21회귀추가 후 최종2087통과/0실패/5skip/18제외(221.7초). 1분목표미달·실제엔진미기동. wheel78파일/-I/CLI30·팩재생성2회·175파일/다른76정의·정책값/이력보존을 확인했다. [직접 기록](docs/AUTOMATION_HARDENING.md)과 [요약](docs/evidence/automation-hardening-20261024.json)을 따른다. 다음 두 실제 이미지 실증은 계획만 작성했다.

- 2026-10-24 원격 재확인: PR2~18은 모두 main 병합 완료(최종24f7d90). 코드 동일·.DS_Store만 다른 최신 main으로 fast-forward해 기존 로컬 수정을 보존했다. 이번 초안 PR base는 main이며 GitHub PR 병합/닫기/base변경/rebase/force-push는 수행하지 않는다.

- 한 일: 2026-10-24 PR A — 수동 판정의 항목·감사 evaluate 예외를 보호하고 고정 사유만 기록한다. 신고 FAIL/UNKNOWN과 기존 정상 판정·버전·팩을 보존한다.
- 테스트 결과: 회귀 먼저 16실패→16통과. Linux 기본 전체 2580통과/0실패/0skip/18제외, pytest 149.92초. 최초 전체의 버전 고정 충돌11건은 기존 버전 유지로 해결했다.
- 다음 단계: main 기준 별도 PR B에서 기본 suite 병목을 측정하고 준비 I/O를 줄인다.
- 막힌 것: 없음. 실제 엔진·이미지 pull·새 정책·팩 변경은 수행하지 않았다.

- 한 일: 2026-10-24 v1 PR B — main 00c2976의 반복 준비만 불변 seed와 독립 DB·첨부 복사로 공유했다. 기존 사례·assert·기대값과 제품 코드를 보존하고 격리 회귀 5개를 추가했으며, 사용자 승인에 따라 60초 초과는 실패 대신 부모 벽시계 기록으로 관리한다.
- 테스트 결과: Linux WSL 2564→2569 통과, 실패/skip 0·기존 제외 18, 부모 243.361→195.885초다. ba374d9의 CI 부모는 [58.354초](https://github.com/dohashelby/gua/actions/runs/40074036680)/[86.218초](https://github.com/dohashelby/gua/actions/runs/40074030720), 문서만 변경한 2694e4a는 [86.532초](https://github.com/dohashelby/gua/actions/runs/40074293956)/[61.167초](https://github.com/dohashelby/gua/actions/runs/40074291530)이며 모두 2569 통과·설치본 검증 성공이다. 입력 key 보강 회귀 25개도 통과했다.
- 다음 단계: B의 기능 검증과 소요시간 기록을 유지하고 PR C의 두 실제 이미지 실증으로 진행한다. 모든 기존 사례와 wheel/설치본 검증을 유지하며 옮기거나 제외한 사례는 없다.
- 막힌 것: 60초의 안정 달성은 미확인이지만 최신 사용자 승인으로 시간 초과에 따른 gate·중단 요구가 해제됐다. PR C 실제 이미지 실행·새 pull·실측 문서·사람 확인 묶음은 아직 수행 전이다.

## 프레임워크 확정본과 최신 main 통합 — 2026-10-26
- 한 일: main 3b6a5d6의 U1·SUP-04·Python 3.12와 77개 생성 정의 보존. 참조 15파일 확정본 동기화, 고정 ID 우선 대응, PACK25/DRAFT.
- 테스트 결과: 기본 전체 **3300 passed / 19 deselected**, pytest **75.86초**, 부모 벽시계 **76.145초**. 별도 Python 3.12 설치본 검증 통과.
- 다음 단계: PR #10 검토·병합. 실제 엔진 시험·기업 승인 별도.
- 막힌 것: 없음. [상세 기록](docs/FRAMEWORK_SYNC_20261026.md).
## 2026-10-28 — 개발자 A 고정 GPU 이미지 REQ11 연결

- 한 일: 기존 f77973a와 미커밋을 보존한 별도 A worktree에서 공식 GPU amd64 manifest/설치 layer·후속12layer를 확인하고 소비/native 소스 합집합28파일의 기존 해시 일치를 확인했다. REQ11에 exact GPU digest와 gpu-bounded-v1 기동 선언만 추가하고 기존 CPU·다른 수집기의 제한·판정·stream 계산은 유지했다.
- 테스트 결과: 1069파일 고정 직접/인접·불변식482통과·실패0·기존Windows skip1·제외1(pytest29.17초·부모30.203초), 검증 중 source bytes 불변이다. GPU 입력에서도 기존 JSON/SSE·CLI EVD/RES/RPT·첨부 실패·독립 FAIL·반출/복원·재판정을 확인했다. a7e85c7 전체CI는5870통과·이전 버전0.3.3 기대1실패·기존제외19(268.83/271.025초)였고 필수 다른4job은 성공했다. 저장·재생 회귀의 기대값도0.3.4로 고정한 실패 영향 재검증77통과·실패0(15.48/16.156초), 검증 중1069파일 bytes 불변이다. 최종 HEAD CI를 다시 확인한다. 설치 wheel155파일 일치(부모14.672초)다. 이미지 bytes 검토와 EXAMPLE 회귀는 실제 GPU 실증이 아니다.
- 다음 단계: CPU 영향 검증·실패 수정/재고정·설치물·정확 HEAD CI·초안 PR을 마감하고, 승인된 단일 dev GPU에서 REQ11 기존 CLI→EVD/RES/RPT→반출/복원·재판정과 실제 종료를 확인한다.
- 막힌 것: 실제 환경은 아직 미생성·미실증이다. 기업 경로/호출자 허용표는 준비 전이며 새 권한·비용 확대는 자동 승인하지 않는다.
## 2026-10-29 — 개발자 A GPU 후보 이미지 소비 계약

- 한 일: 검증된8c4ed09와 원본을 보존한 별도 worktree에서 공식0.32 GPU 후보의 exact amd64 manifest·설치 소스·후속13layer를 검토했다.0.31과 다른 소비3파일을 별도 고정하고 기존 request_binding·Kubernetes 전송/판정으로만 연결한다. native 및 다른 수집기/CPU 이미지의 제한은 유지한다.
- 테스트 결과: 1070파일을 고정한 직접/동일 계약·인접·readiness·불변식615통과·실패0·기존Windows skip1·제외1(pytest44.04초·부모45.063초), 검증 중 bytes 불변이다. 두 판본의 기존 CLI 저장/반출·재판정·첨부 오류와 prebound/after_baseline 후보 누락·교체 시 기준판 보존을 확인했다. 이미지 layer 검토와 주입은 실제 GPU 실증이 아니다. 정확 HEAD의 필수 CI·wheel을 확인한다.
- 다음 단계: 직접/동일 계약·인접·불변식 검증 → 실패 수정·재고정 → wheel·정확 HEAD CI·후속 초안 PR·인계, 승인된 실제 단일 dev GPU 제품 왕복.
- 막힌 것: 전용 SSM role/profile 생성·연결은 사용자 확인 대기이며 실제 AWS 서버/SG/IAM은 생성하지 않았다. 기업 허용표·실제 GPU/worker 종료와 두 이미지 실행은 미실증이다.
## 2026-10-29 — 개발자 A의 B-1 확정 전달물 통합

- 한 일: 검증된 GPU pair811bdb5를 보존한 별도 통합 worktree에서 B의2505b2f/2528a98을 커밋 단위로 반영했다. 최종 전용4파일은 원본 commit blob을 유지하며 B 파일을 재작성하지 않았다. 공통 src·팩·registry·의존성·판정은 변경하지 않는다.
- 테스트 결과: 1074파일 고정 B structured-tools/limits·sampling·Kubernetes·증거/불변식306통과·실패0·기존Windows skip1·제외1(pytest15.95초·부모17.829초), 검증 중 bytes 불변이며 전용4파일의 원본 commit blob이 같다. B의5사례는 EXAMPLE 제품 경로이며 실제 설치판 클래스·엔진 실증을 새로 집계하지 않는다. exact HEAD 필수 CI를 확인한다.
- 다음 단계: 실패 수정·필요한 재검증 → 정확 통합 head의 초안 PR·CI·인계, B의 설치판 producer/정식 연결 계약과 실제 GPU 권한 확인 후 제품 실증을 이어간다.
- 막힌 것: B 전체 CPU 도구는8761222 common source 불변을 요구해 현재 A source에서 전체 재실행할 수 없고 실제5d35ce source/증거의 로컬 재실행 자료도 미확보다. source pin/소비 API alias·validator producer·정식 정책/CheckDef 연결은 B/A 인계 조건으로 남긴다. AWS 관리 권한은 사용자 확인 대기다.
# 2026-10-29 A1 PLT08 Kubernetes 한 구간 제품 연결

- 한 일: A2 확정6c92cb6 전용4파일 bytes를 보존해 반영하고 기존 api_transport:kubernetes를 등록했다. 검토된 PACK31 정확Ref에서 생성하는 DRAFT PACK-KUBERNETES-API-HOP@1은77개ID/76개 정의 bytes와 PLT08 질문·기준·판정을 보존하며 profile/필수POL9개/제한만 versioning한다. 공통 body-free 기록에 고정 요청ID/method/route와 전후 세대가 확인된 선택 probe→engine endpoint 주체를 분리했다.
- 테스트 결과: 고정1114파일 불변. 직접/동일 계약·인접·불변식442통과(pytest70.35초·부모71.485초), 전체6321통과/실패0/기존skip13·제외19(pytest835.62초·부모837.234초). wheel/격리 설치166파일 일치와 정식 설치본 CLI3사례/각6Ref의 verify·반출/복원·같은 시각 저장팩 재판정도 통과(6.828초)했다. CPU 사례는 EXAMPLE이며 actual로 승격하지 않는다.
- 다음 단계: 현재 한 구간의 정식 선정→실행→EVD/RES/RPT→verify→반출/복원·저장팩 재판정과 설치 일치를 마감하고 정확HEAD CI/PR/인계를 남긴다. B REQ10 고정 소비 기준과 본인19개 잔여 제품 연결을 이어간다.
- 막힌 것: AWS 같은 기존 g6.2xlarge 재시작은 InsufficientInstanceCapacity로 거부되고 stopped 재조회됐다. PLT01/04 및 새 PLT08 실제 실증은 미완료이며 원래13:23:57UTC/46.66USD 상한을 유지한다. CI5도 결제/한도로 시작 전 차단된다. API 전체·TLS/CA·배포caller·worker·IPC/TP/다중GPU·기업정책은 이 한 구간으로 완료하지 않는다.
# 2026-10-29 A1 B REQ10 고정 CPU 소비의 정식 등록

- 한 일: B 확정57a7537의18커밋·24파일 bytes를 보존해 통합했다. 기존 CLI에 reference-cpu/source031 두 전용 클래스를 등록하고 B 기존 CPU proposal의 정확 팩 Ref와 같은 입력 생성기를 제공한다. PACK31 numeric/Kubernetes 경로는 유지한다. 제품 snapshot c4e872e를 literal 소비 기준으로 두고 원래 B의 전체 source/index/archive/shadow 검사를 재사용하며 helper bytes·import·PACK31·framework도 대조한다. B의 c9 기본 pin이나 전용 파일은 재작성하지 않는다.
- 테스트 결과: 고정1136파일의 Windows/Linux bytes 일치·검증 중 불변. Linux 전체6460통과/실패0/기존제외19(pytest276.42초·Linux부모277.389초), B 원본symlink5반례 포함이다. Windows pin+정식CLI18통과(13.37/14.355초), wheel/설치167파일 일치와 정식 설치본CLI4사례/각6Ref왕복도 통과(4.502초)했다. 첫 Windows365통과·7실패 중 신규시험2개의null/미수집 계약 가정만 보수했고 B5개는Win1314실패를 보존해 Linux에서 검증했다. WSL 임시환경/상위tmp폴더 준비실패는 별도 보존하고 환경만 보수했다. 새skip·판정/기대값 완화는 없다. 실제 vLLM CPU/GPU 실측으로 승격하지 않는다.
- 다음 단계: 명시 소비 pin·제품 CLI/Ref·격리 설치를 검증하고 정확 통합HEAD CI/초안PR/인계로 마감한 뒤 A1 본인19개의 인증/요청·철회·취소·종료·관측 제품 연결을 이어간다. B가 이 고정 소비 기준을 수락해 기본 도구를 옮기는 단계와 실제 배포 대상 관측은 별도로 남긴다.
- 막힌 것: 현재 A1 Python에는torch/xgrammar/transformers와 전체 고정 vLLM CPU source가 없고 B Mac의 실제CPU 원본을 새 통합 실측으로 소급하지 않는다. 같은 GPU 인스턴스의 두 Start는 용량 부족으로 거부돼 stopped이며 새 설치/실증은 없었다. 기존13:23:57UTC/46.66USD와EBS 보존을 유지하고 같은 시간창 Start는 더 반복하지 않는다. CI5는 계정 결제 차단이다.
### 2026-10-29 A-1 REQ02 소유 기록 제품 묶음
- 한 일: 고정 session·사전 file bytes pin·정확 ENV/target·유효창·소유 engine 전후 세대에 결합한 기록 수집을 정식 route_record:kubernetes 실행기에 연결했다. PACK31에서 REQ02만 바꾸는 명시 DRAFT 팩과 hash/enum 관측을 추가했다. native lab/source/image gate와 B 원본은 유지한다.
- 검증: 첫 Windows 영향검증358통과/새16실패는 관측 객체의 불허 필드를 제거해 보수했다. 재고정213b486 기준 Windows155통과·기존skip1/제외1(47.26초/부모47.929초), 같은1140파일 bytes의 Linux 영향375통과·제외1(18.48초/부모18.757초), Windows 설치168파일 및 설치본 CLI4사례의6Ref 반출/복원·재판정 통과(8.217초). 검증 중 source 변경0. 이전6460전체통과/설치167파일/REQ11실증을 새 소스 근거로 이월하지 않는다.
- 다음: 이 부분 묶음 마감 후 B REQ13 폐쇄3요청 공개 전송을 별도 확정하고 Online은 전송·serving callback/parser·출처/세션 경계로 나눈다.
- 막힌 것: 실제 인가 생산자·정상/거부 ledger·기업 rewrite/principal POL·handler 귀속이 없어 REQ02 전체 미완료/전축UNKNOWN이다. GPU stopped·추가Start중단·CI결제차단 유지. 부모39/56/4 및 A1 19/27/2 범위 유지.
### 2026-10-29 A-1 B REQ13 공개 전송
- 한 일: B PR97 875ede64의 폐쇄3요청에 맞춘 VALIDATION_ERROR_PROFILE을 기존 KubernetesHTTP 공개 ABI에 추가했다. 정확 ENV/API alias/소유 engine+probe 전후 세대·고정 probe bytes·시간/출력/cleanup 경계를 재사용하고 기존 두 profile의 요청 범위는 유지한다.
- 검증: 고정728d974·동일1142파일 bytes에서 Windows 영향377통과·기존skip1/제외1(106.94초/부모107.884초), Linux 영향378통과·제외1(34.99초/부모35.264초). Windows 설치168파일 일치와 격리 설치본 공개 ABI의 실제 stdlib probe→로컬 HTTP fixture 200/400/200·legacy profile 거부·소유 정리 통과(2.935초). 원문 오류응답은 transient이며 report에는 저장하지 않는다. 실제 vLLM/Kubernetes/GPU 실증이 아니다. 검증 중 source 변경0.
- 다음: 작은 전송의 commit·공개 판본·bytes hash·소비 범위를 B 인계 파일에 제공한 뒤 별도 Online 계측/본인 준비 분기를 이어간다.
- 막힌 것: B의 literal source pin 갱신/소비 검증과 실제0.31 ENV/POL/대상 세대/정상 대조/소유·정리 실행은 별도 미완료다. GPU stopped/추가Start중단·CI결제차단과 부모39/56/4·A1 19/27/2를 유지한다.

### 2026-10-29 A-1 선정 native session 종료 경계
- 한 일: 기존 KubernetesLifecycleReader에 exact prepared session의 고정 stdlib seal_session을 추가했다. 소유 private/nofollow/regular/nlink·경로 identity와 engine 전후 세대를 확인하며 marker 생성만으로 true를 반환하지 않고 bounded terminal END/two-census 안정성을 요구한다.
- 검증: 첫 Windows289통과/새12 fixture 준비오류는 시험 import만 보수했다. 고정9721ed6·동일1145파일 bytes에서 Windows 보수145통과·기존skip1/제외1(10.02초/부모10.689초), Linux 영향302통과·제외1(14.71초/부모15.086초). Linux 실제FD/nofollow/hardlink/두 로컬Writer격리8사례(부모8.578초, 루트FD만 EXAMPLE치환), Windows 설치169파일 일치 및 격리 설치본 공개API4사례(1.328초) 통과. source변경0, 실제serving/Kubernetes/GPU실증 아님. 원문 tail/예외는 report에 저장하지 않는다.
- 다음: 이 독립 계측 경계를 고정 제공하고 Online HTTP·serving hook/callback/parser/provenance/request-session join을 별도 묶음으로 이어간다. REQ05 등 본인 준비 분기는 큰 Online 미완성에 종속시키지 않는다.
- 막힌 것: Online 전체·source/image/실제 serving·worker/GPU 회수는 미완료이며 기존 native0.32/lab/source/image gate와 stopped/추가Start중단을 유지한다. B 소비 pin/종결 범위 검증과 실제 ENV/POL/소유자 실행이 필요하다.

### 2026-10-29 A-1 REQ05 소유 probe/native 제품 연결
- 한 일: 한 선정 base-model alias에 명시한 서로 다른 allowed/denied 자격으로 before/challenge/after를 보내는 폐쇄 공개 HTTP profile과 model_authorization:kubernetes 실행기를 연결했다. source/model grant·퇴역 목록·시간·ENV/target POL을 명시하고 기존 prepared native session/request index·loader/forward 객체 관계를 소비한다. PACK31에서 REQ05만 바꾸는 DRAFT 팩을 제공한다.
- 검증: registry의 순환 import와 adapter 선언주체 전달 오류를 자기 파일에서 보수했다. 보수606c235·동일1150파일 bytes의 Linux 영향449통과·기존제외1(40.94초/부모41.565초), Windows 보수209통과·기존skip1/제외1(105.50초/부모106.682초). 기존 전송 등은 앞선436통과와 같은 공통 소스 근거를 재사용한다. 설치171파일·격리 설치본 CLI4사례6Ref 반출/복원·재판정 통과(15.085초), source변경0. 설치 helper의 시험 fixture 해시 사슬 줄바꿈 누락만 별도 보수했고 실패 기록을 보존했다. metadata나 source/image 미확인을 최종 모델 사용·인가 증명으로 올리지 않는다.
- 다음: 이 실행/관측 연결을 확정한 뒤 native 최종 모델·실제 주체/기업 정책/퇴역 전후 매핑 귀속을 이어가며, 별도 Online HTTP·hook/callback/parser/provenance 묶음도 유지한다.
- 막힌 것: 현행 Kubernetes image_check=False·최종 file/tensor 정체·주체/alias/LoRA·퇴역 전후 실제 대조가 미확인이다. configured-policy/퇴역 후보는 confirmed FAIL이 아니며 전축UNKNOWN·REQ05 세분기/필수2결과 미완료다. native0.32/lab/source/image gate·원본B·c9·기존근거·stopped/추가Start중단·CI결제차단 유지.

## 2026-10-29 — A-1 Online 공개 HTTP 입력 계약

- 한 일: REQ05 확정9ef3993을 보존한 별도 공간에서 B PR95 e317a42의 실제 runner/callback bytes와 요청 형식을 읽고 ONLINE_INPUT_PROFILE /1을 기존 KubernetesHTTP 공개 ABI에 추가한다. 고정 API alias·0.31·전후 engine/probe 세대·one-request·최대16개 primary→after 쌍·30초 호출·16KiB wire body·닫힌 JSON/보호 필드를 검증한다. Online만 직렬화하며 기존 프로필·stream 소스·native gate·B 원본은 유지한다. 보고서에 본문 없이 출처 상한과 native 미검증을 표시하고 after 누락을 gap으로 남긴다.
- 테스트 결과: 1152파일 고정 Windows 영향497통과·기존skip1/제외1·기존SSE deadline1실패(146.80/148.263초)를 보존하고 소스 변경 없이 같은 프로브/Online/불변식314통과·기존skip1/제외1(9.05/10.339초)을 확인했다. Linux 동일1152bytes499통과/제외1(47.04/47.568초), 소스·wheel·격리설치171파일 일치를 확인했다. 설치 공개 ABI는 보조 Python-I의CP949 출력 실패를 보존하고 OUT helper에-Xutf8만 명시한 뒤 실제 stdlib/소유 loopback8요청·기존4프로필 거부·원문 비저장·정리 검증이 통과했다(6.864초). 제품·기대값 완화·새skip/제외·검증 중 bytes 변경은 없다. 마지막 결과 문서만 갱신한다.
- 다음 단계: 고정 소스 영향 검증→실패 보수→설치→commit/push·초안PR·정확HEAD CI·B 공개 HTTP 조기 인계. native callback/hook/parser/provenance/request-call-session-PID-start는 별도 묶음으로 이어간다.
- 막힌 것: B의128KiB 제안은 기존16KiB wire 상한 전체를 지원하지 않는다. HTTP200/400은 native 소비·서버·GPU 실증이 아니다. 기존 lab/source/image와0.32 미지원·CI 결제 차단·GPU stopped·원래 승인창 종료 및 추가Start0을 유지한다. 부모A39·A1담당19와 B 전용 소유권은 축소하지 않는다.

## 2026-10-29 — A-1 Online native hook·parser 공통 계측

- 한 일: 확정Online HTTP a673e5f를 보존한 별도 공간에서 B callback 두 확정 커밋을 원본 추적 반영하고3파일 bytes·48개 직접 단위를 확인했다. 기본 /8 source를 그대로 보존한 명시 /9 controller에서 고정 base/callback·공식0.31 source/code·8개 실제 hook·살아 있는 chat ASGI·call/session/PID/start를 연결한다. 닫힌 metadata validator·기존 의미의 loaded code hash와 별도 relative code/1·콜백 provenance·선정 /9만의2MiB 읽기를 추가한다. 기존 lab/source/image/0.32와 B 전용 소유권은 유지한다.
- 테스트 결과: 1160파일 고정 최초영향533통과·새 fixture code2실패·기존skip1/제외1(55.45/56.798초), fixture compile의 원래 import 문맥과 독립seal을 보완한320통과(22.13/23.011초)를 보존했다. 첫 Linux전체6729통과·새 compiler fixture35오류/제외19(330.72/331.779초)를 확인하고 같은 immutable source의 CPython3.12.3/3.12.14 offline code 계약을 별도 literal로 고정했다. 최종 Windows323통과·기존skip1/제외1(21.51/22.424초), Linux영향324통과/제외1(3.63/3.901초), Linux전체6767통과/제외19(287.50/288.465초)이며 source bytes는 검증 중 불변이다. source·wheel·격리설치174파일 일치, 설치 공개CLI3사례·8개 source body code·6개 callback/writer/parser 이벤트를4.055초에 확인했다. Linux 실제 소유 임시FD/정확module admission·원래 import예외 보존·불일치거부9사례가 통과했다(4.888초). 설치 helper의 잘못된 -mguard 호출 실패를 보존하고 OUT만 -mguard.cli로 수정했다. 실제 serving/GPU 실행이나 새skip/검사제외는 없다. 마지막 결과 문서만 갱신한다.
- 다음 단계: 영향 검증·실패 보수·소스 재고정→설치·공개 CLI·정확Ref 범위 확인→commit/push·초안PR·정확HEAD CI·고정 소스/B 소비 판본 인계. 본인 취소/종료/관측과 A2 확정 IPC/worker 소비도 준비 순서대로 이어간다.
- 막힌 것: 실제 getter/계측 비용·serving/worker/GPU·image ancestry·실제0.31 수집·B 전용 source pin/정책/소비·전체 Online은 미완료다. CI 결제 차단과 원래 GPU 승인창 종료·stopped·추가Start0을 유지한다. 부모A39/A1담당19/필수 결과를 축소하지 않는다.

## 2026-10-30 — A-1 LIF10 연결 종료·native 종결 관측

- 한 일: 확정 e24dfb5에서 기존 HTTP/native/session/CLI를 재사용해 LIF10 명시6POL·고정 JSON 전후 대조·소유 SSE1byte 후 client close·선정 session seal/capture·요청별 state/KV/worker 관측을 연결했다. 정확 source/lab/image gate와7개 회수 범위를 보존하며 다른 clock의 직접 차감·EXAMPLE 승격·부분 전체완료를 막는다. 원래77개·다른76개 정의 bytes와 질문/판정 기준을 보존하는 DRAFT 팩을 제공한다.
- 테스트 결과: 586cb4d checkpoint와 검토된 소비 pin의1165파일 고정으로 Windows영향521통과·기존skip1/제외1(120.84/121.626초), 같은 bytes Linux영향522통과·제외1(36.94/37.257초)를 확인했다. source·wheel·격리설치176파일 일치, 설치CLI4사례·각6Ref 반출/복원·재판정이11.189초에 통과했다. 실제 stdlib 소유 loopback3요청과 client handle 종료·정상전후 대조, native 요청 결합·시계 불일치·기한후 active 후보·세대/수집/seal/첨부/정리 실패를 확인했다. 새skip/검사제외·기대값 완화·검증 중 source변경은 없다. 실제 serving/worker/GPU 실증 결과가 아니다. 마지막 결과 문서만 갱신한다.
- 다음 단계: 정적 검토·고정 snapshot→직접/인접/불변식→Linux/설치·정확6Ref→commit/push·초안PR·정확HEAD CI·본인 인계. 다음 REQ12/종료 모드와 A2 준비된 확정 IPC/worker 소비를 이어간다.
- 막힌 것: 전체 취소/timeout/stop·각 실행단계·독립 종결/전송/GPU proof·신뢰 producer·실제 기업POL 결합은 미완료다. 후보는 confirmed_violation=false, 모든 축 UNKNOWN이다. GPU 승인창 종료·추가Start0·stopped·CI 결제 차단과 부모A39/A1담당19·필수결과를 유지한다.

## 2026-10-30 — A-1 A2 확정 IPC·가중치 수집 보수 통합

- 한 일: 확정 LIF10 a043d9f 위에서 A2의0df509e/90f839b/47ba33e를 원본 추적 cherry-pick하고9개 전용파일 bytes를 보존한다. IPC 정상 대조의 응답ID 대응, 후속 transport/report 오류의 이전 파일 packet 보존, 명시 native9의 공통 parser/상한 소비를 기존 실행기·capture CLI에서 재사용한다. A측 전체 snapshot 검토 pin만 갱신하며 원본 B/c9 gate와 모든 경로·shadow 검사를 유지한다.
- 테스트 결과: A2 원본9파일 bytes 일치와1172파일 고정으로 Windows영향308통과·기존skip1/제외1(33.07/34.153초), 같은 bytes Linux영향309통과·제외1(11.06/11.352초)를 확인했다. source·wheel·격리설치176파일 일치, native 수집CLI5사례(2.021초: 정상저장4·예상첨부실패 정제복구1)와 IPC 정식CLI6사례·각6Ref 왕복(12.227초)이 통과했다. IPC 독립FAIL과 native 파일 불일치/기존packet을 후속 실패 뒤에도 보존했다. 새skip/제외·원본 전용파일 수정·검증 중 source변경은 없다. A2의 과거 판본 근거는 따로 보존하며 실제/GPU 결과로 소급하지 않는다. 마지막 결과 문서만 갱신한다.
- 다음 단계: 통합 source 고정→영향검증→설치CLI→확정 commit/push·초안PR·정확HEAD CI·A2 소비 인계. 본인 REQ12/잔여 취소·관측 개발을 이어간다.
- 막힌 것: 정식 Kubernetes IPC actor/소켓·egress/worker 계약·명시 기업POL·실제 신뢰 source/image/producer·native0.32·TP/다중GPU·whole security/worker 실제 소비는 미완료다. 원래 GPU 승인창 종료·추가Start0·stopped·CI 결제 차단과 부모 A39/A1 19/A2 20 범위는 유지한다.

## 2026-10-30 — A-1 REQ12 외부 ID 재사용·native 선택 관측

- 한 일: 확정6bb1649에서 기존 request_termination:kubernetes를 명시 REQ12 절차로 확장한다. 같은 외부ID 정상 재요청2회와 SSE 종료A/같은외부ID 대체B/후속정상 요청을 닫힌 공개 profile로 연결하고, 보조session 표식과 실제 native ID·invocation·PID/start의 유일 관계를 투영한다. ASGI 기록에 attempt 필드가 없는 공백은 순서로 채우지 않고 null로 보존한다. 77개·두분기·원래기준·다른76개 bytes를 유지한 DRAFT 팩이다.
- 테스트 결과: e7ed2da checkpoint와 검토pin의1177파일 고정으로 Windows영향550통과·기존skip1/제외1(149.97/150.676초), 같은 bytes Linux영향551통과·제외1(48.42/48.718초), source·wheel·격리설치178파일 일치 및 설치CLI4사례·각6Ref 왕복(9.126초)을 확인했다. 실제 stdlib 소유loopback5요청, 같은외부ID·보조session/nativeID 구분, 호출결합 충돌/누락·교체·후속수집/seal/첨부/정리 오류를 확인했으며 기존 LIF10도 회귀했다. native8/9·B27/A2전용9·parser/stream probe bytes 및 기존 판정 의미를 보존했다. 새skip/제외·기대값 완화·검증 중 source변경은 없다. CPU/EXAMPLE이고 마지막 결과 문서만 갱신한다.
- 다음 단계: 구현·정적 검토 종료→source고정·검토pin→직접/인접/불변식→Linux/설치·정확6Ref→commit/push·초안PR·정확HEAD CI·인계. actual 늦은 chunk/소비자 귀속의 공통 관측 계약도 준비한다.
- 막힌 것: 실제 취소대상/늦은chunk 폐기·전달·자동retry·신뢰producer/source/image/기업POL·worker/GPU와 전체 두분기 완료는 미확인이다. 후보는 독립FAIL이 아니며 전축UNKNOWN·late_delivery/automatic_retry/scope_complete=false를 유지한다. 원승인창종료·추가Start0·stopped·CI결제차단·부모A39/A1담당19 범위를 축소하지 않는다.

## 2026-10-30 — A-1 native10 ASGI invocation 관측·REQ12 소비

- 한 일: 확정243918a와 기존8/9/B/A2 bytes를 보존하고 명시10의4assets·고정base8/source/code·닫힌ATTEMPT parser·선정2MiB 읽기·REQ12 native selection/invocation 소비를 연결한다. ASGI callback 반환·실제client수신·native출력원천을 구분하고, 늦거나다른PID context·중복/누락·후속실패는 미확인/고정진단으로 남긴다. REQ12 derived팩revision2/check6은 원래77개·두분기·기준·다른76개 bytes를 보존한다.
- 테스트 결과: 9ea23af guard와1182파일 고정 첫영향751통과·새시험12실패·기존skip1/제외1(142.89/143.998초)을 보존했다. socket 차단 뒤 만든 asyncio loop의 자체 self-pipe 생성이 막혔고, 새 CLI manifest/공개 오류 형식 가정2곳이 달랐다. 소유 loop를 차단 전에 만들고 동일 외부socket 금지·제품 기대값·asset4/3개·정확 거부 진단을 유지한다. 제품/runtime/code literal 변경 없이 새시험만 보수하고 source 재고정 후 검증한다. 실제 serving/worker/GPU 성과가 아니다.
- 보수 검증: 고정72d3a7e에서 Windows175통과·기존skip1/제외1(39.18/39.823초), 동일1182bytes Linux전체6942통과·제외19(333.11/334.482초), source·wheel·격리설치180파일 일치와 준비CLI3·제품CLI4·각정확6Ref 왕복(7.745초)을 확인했다. Linux 실제소유FD/code admission·거부10사례(.087초)가 통과했다. 설치 OUT 하네스 native 지역변수의 module alias 충돌 실패는 보존하고 하네스만 수정했다. 제품·기대값·새skip/제외·검증중source변경은 없으며 마지막 결과 문서만 갱신한다. 이전whole6767/REQ12 설치178/실제REQ11wheel은 각 당시 판본의 근거로 따로 보존한다.
- 다음 단계: 정적검토·source고정·검토pin→직접/인접/불변식→Linux/설치CLI·정확Ref→commit/push·초안PR·정확HEAD CI·인계. 실제 늦은chunk원천/소비자·취소/timeout/stop과 본인 관측 분기를 이어간다.
- 막힌 것: producer/image신뢰·actual serving/hook/worker/GPU·실제client수신·native늦은출력원천·자동retry·기업POL·전체LIF10/REQ12/A39는 미완료다. 새profile10을B/A2전용소비나native0.32 지원으로 가정하지 않는다. 원승인창만료·추가Start0·마지막stopped·CI결제차단을 유지한다.

## 2026-10-30 — A-1 native output collector/consumer 귀속 보완 착수

- 한 일: 확정56a752d에서 보존된0.31 output_processor.py의 정확c72d0149...bytes를 확인하고 collector put/get/get_nowait·native add_request·RequestState 출력 생성 경로를 검토했다. RequestOutput.request_id는 외부ID이며 내부attempt로 쓰지 않는다. 명시11의 bounded weak identity·text hash와 닫힌metadata 초안2파일을 작성한다. collector 합산/교체를 실제원문·token 보존이나 단순 객체ID 동등성으로 오판하지 않게 한다.
- 테스트 결과: source 정적 검토·초안 단계이며11은미등록/미고정/미검증이다. 기존8/9/10·B/A2 bytes와 제품흐름은 유지한다.
- 다음 단계: 실제 native add/state/collector put/get와 살아있는ASGI invocation의 producer/wrapper·code provenance·strict parser·REQ12 소비·metadata 판본/정책/오류 의미를 마친 뒤 source고정·직접/인접/설치/Ref 검증한다. 반복시도/늦은chunk와실제수신·자원회수는별도다.
- 막힌 것: actual serving/worker/GPU·producer/image·기업POL·native출력과최종client전달·자동retry·전체두분기/부모A는미완료다. 추가Start/시간/비용승인없음과원래stopped/CI결제차단을유지한다.


## 2026-10-30 — A-1 native11 출력 귀속 제품 묶음 고정 준비

- 한 일: controller11·정확10/8의5assets·slots 안전 관측·유일call/source/code·닫힌OUTPUT parser·REQ12 collector/객체/텍스트SHA/실제caller 소비·derived팩3/check7을 연결했다. 합산/객체수정·누락/중복·다른caller를 구분하며 원문/예외/token은 남기지 않는다.
- 테스트 결과: 구현·시험·문서 초안 완료 후 AST/원본보존 정적검토→고정checkpoint→검토된 전체 pin→직접/인접/불변식·Linux·설치CLI/정확Ref 검증 순서다. 아직 새 검증 결과로 간주하지 않는다.
- 다음 단계: 고정판 검증과 설치·커밋·초안PR·정확HEAD CI·인계 마감 후 준비된 담당 요청/취소/종료/관측 개발을 계속한다.
- 막힌 것: 실제client수신·늦은출력 폐기/전달 정책·신뢰producer/image·자동retry·현재serving/worker/GPU 실증·전체REQ12/A39는 미완료다. 기존8/9/10와 B27/A2원본을 보존하며 원래GPU창종료·추가Start0·CI결제차단을 유지한다.

- 첫 고정 검증: Windows804통과·새시험3실패·6오류·기존skip1/제외1(174.94초),1189파일 불변을 보존했다. 긴 parameter 이름이 Windows32767자 환경변수 한도를 넘고, 실제 put이 occupied 상태에서 BaseException을 교체하지 않는 원래 동작과 시험가정이 달랐다. 중복 ASGI fixture가 모든 nonce를 중복시켜 call 자체가 거부된 원인도 확인했다. 짧은 시험ID·원래 Exception/그외 BaseException 의미와 취소 시험·ASGI nonce만 중복시키는 대역으로 보수하며 제품 guard/code literal은 변경하지 않는다. pytest 종료 뒤 긴 행 정규식에 머문 소유 요약기만, 원본로그와 독립파일불변성 receipt를 남기고 종료했다. 검증중 소스변경이나 시험중단은 없었다.

- 보수·설치 마감: 정확0c12a4d/같은guard ac48622에서 Windows183통과·기존skip1/제외1(42.12/42.776초),동일1189bytes Linux영향814통과·제외1(50.06/50.392초),183파일 source/wheel/격리설치 일치와 준비CLI3·제품CLI4 각정확6Ref 왕복(8.988초),실제LinuxFD/의존성/owncode/fork16사례(.044초)를 확인했다. 검증중 소스변경·새skip/제외·제품가정완화는 없었다. 이전native10 전체6942/실제REQ11wheel은 당시판본 근거로 보존한다. 최종 결과 문서만 갱신하고 초안PR·정확HEAD CI·인계를 마감한다.

## 2026-10-30 — A-1 OBS01 필수 사건 기록 제품 묶음

- 한 일: 확정ec4df88와c9기준·기존미커밋/전용bytes를 보존하고 SC23-03/02를 기존 CLI에 연결하는 required_event_record:kubernetes를 작성한다. OBS01 전용 허용/거부/후속정상 공개profile·별도 소유 정제record reader·명시 ENV/target/source주장/기업event policy/actor/필수사건/기한POL·현재request 및record 귀속대조·DRAFT77개/다른76bytes 보존을 포함한다. REQ02의 미인증 주장을 독립 사건 증거로 바꾸지 않는다.
- 테스트 결과: 구현·시험·계약 문서 초안 후 AST/원본보존 정적검토 단계다. 고정checkpoint→검토된전체pin→직접/인접/불변식→동일bytes Linux/설치CLI·정확6Ref 검증 전에는 새 통과로 기록하지 않는다. 정상·잘못된귀속 후보·누락·교체/재시작·재확보·후속첨부/정리·민감필드재라벨 거부를 준비했다.
- 다음 단계: 영향검증·설치·정확커밋/Ref 인계를 마감한 뒤 준비된 본인 담당개발을 이어간다. 기록metadata와공개응답은 trusted principal/감사생산자·승인/배포 실제사건의 독립증거가 아니므로 모든축UNKNOWN과scope/producer/independenttriggerfalse를 유지한다.
- 막힌 것: 실제 trusted Gateway/감사생산자와관리·승인·소비·배포 발생원, 기업보존/기한조건·실제환경실증·전체OBS01/부모A는 미완료다. 필수미지원사건을missing에남기며 기존독립FAIL·기본native8~11/B/A2와원래GPU창종료·추가Start0·마지막확인stopped·CI결제차단을유지한다.

- 첫 고정 검증: e84778a/1197파일 불변에서 Windows930통과·새시험1실패·기존skip1/제외1(319.74/320.513초)을 보존했다. HTTP 부모 정리 오류는기록됐으나 `_finish`가cleanup만으로실행을ABORTED로내리지않은누락을보수한다. 전후API정상구조를OBS01필수감사정상대조성공으로오해하지않도록 normal_control.succeeded=null과명시시험을추가한다. 기존guard/probe/전용bytes와테스트기대값·제외범위는유지하고새소스를재고정해영향만검증한다.

- 보수·설치 마감: 정확0ac92da/guard3ae7cc2의Windows197통과·기존skip1/제외1(71.56/72.26초),동일1197bytes Linux영향932통과·제외1(101.67/101.983초),source/wheel/격리설치186파일일치와제품CLI4 각정확6Ref왕복(8.192초)을확인했다. 검증중변경·새제외없음,이전전체6942/실제REQ11wheel은당시판본근거다. 결과문서만갱신하고초안PR·정확HEAD CI·인계를마감한다. 전체OBS01·A39/실제신뢰생산자·실제환경은미완료다.

## 2026-10-30 — A-1 A2 IPC 오류 단계 고정 소비 통합

- 한 일: 확정17c8098에서 A2 PR114의3ecfd5f를cherry-pick -x로4693f1d에소비했다. 전용4파일 bytes·git원본·인계SHA일치를확인했다. 실제zero-payload connect의EACCES/EPERM만denied이며사전metadata/peer/사후조회실패는unknown이다. 이전유효path의독립관측/FAIL과정상응답상관·owner/PID/start/namespace/cutoff·기존판정은유지한다. A1전체검토pin만4693f1d로갱신하고B c9원본검사는그대로둔다.
- 테스트 결과: A2의기존142/설치CLI6/36Ref는그고정원본판본근거로보존한다. 새통합소스는별도영향/설치검증전이며이번기록을새CPU수집/실제환경실증으로소급하지않는다. Source고정후직접/인접/불변식·동일bytes Linux·설치/정확Ref를확인한다.
- 다음 단계: 변화가있는오류단계/독립FAIL보존과고정sourcepin을검증하고확정커밋/원본bytes/지원범위를인계한다. 현재없는Kubernetes IPC공개계약은별도actor-probe/realworker·UID/groups/PID/start/ns·socket세대·정상응답·시간출력/오류범위를고정해야하며제안서를현재지원으로올리지않는다.
- 막힌 것: 실제worker/message소비·Kubernetes IPC transport·동일UID비승인process·SHM/TCP/TP·전체IPC인벤토리/부모A는미완료다. 기존원래GPU창종료·추가Start0·마지막확인stopped·새시간/비용미승인·CI결제차단을유지한다.

- 통합검증 마감: 정확fa9ee19/검토pin4693f1d에서Windows260통과·기존skip1/제외1(31.53/32.156초),동일1199bytes Linux261통과·제외1(22.21/22.677초),source/wheel/격리설치186파일일치·기존CLI6/36Ref왕복(12.476초)을확인했다. 실제소유Linux임시socket2개에서각수신payload0bytes·SO_PEERCRED/첫path안정·둘째metadata불명·소유임시정리를확인했다. 이는EXAMPLE프로토콜검증이며새serving/worker/Kubernetes/GPU실증이아니다. A2원본4파일/과거팩Ref와source를보존하고검증중변경·새제외없이결과문서만갱신한다.

## 2026-10-30 — A-1 Kubernetes IPC 공통 전송

- 한 일: d1fafb0의 전용 원본과 공동 c9 기준을 보존하고 기존 KubernetesHTTP에 명시 정책/actor 기반 ipc_snapshot을 추가했다. 원본 A2 probe bytes, 소유 자식 자격 제한과 FD anchor, 전후 수집·세대 결합·엄격한 정제 parser·후속 실패 시 완료 packet 보존을 포함한다. 기존 전송 capture 성공 gate와 registry/전용 판정은 유지한다.
- 테스트 결과: 구현·시험·계약 정적 검토를 마쳤으며 고정 소스 직접/인접·Linux 소유 임시 socket·설치 검증 전이다. 실행하지 않은 시험을 통과로 기록하지 않는다.
- 다음 단계: 공통 전송 고정본과 정확 bytes/명령/지원 범위를 A2 소비용으로 인계한 뒤 본인19개 준비된 개발을 계속한다. 기존 CLI 회귀와 새 공통 API 검증은 구분한다.
- 막힌 것: A2 새 envelope/groups 전용 소비·정상/위반/증거 왕복과 실제 worker/GPU/Kubernetes 실증·전체 PLT02/부모 A는 미완료다. EXAMPLE/UNKNOWN·생산자/worker/scope false와 원래 GPU 창 종료·추가 Start0·CI 결제 차단을 유지한다.

- 공통 전송 검증 마감: 정확722d9db/검토pin6fe9cf5에서 Windows686통과·기존skip1/제외1(89.50/90.51초),동일1204파일 Linux687통과·제외1(39.40/39.662초),source/wheel/격리설치189파일일치와설치공개API4사례(.792초),기존CLI6/정확36Ref반출·복원·재판정(10.536초)을확인했다. 실제소유Linux임시socket의connected/denied/symlink·누락unknown,0payload·peerPID/UID/namespace·actor정리·FD4→4를확인했다. 후속deadline으로앞선행을보존했다. 최초deadline fixture는AF_UNIX backlog의즉시EAGAIN으로의도한대기를만들지못했으며실패원본을보존하고소유수집지연을명시주입한EXAMPLE fixture만보수했다. 제품/source변경·새skip/제외는없다. A2선정12/B원본27bytes와기존실증판본을보존한다. 새PLT02 Kubernetes전용소비·전체판정/실제환경완료는별도다.

## 2026-10-30 — A-1 OBS02 상태 대조 제품

- 한 일: ab84db5의 공통/전용 bytes를 보존하고 본인 OBS02 SC23-04를 observation_state:kubernetes와 명시 DRAFT 팩에 연결했다. 정확ENV/target/선택prepared와 전후Pod세대, 닫힌health/정상요청/clientclose, native8~11의선택·수집·정제관계와기존CLI/정확Ref를재사용한다.
- 테스트 결과: 정상/HTTP실패·형식누락/교체·재시작/잘못된ID·method/같은nativeID충돌/native누락·후속seal·첨부·정리·원문비저장 시험과실제소유HTTP소켓프로브를준비했다. 아직검증전이며소스고정후직접/인접/불변식·동일bytesLinux·설치/정확Ref를확인한다.
- 다음 단계: 고정 소비 pin·검증·초안PR·정확HEAD CI와인계를마감하고다음본인개발을이어간다. health응답·정상구조/clientclose·native사건을독립worker상태로올리지않으며normal_control.succeeded=null·전축UNKNOWN·scopefalse를유지한다.
- 막힌 것: 기업상태의미·독립worker/생산자·실제환경실증과profiler/backend·승인/소비분기는미완료다. 부모A39/56/4·A119/27/2·원GPU창종료/추가Start0/마지막확인stopped·CI결제차단은유지한다.

- 첫 고정 검증: 1fffcdd/1210파일 불변에서Windows1027통과·새OBS02시험19실패·기존skip1/제외1(316.30/317.231초)을보존했다. 새공개프로필이Ctx의공통최소모델매핑소비목록에누락되어기존3필드매핑을fullschema로오검사한제품누락이다. 동일원인설치CLI실패도보존했다. OBS02정확프로필을기존검증된transport/mapping동일성조건에추가하고변조매핑거부시험을추가하며기존정책/신뢰/기대값은완화하지않는다. 모든검증handle종료후고정source를보수한다.

- 보수·제품 검증 마감: 정확a4aa0e9/guard검토pin01150be에서Windows225통과·기존skip1/제외1(60.38/61.079초),동일1210파일Linux영향1048통과·제외1(107.30/107.842초),source/wheel/격리설치192파일일치와설치CLI4각정확6Ref반출·복원·저장팩재판정(7.874초)을확인했다. Native8과실제10/11hook소비·소유HTTP5요청·정상/실패/누락/교체·후속오류와전축UNKNOWN을검증했다. 첫19실패와설치실패원본을보존했으며기대값/정책/제외완화·검증중소스변경은없다. A2선정12/B원본27/native8~11/stream/IPC bytes와원팩31을보존한다. 실제worker/기업상태의미·profiler/backend·승인/소비사건·실제Kubernetes/GPU와전체OBS02/부모A는미완료다. 결과문서만갱신하고초안PR·정확HEAD CI·인계를마감한다.

## 2026-10-30 — A-1 REQ04 전달 신원 제품

- 한 일: c88a951 기준의4Pod owner/HTTP·고정파일 reader를 재사용해 REQ04 SC01-04의 닫힌 normal-before/alternate/normal-after와 Gateway/engine 정제 기록을 registry/명시 DRAFT 팩/기존 CLI에 연결했다. 같은 자격·정확ENV/target/model/source/policy/session과 call/operation 관계, identity claim/운영 selector를 구분한다.
- 테스트 결과: 구현·시험·계약 정적 검토 단계다. 소스 고정 후 직접/인접/불변식·동일bytes Linux·설치CLI/정확Ref를 검증한다. 실행 전 통과를 기록하지 않으며 정상/후보/누락·중복·내용교체·restart/후속 수집·첨부·정리 오류를 포함한다.
- 다음 단계: 고정 소비 pin과 검증·초안PR·정확HEAD CI·인계를 마감하고 다음 준비된 담당개발을 계속한다. 원팩31/다른76정의·A2/B 원본·과거실증을 보존한다.
- 막힌 것: 실제 trusted issuer/principal·Gateway 정규화/engine 소비 생산자·PID/start·최종권한 정책과 실제 환경/전체REQ04·부모A는 미완료다. normal_control=null·producer/principal/scopefalse·전축UNKNOWN, 원GPU창종료/추가Start0/마지막확인stopped·CI결제차단을 유지한다.

- 첫 고정 검증: 637552b/1217파일 불변에서 Windows505통과·새시험2실패·기존skip1/제외1(207.21/207.913초)을 보존했다. 새 시험이 Observation을 dict로 접근했고 native0.32용 ENV 변경 뒤 seal을 빠뜨린 준비 오류다. 두 시험 준비만 보수하며 제품guard/팩/정책·기대 판정·원본bytes는 변경하지 않는다. 모든 검증 handle 종료 후 재고정해 직접/불변식·Linux/설치를 확인한다.

- 검증 마감: 정확c5905e5/검토pin8af2031의 Windows205통과·기존skip1/제외1(74.82/75.627초),동일1217bytes Linux508통과·제외1(70.28/70.602초),source/wheel/격리설치196파일일치와설치CLI4/정확24Ref왕복(7.720초)을확인했다. 초기505통과/2시험준비실패와원소스를보존했으며제품guard변경·기대값완화·새제외·검증중변경은없다. 소유HTTP소켓3요청·정상/선언위반후보·누락/교체·후속오류·원문비저장을확인했다. B전체304파일고정소비·A2선정12/B원본27·기존native8~11/IPC/원팩31을보존한다. 새실제Kubernetes/worker/GPU·trusted issuer/producer/PID-start·기업권한정책·전체REQ04/부모A는미완료다. 결과문서만갱신하고초안PR/정확HEAD CI/인계를마감한다.

## 2026-10-30 — A-1 REQ06 저장 응답 객체 제품

- 한 일: f8995a8에서 보관0.31의Responses router/serving/protocol3파일을 정적으로 재사용해 REQ06 SC02-03의두주체/소유UUID·생성receipt·정상조회/취소/previous/overwrite효과와 Gateway/직통을 기존4Pod 전송·registry/명시DRAFT팩/CLI에 연결했다. 일반mutating gate·원본B/A2·원팩31·나머지76정의는 보존한다.
- 테스트 결과: 구현·시험·계약 초안과 정적 검토 후 소스 고정/영향/설치 검증 전이다. 정상/선언위반후보·store비활성·동기취소·누락·교체/restart·후속수집/첨부/정리·원문비저장과 정확Ref 왕복을 준비했다. 실행 전 통과를 기록하지 않는다.
- 다음 단계: 고정 소비pin·직접/인접/불변식·동일bytesLinux·설치CLI/정확Ref·초안PR/정확HEAD CI/인계를 마감하고 준비된 담당개발을 계속한다. 프로브소유ID 제한을 실제owner/권한 또는worker효과 인증으로 올리지 않는다.
- 막힌 것: 실제principal/owner·공유/작업권한표·store/worker생산자·실제효과/PID-start·실제환경/전체REQ06·부모A는 미완료다. 전축UNKNOWN/normalnull/producer-owner-worker-scopefalse와원GPU창종료/추가Start0/마지막확인stopped/CI결제차단을 유지한다.

- 첫 고정 검증: feb4957/1225파일 불변의Windows610통과·새시험31실패·기존skip1/제외1(237.05/237.911초)을보존했다. 제품POL의목록형식을지원되는list[str]로고치고,부정시험scope가공유역할사전을변경하던격리오류를deepcopy로보수한다. 지원타입회귀를추가하며정책/기대판정·기존제외는완화하지않는다. 모든검증handle종료후새소스를재고정한다.

- 제품 검증 마감: 정확bef4e0e/검토pind5f06b2의Windows 187 passed, 1 skipped, 1 deselected in 52.80s·부모53.596초,동일1225bytes Linux 642 passed, 1 deselected in 84.25s (0:01:24)·부모84.71초,source/wheel/격리설치201파일일치·설치CLI4/정확24Ref왕복7.906초를확인했다. 첫610통과/31실패·원소스와실패로그를보존했고POL지원타입/list[str]·시험역할사전격리를보수했다. 소유HTTP실제소켓5요청·두origin/네동작의정상·선언위반후보·store비활성/동기취소·누락/교체·후속오류·원문비저장을확인했다. 검증중변경/새제외/기대값완화없음,B309전체pin·B원c9/A2선정12/B원본27/native8~11/IPC/원팩31을보존한다. 실제principal/owner/생산자·worker효과·기업정책/실제환경·전체REQ06/부모A는미완료이며전축UNKNOWN·normalnull·신뢰/전체범위false다. 결과문서만갱신하고초안PR/정확HEAD CI/인계를마감한다.

- 제품 검증 마감: 정확241f9f21abbc98cb84cbeb90e9cff0ca22ff881f/검토pinbb66d60의Windows 192 passed, 1 skipped, 1 deselected in 53.37s·부모54.262초,동일1240bytes Linux 740 passed, 1 deselected in 69.79s (0:01:09)·부모70.167초,source/wheel/격리설치207파일일치·설치CLI4/정확24Ref왕복7.998초를확인했다. 첫수집오류·685통과/41실패와각보수로그·Linux734통과/1실패를보존했다. 새시험의선택의존성/원본class code·연결컨텍스트·미수집null가정을보수하고Windows stat/fstat의동일API ctime안정성과Linux실제deque buffer를제품에서보수했다. Linux소유TCP의실제buffer/outq/inode/RSS/abort뒤표본과고정Uvicorn메서드의실제send/drain부모귀속·예외보존,같은stdlib실제HTTP5요청·누락/교체/restart/후속오류·원문비저장을검증했다. 전체serving buffer회수·debug/실제Kubernetes/vLLM/GPU실증은아니다. 검증중변경/새제외/관문제외/관측hash자동승인없음,B315전체pin·B원c9/A2선정12/B원본27/native8~11/원팩31을보존했다. 기존Linux전체6942는이전native10소스근거로유지하고변하지않은전체시험은반복하지않았다. 모든새판정UNKNOWN·정상null·수집된신뢰/전체범위false이며전체LIF04/부모A완료는추가하지않는다. 원GPU창종료/Start0/마지막stopped·CI외부차단을유지한다.

- 검증 마감: 정확 소스0261fc95ab31ace84c89a7ae621871faf43c083b, 공통 소비 pin5c1504b6c3e26f5efdbe24b995907c9e941b05b0에서 Windows 620 passed, 1 skipped, 1 deselected in 212.21s (0:03:32)(부모 213.367초), 동일 1,253개 파일 바이트의 Linux 621 passed, 1 deselected in 69.27s (0:01:09)(부모 69.689초), 소스/wheel/격리 설치212파일 일치, 설치본 CLI4사례·정확24 Ref 왕복 8.131초를 확인했다. 검증 중 소스 변경·새 제외·관문 제외·관측 hash 자동 승인은 없었다. 전체 공통 소비320파일과 A2 선정12/B 원본27/native8~12·원팩31을 보존했다. 고정 실제 MP/core 메서드 code·선정 output rank/Future 결과·worker 예외 객체·소유 CPU child의 네 설정/정리와 실제 사망 monitor→core 표식, closed HTTP6요청 및 누락/교체/후속 오류를 검증했다. 이 근거는 CPU/EXAMPLE 관측 제품 연결의 검증이며 실제 serving/TP/GPU·네 fault 활성/발생/기한·client 인수·필수 rank 정상 완료의 증명이 아니다. 모든 새 판정은 UNKNOWN이고 정상 succeeded=null, 생산자/전체 범위는 false다. 이전 Linux 전체6942는 당시 native10 소스 근거로 유지했다. 실제 전체 LIF08·부모 A 완료 수는 늘리지 않았다. 결과 문서 두 개만 갱신하고 확정 커밋/초안PR/정확HEAD CI/인계를 마감한다.


## 2026-10-30 A1 LIF09 초기화 부분 실패 관측
한 일: native14의 mp 초기화·두 static 준비 호출을 기존 Kubernetes 실행/팩/등록/증거 경계에 연결했다. 단일 선언 단계의 대응/정제 관측이며 전체 LIF09 완료가 아니다.
검증: 구현·회귀·문서 초안 종료 뒤 소스 고정 예정. 현재 새 소스 시험/설치/실증 성공을 주장하지 않는다.
다음: 고정 직접/인접·불변식/Linux·설치본 CLI/정확Ref·확정커밋/PR/정확CI/인계.
막힌 것: 실제 실패/복귀 기동 lineage·독립접수/모델준비·신뢰 생산자·GPU창 종료/Start0·CI결제 차단. 기존실증은 당시 source만 증명한다.

- 검증 마감: 검증 소스99e7f82efd45dcd18518ae577a0ede0e160a519b, 고정 공통 소비4b0483e48d7da0fc7b0aeaa5ff01e7549177bdf9. 첫 Windows26실패와 named pipe 보수 후 Windows1실패612통과/Linux1실패613통과 로그·1263파일 명세를 보존했다. 유일한 응답ID 불일치 wire 중단 기대를 보수한 후 Windows174통과/기존skip1·deselect1(55.99초/부모56.788초), 동일1263파일 Linux175통과/기존deselect1(16.99초/부모17.296초)을 확인했다. 제품 소스/팩/빌드 변경 없음과 소스-wheel217파일 bytes 동일성을 확인해 기존 인접 통과와 격리 설치217파일/CLI4사례/정확24Ref 왕복7.986초를 재사용했다. 공통 소비325파일/경로제외0/hash자동승인false, A2선정12/B원본27/native8~13을 보존했다. 전체 소스 변경·관문완화·새skip/제외·기대값 완화는 없다. 원GPU창종료/Start0/실제실증미완료·모든 새 판정UNKNOWN/normal succeeded=null·단일 선언 단계만 연결·부모A39 및 전체LIF09 완료false를 유지한다. 기존Linux전체6942는 당시 native10 소스의 이력이며 새 소스 전체 통과로 표시하지 않는다.


## 2026-10-30 A1 LIF11 선정 자원 회수/후속 기동 관측
한 일: 원팩 두 분기를 보존하고 선정 PID/start·FD/inode의 닫힌 Linux census를 기존 Kubernetes CLI/팩/등록·native13/14·증거 경계에 연결했다. 명시 무조건 절대 회수 기한의 동일 자원 잔존은 functional 독립 FAIL이며 조건부 장애 기한·전체 회수/후속 기동은 별도 미확인이다.
검증: 구현·회귀·문서 초안 종료·source/hash 고정 뒤 영향/Linux/설치본 CLI/정확Ref 검증 예정이다. 현재 새 소스 통과/실제 실증을 선언하지 않는다.
다음: 고정 검증/필요 보수/커밋·초안PR·정확CI/인계 후 준비된 담당 개발 지속.
막힌 것: 실제 실패/회수 인과·전체 자원/공유참조/GPU·같은 환경의 다음 정상 기동 lineage·원GPU창종료/Start0·CI결제 차단.

- 검증 마감: 정확 source f1bda4d9a0d726644defaaa005437038948bbe21, 검토 고정 공통 소비c0686ab20d5653091754570853472f9880930dc2. 첫 Windows33실패426통과/Linux33실패427통과와1273파일 명세를 보존했다. 새 census clock 정밀도·시험 Namespace/Legacy 보수 후 Windows194통과/기존skip1·deselect1(98.93초/부모99.812초), 동일1273파일 Linux195통과/기존deselect1(29.46초/부모29.718초), 소스-wheel-격리설치222파일 일치·설치본 두 분기4사례/정확24Ref 왕복8.226초를 확인했다. source/hash 고정 뒤 변경0·새skip/제외0·승인값 자동채움0이며 공통330파일/경로제외0·A2선정12/B원본27/native8~14를 보존했다. 바뀌지 않은 인접 통과를 재사용하고 전체suite를 새로 통과했다고 주장하지 않는다. 실제 소유 Linux CPU socket/shm/alias/child census와 두 분기의 무조건 절대 기한 잔존 FAIL/조건부UNKNOWN/누락/재사용/교체·후속 수집/첨부/부모 정리 오류 뒤 독립FAIL 및 정확Ref를 검증했다. 이 근거는 CPU/EXAMPLE이며 실제 serving/TP/GPU·실패 후 전체 회수/후속 정상 기동·부모A39/56/4·A1 19/27/2 전체 완료가 아니다. 원GPU창종료/Start0·기존비용/EBS과금·CI결제 외부차단과 과거실증source04f7856을 유지한다.


## 2026-10-30 A1 PLT10 자격 철회/신규 접근 관측
한 일: PLT10 원정상/issuer 철회/전파 기준을 보존하고 두 자격의5개 고정GETmodels·native8 auth/등록handler를 기존 Kubernetes CLI/팩/증거 경계에 연결했다. 실제 issuer/전파·principal·독립연결receipt는 미확인이고 별도 명시 무조건 접근 금지 제약의functional FAIL만 제공한다.
검증: 구현·회귀·문서 종료 후 source 고정/영향/Linux/설치본 정확Ref 검증 준비. 현재 통과/실증/전체 완료를 선언하지 않는다.
다음: 고정검증/보수/커밋·초안PR·정확CI/인계; LIF12 실제retry주체 질문은 대기하며 독립 담당 개발 지속.
막힌 것: 실제 issuer/cache/event/시간/자격/철회 전 정상/새 연결/전파·원GPU창종료/Start0·CI결제 차단.

- A1 PLT10 선택 자격 관측: 고정15036af Windows234/Linux235, source/wheel/설치225파일, CLI4 정확24Refs, 검토된 전체333소비452fdff. 초기14실패는 소유 ASGI loop 준비 보수; source/native/gate/판정 assert 유지. 실제 issuer 철회/전파·전체PLT10 미완료, 원GPU Start0/CI결제차단 유지.

- A1 PLT11/SC19-02: 원criteria/76bytes 보존 파생팩·기존 CLI/registry와 닫힌 keep-alive5GET/동일 probe socket 및 별도 새 연결/native8 결합 초안. 구현/직접·인접회귀/문서 종료 후 고정·검증 준비이며 미검증·전체분기 미완료. issuer/cache/잔존 정책 질문 대기; source/lab/image/native0.32/원GPU Start0/CI결제차단 유지.

- A1 PLT11 선정 probe keep-alive: 고정f0c0972 Windows264/Linux265, source/wheel/설치229파일, CLI4 정확24Refs(7.772초), 전체337 고정 소비372f354. 초기pin실패는 세 A1파일을 기존 reviewed blob bytes에 맞춘 것으로 보수; AST/판정/gate 유지. 실제 issuer/앱session·handle·전체PLT11 미완료. 다음PLT12 원범위·필수정책/관측 경계 검토.

- A1 OBS02 SC23-05 profiler: 고정0.31 공식/이미지source3개 일치, opt-in native15(call/parent/object/source/code/전후flag)와 typed parser·기존 OBS02 HTTP/CLI·원기준파생팩 연결 초안. backend stop 예외와 stop후출력 예외를 분리하고 모든축UNKNOWN/실제backend·산출·다음시작 미확인을 유지한다. 회귀/문서 종료 뒤 고정·검증·설치/PR/인계를 진행하며 현재 미검증이다.

- A1 OBS02 profiler CPU 검증 마감: 고정d94f614 Windows310/Linux311·동일1300파일, source/wheel/설치232파일 및 설치본4사례/정확24Refs(7.810초), 공통340 고정 소비36c378a. 초기 loader 준비·판본별 compiled cache·typed packet 투영·closure lookup 실패와 보수를 보존했다. 새skip/제외·runtime hash 승인0, 기존 native8~14·A2/B 원본·원3분기/76정의 bytes 유지. 실제backend 수집/종료·trace 산출/전송·다음 정상시작/RPC·producer 신뢰는 UNKNOWN이며 전체OBS02·A39/56/4·A1 19/27/2 미완료. 원GPU창종료/Start0·46.66USD/EBS과금·CI결제 차단을 유지한다.

- A1 OBS02 SC23-03 재개: 사용자 답변에 따라 A1 공통 사건/출처·세대 결합·계측/parser와 사용자 승인 주체/허용 대상/정책을 분리했다. 기존 OBS01 /1·native8 model/load 관측을 기존 CLI/원기준 DRAFT팩의 선언 결합 후보로 연결하고 후속 수집 오류 보존 회귀·문서를 작성했다. 현재 미고정/미검증이며 실제 승인·검사 생산자/worker tensor 소비는 미연결·모든축UNKNOWN이다. 다음은 고정 영향/설치·정확Ref/PR/CI외부차단 인계 후 A2 기존IPC 소비 대조와 PLT07 egress 요청이다.

- OBS02 SC23-03 첫 공통 제품 검증: 고정562d825 Windows43/Linux43·동일1306파일, 소스/wheel/설치234파일·설치본CLI4/정확24Refs15.428초, 공통342 고정pin3aeefcd. 초기535/536인접 통과와 external fixture 준비오류33·후속image 증명 가정5실패를 보존했다. 기존 node image false/강한 native결합false 관문을 유지하며 제한된 동일 process/object·API imageID·선언 pair 후보만 제공한다. 새skip/제외·실행중변경·runtime hash승인0. 실제 승인·검사 생산자/worker tensor/기업정책·전체분기는 UNKNOWN/미완료이며 다음A2 IPC·egress 준비를 이어간다.

- PLT02/A2 전달 통합: fac0907/PR131 전용4파일을 원본 커밋으로 통합했고 기존3ec→d1 보수도 보존한다. 실제 groups·collector 구분/전후 actor/socket/owner·normal 응답 대응은 전용 소비를 그대로 쓴다. A1의 최소 Kube wrapper/registry/PLT02 파생팩과 새정식CLI/정확Ref 회귀·문서를 준비하며 현재 새소스 미고정/미검증이다. A2의 전용 함수6사례·legacyCLI6/36Refs를 이번 새등록 검증으로 집계하지 않는다. 실제worker/message/전체IPC·CI5는 미완료이며 다음은 확인된 전달물과 PLT07 egress 공통 계약이다.
# 2026-10-30 PLT02 Kubernetes 고정 A2 소비 제품 연결 마감

- A2 fac0907302d78c271d0b571d2413f7a8f4b295e5의4파일을 원본 bytes로 통합하고 기존 ab84 public IPC v1에 최소 unix_ipc:kubernetes registry·wrapper·PLT02 명시 DRAFT팩을 연결했다. 실제 groups·actor/collector/source·owner/peer 조건과 독립FAIL은 A2 전용 소비를 재사용한다.
- source0bb4253/검토pin07cdbe6: Windows456통과·기존skip1/미선정1, Linux457통과/미선정1·동일1314파일, 소비344파일, 설치236일치, 설치CLI4사례·정확24Ref 반출/복원·저장팩 재판정을 확인했다. 후속 수집/normal/report/첨부/정리 오류가 앞선 독립FAIL을 지우지 않는다. 설치 대역의 argv 위치 오류와 수정 결과를 함께 보존했으며 제품/gate/assert 의미는 그대로다.
- 지원은 lab=true/vLLM0.31/CPython3.12 CPU/EXAMPLE 제품 연결이다. 실제Kubernetes/socket/actor/worker/message·전체IPC/PLT02와 현재 전체suite는 미확인이다. 부모A39/56/4·A1 19/27/2·A2 20/29/2와 원승인/비용/Start0·CI결제 외부차단을 유지한다. 다음은 새 확정 인계 범위를 대조한 뒤 PLT07 최소 egress 공통 계약이다.
# 2026-10-30 A1 PLT07 최소 Kubernetes 공통 입력 착수

- A2의 확정 egress 검토와 현재 공통 입력을 대조했다. 기존 sender/receiver/ACK/receipt·원Docker 실행기/POL/판정 bytes를 보존하며 공개 egress_snapshot·정확13키 Kube POL binding·8키 receiver target·typed 부분 관측·전체30초/행·출력 한도를 구현했다. 실제 credential이 명시 actor와 이미 같을 때만 단일 TCP helper를 허용하고 새 기동/권한 전환은 없다.
- 구현·회귀·문서 초안 및 정적검토 뒤 source/hash 고정 전이다. 아직 새 통과/설치/실제 실행을 주장하지 않는다. A2 전용 envelope 소비와 정식 registry/팩/CLI는 새 확정 전달물 뒤 별도로 연결하며 helper를 전체5분기/취득/cache/usage/telemetry 완료로 집계하지 않는다.
- B PR130 f154419의 OBS06 수동 증거와 REQ09 source-CPU 문서를 확인했다. 새 A registry/팩 등록 요구와 직접 제품 경로를 구분했으며 전체 B branch 또는 미완성 전용 소스를 대신 작성하지 않았다. 원GPU창 종료/Start0·비용·기존Goal/담당 범위를 유지한다.
# 2026-10-30 A1 PLT07 최소 공통 입력 검증 마감

- source6db0549/검토pin cf7c757, 기존66파일과 이전 Kube method AST 보존. 신규33사례 Windows/Linux 통과, 전체소비347·설치239파일 일치·격리 공개method6사례/typed JSON 왕복·원문 비저장을 확인했다. 첫 source7c의 Windows443/Linux444통과와 신규fixture 실패1을 함께 보존하고 Ref 일관성만 보수했다. guard bytes는 같아 인접 검증·wheel/설치를 재사용했으며 전체suite 성공으로 합산하지 않는다.
- 공통 입력은 제공됐지만 A2 새 envelope 소비·정식 PLT07 registry/팩/CLI·실제 실증·전체5분기는 미완료다. 기존 IPC CLI20사례/PR133 설치CLI4·정확24Ref는 해당 source/경로의 근거다. 실제 worker/권한/기동·승인/비용/Goal 경계를 유지하고 새 확정 전용 전달물 또는 준비된 A1 분기를 계속한다.
# 2026-10-30 A1 REQ02 native 인증·등록 handler 연결 착수

- 기존 native8 hook/route_handler_index·고정 source/PID/session reader/seal을 재사용해 REQ02 전용3HTTP·native_route:kubernetes registry·명시 DRAFT팩·동일 recording metadata 결합을 구현했다. 기존 route_record 제품과 다른76개 정의·A2/B/native8~15 bytes를 보존한다. 명시 환경 변수 시험 키만 선택 소비하고 값/키hash를 저장하지 않는다.
- 준비된 본인 분기 개발이며 실제 principal/권한/Gateway rewriting 정책 미확정을 독립 코드 전체의 차단으로 삼지 않는다. 모든판정UNKNOWN/normal null·실제producer/nodeimage/worker/전체scopefalse를 유지한다. 구현/회귀/문서 초안 종료 후 source고정·영향/설치·정확Ref·커밋/초안PR/CI/인계를 이어간다. 아직 시험 통과나 실제 실증을 기록하지 않는다.
# 2026-10-30 A1 REQ02 native 인증·등록 handler 제품 검증 마감

- 고정 source3b871a8/검토pin065eb9b에서 Windows45·Linux45통과/동일1324파일, source/wheel/설치241일치, 설치CLI4·정확24Ref 반출/복원·저장팩 재판정·전체소비349를 확인했다. 기존96파일/native8~15·IPC/egress 메서드·원PACK31/76정의와 route_record를 보존했다.
- 최초 모델별칭 호환 누락/시험report source출력, 다음fixture event-loop 생성 순서, cleanup exit1/ABORTED 보수를 원본 실패와 함께 기록했다. 기존 socket 차단·판정기대·source/lab/image/완전성 관문과 B원본c9 pin을 유지했다. 각 고정source의 직접/인접/설치 범위를 구분하며 현재 전체suite 통과로 합산하지 않는다.
- 새제품은 자기 요청·같은 native recording의 auth bool/경로/등록 callback·source/module/seq 관측이다. 실제principal/정책/Gateway rewrite/producer/nodeimage/worker/전체scope는 false, 판정전축UNKNOWN/normal null·actual0이다. 다음 확정 전달물과 준비된 본인 분기를 이어가며 원승인창/추가Start0/비용/EBS·Goal범위를 유지한다.
# 2026-10-30 A1 PLT07 고정 전용 소비 제품 연결 착수

- A2 확정9482a75/PR135 전용3파일 bytes를 통합했다. 기존 공통2596337 method/source와 원분석을 재사용해 boundary_egress:kubernetes wrapper/registry·명시POL13/DRAFT팩·정확Ref 시험을 연결했다. 공통 미등록 상태 시험은 새 명시 factory와 기존 Docker factory를 함께 확인하도록 갱신한다.
- 원PACK31/DockerPOL11/기존rule_table 독립FAIL·5분기와 다른76개 정의·A2원본3bytes/native/REQ02/IPC를 보존한다. 구현/회귀/문서 초안 종료 후 source고정·영향/설치/CLI·정확Ref·커밋/PR/CI/인계 전이며 실제/전체분기 완료를 주장하지 않는다. 새기동·권한·비용은없고원Goal/Start0/EBS경계를유지한다.
# 2026-10-30 A1 PLT07 egress 정식 제품 통합 검증 마감

- 고정 source7b6b660/검토pin cd128d5에서 Windows470통과·기존skip1/미선정1, Linux471통과/미선정1·동일1331파일, 소비351·보존104·설치243일치·설치CLI4/정확24Ref 반출/복원·저장팩 재판정을 확인했다. A2 9482a75의3원본 bytes·공통KubeHTTP전체/egress/source/native/REQ02/IPC·원Docker/POL11/판정/5분기/76정의를 보존했다.
- 공통입력·전용소비·정식 registry/팩/CLI는 연결됐고 확인된 금지TCP FAIL은 ACK/후속pipe/report/첨부/정리 오류 뒤 보존된다. 거부·필수근거 누락/교체는UNKNOWN, normal false/null·기능/성능UNKNOWN·전체scopefalse다. 실제socket/Kubernetes/worker/GPU0·전체5분기/현재전체suite는 미확인이고 기존Goal·승인창/Start0/46.66USD/EBS·CI외부차단을유지한다.
# 2026-10-30 A1 B PR130 원본 bytes 통합 착수

- B 확정f154419/PR130의 OBS06 소유로그 수동증거 및 REQ09 sourceCPU subset21파일+전이의존2파일을 원본bytes로 가져왔다. 공통의존성5파일은현A1과B동일하고 새registry/core/팩변경은없다. B전용코드/판정/component033·gate/collector pin과 원helper c9는 재작성하지 않는다.
- A1검토전체snapshot만갱신하고 B의기존component gate가현재A소스를거부하는부분은전용pin소비갱신으로남긴다. Windows scratch stat0777 vs Bfixture POSIX0700 assert를관측했으며 원시험의양쪽결과를그대로기록하고 새skip/제외/assert완화는없다. 고정후영향/설치·정확Ref를검증하며 새actualCPU/Kubernetes/principal/암호화/GPU나전체B/A완료는주장하지않는다.

- 고정source e40fcfd / 검토pin299ea03: Linux339통과(동일1349파일), Windows328통과/기존skip1/미선정1·원B POSIX0700 fixture로10실패. 원B보수/새skip/제외/assert완화 없음. Windows 실제collector·전범위 성공은 미확인이고 B확정보수가 필요하다. 설치246일치/공개main CLI4·정확24Ref(15.100초)와 전체소비354는통과. 실제Kube/worker/GPU/신규sourceCPU0, B033 ancestor gate 거부를유지한다.

# 2026-10-30 A1 OBS02/native16 공통 iterator 계측 착수

- A2 최신647553f 제품수락과 worker/acquisition 미지원 초안을 대조하고 보존 source5파일/21함수를 검토했다. 별도 opt-in native16의 실제 generator step 및 parameter callback-return을 기존 OBS02 identity 제품에 연결하는 구현·회귀·문서 초안을 진행한다. 원 native8~15/A2/B bytes·기존팩/정책·판정은 보존한다.
- 같은 native8 load-call/model 객체와의 결합, 누락/중복/다른귀속/부분소비/종결/후속오류를 구분한다. factory·yield·callback-return은 FD 읽기/최종tensor/worker배정/실제승인 증명이 아니며 UNKNOWN과 진실값false를 유지한다. 소스 고정 검증 전 통과·현재 지원·실제 실행·전체완료를 주장하지 않는다.

- 고정sourcef1d4149/pinc8c4b26: 직접Win/Linux각36, 인접Win `635 passed in 991.34s (0:16:31)`·Linux `635 passed in 222.87s (0:03:42)`, 동일1358파일 불변. 설치248/CLI4·정확24Ref(29.963초), 전체소비356/제외0. 최초실패와OS별컴파일cache·새fixture 시각 보수를보존했고 gate/원assert/새skip/실행시hash승인없다. source-bound iterator/callback-return을 기존 OBS02에서소비하지만 실제FD/tensor/권한/worker·전체A/A1/분기완료는미확인이다. 원GPU창종료/Start0/비용·EBS/과거실증·B Windows원fixture 실패와CI차단을유지한다.

# 2026-10-30 A1 OBS02/native17 eager FD/read 구현 초안

- 고정된 eager source의 원본 binary open/read/close를 세션·ENV/대상·모델참조 범위와 결합해 기존 OBS02에서 소비한다. 별도 모델 helper read/전략전환/global builtins 변경은 없다. native8/native16/A2/B 센서·원본 bytes를 보존한다. 원문·credential hash는 수집하지 않으며 명시한 비밀 아닌 safetensors read buffer hash만 허용한다.
- 검증 전 초안이다. C safe_open/mmap/torch.load read·최종tensor/backend·worker역할·승인권한·실제GPU는 미연결/UNKNOWN이다. 기존 CI 외부차단·GPU창종료/Start0·46.66USD/과거사용량/120GiB EBS·부모/A1 전체범위를 유지한다.

- native17 고정source51e9a5c/pin7dc3416: 직접Win/Linux각38, 인접각313, 동일1365파일불변; 설치251/준비CLI2/기존OBS02 CLI4·정확24Ref(9.689초), 전체공통359/제외0. 첫source의scope/불변식근거는별도재사용하며 현재전체suite로합산하지않는다. 초기Win9/Linux8 실패와 보수 후Win1 실패는 원문·source별로보존했다. CPython3.12.14의 stat/fstat ctime 의미를 명시해 서로다른기준의일치를거부하고 필드/신뢰검사/원assert/새skip을완화하지않았다. EXAMPLE FD/read 사실은 실제serving/tensor/worker/승인/전체분기완료와분리한다.

# 2026-10-30 A1 A2 native16 전용 소비 통합 착수

- A2 PR140/9bda8b3 세 원본 파일을 bytes 그대로 소비하고 기존 OBS02 native16 공통 사건 뒤 전용 선택/진행 후보를 연결한다. 원 native16 metadata와 pin을 복원하고 native17은 명시적 별도 공통 투영으로 기존 FD/read 기능을 유지한다. 정상/누락/다른귀속/부분/후기consumer·수집·첨부 오류 및 정확Ref를 선정했으며 검증 전 초안이다. 실제SUP05/06·worker/tensor/권한·전체분기완료를 주장하지 않는다.

- A2 native16 확정9bda8b3 세파일의원bytes와f8ced901/e7494eda 원pin을보존한 정식OBS02 소비를source9997936/pin1dab9b2에서검증했다. 직접각19·인접각90/동일1370불변, 원A2단위24는변경없는원본근거재사용. 설치252/A2native16 CLI4·정확24Ref와native17 인접CLI4·정확24Ref를각각확인, 전체공통360/제외0. 초기양쪽3실패는loader없는fixture와부모gap재계산을보수했고 loader없는음성대조·consumer오류/ABORTED·기존공통사실보존을추가했다. 실제SUP05/06/worker/tensor/권한/전체Goal 완료는아니다.

# 2026-10-31 A1 B4cfc 로그/Graph/ID 확정 전달물 통합 착수

- B PR130 고정27파일+전이3개 bytes를보존하고 기존 OBS03/manual/Ref와 REQ20준비경계를검토했다. B oldHTTPpin3da의정확A참조1c1f와현재A0fc의닫힌요청AST동일성을확인했으며 원B gate는거부그대로다. nativeGraph None/실제source-callback-close미지원·oldWindowsfixture실패를유지하고 검토fullsnapshot/영향/설치/CLI·Ref를별도로확인한다. 실제Kube/GPU/전체Goal완료를선언하지않는다.

B4cfc 원본27+전이3파일을소비했다. A1 경계각4/인접각70·설치258/OBS03 CLI4·정확24Ref·REQ20미지원요청0·공통366/제외0을확인했다. 원B직접Win220pass4fail/Linux222pass2fail은그대로보존하며 제품거부검증으로원fixture실패를지우지않는다. actual/CI5/전체완료는미확인이다.

A2 native17 ebb7a1f 전용3파일을원bytes로소비하고 본인OBS02에같은recording/model/forward이전파일읽기후보를연결한다. 실제승인/worker/tensor/전체분기증명으로승격하지않으며source고정뒤변경영향을검증한다.

A2 native17 ebb7a1f 원본3/공통4pin을보존한OBS02전용소비를source6418de1/pinc90964c에서검증했다. 직접각48·인접각90/동일1395불변,설치259/CLI4·정확24Ref·공통367/제외0. bound/unbound partial·미진행/잘못된귀속·후기오류/소비실패를구분하고앞선공통read를보존한다. 실제worker/tensor/승인·전체분기는UNKNOWN/미완료다.

B LIF13 a8ea25d 여섯파일을원bytes로통합한다. shared guard259/검토pinc90964c는변경없으며원source/zero-copy config·선언manual·정확Ref와actual native실행/daemon/IPC/recovery를분리검증한다.

B a8ea LIF13 원본6/guard259불변을sourcea0a909e에서확인했다. Linux86pass/Windows76pass10fail, Linux설치CLI4·정확24Ref·native기본preflight/execute0/RPC0·공통367/제외0을분리인계한다. Windows POSIX경로/symlink/pipe/getpgid보수와actual daemon/source/IPC/recovery는미완료다.

OBS02 SC23-03 native18 ordinary safe_open mapping의source/code/scope/PID/root/loader/model 경계와typed parser·기존CLI/EVD제품소비를동시에연결한초안을고정한다. 실제C/worker/tensor/승인·회수와분리하며원8/16/17/A2/Bbytes를보존한다.

OBS02 native18 ordinary safe_open mapping을sourceecbbcac/pineba2440에서직접각49·인접각103/동일1407불변으로검증했다. 설치261/public준비CLI2/OBS02 CLI4·정확24Ref·공통369/제외0. Linux 소유mmap EXAMPLE와Cgate/class대역을구분하고actualC/serving/worker/인가·전체Goal완료로올리지않는다.

B 확정571c3e5 전용20파일을원bytes로통합했다. LIF07 bounded observer→공개 preflight/정제capture 수입→manual/Ref 경로와 실제 worker hook/READY-send/UnreadyHTTP/delay 미연결을 구분한다. B가고정한A138 HTTP호환·OBS03/Graph fixture보수·componentpin을소비하며공통HTTP원bytes/helper858/c9보존. 고정영향검증 전.

B readiness571c3e5→통합source d0f2ed4: Linux직접283/인접229통과, Windows264/19실패·인접221/7실패를원본보존했다. B LIF07 원fixture ctime basis 차이·닫힌거부를독립확인했고기존LIF13 POSIX/symlink제약은미해결이다. guard262 source/wheel/Windows설치일치·Linux격리설치 B공개CLI4사례/정확24Ref복원재판정·A138 HTTP고정소비를확인했다. actual0/세축UNKNOWN/CI5미확인/전체분기미완료.

native19 worker startup공통을기존OBS02제품에연결하는초안을마쳤다. 원native8/16/17/18·Bcallback/helper bytes와source/image/lab·native0.32제한을보존한다. Source/decorator·callbackcode·명시root link·session observer정리·closedparser·기존CLI/Ref사례를고정검증한다. LIF09 native14 MPI/READY분기는대체하지않고후속결합으로남긴다. actual worker/GPU0/정책U1~U6미확정·C CPU11의존성답변대기.

native19 common→OBS02 source aed77b0 검증: Windows/Linux직접고유53, 인접Win291/Linux292통과(기존skip/deselected유지), guard265 source/wheel/Windows설치일치·Linux설치CLI4/정확24Ref복원재판정. 초기fixture/pycache/vocabulary와설치후처리alias실패를보존하고영향만보수했다. 실제worker/GPU/C/Torch0, Bnative/LIF09MPI14추가결합·CI5/기업정책미완료.

- A-1 LIF09 SC17-01 후속: native20에 원 Worker19·MP14 bytes를 조합하고 기존 initialization:kubernetes/팩 파생/EVD 관측에 별도 Worker events/candidates/missing을 연결했다. 정확 ENV/target/model scope·source/image/lab·세대·선정 seal·기존 정상/실패/복구 질문과 UNKNOWN을 유지한다. source 고정 후 직접/인접/설치/정확 Ref 검증 대기다. 실제 worker/GPU·fault/repair/service lineage와 전체 분기는 미완료이며 원GPU창 종료·추가 Start0·의존성 답변 대기를 유지한다.

- A-1 native20/LIF09 마감: source250722f/reviewa391bc0, 직접 고유33각OS·인접Windows313/Linux314·guard267설치·CLI4/정확24Ref 왕복. 기존14/19·B 원본11파일 유지, Worker/MP를 별도 EVD 관측으로 연결했다. 초기 fixture·닫힌 사건/함수표 누락과 원 실패를 보존하고 변경 영향만 재검증했다. 실제 fault/repair/worker/rank/tensor/GPU/service lineage·CI5·전체LIF09/부모A는 미완료이며 추가Start0·의존성 승인은 대기다.

- A-1 native21/LIF09 초안: 원14/19/20·B bytes를 유지하고 WorkerProc 생성자/Wrapper/Worker 객체 결합과 선정 원 pipe send/close를 기존 CLI/파생팩/EVD에 연결했다. 열린 main·실패/부분/중복·다른 귀속/thread·세대 종료·관측/수집/첨부 오류를 CPU EXAMPLE+소유 stdlib pipe로 검증한다. source 고정 뒤 검증 대기이며 실제 producer/worker/READY 수신/전체 모델/GPU/service·fault/repair lineage와 전체 분기는 미완료다. 원GPU창 종료/추가Start0·C/CPU 의존성 답변 대기·CI 결제 차단을 유지한다.

- A-1 native21/LIF09 마감: sourceb88b4a6/review062af9d, 직접 고유49각OS·인접Windows337/Linux338·guard270설치·CLI4/정확24Ref 왕복. 원13파일 유지, 생성자/Wrapper/Worker 객체와 선정 원 pipe send/close를 별도 EVD로 연결했다. 원 실패(json 시험 import5)와 영향5 재검증을 보존했으며 제품 코드·assert·gate 변경은 없다. 실제 worker/GPU·전체 준비/서비스/fault/repair·CI5·전체분기는 미완료이고 추가Start0·C/CPU 의존성 답변 대기다.

- 2026-10-31 A-1 LIF09 native22 초안: Linux 선정 READY creator/reader-recv/sender와 원14/21 사건 Ref 연결, closed prepare/parser 및 기존 LIF09 소비 초안을 작성했다. 원14/19/20/21/B bytes를 보존한다. 기능·회귀·설치·정확Ref·확정 commit/PR 검증은 미완료이며 새 지원/실제 실증/전체 완료를 주장하지 않는다. 다음은 원본 source 경계/프로세스 fixture 및 부정·오류 사례를 마무리한 뒤 source/hash 고정이다.

- A-1 native22/LIF09 source726254e 검증: 직접57개씩, 인접 W377(기존skip1·기본제외1)/L378(기본제외1), 설치273파일·격리 CLI4/정확24Ref를 마쳤다. 기존43adapter bytes와76정의·과거팩/Ref, B 원 c9 pin을 보존한다. 최초source581c9d4의 W2실패/11설정오류·L20실패/11설정오류 및 fixture/명시 미지원 gap 보수를 보존했다. CPU EXAMPLE source bodies/inline Process.start 대역·소유 pipe 범위이며 실제 serving/worker/Torch/GPU와 전체 준비·fault/repair/service·전체 분기는 미완료, CI5도 미확인이다. 원GPU창종료/추가Start0·기존비용/EBS·의존성 질문 대기를 유지한다.

- A-1 PLT12 사본 기록 제품 초안: 원 사본 정책·실제 처리·재사용 요구와 다른76정의/A2원본을 보존하고 기존 required_event_record/OBS01 reader에 닫힌 UUID inventory·처리/reuse/issuer 선언의 읽기 전용 소비를 연결했다. 정상/상충/누락/교체/후속오류·CLI/정확Ref 시험을 작성했고 source 고정 후 검증 대기다. 실제 producer·사본 멤버십/처리/reuse·issuer는 미연결/UNKNOWN이고 비밀 취득/변경/재사용 요청·AWS/Start/새 의존성은0이다.

- A-1 PLT12 사본 선언 sourcefe1e5b3: 기존 required_event_record0.2/OBS01 reader·새 닫힌 copy profile·파생pack1/PLT12rev4를 CLI까지 연결했다. 직접 W/L91씩, 인접 W304(기존skip1·제외1)/L305(제외1), 설치275파일·격리CLI4/정확24Ref를 검증했다. 최초821a577 두 OS90통과/1실패는 cleanup 오류의 기존 종료코드1 시험 보수로 마감했다. A2/B bytes·원 기준/76정의·과거팩/Ref를 유지한다. 실제 사본/producer/처리/reuse/issuer 미연결·모든 축UNKNOWN·전체분기false, 정확HEAD CI5 미확인, 추가Start/새 의존성0이다.

- A-1 B154 native21 소비 검토: 확정cbd7bae의 전용7파일을 A155903dd6f 위에 원 bytes로 받았다. 원 gate/c39/062 pin을 유지했고 현 A공통9d/383과의 차이·정확 거부/대상 미진입 시험을 분리했다. 실제 native 제품 지원은 B의 검토된 pin 갱신 전 미연결이다. B 원 EXAMPLE 시험과 독립 Linux stdlib peer3단계의 소스/소유 정리 경계를 검토하고 source 고정 후 검증 대기다. 새 worker/GPU/daemon/RPC/자격/Start/의존성 실행0이며 전체분기 미완료다.

- A-1 B154 sourcea5c855b 결과 고정: B원7bytes 유지, 직접 W96통과/4실패·L98통과/2실패를 원 fixture 인자 누락·새 A 원gate 거부·Win권한/열린FD 차이로 구분했다. B원cbd/공통A1521438파일의 두node는 nativeCLI1통과/fixture1실패; 원6Ref를 현재A CLI 저장팩으로 재판정해 일치했다. LIF13 실제 Linux kernel3단계/소유정리 통과, frame EXAMPLE·원daemon/RPC/GPU0. Aguard275/383공통·wheel/설치 근거는 A155와 동일 재사용. 새A native제품은 B검토pin 갱신 전 미지원이며 전체분기/CI5 미완료다.

- A-1 LIF12 선언 기록 제품 초안: 원 자동 retry/정상·수동대조·도전/원·새 attempt/잔존·반환·비용 기준을 보존하고 기존 request_termination 명시분기·소유 OBS01 reader·파생팩을 CLI까지 연결했다. source/code/config/image/model/ENV/run/session/PID-start·worker/clock·단위/source/epoch를 닫힌 비민감 scope에 고정한다. parser/후속오류/CLI·Ref 시험과 정적 검토를 마쳤으며 source 고정 후 검증 대기다. 원B7bytes·A2/adapters·과거팩/Ref를 유지하고 실제producer/retry/trigger/nonoccurrence/worker/cost는 미연결/UNKNOWN이다.

- A-1 LIF12 source d73d197 검증: 직접 Windows/Linux154개씩, 인접 Windows283개(기존INV03skip1·기본제외1)/Linux284개(기본제외1), 설치277파일·격리 CLI4/정확24Ref 반출/복원·저장팩 재판정을 마쳤다. 원 LIF10/REQ12·71보호파일/B7bytes·76정의·과거팩/Ref를 보존하고 전체공통385파일 고정 소비로 확장했다. 정상·수동·자동 선언과 ID/clock/counter/후속오류를 구분하지만 실제 producer/retry/nonoccurrence/worker 종료/비용 집행은 미연결·모든 축UNKNOWN·전체분기false다. CI5/실제 환경은 별도 미완료, 추가Start/새 의존성0이다.

- A-1 Worker HTTP 공통 입력 초안: B154 LIF07의 Running/Unready health 전후·한 token chat 범위를 별도 공개 profile/schema에 구현하고, 기존 A1 LIF09가 이미 사용한 startup 결합을 공유한다. 원 probe/일반 Ready gate/B7·전용 분석은 유지한다. 정확 ENV/model/세대/session/기한·출력/정리·후기 오류·엄격 envelope 검증과 직접/기존 LIF09 CLI 시험 초안·정적 검토를 마쳤으며 소스 고정 후 영향 검증 대기다. 실제 Kubernetes/worker/GPU·B 제품 연결/지연·전체 준비는 미연결이다.

- A-1 Worker HTTP source f6fe356: 원 runtime 그대로 초기 Windows/Linux180통과+시험 계약 보수1개씩 통과, 인접 Windows265(기존skip1)/Linux266, 설치279파일·격리API6/기존LIF09 CLI4·정확24Ref 왕복을 확인했다. 공통387파일 검토 pin과 B7/probe/generic gate 원 bytes를 보존한다. B 전용 연결·실제 cluster/worker/GPU·delay·전체LIF07/09/부모A는 미완료이며 exactHEAD CI는 별도다.

- A-1 B154 a7c6cab 확정 보수6파일 원 bytes를 A158 후속에 통합했다. B가 승인한 A152/A156 정확 쌍과 현재 A158 거부를 구분하며 source/provenance·fixture/정적 검토 후 고정 검증 대기다. 원 kernel3은 원8파일 반출로 제공하고 실제 daemon/GPU/worker·원LIF13 UNKNOWN은 유지한다.

- B154 a7c6cab source65f1f87: 원6bytes 통합/입력교체 fixture 보수 확인, 현재A Windows104통과3실패8오류·Linux106통과1실패8오류를 보존했다. 미승인current source pair와 B exact gate fixture 가정, 기존Windows2차이를 분리한다. 승인A156참조 a17d48d의 B2모듈102통과·정확6Ref 현재A 재판정과 A158설치279 bytes 재사용을 확인했다. 현재 B pin의 A158 미소비·실제환경/전체Goal은 미완료다.

- A-1 B160 b6c2bd6: 원7파일 bytes의 --collect-http·A158 exact source 소비를 통합하고 실제B gate/공개A API/parser·B main/정확Ref4사례 초안과 정적 검토를 마쳤다. 이전B154 원실패·A156참조102·원kernel8반출을 보존한다. 고정 영향 검증 전이며 실제cluster/worker/GPU·native 인과·상위READY/통제지연은 미연결이다.

- A-1 B160 source1506685: 원7파일/원probe 보존, Linux155통과·Windows152통과3실패(원FS권한/열린FD차이), 실제B gate/full387→공개HTTP/parser→B main4사례·각OS24Ref 저장팩 왕복을 확인했다. 이전source거부/fixture8오류는 해소됐다. guard279 wheel/설치·인접 검증은 bytes동일로 재사용하고 혼합설치 source gate 거부/HTTP0/UNKNOWN·정확6Ref를 별도로 확인했다. 실제cluster/worker/GPU·인과/상위READY/통제지연·전체A/B는 미완료다.

- B160 후속391506a는 원본입력 변경의 저장 전/저장 후 오류 보존 범위를 명확히 한 문서1파일뿐이다. 원bytes를 소비하고 A측 expected B commit/doc hash 데이터만 갱신한다. 함수/guard/Btools/팩/빌드 동작은 동일하므로 source1506685의 기능155/152+원FS3·CLI각4/24Ref·설치경계를 재사용하고 bytes pin1사례만 재검증한다.

- B391506a metadata source24ad477의 원bytes pin1사례가 양OS 통과했고 검증 중1471파일 변경0이다. B source/runtime 동작은 source1506685와 같아 기능·설치·각24Ref를 재사용한다. 후속C CPU 의존성11개·다운로드250MiB/전용3GiB·합성6사례 승인 답변을 받았으며 이 문서묶음 인계 후 승인된 고정실행안을 진행한다.

- 승인된 native18 C·CPU 구성요소6계약을 원5receipt+namespace 보완 alias1 영향검증으로 확인했다. 최초6사례 프로세스의 실패·설치전 metadata오분류와 원본을 보존하며 assert AST/guard/gate는 동일하다. 실제 C0.8/Torch2.13+cpu·자기mapping만 관측했고 vLLM/ENV/model/callback EXAMPLE·worker/승인/최종tensor/해제 미확인이다. 누적202775336bytes/전용958570431bytes로 각상한 안이며1407source 전후동일, 대상10파일은 현재source와 같다. 원증거zip435bfdbb…를 반출했고 native0.32/serving/GPU/부모A 미완료를 유지한다.

- A-1 OBS02/native18: A2 PR162 0adedb5의 전용3파일 원bytes를 소비해 기존 identity 실행기 0.3.0의 summary/EVD에 동일 recording/PID/start/model/loader/root 및 forward 이전 context 후보를 연결했다. 잘린 마지막 source locator·원자적 첨부·후속 소비 오류/공통 사실 보존과 기존 CLI/정확Ref 검증 초안을 고정한다. 실제 worker/승인/tensor/해제 및 SUP05/06 전체 완료가 아니며 PR164 실제C CPU 구성요소 근거는 별도다.

- OBS02/native18 A2 PR162 연결의 source6077141 영향 검증 마감: 원 v1 양OS78통과4실패9준비오류→시험 보수 v2 양26통과3실패(native18제품25통과)→B 저장관측 보수 v3 양4통과를 각 소스대로 보존한다. 인접W258/기존skip1·제외1/L259·제외1, wheel280·양설치CLI4/정확24Ref, 소스13사례/각78Ref 원반출물이다. 공통3e105b7/388파일이며 B 원승인쌍은 미소비 새A를 닫힌 상태로 거부한다. 실제worker/GPU/승인/tensor/전체분기와 CI5는 미완료다.

- A-1 OBS02/native19: A2 PR163 715755e의 전용3파일 원bytes를 기존 identity 실행기0.4.0에 연결한다. 동일 startup/model/loader/root/process와 startup 종료·잘린 마지막mapping·root 마지막seq를 forward 이전에 결합하며 첨부 원자성과 공통/전용 소비 오류 격리를 추가했다. 고정 검증 대기이며 EXAMPLE library 대역을 명시한다. 실제 worker/READY/승인/최종tensor·GPU·SUP05/06 전체 완료로 집계하지 않는다.

- OBS02/native19 A2 PR163 연결 검증: 원source9b795c4 양78통과9실패를 보존하고, fixture 준비순서만 보수한3fd89be의 선정28개 양OS통과. 인접W138/기존skip1·L139, guard281 설치일치·양설치CLI4/각24Ref와 소스CLI13/각78Ref 원반출물 확보. common d2ef4b9/389파일, B 원승인쌍 미승인 거부/HTTP0 유지. 실제worker/승인/최종tensor/전체분기와 정확HEAD CI5는 미완료다.

- A-1 native16 부분수집: A2 f8f6025/PR143 전용3 원bytes의 analyze0.1.1을 기존 OBS02 0.4.1에서 소비한다. native17/PR144는 재적용하지 않았다. 다른 capture=None/binding=false가 있어도 유효 selection/iterator와 원recording index를 보존하는 정식CLI·후속첨부 복합오류·정확Ref 시험 초안을 고정한다. 실제 worker/승인/tensor/전체분기와 CI5는 미완료다.

- native16 f8 부분capture 제품 소비 검증: 원68ad6d5 양55통과1실패를 보존하고 bound-partial fixture만 보수한e8ada7d 해당1사례 양통과. 인접W60/기존skip1·L61, guard281 설치일치·양설치CLI4/각24Ref, 원소스6+부분delta1/각42Ref. common4b6c0d2/389파일 고정·B미승인 거부 유지. PR166 실제CI는 Python3.12.15/native code gate 포함 default615실패169오류이며 CI5미완료, 결제차단으로 보지 않는다. 실제worker/승인/tensor/전체분기는 별도다.


### 2026-10-31 A-1 CPython3.12.15 ABI 고정 검증 착수
- 공통 검토 커밋 `752a390fc000fb5510a5f1efa891b9f12de5b41d`: Linux x86_64 optimize0 생산자·호스트 독립 수신 parser, 기존 source/code/lab gate 유지. A-1 검토 소비 pin만 갱신.
- 원 소스 50개/관측기13개/표준연결4개 컴파일 대조 완료. 직접·인접·설치·제품 정확 Ref·정확 HEAD CI는 별도 후속 검증이며 아직 통과를 선언하지 않음. A2/B 원본 pin 보존, 전용 소비 재검토 대기. 실제 serving/GPU/승인/tensor 완료 아님.

- ABI 마감: 공통 검토 b3e3bb0 / 검증 source d8c685b→089ebc3→fixture전용 f26f458. Windows/Linux3.12.3 직접369 및 보수143/출력37 통과, Linux3.12.15 최초265/104오류→delta76/28오류→출력37 통과. 원 실패 보존; 새 전체 suite 통과로 집계하지 않음.
- 인접 Linux142, Windows135+짧은경로delta6/기존skip1. 설치 wheel089ebc3 SHA ad5a59481370b5e530dc8aaf37c86feb57cf2bd9ae2ccdc093bae66a3a295093: W3.12.14/L3.12.15 각각281파일·CLI4/24Ref·원팩/복원/재판정. A2/B pin 미갱신·closed 유지, exactHEAD CI5와 actual 별도.


### 2026-11-01 PACK-BASELINE 실행기 연결 담당 1
- 한 일: PACK31 불변 원본·연결표·추적표 지원 구현 열(PR183)과 담당 1의 29개 오버라이드, supply_boot·record_access, 기존 실행기 연결 8개·확장 7개, REQ-02 복합 수집을 구현했다. 팩은 PACK-BASELINE 32로 재생성했다.
- 테스트 결과: EXAMPLE 대역의 계약·왕복 시험만 수행했다. 실제 엔진·Kubernetes·GPU는 미실측이다.
- 다음 단계: `src/guard` 변경으로 실패하는 df6255e 고정 gate 7건의 재고정 결정, 담당 2 통합 뒤 revision 재생성.
- 막힌 것: 위 gate 재고정은 사용자·검토자 결정이다.
- 2026-11-01 A39 인수: 수락된 local0af OBS02/native20~22 공통·전용12파일을 main920 위로 원 bytes 소비. B PR171 fixture/tool 보수는 보존. 본 묶음의 새로운 실제 실증·전체 분기 완료 주장은 없음. 첫 PLT 실증은 Start1회 용량 부족 후 stopped 확인·자동 재시도 없음. 영향 검증과 A측 검토 pin은 후속 고정 단계로 분리한다.
- 2026-11-01 A측 소비 pin: adcde856 전체394 blob은 기존716c29a와 일치·manifest0ee4b9da 유지. 새 ancestry/source-index-shadow 영향9통과(13.83s). B 원본 gate/common 승인 목록은 유지되며 새 gate61c29e98/common adcde856는 검토 전 거부를 확인했다. 기존286 설치/CLI4/24Ref는 동일 bytes 범위로 이월. 새 후보 전체 CI5·B 조합 수락·실제 worker/GPU는 미완료.
- 2026-11-01 B70431 수락: B가 검토한 gate61c29/common adcde의 전용5파일 원bytes를 소비하고 전체394 literal manifest를 대조했다. A측 두 수락 시험은 B160/PR171 역사 원본과 새5파일을 구분하고 현재394 정상 수락·혼합/미등록·과거392 snapshot 거부를 확인하도록 고정한다. 직접/인접/최종 검증은 receipt로 마감하며 actual/CI5로 확대하지 않는다. PLT source920 실증은 준비 run ID 거부로 미실행, 양 서버 Stop·실패팩 정확복원을 마감했고 후속 ID 보수는 로컬 CPU 검증만 수행했다.
- 2026-11-01 PR 마감 후보: B3900e2a의 역사 HTTP fixture 보수 한 파일을 원bytes로 소비했다. A측 수락은 B70431 원본과3900 successor를 각각 검토한 literal로 확인하며 제품/gate/common394는 바꾸지 않았다. main144798c의 update 밖 원본을 결합했다. 원 a3 Linux10146pass/1fixture fail와 c464 Windows10068pass/65fail/2error는 보존하고 수정 후보의 직접·정확HEAD CI5·설치는 별도 검증한다. B POSIX107 근거는 bytes 동일 범위에서 재사용한다. REQ13 후속 초안·운영기 보수와 실제 PLT 미실행은 미완료로 남긴다. 새 전체 점검 완료·AWS 작업은0이다.
- PR 후보 직접 검증: A의 source/역사/current-successor 수락·공개 B HTTP 제품4사례·원 실패1사례의12시험 통과(Windows3.12.14, pytest23.29초/부모24.153초, 실행 중 source 동일). B 원5파일·후속fixture1파일·394 manifest와 원팩/반출복원/저장팩 정확Ref를 확인했다. 검증 뒤 인계 문서만 정합화했으며 코드/팩/lock은 동일하다. 최종 정확 HEAD CI5·설치 결과는 PR 검사와 외부 receipt로 마감한다.

### 2026-11-02 점검 엔진 통합 개발
- 한 일: 담당 2(PR184)·담당 1·PR180을 한 브랜치로 합쳤다. 소스 고정을 커밋에서 파일 해시 목록(`release/reviewed-source.json`)으로 바꿨다. 담당 2의 23개를 팩에 연결하고 update 범위 밖 8개를 retired로 뺐다. REQ-14~17 native 콜백 수집과 SGLang·TensorRT-LLM 외부 HTTP 어댑터를 추가했다.
- 테스트 결과: EXAMPLE 대역과 고정 vLLM 소스 조각의 계약 시험만 수행했다. 실제 엔진·Kubernetes·GPU는 미실측이다.
- 다음 단계: LIF-13, REQ-18~21의 native 수집기와 LIF·OBS 능동 활성화.
- 막힌 것: 위 5개는 GPU와 검토된 대상 소스 계약이 필요하다. 능동 장애 주입은 상태 변경 승인 범위 결정이 필요하다.

### 2026-11-02 GPU 전 완성
- 한 일: lab 능동 활성화 14개, 서명 기록 검증 18개, REQ-15 인증 신원 연결, REQ-18 자리 재사용 수집을 구현했다. 실제 vLLM 0.31.0 CPU(arm64 Docker)에서 콜백 5개와 활성화 14개를 실측하고 발견한 결함 6건을 고쳤다.
- 테스트 결과: 실측 결과는 `docs/evidence/*-cpu-20261102.json`. Kubernetes는 docker 대역이다.
- 다음 단계: GPU 환경에서 REQ-19, REQ-20, REQ-21, LIF-13 수집기와 조건부 36개 실측.
- 막힌 것: 위 4개는 GPU가 필요하다. 기업 기준값과 서명 기록 내보내기 도구는 고객 환경 입력이다.


### 2026-11-02 PACK32 GPU 실증 및 인계 HTML 비교
- 한 일: merged1174da6 기준으로 기존 GPU 보수를 이식하고, Windows 신호 import와 Kubernetes callback 시간 소비를 보수했다. HTML과 기존 프롬프트의 방법 비교는 docs/gpu-completion/20261102/METHOD_COMPARISON.md.
- 테스트 결과: Linux 직접213개 통과(5.58초), Windows 신규50개 통과(10.34초). 실제GPU REQ16 salt·REQ18 V1 슬롯 부분 실측, REQ14 설치·REQ17 대조 판별력 미완료/UNKNOWN 보존. 실패 포함9묶음 로컬 반출·정확Ref 재판정 일치. 기본 전체 suite는 실행 중이며 통과 주장이 없다.
- 다음 단계: 모드별 대표 factory/Kubernetes 종단 시험 후 확대. 핵심 native4개와 TP2 미완료.
- 막힌 것: 실제 함수 파일/entry 검증, 편향 없는 시간 대조, 기업 정책, 추가GPU 승인. 기존 gate/hash 자동 변경 없음.

### 2026-11-02 CI 실행 취소와 전체 시험 시간 설정 보수
- 한 일: push와 pull_request가 같은 concurrency 그룹에서 서로 취소하던 설정을 workflow·event·PR 번호 또는 ref별로 분리했다. 최신 동일 이벤트의 이전 실행 취소는 유지한다. 최근 전체 회귀 1968.36초를 고려해 update-default 제한을 30분에서 60분으로 늘렸다.
- 테스트 결과: YAML 해석과 기존 triggers·jobs·permissions·실행 명령 보존을 확인했다. 실제 수정 HEAD의 push·PR 검증 결과는 PR186의 Actions 실행에서 확인한다. 테스트·assert·고정 hash·marker 제외 조건은 바꾸지 않았다.
- 다음 단계: 새 HEAD의 전체 시험·wheel 설치·Docker stub·공용 계약·플랫폼 검사를 끝까지 확인한다.
- 막힌 것: 아직 새 HEAD의 원격 검증 결과를 기다리는 단계다. 이 변경은 GPU 기동이나 source 승인 변경이 아니다.

### 2026-11-03 GPU A Codex 인수 후속
- 한 일: Claude의 input-validation 요청 ID 공백 거부 중단점을 보수하고 기존 L4 서버에서 REQ-08·09·SUP-08을 새 Store로 실행했다. 각각 보안/기능 PASS/PASS, UNKNOWN/PASS, UNKNOWN/PASS이며 EXAMPLE 정책·official=false를 유지한다. 이전 REQ-10·SUP-03·REQ-16 네 문맥 결과와 실패 시도도 함께 보존했다.
- 추가 GPU 관측: 사용자 승인으로 EXAMPLE daemon/release 설정을 정해 LIF-13 실제 zero-copy 두 소비자·전체 release·기존 참조·두 fallback 소비를 관측했다. 원 V2 Sampler 자리 재사용, Triton kernel 경계 5사례, CUDA Graph descriptor 3개×A/B/A 9회를 직접 대조했다. 전체 serving 경로 계보가 없어 기존 manual-entry의 DECLARED 관측·전체 UNKNOWN으로 저장했다. 자동 native 수집 완료로 세지 않는다.
- 검증: 직접·입력 도구·불변식 macOS/Linux 각164 통과. macOS 전체10782 통과/18실패 원본, CSV 갱신 후 현황표13 통과, 같은18개 Linux 통과를 보존했다. Linux 전체10800 통과/19기존제외(1515.95초, 부모1517.647초). 소스 목록4644ad2f/423파일과 기존 팩32·B pin·고정 probe 유지. 실패 포함24개 Store 반출·복원·저장팩 재판정의 정확 RES Ref 일치.
- 정리: 시험 예외 회수 후8초 timeout, probe/native Pod 삭제·엔진 scale0·GPU0MiB 확인. 원자료와13개 점검 요약은 `docs/gpu-a/RESULTS-20261103.md`와 `docs/evidence/gpu-a-*.json`. 사용자 승인 뒤 EC2 중지 요청21:47:45, 콘솔 stopped 관측21:57:10 KST. EBS 보존·자동 공인IP 해제, Claude 자동 계속 꺼짐.
- 다음 단계/남은 것: `docs/gpu-a/NATIVE-20261103.md`의 실제 서빙 요청·세대·buffer 소비를 묶는 자동 producer/전송 계약, kernel 읽기·초기화 계측, LIF-13 기업 인가/다른 선택 모드. REQ-14 중간 tensor/REQ-21은 다중 GPU 별도 범위다.

### 2026-11-04 1단계 묶음 1: 현황 정리 (개발 담당)
- 한 일: `tools/checklist_status.py`가 현행 팩32 GPU 공개 요약 세 종류(gpu-a 13개, gpu-b 11-04, 11-02 GPU_RESULTS)를 읽어 `current_pack_actual_status`와 실행별 정확 RES/EVD Ref(`gpu_runs`)를 채운다. 1단계 분담 열(`phase1_owner`·`phase1_state`·`phase1_note`)과 담당별 상태 파일 `docs/phase1/{dev-1,gpu}.yaml`을 추가했다.
- 결과: 69개 중 GPU_PARTIAL_MEASURED 11, GPU_PARTIAL_EXAMPLE 2(REQ-05·LIF-14), GPU_COMPONENT_DECLARED_ONLY 3(LIF-13·REQ-19·REQ-20), 나머지 DEFERRED_NOT_MEASURED. 원 질문 전체 완료 0. 11-02 PACK31 결과(OBS-03 등)는 현행 팩 기록이 아니어서 넣지 않았다. 담당 dev-1 26 / gpu 43.
- 테스트 결과: `test_checklist_status.py`·`test_prepare_checklist_cases.py` 34 passed(macOS 3.12.13). `--check` exit0. 제품 소스·팩·manifest 변경 없음.
- 다음 단계: 묶음 2 native 수집기.

### 2026-11-04 1단계 묶음 3 Codex 인수
- 한 일: Claude 한도 중단 시점의 REQ-15 수정·회귀 시험을 보존하고 인수했다. 수집 완료된 위조 salt 4xx만 정상 대조에서 분리하고 일반 요청 오류·5xx·불완전 수집은 성공으로 만들지 않는다. 엔진 실행기 판본은 0.1.2다. REQ-16은 선택 media.text_after와 req16-full CLI 옵션·닫힌 PNG+앞뒤 텍스트 전송을 추가했다. 기본 사례·판정 predicate 세 개의 AST는 그대로다.
- 현황: REQ-15는 GPU_CONFIRMATION_ONLY, REQ-17은 공식 통계 정책 ENTERPRISE_INPUT_WAITING, REQ-16은 media 판정 기준 검토가 남아 CPU_DEVELOPMENT_REMAINING이다. 기존 GPU EVD/RES와 FAIL은 보존했다.
- 검증: 구현·회귀·문서 초안을 확정한 뒤 소스 목록과 현황표를 재생성하고 직접·공통 계약·불변식 및 기본 suite를 검증한다. 현재는 결과 미기록이며 아래에 실제 결과를 추가한다.
- 남은 것: media 판정 의미 변경 승인, 실제 Gateway/GPU 경로와 새 native 수집기의 GPU 검증. 새 AWS/GPU 기동은 하지 않는다.
- 직접 검증: macOS Python 3.12.13에서 관련 콜백·준비 자산·Kubernetes 전송·현황표·불변식 400 passed / 기존 skip1 / 기존 제외1, pytest6.77초·부모7.203초. 일반 요청4xx·위조 요청5xx/응답 없음/불완전4xx·위조 요청만 있는 경우와 media 순서/상한/거부/manifest 결합을 검증했다. 소스 목록428파일 검증(420e4513), 팩32·원B pin 유지, 현황표 --check·diff --check 통과. 전체 기본suite·wheel은 현재 HEAD의 Linux CI에서 확인할 예정이며 아직 통과로 세지 않는다.
- Linux 최종 검증: 코드 HEAD9547bfc·CI merge0adcd0d, run41813358952. Python3.12.3 기본 suite11147 passed / 기존skip1, pytest771.64초·부모772.913초. wheel 생성·저장소 밖 설치본 검증 통과. Docker대역2통과(36.48초/부모37.128초), platform187통과(11.08초/부모13.076초), 양OS 공용 계약·update-ci-ok 포함7개 작업 모두success. 새skip/제외/assert완화0. 코드 고정 뒤 source8파일 변경0, 근거는 외부 byul-dev1-evidence/20261104-codex-continuation/validation.json·CI로그. PR215 제목/설명에 묶음3과 최종 검증을 반영했다. 이 마지막 기록은 문서만 바꾼 것이며 제품 소스·팩·도구·시험·설정·고정 manifest는 검증 코드와 같다.
- 2026-11-04 #215 정리: 묶음 2에서 수집기를 구현한 LIF-13·REQ-14·REQ-18·REQ-19·REQ-20을 `GPU_CONFIRMATION_ONLY`로 갱신했다. REQ-21은 엔진 재기동 lab 동작이 없어 `CPU_DEVELOPMENT_REMAINING`을 유지한다. 현황표만 재생성했고 제품 소스·팩·manifest는 변경 없음. dev-1: CPU 개발 남음 19 / GPU 확인만 6 / 기업 입력 대기 1.

### C remaining: owned fault-ready receipt boundary
- Standalone read-only fault_control ready loader added; owner/mode/no-follow/stable file/nonce/session/target/request/rank/clock/expiry required. Selection receipt supplies no native/security completion verdict.
- Related CPU16 pass, imports confirmed from remaining-dev-c. New profile23/24 producers/projectors and real-engine validation remain in progress. Existing profile8~22 bytes/raw artifacts unchanged.

## 2026-11-06 C native23 producer (local implementation)

- Added an opt-in profile23 over immutable native8: real CPython body observations for V2 worker request slots, exact scheduler pre/post counters, both OpenAI routes with invocation binding, weak output lifetime and bounded observer-owned main/copy stream Event receipts. Original engine results, exceptions, decorators and native cleanup remain in place.
- Exact fixed vLLM0.31 source fixtures and source hashes are included. Code-contract hashes were computed separately on local CPython3.12.13 and root Linux/amd64 CPython3.12.3/3.12.15.
- Related producer/control/base parser tests: 102 passed locally. CPU examples are not GPU evidence. Full stream-set qualification and the closure projector/executor are separate review boundaries; incomplete/unqualified facts retain UNKNOWN. Older profiles8–22 and historical AWS raw/Refs are preserved.

## 2026-11-06 C LAB control artifact boundary

- Added exact owned ARM/action readers and immutable assigned/ready publication over the reviewed receipt boundary. Actor ARM/actions and source assigned/ready have separate write roles; source publication never replaces an existing receipt.
- Related ARM/receipt CPU tests:34 passed. This file boundary alone performs no signal, native barrier or final fault verdict. Profile24 producer and case validator remain a separate implementation group.

## 2026-11-06 C native23 reviewed installation boundaries

- Followed independent review with ABCMeta-compatible exact class/body verification and explicit `ubatch_runner is None` for full stream qualification. Recorded actual positive-token scheduled IDs separately from finished-only cleanup IDs; only actual work IDs receive GPU fences.
- Related103 CPU tests passed with real fixed native bodies and representative ABCMeta classes. Root Linux/amd64 read-only stdlib ABI compile on exact raw33d6566 confirmed CPython3.12.3 a4db500e... and3.12.15 7fb56bee...; local3.12.13 equals the latter. No actual engine/GPU execution is claimed by this compilation.

## 2026-11-06 C native23 request closure consumer

- Added a strict native23 projector for exact HTTP invocation/native assignment, stable session/owner/process/clock/image coverage, source returns, V2 slots, matching KV pools/deferred queue, both actual-work stream receipts and weak AsyncOutput lifetime. Positive residual state with a native observation lower bound can produce a deadline violation. A late record-write time alone remains a candidate.
- Connected the existing LIF10 executor to profile23 and original PACK33 activation4 fields. The observation window is idle; sealing precedes the after-control request. Original packs/judge and older8/9 output ceilings remain unchanged. Evidence completeness and successful termination are separate when a confirmed violation exists.
- Explicit-import related183 tests passed locally, with one real-socket test deselected after local bind EPERM; root ran that exact test separately with full access:1 passed. Pure EXAMPLE closure/transport composition tests33 passed.
- Actual Kubernetes image proof remains a required integration boundary: the historical reader defaults to image_check=False, and this consumer retains UNKNOWN until an independently scoped node runtime image proof is connected. No GPU run is asserted by these CPU checks.

## 2026-11-07 C SGLang registration and bounded transport

- Registered reviewed SGLang profile1 with its own64-hex OCI source reference, exact7-module source map, immutable native8 dependency, prepared manifest validation, closed SG wire parser and native request index. Existing vLLM profiles retain their original references and payloads.
- Added explicit owned-jsonl-4m-v1 for SG reads and a separate4MiB seal program. The legacy sealer literal SHA7b40e8da... and2MiB/default budgets remain unchanged.
- Added exact SGLang0.5.22 termination HTTP profile reusing the fixed owned endpoint/request/close procedure. Existing vLLM0.31-only gate remains in place. The LIF10 public consumer dispatches to the reviewed SG projector and original activation4 observation fields.
- Actual-import related257 CPU tests passed, covering prepared assets, source/schema/private-field rejection, request index, partial tails,4MiB bounds, old seal bytes, exact engine versions and existing lifecycle capture/seal contracts. No engine/GPU execution is claimed here. SG projector closure followup and actual middleware launch binding remain independently owned root/A work.

## 2026-11-07 C complete-scope and SG typed-wire correction

- Independent PACK33 review found that a diagnostic scope subset could still set the original activation completion field. Corrected native23 complete termination/activation fields to require every architecture scope; requested_scope_complete retains only the partial diagnostic result. The dedicated release flag also requires scheduler/worker/KV/GPU proof. Confirmed residuals remain violations across the mandatory architecture scopes.
- SG parser rejects negative initial monotonic timestamps and validates optional hash fields even on verified=False MODULE rows. Added independent-shaped one-row/closed minimal counterexamples so later source checks cannot hide those type failures.
### 2026-11-07 개발A — 고정 SGLang HTTP launcher 연결
- 한 일: 고정 공식0.5.22 launch/http source2파일을 읽고, 기존 bootstrap의 동일 센서 객체를 원 FastAPI app.add_middleware에 연결한 뒤 runpy 기존 entrypoint로 넘기는 opt-in stdlib launcher를 추가했다. source/version/sensor byte gate와 args/예외 보존, 새 독립 원문fixture·시험·문서를 작성했다. root sensor/projector 및 C registry/parser·manifest 변경0.
- 검증: root bd78 고정 archive+A신규3파일 overlay의 실제 import를 확인하고 관련 CPU19개 통과(0.39초). 실제 ASGI disconnect와 고정 _init_req_state 원문 함수의 invocation/native RID 결속 회귀 포함. 전체 SGLang/실엔진/GPU/AWS0.
- 다음: 고정diff R2 검토 후 root/C의 기존 자산 등록·정확 source/image 배포와 실제 capture 인수. 실제 OCI 파일 불일치는 미인수로 보존한다.

## 2026-11-07 C opt-in local containerd image chain

- Added local-containerd-v1: exact KubeNode/kernel binding, CID Kubernetes labels, named-image index/manifest/config byte-digest chain, config rootfs chain to active snapshot parent, live task PID/start/namespace/CID-cgroup and repeated metadata/process reads. Reads are bounded at30s; no image layer payloads or node mutations are performed.
- Connected optional KubernetesLifecycleReader argument and request_termination configuration. Existing default image check remainsFalse. Public native capture CLI exposes explicit --node-image-verification and optional --seal before capture.
- OCI config/CRI Spec/env raw bytes remain memory-only; dynamic Spec raw hashes are omitted too. Public receipts retain selected identity/digests. Source commands are fixed readonly ctr and isolated /proc readers.
- Related95 UPDATE tests and18 runtime adapter tests passed in separate processes to avoid the existing tools namespace collision; module __file__ confirmed remaining-dev-c. New20 CPU examples include explicit CLI routing/seal, wrong node/CID/content/platform/snapshot/task/cgroup, incomplete pipes and secret-free receipts. Actual node/engine/GPU execution remains pending independent review and deployment.

## 2026-11-07 C live rootfs binding followup

- Independent review found that mutable container Image/SnapshotKey metadata could name an unused snapshot. Added read-only Snapshots/Mounts RPC and exact actual-task root overlay lowerdir/upperdir/workdir directory-object comparison in the isolated /proc reader, repeated before accepting the proof. Path/mountinfo raw data remains memory-only.
- The descriptor declares Mounts only; no ctr mounts/Activate/prepare mutation is used. grpcurl1.9.3 Linux/amd64 binary is pinned to root-verified SHA62e2e431... and exact size/owner/mode/stable file identity. Minimal proto matches official containerd2.3.7 field numbers.
- Node/CLI/capture/seal related99 CPU tests passed, including unused-root directory objects and escaped kernel mount paths. Root installed the pinned tool after independent official archive checksum validation; actual node/RPC execution is still separate pending fixed review.
### 2026-11-07 개발A — 고정 SGLang HTTP launcher 연결
- 한 일: 고정 공식0.5.22 launch/http source2파일을 읽고, 기존 bootstrap의 동일 센서 객체를 원 FastAPI app.add_middleware에 연결한 뒤 runpy 기존 entrypoint로 넘기는 opt-in stdlib launcher를 추가했다. source/version/sensor byte gate와 args/예외 보존, 새 독립 원문fixture·시험·문서를 작성했다. root sensor/projector 및 C registry/parser·manifest 변경0.
- 검증: root bd78 고정 archive+A신규3파일 overlay의 실제 import를 확인하고 관련 CPU19개 통과(0.39초). 실제 ASGI disconnect와 고정 _init_req_state 원문 함수의 invocation/native RID 결속 회귀 포함. 전체 SGLang/실엔진/GPU/AWS0.
- 다음: 고정diff R2 검토 후 root/C의 기존 자산 등록·정확 source/image 배포와 실제 capture 인수. 실제 OCI 파일 불일치는 미인수로 보존한다.

## 2026-11-07 C SG launch asset registration

- Registered A/R2-reviewed launcher7b46777 as an additional SG-only read-only asset. prepare/load require exact launcher1e5eb483... and matching sensor83b071c1...; old profiles keep their asset sets.
- Collector/registration/launcher/base capture CPU tests57 passed. Actual pinned OCI launch/http source verification remains the deployment precondition, and the bootstrap sensor module/context is reused.

## 2026-11-07 C runtime request/native termination binding

- Reused reviewed native23/SG projectors for both OpenAI chat/completions runtime routes. The exact started/final snapshot, native request hash, Pod/CID/restart/image, run/context, namespace owner, observation session and sealed policy/bundle hashes must bind before native termination/release flags are exposed. Partial/missing joins remain incomplete.
- Capture and node-image receipts retain EXAMPLE for explicit LAB targets or injected transports. Technical native source facts stay separate from the unchanged new_security_verdict=None and actual_engine_execution_verified=False ceilings. Existing legacy adapter flags retain their historical ceiling.
- First Gateway capture uses one slow SSE probe, the declared idle window, seal/capture, then a separate normal probe; viewer records use the actual server UUID. Existing pair-before-capture helper must not substitute this order.

## 2026-11-07 C actual-node permission and Unix resolver correction

- Root actual-node capture first found an unreadable root0600 DMI file under the ubuntu operator. Documented same-node privileged operator/KUBECONFIG requirements; reader records only fixed allowlisted permission/missing/unverified codes. File permissions and proof gates remain unchanged.
- After privileged re-read, pinned grpcurl1.9.3 reached an actual TCP-address error despite -unix. Its official BlockingDial does not consume the network argument. Changed the fixed read-only RPC target to unix:///run/containerd/containerd.sock and added an exact argv assertion. Root actual URI diagnostic independently reached the daemon; final full proof remains pending.
## 2026-11-07 C native24 bounded control mechanics

- Added standalone SourceControl mechanics over the already reviewed owned ARM/action/READY readers. Exact external-to-native assignment, unique arm, rank0 selection, immutable assigned/ready receipts, same-clock bounded barrier, activate/release ordering, hard timeout and fork reset are implemented. No signals or engine imports occur in this module.
- CPU32 tests passed with the prior receipt boundary, including two signal kinds with no actuation, exception intent, IPC-only response point, release-before-activate, ambiguous/changed ARM and assignment source/clock/type rejection. Native attachment, typed native24 recording, strict end-to-end fault projection and actual GPU execution remain the next separate integration group.

## 2026-11-07 C native24 late-action boundary correction

- Independent review reproduced a slow owned action read finishing beyond the same-clock barrier. Added clock checks after release/activate reads and after emitting activation intent; an expired read cannot produce exception activation. Cleanup release remains allowed.
- Related33 CPU tests passed, including the new40ms read/30ms barrier counterexample. Native attachment and final physical fault qualification remain separate pending work.

## 2026-11-07 C actual native23 owner expiry and retired import process

- Actual PID100 metadata had297 state checkpoints over299s, followed849s after the first checkpoint by repeated fixed observer-gap hashes. Reproduced the same-function stale owner/token KeyError on CPU before changing the code. Owner watch/expiry now share the existing RLock, remove both expired mappings and create a fresh bounded watch for a later native operation. Existing300s/8ID budgets remain unchanged.
- A recording with only START/verified MODULE/complete PROCESS_EXIT before the selected native assignment is retained as historical_import_only_recordings rather than requiring it to supply later request completion. Exact owner/image/file identities, exited-process metadata and same clock/ns/uid are required. Any native/request event, later/unclosed/tail/unknown module or incomplete physical scope preserves UNKNOWN. Actual request Core/scheduler/worker/KV/GPU receipts remain mandatory.
- Core related68 and broader191 CPU tests passed; one unchanged HTTP socket test hit the local sandbox bind EPERM. Root independently compiled the exact fixed sensor on CPython3.12.3/.15/.16, all matching local.13 codecontract16f636f8.... Old actual raw/Refs/gaps remain unchanged and are interpreted with their fixed source version.

## 2026-11-07 C CPython patch-version source ABI correction

- Corrected the prior claim that the6e sensor had identical code contracts on every Python patch version. Root's earlier Docker import reused a CPython3.12.13 pyc with the same cpython312 cache tag; it did not establish the3.12.3 source ABI. Actual OCI3.12.3 correctly rejected that old table and produced zero recordings; those raw results remain UNKNOWN.
- Root then compiled both sensor and immutable base directly from read_bytes with dont_inherit=True,optimize=0 and no import/cache reuse. Exact sensor97c644 code is75785d52... on3.12.3,16f636f8... on3.12.15/.16 and local3.12.13. This change replaces only the3.12.3 contract literal; function bodies, source pins and proof gates remain unchanged. Actual new engine/session collection follows this correction.

## 2026-11-07 C native24 source hooks, typed registry and strict fault joins

- Registered native24 with9 exact RO assets and actual canonical target SHA. Reused immutable8, reviewed23 and rank13 source bodies; existing8–22 raw sensors/wires remain unchanged. Same-CID holder/prestart→prepare→child exec resolves target-hash preparation without logical-ID substitution.
- Source-controlled RPC/GPU entry barriers, actual worker exception catch, weak async-output mapping and read-only other-thread worker loop qualification now connect ARM/ASSIGNED/READY to native source packets. No actuation occurs during preparation or CPU tests.
- Strict controller validator reparses canonical/hashchained bytes against current sensor/settings, checks pre-signal physical selection and source ASGI/native ID, exact nonce/generation/PID/start/clock and actual signal/action interval, paired source failure/Future/Core ACKs and final client error. Deadline violations remain FAIL; incomplete evidence remains UNKNOWN. Live append and killed-worker prefixes have separate scoped receipts and retain original global/END flags.
- Root directly source-compiled the final producer on Python3.12.3/.15/.16 without pyc reuse; .3 uses5c100165..., others/local.13c43083a3.... Actual engine/ARM/signals remain pending fixed independent review and fresh AWS generation.

## 2026-11-09 SUP16 merge compatibility (local CPU)

- Replaced the current static packet's historical ordering dependency with a separately reviewed current-generation helper. Retained historical normal-boot snapshot stays byte-identical and accepts historical sensor e32c only; the new helper accepts current sensor 554206 only. Pair/helper/preparer SHA chain stays exact and closed.
- Tests: SUP16 20 passed; combined serialized native17 scope preparation/load and SUP16 37 passed (0.46s), external temporary paths. Broader host diagnostic: 85 passed, 55 failed (unsupported CPython3.12.13 observer runtime); supported Linux rerun remains required.
- No SUP16 registry/packs/contracts or sensor changes, actual engine/GPU/AWS execution, remote writes, or support-status promotion. Integration owner regenerates shared source manifest and runs final Linux validation.


## 2026-11-13 M-A7 — REQ-16 공식 모델 revision 후보 고정

- 한 일: 작업지시서 지정 Qwen 모델의 공식 API에서 revision895c3a49bc3fa70a340399125c650a463535e71c를 고정 후보로 선택했다. 고정 API·config/preprocessor/index66,030 bytes의 실제 SHA와 두 가중치의 LFS 크기·해시 메타데이터를 기록하고 두 판본 planned_model에 같은 후보를 연결했다. 새 검토 JSON을 두 CI 경로 목록에 넣었다. 모델 교체·기동·가중치 다운로드는 없다.
- 테스트 결과: 메타데이터4개 bytes/SHA와 index의 두 shard 파일명 대응,69행/138쪽 ENV·target null·J01여섯·J02예순셋·실행/사전 점검false 구조를 직접 확인했다. 경로16개 통과(0.78초), 현황 검사 통과. CI 경로 목록 반영 뒤 같은 경로 시험을 다시 확인한다. 제품 소스·팩·소스 목록 SHA는 그대로다. 전체 로컬 pytest는 실행하지 않았다.
- 다음 단계: 승인된 기존 #261 브랜치에 push해 CI를 확인하고, 저장소를 마련한 뒤 승인 범위에서 가중치 bytes와 두 판본 첫 기동을 검증한다.
- 막힌 것: 가중치4,418,050,768 bytes는 메타데이터만 있으며 받지 않았다. config의 transformers_version은 선언값이고 실제 설치/호환 증명이 아니다. 실제 ENV/target·prepared·정책·GPU 비용 승인과 최종 입력 사전 점검은 남았다. 새 모델 전체나 실행 가능 상태로 표시하지 않는다.
## 2026-11-13 M-A2 — 공통 입력 /4 구현

- 한 일: 승인된 반복 행 요약(첫·끝 원 행/원 순번/시각·개수·최대값, 상한4,096 유지), KV 고유 수치·단위·단위당 token 수, 한도 집행 방식, 관측된 V2 sampler logit_bias 비교를 구현했다. /1~3 읽기·/1 재생과 현재 /3 actor 실수집 경로는 유지하고 단순 생산자/공급 읽기 수집은 /4를 명시한다. 공통 감싸기 기반·변환·직렬화 bytes를 생산자 신원에 묶었다. 과거8개 등록을 그대로 두고 /4의 별도 등록표는 비워 두어 과거 wire 자격을 이월하지 않는다.
- 테스트 결과: CPython3.12.3 관련 직접276개 통과(pytest29.32초/부모29.881초), 최종 소비자 연결 assert를 추가한 /4·경로60개 통과(1.96초), 현황 검사 통과. 소스 검토 관문은 python -m tools.verify_req10_consumption으로530파일 통과했다. 소스 목록 SHA84e946ebd12c54bc5f7043f0e1548813dbd03d1d54a2f1bf9e5c3160f2082f4a에 결정5 검토 행을 하나 넣었다. 첫 시험의 과거 등록 가정 실패는 #260과 동일한 명시 EXAMPLE 모의 등록/과거8행 보존·새 의존성 미등록 시험으로 분리했고 판정 assert·기대값·skip은 완화하지 않았다. 새 V2 시험 입력은 관측기가 읽는 인스턴스 필드로 고쳤다. 직접 경로 실행의 tools import 실패는 -m 모듈 실행으로 해결했으며 제품 코드는 바꾸지 않았다. 전체 로컬 pytest는 실행하지 않았다.
- 다음 단계: 새 브랜치 push·main PR 생성 승인을 받은 뒤 CI를 확인한다. 다른 제품 PR 뒤 맞출 때 목록·정확 단일 검토 행을 재생성한다. GPU 확인/등록은 J01 후속이다.
- 막힌 것: 새 브랜치 push 승인·CI·병합 승인과 실제 GPU 자격이 없다. 요약할 수 없는4,096행 초과는 계속 거부하며 원 질문 전체 완료나 실제 측정으로 표시하지 않는다. ../runtime·../contracts 변경, 이미지/GPU/클라우드 실행은 없다.


### M-A2 PR#262 첫 CI 후속

- 한 일: 첫 PR CI의 실패6건은 test_b_runner_inputs·test_b12_canonical_pipeline의 등록 후 소비 경로가 변경 소스를 과거 GPU 등록으로 가정한 데서 발생했다. #260과 동일한 명시 EXAMPLE 모의 등록을 해당 사례에 적용하고, 모의 등록 없는 실제 현재 소스는 준비 도구 뒤에도 미지원/미완료임을 별도로 확인했다. 판정 assert·PASS/FAIL/UNKNOWN 기대값·기한·skip은 그대로다. 제품 소스와 manifest SHA84e946eb…는 바꾸지 않았다.
- 테스트 결과: 첫 CI6실패·12,960통과·기존skip34(pytest761.48초/부모763.149초), runtime 양쪽 통과. 수정 후 직접98개 통과(pytest5.91초/부모6.303초). 전체 CI 통과는 새 head 결과를 기다린다.
- 다음 단계: 승인된 기존 브랜치에 후속 커밋을 push하고 CI를 끝까지 확인한다.
- 막힌 것: 최종 CI·병합 승인과 J01 GPU 재확인/등록은 미완료다.
## 2026-11-13 결정19 — #257 공통 runtime CI 시험 동기화

- 한 일: 사용자에게 runtime 시험 두 파일만 예외 승인받았다. test_mvp_gateway는 body 수신과 final 저장 완료를 Event로 분리한 뒤 기존 assert를 실행하며 실제 저장 지연 순서를 강제하는 회귀 사례를 추가했다. test_mvp_stream의 해당 사례는 실제 HTTP 클라이언트·gateway·relay를 유지하고 유계 상류/시계/Timer를 제어해59ms 첫 chunk·61ms 기한 초과를 검증한다. 요청 기한60ms·idle1초·STREAM_DEADLINE 기대값은 그대로이며 watchdog의 실제 검사/callback을 실행한다. runtime 제품 소스·다른 runtime 파일은 바꾸지 않았다.
- 테스트 결과: CPython3.12.3 두 파일20개·하위 시험6개 통과(pytest17.29초/부모18.867초). AST로 기존 assert 호출 전부와 skip 수가 보존됐음을 대조했다. 별도 작업 트리에서 검증한 두 파일 bytes를 #257에 그대로 반영했고 runtime/src·examples는 같은 기준 tree임을 확인했다. 원 통과/실패 의미·기한·수락 기준은 바꾸지 않았으며 전체 로컬 pytest는 실행하지 않았다. update 제품 소스와 목록 SHA7cdbaac5…도 그대로다.
- 다음 단계: 승인된 기존 #257 브랜치로 push하고 새 전체 CI 결과를 확인한다. 결정19는 DECISIONS·작업지시서7절에 기록했다.
- 막힌 것: 새 head CI가 나오기 전에는 #257 전체 통과로 세지 않는다. GPU/클라우드·이미지 레이어·다른 runtime 파일·병합 승인은 없으며 실행하지 않았다. 수정은 두 시험 파일에 한정한다.


## 2026-11-15 — M-A7 실제 rank 제품 입력 조립 후속
- 한 일: #275는 사용자 계정으로 main 병합돼 있음을 확인했다(merge b00e4126). 최신 main #277을 기준으로 새 브랜치를 만들고 실제 ENV/target/prepared/공통 파일/기존 정책의 정확 조립 도구와 미결합 준비물6개의 후속 계획을 추가했다. 정책 원 bytes와 UNKNOWN/부분 관측·미실행 상태를 보존한다. 두 쪽 V1 선택은 기동/함수 자격으로 올리지 않는다. M-B4 보관.
- 테스트 결과: 도구·기존 파일 사전 점검·rank 계획·경로 직접73개 통과(pytest17.41초·벽시계17.690초). 기존 실제 파일 색인 재대조에서 SUP-08 과거2쪽 파일 결합 유효, M-A 나머지52쪽 파일 부재다. LIF-08 실제2쪽은 별도 부재다. 새 변경의 전체 CI는 아직 없다.
- 다음 단계: #276 파일 소비 구현과 직접 결합 확인·현황 검사를 마치고 push/새 PR 승인 뒤 원격 CI를 확인한다. 현재 파일이 마련되면 새 디렉터리에 조립하고 실행 직전 실제 기동/owner 자격을 확인한다.
- 막힌 것: 현재 V1 ENV/target·ARM2 새 원 기록·전체 TP2 그룹/기한/새 세대 복구·GPU 등록. 새 GPU/비용/다운로드와 후속 push/병합은 미승인이다.

- 후속 직접 결합 결과: #276 제품 파일 소비 구현을 포함한 source에서 새 조립 도구의 실행 결합과 select/run/judge/report/verify를 두 쪽×/1·/4의 EXAMPLE4사례로 확인했다(벽시계25.989초). 결과는 EXAMPLE/ABORTED/UNKNOWN이며 실제 엔진/GPU/등록 자격이 아니다. 현황 --check와 최종 경로/기존 materialize25개도 통과(pytest5.86초·부모6.121초). 새 원격 CI는 미실행이다.
## 2026-11-15 — M-A6 기준 V1 /28 요청 연결 소비 W1 (로컬 검토)

- 한 일: 기준 0.7.0의 정확 `/28` native profile에서 준비된 private 세션 키로 ASGI 헤더 HMAC을 재계산하고, 검증된 `Processor.process_inputs` RETURN의 선택/원 요청 ID를 LIF-10/12, REQ-12, OBS-02 실행기 투영에 연결했다. `/28`의 trial 요청 식별값도 세션 HMAC이며 raw 헤더·키·기존 SHA 지문은 기록하지 않는다. 기존 profile의 연결 방식과 공통 판정은 유지한다.
- 관측 경계: REQ-12에는 fresh 요청의 native 입력 연결만 생긴다. 시도/KV/worker/output 및 전체 범위는 계속 미관측·UNKNOWN이다. OBS-02도 선택 성분만 부분 관측하며 생산자 인증·GPU 자격·등록·실측 PASS를 뜻하지 않는다.
- 테스트 결과: 사용자 지시에 따라 로컬 Python/pytest는 실행하지 않았다. 정확 소스와 시험 변경은 CI에서 검증할 예정이다. `git diff --check`와 source SHA 목록은 로컬 shell로 확인한다.
- 다음 단계: 이 커밋의 집중 검토와 CI를 거친 뒤 후보 0.30.0 stream_buffer/profiler 독립 변형을 잇는다. 실제 ENV/target·GPU 등록과 판정 수락은 미완료다.

## 2026-11-15 — M-A6 후보 0.30.0 stream/profiler 변형 (로컬 검토)

- 한 일: `/25` 정확 후보 행 위에 원본 `/12` stream 또는 `/15` profiler 센서를 private 정확 사본으로 조합하는 `/29`·`/30`을 추가했다. 후보 profiler wrapper·worker 파일 SHA만 정확 행으로 바꾸고 원본 센서/기반/공통 GPU 계약/판정은 보존했다. LIF-03/04와 LIF-14 실행기 판본 관문을 연결하고 파서가 선택한 소스 행을 검사하게 했다.
- 개인정보 경계: 새 variant 준비 자산은 `/28` 검증기 원본 SHA와 0600 비공개 세션 키를 요구한다. 설치 전 키 검증이 실패하면 observer hook을 만들지 않는다. 새 profile ASGI/stream/trial 요청은 header HMAC으로, native의 명시적 요청-ID 필드는 legacy SHA 결과의 별도 도메인 HMAC으로 보존한다. 모델·소스·파일 해시는 그대로 두고 기존 `/12`·`/15` sensor/profile은 변경하지 않았다. 키 실패/권한 변경 및 저장 필드 회귀는 CI 대상이다.
- 의미 경계: profiler generation은 원본 센서에서 각 qualified start/stop 호출 순서에 따라 이미 새로 부여된다. backend SHA 동일성을 세대 동일성으로 간주하지 않으며 backend 종료·trace·RPC·다음 정상 시작의 판정은 그대로다. 실제 ENV/target·GPU 생산자 등록과 실측은 미완료다.
- 테스트 결과: 사용자 지시에 따라 로컬 Python/pytest는 실행하지 않았다. 정확 bytes/준비 자산 변조/판본 노출 회귀는 CI에서 확인한다. 로컬에서는 shell SHA, JSON 구문, `git diff --check`만 확인했다.
- 다음 단계: 집중 소스 검토와 CI에서 variant 준비·기록 파서·LIF-03/04·14 직접 경로를 확인한다. 실패하면 정확 head에서 보수한다.

## 2026-11-15 — M-A6 후보 0.30.0 REQ-10 runner capture (로컬 검토)

- 한 일: 후보 이미지의 serving/input 7개 정확 SHA와 V1 환경, 준비 자산/개인 키/세대를 검사하는 REQ-10 전용 capture profile을 추가했다. 기존 callback의 API 검증→runner 수신→sampler 진입 값 가운데 temperature/top_p만 case별 대조한다. 후보 응답 ID 기록은 세션 HMAC으로 보호하고 기준 0.7.0 관문과 기존 0.31.0 profile은 보존했다.
- 테스트 결과: 실제 callback snapshot 기본값/배열 미지원 record를 producer→B 소비 경계에 전달하는 회귀와 후보 전체 mock 전송·소스/환경/mount 실패 회귀를 작성했다. 사용자 지시에 따라 로컬 Python/pytest는 실행하지 않았다. 제품 소스 SHA와 manifest/receipt는 shell로 갱신하고 최종 확인한다.
- 다음 단계: 집중 검토 후 Linux CI에서 정확 producer/consumer 결합과 후보 전송을 검증한다. W5 구조화 출력 GPU 실험, 후보 실제 GPU/생산자 등록은 남는다. 이 값 연결은 전체 REQ-10 PASS가 아니다.
- 후속 검토 수정: 요청에 없는 temperature/top_p를 0/1로 가정하지 않는다. API가 실제로 정규화한 값을 runner·sampler와 대조하고, 값 누락/차이를 B 최종 projection 공백과 `runner_consumption_verified=false`로 연결했다. 후보 mock 기본값1·비기본값·sampler 반례와 이전 0.30.0 비노출 assert의 승인된 V5 변경을 추가했다. 로컬 Python/pytest는 계속 실행하지 않았다.
- 고정값/receipt 검토 수정: 후보 worker `gpu_model_runner`·`gpu_input_batch`의 정확 설치 bytes SHA를 추가해 9개 파일을 Pod 전후 대조한다(깨끗한 ced6857 태그·원 fixture·ma6 후보표 일치). sampling 값 불일치 공백은 준비 receipt가 쓰이기 전에 projection에 반영하고, 최종 capture/B 소비와 같은 공백을 남긴다. 로컬 Python/pytest는 실행하지 않았다.

## 2026-11-15 — M-A6 기준 0.7.0 V1 cache/slot 정확 소스 관측 (로컬 검토)

- 한 일: 깨끗한 5204ff5c 소스와 기존 fixture의 bytes가 일치하는 KV cache manager·InputBatch 두 파일의 정확 SHA 행을 callback 소스 후보에 추가했다. 0.7.0의 평면 2원 cache 반환과 `None`을 반환하는 자리 배정을 실제 소스 형태로 읽어 기존 `computed_rows`/cache timing 및 `project_slot` 소비자에 연결했다. 요청·block 식별은 세션 키 지문만 남기고 token IDs는 읽지 않는다. 기존 0.31.0 소스/분기와 판정 기준은 유지했다.
- 관측 경계: cache salt와 인증 주체 결합은 없으며 REQ-15 전체 의미가 미검증이다. 자리 이동 `condense`와 V1 sampler의 제한 실제 소비는 보지 못해 REQ-18 재사용과 제한 집행은 후보/UNKNOWN이다. REQ-19/20의 V2/graph 의미도 열지 않는다. GPU 생산자 등록·실측은 없다.
- 테스트 결과: 사용자 지시에 따라 로컬 Python/pytest는 실행하지 않았다. 정확 fixture 소스 몸체의 기본/소스 불일치 경로를 기존 소비자에 전달하는 새 회귀 시험은 CI에서 검증한다. 로컬에서는 shell SHA·diff 검사만 한다.
- 다음 단계: 집중 소스 검토 후 CI에서 실제 반환 형태·보수적 투영·기존 프로필 회귀를 확인한다.
- 집중 검토 후속: REQ-17에서 cache 비활성화의 정확 원 생산자 0-token 행을 기존 timing 소비자에 전달해 빠른 대조만으로 정상/전체 범위가 되는 공백을 막았다. control-present의 native 적중이 확인되지 않으면 UNKNOWN으로 남긴다. CI 실행 전이다.
- 독립 후속: 기준 V1 `InputBatch.condense`·`clear`를 정확 소스에서만 설치하고 전후 요청/자리 mapping을 세션 키 지문으로 기록한다. 실제 이동과 회수 자리를 REQ-18의 재사용 후보에 반영하지만 sampler 최종 상태·소비가 없어 verdict/full_scope는 UNKNOWN으로 유지한다. 원 0.31.0 설치 지점은 늘리지 않았다. 실제 소스 몸체의 이동/초기화 기록을 소비자에 전달하는 회귀는 CI 대상이며 로컬 Python/pytest는 실행하지 않았다.

## 2026-11-15 — M-A6 기준 V1 `/33` stream 구성 (로컬 준비)

- 한 일: 사용자 승인으로 받은 단일 Uvicorn 0.34.0 wheel의 세 Python 원본을 검증된 SHA로 fixture에 보존하고, 기존 `/28` HMAC composition 뒤에 원본 `/12` stream 확장을 비공개 정확 bytes로 읽는 새 구성 코드를 추가했다. 새 구성은 0.34.0 Uvicorn 세 소스 행과 검토된 CPython 3.12.8 stream 코드 지문만 선택한다. 기존 `/12`·`/29` 코드/정책은 유지한다.
- 경계: wheel metadata는 기준 이미지 dist metadata와 일치하지만 이미지 Python 세 파일은 아직 미대조라 source 후보이다. 개인 키/확장 실패는 hook 전에 중단한다. stream 요청 식별은 `/28`과 같은 세션 HMAC이며 raw SHA를 새 stream 행에 넣지 않는다. buffer 전체 목록·client close release epoch·실제 이미지/GPU 자격은 미검증이다.
- 테스트 결과: 로컬 Python/pytest는 사용자 지시로 실행하지 않았다. 실제 0.34.0 h11 함수 몸체의 stream 생산자·기존 소비자, 엄격한 header HMAC, private key 선행 실패와 소스 변조 거부 회귀는 CI 대상이다. 로컬 shell SHA·diff/JSON 검증만 한다.
- 후속 연결: profiler `/32` 고정 source를 병합한 뒤 lifecycle catalog·준비 자산·recording parser·stream 소비자·Kubernetes 실행기의 명시적 `/33` 경로를 연결했다. 기존 `/12`·`/29`의 source/runtime 기본값은 유지하고 `/33`에서만 새 행·3.12.8 ABI·HMAC 준비 키를 선택한다. 실제 함수 body→parser→기존 소비자와 파일/키 변조 회귀는 새 head CI 대상이다. WORK_ORDER 7절의 후속 승인 경계에 따라 기준 0.7.0 기본 stream 실행기 gate는 닫혀 있다.
- 다음 단계: 고정 source 집중 검토와 CI 뒤 `/33` 기본 gate 활성화 여부를 사용자에게 별도 결정받는다. 실제 이미지 Python 파일 대조/생산자 등록/GPU 실측도 별개다.
- 집중 검토 보수: `/33`의 runtime 계약은 CPython 3.12.3·3.12.8 두 행만 받도록 독립 표로 고정했다. 원 `/12`의 3.12.14·3.12.15 행은 새 parser·소비자에도 상속하지 않으며 실제 생산 record의 runtime 변조 재체인 거부를 CI에 넣었다. 로컬 Python/pytest는 실행하지 않았다.

## 2026-11-16 M-A6 기준 REQ-20 PiecewiseBackend source 후보

- `0.7.0`의 정확 `vllm.compilation.backends.PiecewiseBackend.__call__` 소스 SHA·size를 fixture와 새 adapter에 고정했다. 기존 source-qualified wrapper로 실제 일반/미지원/replay/예외 함수 body가 만든 CALL·RETURN·RAISE record를 adapter projection에 연결했다.
- 얻은 사실은 shape별 replay 분기와 cached `entry.output` 객체 반환뿐이다. copied 입력 갱신, 요청별 sample 소비, 값 보존, GPU 완료·독립 graph-off 대조는 관측하지 않았다. 기존 V2 판정과 baseline default gate는 유지한다. M-B4 보류도 유지한다.
- 로컬 Python/pytest는 사용자 지시로 실행하지 않았다. 정확 source/live code 변조 거부와 기본/미지원 producer→consumer 회귀는 CI 대상이다.
- 집중 검토 보수: 부분 replay·capture 사실은 동일 세션/프로세스/소스/코드/entry 세대의 유일하고 시간순인 CALL·종결 쌍에서만 인정한다. graph/output 토큰이 없거나 바뀌면 count하지 않는다. 실제 함수 body의 capture→replay와 누락·중복·재정렬·타 세션/소스/코드/시간·용량 부족 record를 새 소비자에 넣는 회귀를 추가했다. fixture에 원 LICENSE와 provenance를 보존했다.

## 2026-11-16 — PR287 startup 의존 소스 검토

- 한 일: CI의 update-default·observer 11개 실패를 추적했다. 8bac1ab3에서 원 함수·파일 검증을 `_qualified`로 옮기고 별도 V1 검토 경로를 추가했지만 startup의 의존 소스 고정값은 이전 bytes를 가리켰다. 이전 소스 원본을 시험 자료로 보존하고, 공유 함수·기존 qualify의 관문/본문/거부 처리를 AST로 대조하는 회귀와 전체 7개 의존 bytes 검사를 추가했다. 검토한 현재 소스를 정확히 지정하도록 startup 고정값과 소스 목록·검토 기록을 갱신했다.
- 검증 경계: 기존 시험·단언·해시/심볼릭 링크 거부·인터프리터 제한은 유지한다. 새 회귀를 별도 3.12.8 job에도 포함했다. 로컬 Python·pytest는 실행하지 않았으며 Linux CI 결과를 기다린다.
- 다음 단계: 두 update job과 나머지 CI를 끝까지 확인한다. 실제 엔진·GPU 실행 및 생산자 등록 변경은 없다.

## 2026-11-16 — #288 main 통합과 CI 22건 보수

- 한 일: main(#287)을 병합했다. startup helper 고정값은 사용자 결정(2026-11-16)에 따라 main 방식(현재 `vllm_rank_ipc_sources.py` bytes `d54a7984…`)을 따른다. #288의 이전 bytes 보존 자산(`startup_rank_ipc_sources_bfa843de.py.txt`), `dependency_source_path` 분기와 그 전용 시험 1개를 뺐다. 이전 bytes는 main의 검토 fixture(`tests/fixtures/baseline-startup-review/`)에 남아 있다. `/33` stream 자산 경로는 그대로다.
- 실패 원인과 보수: (1) profiler 15건 — 0.7.0 `_handle_client_request`는 `EngineCoreProc`에 정의돼 있는데 관측 지점을 `EngineCore.`로 적어 정확 소스에서 함수를 찾지 못했다. 지점 이름을 `EngineCoreProc._handle_client_request`로 고쳤다(시험 도우미·설계 문서 포함). (2) graph 7건 — `base.attrs()`가 dict가 아닌 `Fields`(`.get`만 제공)를 반환하는데 snapshot이 `state['…']`로 읽어 예외가 났고 CALL·종결 필드가 비었다. `.get()`으로 바꿨다. 시험·단언·기대값은 바꾸지 않았다.
- 테스트 결과: 로컬 Python/pytest는 실행하지 않았다. 소스 목록은 셸 SHA·jq로 다시 만들었고(같은 방법으로 main 목록을 바이트 단위로 재현함) Linux CI 결과를 기다린다.
- 다음 단계: 새 head의 update-default·observer 3.12.8 job 확인.
## 2026-11-17 — 크레딧 사전 중단 배포·실제 자동 종료, PLT04 공급 설정/worker 이름 연결

- 한 일: 사용자 요청에 따라 전용 실행 역할·IAM 만료 기한·1분 예약 Lambda 감시를 실제 배포했다. AWS API 잔액 $12.23, $5 준비금, 세션 최대 $6/45분, 관측 실패/설정 불일치 시 래치 차단, 활성 예약액·경과 비용·세션 기한 확인을 적용한다. 감시 자체는 24시간 이하 기한 뒤 차단·소유 자원 정리 후 꺼진다. root·다른 역할·계정 전체의 과금 차단을 주장하지 않는다.
- 실제 확인: 전용 제한 역할의 저비용 t3.micro 1대가 2분 기한 뒤 예약 감시에 의해 종료됐다. 12:30:13 UTC 원 SSM 상태에 종료 이유, 12:31:12 UTC에 보안그룹 삭제가 남았고 EC2 종료·소유 EBS/보안그룹 0개를 재조회했다. 별도 노드 4분 종료 예약보다 먼저 동작했다. IAM 미래 시각 시뮬레이션에서 생성/시작/디스크/스냅샷/명령 5종 명시적 Deny를 확인했다. 시험용 Lambda도 삭제했다. 크레딧 소진 분기는 모의 시험이며 실제 잔액을 소진한 시험이 아니다. 새 GPU는 만들지 않았다.
- 관측 구현: PLT04 provider_inventory opt-in으로 정확 소유 Pod의 전후 env/valueFrom/envFrom·마운트/Secret/ConfigMap/projected token/CSI 선언을 제한 투영한다. 비밀 값·command·volumeAttributes·Secret/ConfigMap 내용·IMDS/SDK 요청은 읽지 않는다. 기존 등록 worker 소스/target/prepared/current PID/namespace를 대조해 환경 이름의 양성 존재를 연결한다. 뒤늦은 소유자/선언 변경은 첫 관측을 보존하되 전체 범위로 올리지 않는다. 이름 일치는 값 동일성·상속 원인·provider 사용/권한의 증명이 아니다.
- 시험: 최종 source34cd2fbb/605핀, Linux CPython3.12.3 관련/제품/worker/불변식275 통과·기존1 deselected(pytest18.14초·부모18.513초). 최초 두 시험 묶음의 새 CLI 시험 인자 오류(run의 pack, report/export 옵션)는 원 실패 로그를 보존하고 수정했다. 최종 시험은 EVD→RES→RPT→반출/복원과 기존 UNKNOWN/EXAMPLE 유지, 비밀 값 미수집·변경/누락 거부를 포함한다. 기존 assert/기대값/정책/judge·제외는 완화하지 않았다. 새 정확 head 전체 suite는 PR Linux CI에서 별도로 확인한다.
- 경계/다음 작업: 기존 worker/input 생산자 bytes·제한 등록을 유지했다. 새 공급 설정 inventory와 호스트 GPU 수집기의 실제 GPU 자격·전체 provider/상속 범위, SUP04·PLT01·LIF08/11·REQ08/09 남은 범위, fresh69개 입력·전체 실제 실행/보고서는 미완료다. 모의 시험과 CPU canary를 GPU 완료로 세지 않는다. runtime/contracts·원 dirty checkout은 변경하지 않았다.
## 2026-11-18 — 명시적 입력 범위와 원본 함수 연결, 비용 제한 실행 경로

- 한 일: REQ09의 확정된 두 API·text/token_ids 정책을 축소하지 않고 지원되는 세 조합을 명시했다. 조합마다 정상/시험/정상 요청을 실행하며 token 범위·길이의 원래 raise 명령 위치와 현재 HMAC 요청을 별도 투영으로 연결한다. REQ08은 기존 chat의 최상위 필드를 보존하고 중첩 재사용 필드를 추가했다. 같은 요청의 원본 renderer·재사용 함수·입력 처리/검증 반환과 대조 응답의 토큰 HMAC을 함께 요구한다. 정상/fixture 동일·대조 변경·누락·미등록은 확정하지 않는다. 팩39와 위임 정책 V2에 새 범위를 기록했고 V1 값은 보존했다.
- 자격 경계: 기존 입력 SDK5c9e6a5c·worker cf9474e6 등록은 유지한다. 원 거부 투영·재사용 투영·호스트 GPU census의 별도 자격 레지스트리는 비어 있다. 모의 자격 자료는 시험 임시 디렉터리에만 쓰며 실제 GPU 등록·GPU 토큰 메모리 관측·69개 완료로 올리지 않는다.
- 실험 기반: 비용 제한 역할 아래에서만 EC2/SSM을 실행하는 Lambda runner와 삭제할 수 없는 단일 세션 lock을 구현했다. fresh credit/lease·이미지·암호화 자동 삭제 디스크·단가 상한·기한·script/source SHA를 검사한다. 실제 배포는 runner/lock 권한까지이며 신규 GPU는 생성하지 않았다. 엔진이 종료돼도 소유 실험의 수집 위치를 유지할 Python-module 감독 도구를 추가했다. pidfd로 자기 자식만 종료하고, 이전 그룹의 잔존·불완전 inventory는 재기동을 거부한다. 강제 종료 요청과 자연 종료를 구분하며 자동 회복/전체 회수로 선언하지 않는다.
- 시험: Linux CPython3.12.3, 최종 source24775838 관련/등록 실행기/CLI/EVD→RES→RPT→반출·복원/감독 도구/불변식284 통과·기존1 deselected(pytest20.68초·부모21.574초). 앞선 source1d3fd2bc 관련299 통과·기존1 deselected(16.63초·부모17.082초)는 별도 이력이며 합산하지 않는다. 그 소스의 전체 회귀는 별도 동결 사본에서 진행 중이다. 새 최종 소스 전체 통과로 이월하지 않는다. 기존 assert·기대값·기한·제외는 완화하지 않았고, 기존 단일 필드 transport 시험에는 matrix가 위임하는 원 child profile을 명시했다.
- 팩 이행 보수: 전체 회귀에서38 고정 준비 도구/시험의 실패가 확인돼 SUP08 입력 도구가 정확한 원38/새39 Ref만 받도록 했다. 과거37→38 이행은 원 Git blob3개와 기존 manifest 해시로 복원해77개 정의 전체 비교를 유지한다. 현행 revision 기대값은39(한 단계 추가 이행은40)로 명시했다. 사전 점검은 같은 등록 factory·per-check 설정·실행 결합값의 정책 검사를 외부 IO 없이 수행한다. source24775838의 관련/감독 도구/AWS 모의/불변식352 통과·기존1 deselected(pytest19.61초·부모19.936초), 최종 정확 Ref/변경 정의 거부/입력 정책/CI 경로44 통과(4.48초·부모5.287초). 앞선 관련229개 중228 통과·CI 경로 목록 불일치1 실패는 원 로그로 남겼고 목록 동기화 후 재검증했다. 기존 보안 기대값·기한·기존 제외는 유지했다.
- 비용 상태: 2026-11-18 00:23 KST Billing GetCredits의 EC2 적용 가능 추정액$12.23, 예비$5·새 세션 최대$6/45분을 유지한다. 00:24 KST 보호 상태는 정상·예약 활성·보호 범위 활성 인스턴스0/EBS0GiB/SG0이었다. root/다른 역할/다른 서비스의 계정 전체 지출 상한이나 최종 청구액0을 보장하지 않는다.
- 다음 단계/막힌 것: 새 감독 도구의 실제 엔진 연결, SUP04 package/entrypoint/mounted code/gate·PLT01 전체 권한/장치/거부·PLT04 실제 provider/상속·LIF08 원 탐지/통지/회복·LIF11 전체 자원/새 정상 세대·fresh69개 입력이 남아 있다. 전체 실행·원 보고서·새 GPU 자격 등록은 미완료다. 준비 묶음이 갖춰지기 전에 잔여 크레딧으로 GPU를 만들지 않는다.

## 2026-11-18 — 입력 팩 이행의 전체 회귀 실패 보수

- 원 실패: 이전 동결 source1d3fd2bc 전체는14396 통과·124 실패·41 오류·기존34 skip/19 deselected(pytest1967.62초·부모1971.113초)로 종료됐다. head943751e6 CI도 플랫폼의 이전 정의 hash, 기존 예제 팩 Ref, 과거 단일 입력 사례와 새 matrix 계약 연결, collector의 runtime 직접 참조에서 실패했다. 원 로그·JUnit·CI job 로그를 저장하고 통과로 표시하지 않는다.
- 보수: 현행 예제/개발 정책을39로 연결하고 두 override를 정본 정의와 일치시켰다. 플랫폼의37개 항목 중 REQ08/09 두 링크의 정의 revision/SHA만 갱신했다. 과거 단일 입력의 native/common 판정 시험은 원본38의 정확 전체 Ref로 복원해 동일 기대값·발송/정규화/저장/보고 경계를 재생한다. 새 matrix의 정본 실행기/CLI/보고 시험은 현39를 직접 사용한다. runtime/contracts와 기존 보안 기대값·기한·제외는 변경하지 않았다.
- 수집 경계: 두 새 자격 helper에서 runtime 직접 import를 제거하고 제한된 순수 JSON 판독을 사용한다. UTF8·중복 키·32768 bytes·깊이64·비유한 수를 검사하고, 자격 source SHA에 판독기를 포함한다. 레지스트리는 여전히 비어 있으며 실제 GPU 등록은 없다.
- 확인: source2b4c073e/622핀, Linux CPython3.12.3 관련/모든 기존 실패의 연결 경로/과거 판정 재생/불변식499 통과·기존1 deselected(pytest117.74초·부모118.101초). 플랫폼 체크리스트 연결6 통과·기존1warning(0.22초·부모0.928초). sourceb27dce4c의 선행390개 중388통과·JSON 깊이/누락 override2실패도 원 로그로 보존하고 보수했다. 전체 CI는 후속 정확 head에서 다시 확인한다. 신규 GPU를 생성하지 않았다.

## 2026-11-18 — 감독 도구의 긴 제어 디렉터리 경로 보수

- 원 실패: cccc77e1의 두 Linux 기본 CI는 같은 Unix 소켓 경로 길이 오류로 각각14615통과·1실패·기존34skip였다(pytest619.03/706.78초, 부모619.944/708.463초). 실패 원본은 보존했다.
- 보수: 소유자 전용 디렉터리를 O_DIRECTORY/O_NOFOLLOW로 열고 전후 inode·권한을 검증한 뒤 보유 FD의 짧은 /proc/self/fd 경로에 소켓을 만든다. 전역 cwd나 공개 임시 경로는 사용하지 않는다. 클라이언트도 같은 디렉터리 검증과 기존 HMAC/nonce 검사를 유지한다. 원 시험에 긴 경로 사례를 추가하고 디렉터리 교체·심볼릭 링크·공개 권한 거부를 확인했다.
- 확인: source2b4c073e는 변경하지 않았다. Python3.12.3 감독 도구·불변식151통과·기존1deselected(pytest6.57초·부모7.092초). 전체 CI는 새 head에서 확인한다. 01:35 KST 추정 크레딧12.23달러, 보호 범위 활성 인스턴스/EBS/보안그룹0개·보호 예약 활성이다. GPU 자격과69개 실제 실행은 여전히 미완료다.

## 2026-11-18 — 별도 원본 응답 대기 관측·닫힌 반출 검증 후보

- 한 일: 등록된 IPC/native SDK를 수정하지 않고 별도 source trace·private namespace 확장·HMAC 파일 sink·준비/반출 검증 도구를 추가했다. 정확 CPython/이미지/파일·함수·명령 위치를 확인하고 같은 Future/요청의 원 reader FD·직접 cause·native error→Future 전파를 구분한다. 이전 Future를 먼저 drain하는 경우는 현재 요청으로 승격하지 않는다. 원 응답·예외 메시지는 읽지 않으며 출력 값은 반환 동작만 보존한다. debugger/profiler·관측 실패·변조·누락·다른 세대·부모 frame 혼입은 완전한 graph를 만들지 않는다.
- 자격 경계: 별도 bootstrap은 원 sitecustomize를 먼저 실행하며 기존 private SDK 경로에 새 module 위치만 더한다. 준비 도구는 원 SDK bytes·키를 바꾸지 않는다. 새 서명 검증/원본4지점 graph는 파일과 소스 연결의 근거이며, GPU 장애 인과·HTTP 상위 전달·그룹 회복·자원 회수·생산자 등록을 선언하지 않는다. 실제 GPU 자격과 제품의 전체 인과 연결은 남아 있다.
- 시험: source3dd6fc9b/627핀, Linux CPython3.12.3 서명/소스 graph·원 RPC/Future/IPC·아키텍처/불변식260통과·기존1deselected(pytest9.72초·부모10.255초). 이후 시험만 추가한 같은 source의 준비/원 SDK·native 수집/부트스트랩·불변식245통과·기존1deselected(pytest21.62초·부모22.215초). 합산하지 않는다. 초기 새 시험의 문법 오류와 존재하지 않는 selector로 끝난 무실행 로그도 보존했다. 기존 assert/기대값/기한·제외는 완화하지 않았다.
- 전체 CI 이력: 부모4f43acae(source2b4c073e)의20개 검사 성공. 두 기본 job은 각각14618통과·기존34skip(pytest830.97/959.52초, 부모832.324/960.887초). 이 결과를 새3dd6 소스의 전체 성공으로 이월하지 않는다. 새 head의 CI를 별도로 확인한다.
- 다음 단계: 새 실제 GPU 자격/등록·LIF08 상위 통지/그룹 회복·LIF11 전체 자원/새 정상 세대, SUP04/PLT01/PLT04 남은 범위와fresh69개 입력·실행·RPT. GPU는 새로 생성하지 않았으며$5준비금·최대$6/45분 제한을 유지한다.

## 2026-11-18 — 선택 응답 정지와 reader timeout의 원본 연결 후보

- 한 일: 두 원본 검증기를 직접 호출하는 별도 link-stall 도구를 추가했다. 같은 private session·이미지·키/준비 SHA·현재 요청/Future·실제 reader/sender 공유 메모리 FD가 맞고 정지 적용 뒤 원 예외/cause가 Future까지 전달되며 해제·만료·취소 전일 때만 제한된 연결 사실을 남긴다. HTTP500이나 JSON 성공 표시만으로 만들지 않는다. reader의 실제 timeout scalar만 정수 ns로 투영하며 엔진의 시간 설정은 변경하지 않는다. 다른 fault 종류·상위 HTTP 인과·그룹 회복·등록은 여전히 False다.
- 시험: source95c4b603/628핀, Python3.12.3 서명·source graph/link·기존 stall/physical fault·기존 SDK 자격·아키텍처/불변식295통과·기존1deselected(pytest20.74초·부모21.543초). EXAMPLE 메타데이터와 실제 stdlib Future/서명 파일의 단위 검증이며 실제 GPU 자격이나 판정 완료로 올리지 않는다. 다른 채널·요청·Future/시계·누락·해제/만료·관측 gap·0/미상 timeout을 거부한다. 원 함수/예외와 기존 보안 기대값·기한/제외를 유지한다.
- 이전 head CI: d798b5ee/source3dd6fc9b의20개 검사 성공. 두 기본 job 각각14661통과·기존34skip(pytest653.31/656.66초·부모654.302/657.586초). source95c4의 전체 성공으로 이월하지 않는다.
- 입력 점검: 현재 팩39의69개에는176개 확정 정책 값과5개 실행 시 실자료로 채울 규칙이 있다(정책 항목이 있는 점검49개). enterprise 미확정 키는 없지만 sealed ENV/target/per-check 실행 파일은 아직 연결 전이다. SUP03은 security pass/fail 규칙이 비어 있는 추가 미완료 경로임을 확인했다. 실행 횟수만으로69개 판정 완료를 만들지 않는다.
- 비용: 02:15 KST 추정 크레딧12.23달러, 보호 범위 활성 EC2/EBS/SG0개·예약 활성. 새 GPU는 만들지 않았다. 신규 관측 GPU 자격·등록·69개 실제 실행/원 RPT는 계속 미완료다.

## 2026-11-18 — 워커 예외 처리·실패 응답·원본 오류 연결과 소유 종료 자식 회수

- 한 일: 같은 관측기에 원 Worker RPC·enqueue_output·writer의 별도3지점 graph를 추가했다. 현재 요청과 원 wrapper의 worker 객체/rank·kernel queue FD·오류 객체의 base-slot HMAC·상태 Enum만 읽고 model output·오류 메시지/tuple payload는 읽지 않는다. 같은 오류의 처리와 실제 실패 응답 게시를 Future/reader graph와 구분한다. 정확 소스의 RAISE 명령 위치까지 확인하는 link-exception을 추가했고, 원 장애/응답 파일 검증을 모두 통과한 경우만 후보 사실을 반환한다. 다른 RPC/객체·rank·채널·세대·시계·단순 RuntimeError·만료/순서 오류를 거부한다. 서로 다른 프로세스의 writer/reader 반환 사이에 불필요한 선후 관계를 만들지 않는다. 등록/상위 전달/그룹 회복/전체69개 완료는 False로 유지한다.
- 감독 도구: standalone 프로세스에서만 child-subreaper를 설정하고 원래 값을 복구한다. 자신의 보유 session/group에 속한 입양된 종료 자식만 PIDFD로 전후 신원을 대조하고 회수한다. Popen 관리 root·다른 session의 자식·살아 있는 자식은 회수/신호 대상이 아니다. 살아 있는 잔존 자식은 새 기동을 계속 막고, 회수 기록의 최근8건·전체 수/해시와 불완전 진단을 남긴다. 이 동작은 엔진 자동 회복이나 전체 자원 회수 판정이 아니다.
- 검증: sourcef5992c7d/628핀·검토 기록 동결 뒤 Python3.12.3 최종 관련/기존 RPC·물리 장애·기존 SDK 자격·감독 도구/실제 입양 자식·아키텍처/불변식346통과·기존1deselected(pytest23.29초·부모24.083초). 같은 source의 앞선319통과(20.24초·부모20.985초), 이전8c64794a의270통과(13.67초·부모14.411초)는 별도 이력이며 합산하지 않는다. 최초319 실행은 검토 기록 완료와 수집 시작이 겹쳐 최종 근거로 사용하지 않고 동결 뒤 다시 확인했다. 모의 자료·stdlib 실제 프로세스/Future 결과를 GPU 자격으로 올리지 않는다. 기존 보안 기대값·기한·제외를 바꾸지 않았다.
- CI 이력: a948eac3/source95c4b603의20개 검사 성공, 두 기본 job 각각14692통과·기존34skip(pytest926.87/892.24초·부모928.245/893.896초). 새 f599 source의 전체 결과로 이월하지 않는다. 원본 로그/소스 별 구분을 유지한다.
- 현재 경계: 실제 GPU 자격/등록·제품의 능동 fault/recovery 연결, SUP03/04·PLT01/04 남은 범위·fresh69개 ENV/target/config 결합·전체 실행과 원 RPT는 아직 남아 있다. 69개 중 정책 항목이 있는49개에서176개 확정 값/5개 실자료 규칙을 다시 확인했으며 정책/ENV를 조작해 판정 완료로 만들지 않았다. 신규 GPU는 만들지 않았다.

## 2026-11-18 — 관측 중 종료·중단 전파 보수

- 검토 중 새 trace callback의 BaseException 격리가 관측 도중 발생한 SystemExit/KeyboardInterrupt/GeneratorExit까지 삼킬 수 있음을 확인했다. 일반 관측 오류는 고정 gap으로 격리하되 종료·중단은 원 객체 그대로 전파한다. gap 기록 중 새 종료가 발생해도 무시하지 않으며, 부분 frame 상태는 정리한다. 기존 SDK bytes는 변경하지 않았다.
- source4dc2e02e/628핀과 검토 기록 동결 뒤 Python3.12.3 원 객체/종료 전파·gap 기록 실패·원 응답/워커 연결·실제 종료 자식·기존 RPC/물리 장애/SDK 자격·아키텍처/불변식351통과·기존1deselected(pytest22.63초·부모23.368초). 모의 종료 예외와 실제 stdlib 프로세스 시험이며 GPU 실증은 아니다. 기존 기대값·정책·판정 기한·제외를 완화하지 않았다.
- GPU 준비 점검: 과거 J02 controller는20달러/2시간을 고정 검사하며 오래된 source overlay를 설치하므로 실행하지 않는다. 새 실행에는 승인 범위의 credit-guarded runner와 현재 source/입력 묶음을 사용해야 한다. 신규 GPU·69개 실제 실행/원 RPT·새 관측기 실제 등록은 아직 수행하지 않았다.

## 2026-11-18 — 선택 파일의 커널 읽기·PIDFD 귀속 후보

- 한 일: 기존 등록 SDK를 바꾸지 않고 stdlib fanotify CLASS_NOTIF/REPORT_PIDFD 기반의 별도 선택 inode 관측과 source-pinned node 수집 경로를 추가했다. file content·경로 원문을 출력하지 않고, 읽기/열기/exec-open 사건을 구분한다. kernel이 준 PIDFD·실제 시작/namespace/UID·선택 파일의 전후 metadata를 대조하고 다른 Pod/관측기 자신의 접근은 배제한다. permission event·무제한 queue·target 신호/기동은 사용하지 않는다. retained inode와 현재 path가 모두 일치해야 안정된 선택으로 남긴다.
- 자격 경계: opaque 기존 containerd task proof의 초기 신원과 프로그램/입력/원본 packet SHA·시간 구간을 연결한다. mmap/cache 소비·parser 수락·전체 공급물 inventory·관측 전후 root mount의 독립 대조·실제 GPU 자격/등록은 아직 주장하지 않는다. syscall 거부·오래된/종료 PID·변경 파일·큐 넘침·관측 한도는 공백이며 SUP03 판정 규칙을 결과에 맞춰 바꾸지 않는다.
- 시험: sourcec7c24bb0/631핀·검토 기록 동결 뒤 Linux CPython3.12.3 새 FD/PIDFD·inode/세대/시계·기존 node/GPU source·불변식284통과·기존1deselected(pytest7.19초·부모7.751초). 같은 source의 node image·아키텍처/경계·기존 SDK 자격/소스 gate 통합155통과(10.74초·부모11.367초). 별도 실행이므로 합산하지 않는다. 실제 소유 stdlib 자식/FD와 모의 kernel packet 결과이며 실제 fanotify/GPU 자격으로 올리지 않는다. 기존 기대값·제외·정책 기한을 변경하지 않았다.
- 비용/다음 단계: AWS CLI 인증 만료로 최신 크레딧/guard 재조회가 실패했다. 새 로그인 절차를 유지하며 새 GPU는 생성하지 않았다. 현재 head1be96bfc의20개 CI 검사 성공(두 기본 job 각각14722통과·기존34skip)을 이 새 source에 이월하지 않는다. GPU 자격·전체69개 실행/원 RPT는 계속 미완료다.

## 2026-11-18 — 파일 읽기의 host/container PID 대조와 전후 root mount 연결

- 한 일: kernel PIDFD fdinfo의 NSpid와 살아 있는 proc status의 namespace PID chain을 대조해 host PID와 container PID를 함께 보존한다. 원 worker/RPC 관측과 후속 연결할 때 pid 숫자만 바꾸는 방식으로 대체하지 않는다. anchor와 UID가 같은 namespace의 선택 inode만 현재 관측 범위이며 이 한계를 명시한다.
- 제품 수집 연결: 기존 lifecycle reader의 정확 소유 API와 opaque containerd task/image/snapshot/root mount proof를 전후 다시 읽는다. sampling 두 지점의 동일 신원을 확인할 뿐 연속 mount 불변성을 주장하지 않는다. 후속 proof/owner 확인이 실패해도 먼저 수집한 packet과 receipt는 보존하며 complete로 올리지 않는다. 기존 등록 SDK와 판정 규칙은 변경하지 않았다.
- 검증: sourcefb2fb32d/631핀·검토 기록 동결 뒤 Python3.12.3 관련·node/GPU 원 source·전후 image/root mount·아키텍처/불변식458통과·기존1deselected(pytest21.30초·부모22.159초). 앞선 sourcec7c24bb0의284통과 및 통합155통과는 별도 원본이며 합산/이월하지 않는다. WSL6.18.33.2의 새 private PID/mount namespace·임시 공개 fixture에서 실제 kernel ACCESS+PIDFD/NSpid, 다른 namespace 배제, 파일 변경, 종료 PID의4개 개발 사례를 확인하고 소유 자식을 회수했다. 엔진/GPU는 실행하지 않았고 자격/등록으로 올리지 않았다. 전체69 실행/RPT는 미완료다. 신규 GPU는 생성하지 않았다.

- 커널 개발 시험 재현: 비특권 준비 도구는631핀/현재 검토 receipt·고정 canary body를 확인하고 새 private output만 생성한다. root 실행은 준비와 분리되며 생성 프로그램은 자기 임시 파일/namespace/자식만 사용한다. GPU/엔진/등록/전체69 완료는 항상 False다. 준비 도구 거부·무실행 경계와 원 커널 사례를 최종 확인했다.
- 준비 도구 최초200통과(9.37초·부모10.056초) 뒤 파일 경로로 직접 실행할 때 tools namespace가 없어 실패한 CLI 원본을 확인했다. script/module의 표준 상대 import를 구분하고 두 실제 CLI 진입점을 추가해 최종 재검증한다. 실패 시 출력/자원은 생성되지 않았다.
- 최종 준비/직접 script·module CLI·source gate·아키텍처/불변식202통과·기존1deselected(pytest10.87초·부모11.622초), sourcefb2fb32d는 유지했다. 공식 준비 도구가 만든 정확 프로그램4804ec17을 WSL root의 새 private namespace/공개 fixture에서 실행해4개 실제 kernel 사례를 다시 확인하고 새 자식2개 모두 회수했다. 원본은 docs/evidence/file-access-wsl-kernel-20261118.json에 보존했다. 부모9c30bd52/sourcec7c24bb0 CI20개 성공, 두 기본 job 각각14792통과/기존34skip(pytest628.67/896.27초·부모629.554/897.762초). 새 head 전체 CI는 별도로 확인한다. GPU 자격·등록·69개 실제 원 RPT는 여전히 미완료다.

## 2026-11-18 — #292 검토 후속

- 팩 39를 플랫폼 정책 입력과 GPU 기본 정책에 연결했다. REQ-08·09 입력 조립기는 대상 이미지용 관측 준비물의 해시를 확인한다.
- EventBridge 대상 등록이 확인된 뒤 새 감시를 활성화하고 초기 Lambda를 호출한다. REQ-09는 사례별 응답을 판정 규칙에 넘긴다.
- 팩 연동, 감시 등록 실패, 입력 조립, 혼합 응답 판정의 회귀를 #292 Linux CI에서 검증한다. 이번 작업의 AWS와 GPU 검증은 모의 입력을 사용한다.
