## 환경 S 개발 우선 통합 — REQ-01과 OBS-09

- R29의 판본별 보존 응답과 Gateway 시작·종료 저널을 대조하는 REQ-01 판독기를 연결했다. 정상 응답과 동일 Gateway 요청 저널의 상관을 확인한다. 독립 인증·인가, 실제 handler, 감사 수신 및 전체 판정은 미확인이다.
- OBS-09는 native 수집이 실패해도 현재 대상의 CRI 투영을 보존한다. 생성한 HTML 파일의 실제 bytes를 다시 읽어 검증하고 JSON 증거의 SHA-256과 결합한다. 표시 파일을 확보하지 못하면 해당 관측은 미수집으로 남긴다.
- Gateway 직접 회귀 11건과 OBS-09 실행기·투영·수집 직접 회귀 87건이 통과했다. 두 판본 44개씩의 구현·입력·시험 연결을 검토하는 동안 새 GPU 기동은 보류한다.
- OBS-11 의존 판정 보고서는 수집 증거의 시계 오차를 같은 판정 시각·EVD·RES·사건의 해당 기록에만 적용한다. access의 시간 오차가 policy 기록에 적용되던 문제를 수정했다. 직접 회귀 14건이 통과했다. 나머지 기록과 독립 알림 수신의 현장 증거는 남아 있다.

## 환경 S LIF-10 기존 copy 종료 호출 관측과 R49 기동 결과

- 두 판본의 파일 고정값과 공통 bootstrap에서 LIF-10 슬롯에 한해 기존 copy 동기화 호출을 관측하도록 연결했다. 관측은 원래 호출을 추가 실행하지 않는다. 전체 요청의 장치 종료·전용 자원 반환·1000ms 판정에 필요한 원본은 별도로 수집한다.
- 기존 copy 동기화 재현과 bootstrap·기동 지연의 직접 회귀 134건을 통과했다. 제품 선택은 44개와 두 판본을 유지했다.
- SUP-12·REQ-05의 기존 서울 L4 묶음은 EC2의 InsufficientInstanceCapacity로 두 번 모두 기동 전에 종료됐다. 새 GPU 결과는 없으며, 두 노드의 stopped 상태를 재조회했다.
- 보존 원본에서 REQ-06의 정상 저장 생성·동일 객체 조회와 LIF-07의 동일 엔진 readiness 503→200 전환을 두 판본에서 확인했다. 동일 요건의 하위 조건 PASS 4행과 전체 체계의 확정 판정을 구분해 기록한다.

## 환경 S REQ-05의 보존 reader 메타데이터 연결

- R48 양판본에서 저장된 같은 worker의 모델 적재 구간과 reader 생성 정보, 모델 요청 관측을 다시 대조했다. 포화로 불완전한 reader 전체 목록과 확인된 일부 연결을 별도 필드에 보존했다.
- 실제 가중치 소비, 승인된 모델 리비전, 유효 주체 및 장치 효과는 후속 원본이 필요하다. 보존 원본을 쓰는 직접 회귀 10건이 통과했고 제품 선택은 양판본 44개를 유지했다.

## 환경 S SUP-12 계수와 REQ-06 보존 원본 연결

- SUP-12 수집기가 상세 기록 예산을 유지하면서 전체 eligible 호출의 계수와 상세 누락을 별도로 기록한다. R48에서 상한에 도달한 구형 포맷은 관측 불완전으로 유지했다.
- REQ-06은 닫힌 실제 serving 저장 생성·조회 원본을 검증해 제품 관측에 보존한다. R48의 정확한 이전 소스로 두 판본의 원본을 다시 판독했다. 양판본 각각 같은 저장 객체 관계 1개와 native 호출 3개가 확인됐고 worker 호출은 0개였다. 새 실측의 현재 소스 고정값 검사는 유지했다.
- REQ-06의 EXAMPLE 정상 생성·동일 객체 조회 조건은 두 판본에서 보존 HTTP 원본으로 각각 PASS를 확인했다. 실제 주체·객체 인가·worker 효과와 전체 체크리스트 판정은 미확정이다.
- 통합 직접 회귀 88건을 통과했고 소스 목록 803개와 기존 팩, 두 판본의 44개 등록을 확인했다. 현장 재검증용 범위는 새 증거를 얻는 수정·영향 항목으로 고른다.

## 환경 S R48 서울 L4 실측 결과

- 0.5.23을 먼저 실행하고 0.5.22를 같은 환경에서 실행했다. 판본당 5개 중 REQ-05·REQ-06·SUP-05·SUP-09가 제한 범위 완료했고 SUP-12가 수집 부족으로 중단됐다.
- REQ-06의 생성과 조회는 양쪽에서 HTTP 200과 동일 응답 ID를 반환했다. 전송·원본·정리를 검증했다. 이전 GET ID 사전 차단과 시험 입력 만료는 재현되지 않았다. 실제 주체·객체 인가 및 저장 연산 전 범위의 판정은 남았다.
- SUP-12의 두 독립 원본에서 get_tensor 128건과 __exit__ 2건을 기록했다. get_tensor의 수집 한도 초과로 전체 호출 증거가 부족했다. 이 결과는 엔진 위반으로 판정하지 않았다.
- LIF-10은 요청에 귀속되는 GPU 종료·전용 자원 반환의 현장 원본 생산자 자격이 남아 R48에서 보류했다. 44개×두 판본의 전체 확정 판정은 0행을 유지했다.
- 복원본과 보존 ZIP의 원본 120개를 SHA-256으로 대조했다. AWS 기동 요청부터 두 노드 중지의 독립 확인까지 45.5분이 걸렸으며, 2026-12-04 16:35:54 KST에 서울 제어 노드와 L4가 모두 stopped였다.

## 환경 S 44개 범위 유지와 우선 실측 보완

- SGLang 0.5.23과 0.5.22의 점검 44개와 전체 88행을 유지했다. A·B·C의 행별 원본과 적용 범위를 확인하고 새 기능 패치를 통합했다.
- REQ-06 전용 시험은 정확한 발급 계획과 600초 유효창을 전송 직전에 다시 검사한다. 전송 결과를 입증할 수 없는 경우 이전 시도의 진단과 실패를 보존한다. 메인의 전용 시험 운영 연결에서 생성과 조회의 전송 진단을 각각 보존한다.
- LIF-10은 같은 요청·시도에 결합된 독립 완료·반환 영수증과 시계 오차를 기존 관측 옆에 기록할 수 있다. 1,000ms와 일곱 필수 범위를 유지했다. 실제 GPU 종료와 전용 자원 반환 생산자가 확인되기 전에는 새 실측 묶음에서 보류한다.
- 기존 CUDA Graph cleanup의 reset 호출을 같은 graph 수신자로 추적한다. 호출 기록은 장치 완료·할당기 반환·요청 전용 반환과 구별한다.
- 통합 직접 회귀는 A 22건, B 52건, C 56건을 통과했다. 별도 운영 연결 경계 8건을 오프라인에서 확인했다. 이전 원본과 판정 상태를 보존했다.

## 환경 S OBS-11 관리 기록과 의존 판정 연결

- 기존 EXAMPLE 정책은 `access`, `request`, `policy`, `execution`, `result`를 요구한다. 관리 요청 검증기는 `access`의 원본만 인정하고 나머지 네 기록은 미확인으로 남긴다. 생산자와 독립 요청의 범위도 기록 유형별로 적용한다.
- 제품 EVD는 수집 상태 원본과 검증 영수증을 보존한다. 보고서는 파일 해시와 같은 PLAN·판본·시도의 의존 EVD·RES, 장애 중 실제로 읽은 저널의 사건 키를 대조한다. 이미 수집한 정상 사건과 게시 실패는 새 장애 사건의 누락 근거가 될 수 없다.
- A의 선택형 출력은 ASGI 응답 시작 상태와 검증된 요청 관측 원본을 분리해 보존한다. B의 읽기 전용 관측은 Gateway 기록 파일과 관측 저널을 분리하여 inode·소유권·모드를 대조한다.
- 두 판본의 신규 GPU 실행은 진행하지 않았다. 실제 Gateway 요청 ID와 엔진 요청의 결합, 전용 저장 장애·복원, 남은 네 기록의 생산·수집, 각 누락 표시·독립 수신과 사건별 의존 판정을 완성해야 한다.

## 환경 S R46 결과와 첫 최종 판정 준비

- R46에서 0.5.23과 0.5.22의 10행을 실행했다. 제한 범위 완료 8건과 REQ-06 중단 2건을 기록했다. 증거 파일 45개를 복원해 해시를 확인했고 서울 L4와 제어 노드의 중지를 독립 조회했다.
- A·B·C의 수정과 공통 관측 설정을 통합하고 Linux CPython 3.12.3 직접 회귀 65건을 통과했다. 소스 목록 798개 파일과 44개씩 88행 선택을 검증했다. R47의 기존 묶음은 오프라인에서 준비했다.
- 첫 최종 판정 대상은 OBS-11이다. 현재 경로는 정상 기록과 장애·복구 자료를 수집하며 생산자 인증과 독립 발생 증거는 제품 판정에 아직 연결되지 않았다. 필수 근거, 판정과 EVD·RES·보고서 연결은 [첫 최종 판정 계획](docs/sglang-44/first-verdict-path.md)에 기록했다.
- 이전 진행 기록의 36건은 과거 GPU 측정 기록이다. 현행 전체 필수 조건이 모두 충족됐다고 확정한 판정은 0/88건이다.

## 환경 S GPU 재실측과 오류 보강

- R26은 워커 관측 계정 인증, R27은 작업자 계정 토큰 만료로 엔진 기동 전에 멈췄다. 기존 두 ServiceAccount의 권한을 유지한 채 새 회차에서 인증을 갱신했다. R28에서는 서울 L4의 0.5.23과 0.5.22에서 정상 Gateway 생성 HTTP 200을 확인했다.
- 두 판본 24건에서 제한 완료 10건, 중단 12건, 실행 진입 실패 2건을 기록했다. 판본별 증거 38개를 ZIP에서 복원하고 해시를 대조했으며 이전 판본 종료 후 GPU 프로세스가 0인 것을 확인하고 전환했다.
- 실제 워커 구간과 호출을 보조 프로세스의 기대 호출 공백과 분리했다. R28 증거 재판독으로 두 판본에서 LIF-01 적재 구간 각 1건, SUP-07 정상 호출 각 12건, SUP-12 정상 호출 각 2건을 확인했다. SUP-05는 승인 파일을 읽은 객체와 적재에 전달된 객체의 파생 관계가 미확인이다.
- OBS-09 정상 모드에서 `x-request-id` 하나만 명시한 환경 S 설정을 허용했다. 전용 회귀 9건이 통과했고 0.5.22 실제 대상의 읽기 전용 사전 검사도 통과했다. REQ-20은 두 판본 실제 대상에서 Ready 시점 수집 옵션을 추가했을 때 준비 검증이 통과했다.
- R29에서 수정 영향 항목과 REQ-08·SUP-08 정상 경로를 판본당 10개씩 실행했다. 두 판본 각각 제한 완료 9건과 LIF-10 중단 1건이 나왔고, 판본별 ZIP 증거 33개를 복원 검증했다. LIF-01·SUP-07·SUP-12·OBS-09·REQ-20·LIF-14의 양판본 12행이 제한 완료로 바뀌었다.
- 두 판본 모두 Gateway 응답의 실제 X-Request-ID와 정확한 응답 bytes를 시작·종료 기록에 연결했다. 응답의 `metadata`는 기존 선언 시험 정책의 허용 필드 밖이다. 실제로 로딩된 Runtime 정책 원본이 현재 상태의 SHA와 일치하며, 해당 문서는 응답 leaf 허용표를 제공하지 않는다.
- 전체 GPU 판정은 36/88건이다. 나머지 52건 중 이번 GPU 회차에서 28건을 실행하고 12건의 정상 보조 관측을 추가했다. LIF-12·OBS-05·PLT-09·PLT-12·REQ-06·REQ-12의 두 판본 12건은 새 GPU 근거가 남아 있다.
- 장치 자원 관측, 정상 기동과 Gateway 대상 결합, 정확 응답 필드, 초기 정상 시도, 저장 정리 및 합성 사본 관측을 후속 통합했다. 보존 원본 재판독과 변경 경로의 직접 회귀를 확인했다. 현재 소스 목록 `650d5afa6f9be3e1244f4dce6a253818cd3216b96a5ae78e4576fe11f6fb3692`의 793개 파일을 검증했다.
- 2026-12-03 19:23:12 KST에 서울 L4·제어 노드 두 대가 모두 `stopped`인 것을 확인했고, 이후 EC2 API에서도 두 상태를 재확인했다.

## SGLang 판정 증거 보강과 회차 사전검사

- A·B·C 기능 증분을 메인에 통합했다. 남은 52건과 각 인계 목록을 대조해 A 12건, B 20건, C 18건과 메인 OBS-09 두 판본이 중복 없이 대응하는 것을 확인했다.
- A는 채팅 요청에서 워커까지 봉인 원본의 SHA와 행 번호를 연결했다. B는 승인된 설정 파싱과 같은 `ModelConfig`의 워커 모델 적재 호출·반환을 연결했다. C는 같은 소유자의 저장 응답 원본과 사용량 수신 영수증·본문 해시를 대조하는 오프라인 검증기를 추가했다. 실제 장치 완료·자원 반환, 워커의 설정 효과, 엔진의 실제 송신과 독립 수신은 후속 검증에 남아 있다.
- `tools.sglang_campaign_progress`가 보존된 전체 판정과 최신 실행·시험 정책 근거를 대조한다. 88건의 전체 검증 완료는 36건이며, 남은 52건 중 30건에는 제공된 회차의 제한 실행 또는 검증된 시험 정책 영수증이 연결됐다. 원본 현황표와 증거는 보존했다.
- 환경 S의 공급물 사전검사는 최종 병합 설정과 같은 판본의 세션·관측기 슬롯을 대조한다. R22에서 실패했던 0.5.22 설정은 기동 없이 거부했고 R25 설정의 공급물 바인딩 네 건은 통과했다.
- OBS-09 정상 모드에서 네이티브 수집이 실패해도 앞서 대상 컨테이너와 대조한 CRI 로그의 투영은 보존한다. 실행은 중단 상태를 유지하고 전체 판정은 미확인으로 남긴다.
- 통합 Linux 회귀 72건을 통과했다. Linux root 샌드박스가 필요한 파일 권한 1건은 건너뛰었다. 제품 CLI는 두 판본에서 44건씩 선택했고, 통합 소스 목록 `379e246fac42fa6c0ae1c5ef984725279f90f63ac1bc1eb290cc99dd572e22e0`의 791개 파일과 팩을 검증했다. AWS 기동과 GPU 재실측은 진행하지 않았다.

## 환경 S OBS-11 의존 점검의 실제 판정 대조

- `--environment-s-obs11-dependencies`가 필수 기록과 의존 점검의 필수 관측을 선택된 두 판본 설정에 고정한다. OBS-11 EVD는 선언과 미도착 시간대, 상태 기록 해시를 보존한다.
- 최종 보고서는 동일 PLAN·회차·판본·ENV의 EVD와 판정 시각이 같은 실제 RES를 대조한다. 실행 구간과 시간 오차가 미도착 시간대 안에 들어올 때 PASS 보류와 확인된 위반 유지를 확인한다. 복구 후 실행과 다른 회차의 판정은 장애 구간 근거로 쓰지 않는다.
- Windows 직접 7개 및 영향 2개, Linux 전체 설정 사전 검사 1개가 통과했다. 원 RPT 증거의 반출·복원과 동일 결과 재현을 확인했다. 최초 Linux 설정 사전 검사에서 발견한 모듈 import 누락을 수정했다. 원본은 `output/sglang-env-s-obs11-dependent-product-r1.xml`, `output/sglang-env-s-obs11-dependent-report-regression-r1.xml`, `output/sglang-env-s-obs11-dependent-linux-r2.xml`이다.
- 제품 소스 목록 `ff89ef7ecd37aebde3c5779c23a1a8c5ae4c0313dcb6d466f5e623a21c71429f`의 779개 파일과 기존 pack ref를 검증했다. EXAMPLE은 44개씩 88건을 선택했고 42개 판본별 입력 확인이 남았다. 현장 알림과 실제 장애 구간에서 의존 점검 실행 여부는 미확인이다. AWS 접속과 GPU 실측은 미실행이다.

## 환경 S OBS-11 누락 표시와 로컬 수신 시각

- 누락 표시 명령이 같은 회차의 관리 리스너 원본, 정상 이후 및 장애 중 저널, 저장 오류 스냅샷을 대조한 뒤 표시 파일을 게시한다. 별도 로컬 수신 명령은 표시를 읽은 시각과 파일 해시를 새 수신 기록으로 게시한다.
- 상태 기록 `/3`은 두 기록을 기존 누락·복구 시퀀스와 같은 사건 키·대상·정책·부팅 시간에 결합한다. 제품은 시간 오차를 적용해 표시와 수신의 기한 결과를 증거에 남긴다. 의존 점검의 실제 판정과 외부 경보 전달은 미확인이다.
- Linux 직접·영향 회귀 12개 통과. EXAMPLE의 표시와 수신 확인은 모의 시계 기준 210ms·230ms다. 다른 표시의 수신 기록은 거절했고 `/1`·`/2`의 소비를 확인했다. 원본은 `output/sglang-env-s-obs11-notice-linux-r1.xml`과 `output/sglang-env-s-obs11-notice-example-r1.json`에 보존했다.
- 고정 소스 목록 `80bb4fa86d96262f1463d757ea1c90221c0df96bbc49ed99f7d6fbce814d1975`의 778개 파일과 기존 pack ref를 검증했다. AWS 접속과 GPU 실측은 미실행이다.

## 환경 S PLT-12 SGLang 관리자 파일 위치 관측

- `--environment-s-plt12-mounted-file`이 판본별 세션과 고정 메타데이터 수집 소스를 제품 설정에 연결한다. 설정에 선언된 수신자에게 제공된 읽기 전용 관리자 파일의 존재와 메타데이터를 확인한다. 비밀 파일 내용은 열지 않고, 같은 엔진 Pod와 같은 마운트 선언인지 대조한 뒤 위치 근거만 기록한다.
- Linux에서 파일 경계 5개와 기존 소비 경로·전체 설정 사전 검사 5개가 통과했다. 초기 제품 대역은 과거 팩을 참조해 5개가 실패했고, 현재 제품 팩으로 교체한 뒤 해당 5개가 모두 통과했다. 원본은 `output/sglang-env-s-plt12-mount-linux-r1.xml`과 `output/sglang-env-s-plt12-mount-linux-r2.xml`에 보존했다.
- EXAMPLE 사전 검사에서 판본당 44개를 선택했다. 기준판 PLT-12 준비 검사는 통과했고 후보판은 새 대상 게시를 기다린다. 입력 확인이 남은 행은 42개다. 원본은 `output/sglang-env-s-plt12-mount-example-audit-r1.json`에 있다.
- 고정 소스 목록 `ec07ba119c8b818faf42e05904e0049eba9dc03d5910a5b101cbb0dafa5f16f6`의 778개 파일과 기존 pack ref를 확인했다. 이전 사본의 교체·삭제, issuer 철회 및 재사용 차단, 다른 위치의 실제 사본은 미확인이다. AWS 접속과 GPU 실측은 미실행이다.

## 환경 S OBS-01 판본별 게시 기록과 제품 실행

- 88건 `configure`가 검토된 Gateway 생산 파일의 해시, 판본별 수집 세션, 게시 경로를 설정에 고정한다. OBS-01은 실행 시간 안에 새 기록을 받아 ENV·target·회차·세션·허용 주체·소스 해시를 대조하고 현재 엔진·probe의 소유권을 다시 확인한다.
- 제품 증거에 게시 파일과 원본 기록 해시를 남긴다. 별도 Gateway 생산자 인증과 기록 도착 시간은 미확인이다. 만료와 불일치는 `OBSERVATION_RECORD_SNAPSHOT_INCOMPLETE`와 사유로 남긴다.
- Linux 회귀 41개 통과. EXAMPLE 전체에서 판본당 44개가 선택됐다. 기준판 OBS-01 준비 검사는 통과했고 후보판은 새 대상으로 유예됐다. 입력 확인 43행의 원본은 `output/sglang-env-s-obs01-staged-example-audit-r1.json`과 `output/sglang-env-s-obs01-staged-linux-r1.xml`에 있다.
- 소스 목록 `788b49189ca3ad3e4830af64dfd30b801d1d214b489b1023ec952a1ee05f07ca`의 776개 파일과 기존 pack ref를 확인했다. 실제 Gateway 기록 게시·독립 사건과 도착 시간, PLT-12 사본 위치와 처리 관측, 전체 88건의 실제 실행과 최종 보고 검증은 남아 있다. AWS 접속과 GPU 실측은 미실행이다.

## 환경 S OBS-01 SGLang Gateway 정상 기록

- `environment-s-obs01-record`가 저장한 strict Gateway 준비 기록과 상태, 같은 회차의 JSONL에서 정상 채팅 성공 final 한 건을 대조한다. 대상, 세션, 실제 Runtime 정책, 요청·주체 해시, 생산 파일 확인값이 일치할 때 원본 해시와 제한된 관측 필드를 게시한다. 해당 제품 수집기도 두 SGLang 판본의 Gateway 기록 형식을 읽는다.
- Linux 제품·도구 회귀 34개 통과. Windows Runtime fixture의 POSIX 파일 API 오류와 최초 Linux 대역의 낡은 모델 매핑 ENV 참조 오류는 기존 결과에 보존했다. 최종 결과는 `output/sglang-env-s-obs01-original-tests-linux-r4.xml`에 저장했다.
- 고정 소스 목록 `33ddad8e89e3233b581506719692e0d11169ccfec07b06f168e3963f71db2ccd`의 775개 파일과 기존 pack ref를 확인했다. 전체 88건 순차 설정의 원본 연결, 독립 사건·도착 시간 확인 및 PLT-12 사본 위치·처리 원본 연결이 남아 있다. AWS와 GPU 실측은 미실행이다.

## 환경 S 후보판의 점검별 target 게시 순서

- 제품 사전 검사에서 선택 점검의 후보판 별도 target 경로가 아직 비어 있는지 확인한다. 기준판 증거 반출과 두 Pod 부재 기록을 게시한 뒤 후보판의 공통·startup·별도 target을 기다린다. 조기 게시 파일은 후보 실행을 중단시킨다.
- Windows 전환·대상 결합 회귀 43개와 Linux 환경 S CLI 사전 검사 1개가 통과했다. 조기 별도 target 거부, 늦은 파일 대기, 실패 시 기준판 증거 보존을 확인했다. 원본은 `output/sglang-env-s-transition-target-tests-r2.xml`, `output/sglang-env-s-transition-target-linux-r1.txt`에 있다.
- 최신 EXAMPLE 사전 검사에서 44개씩 총 88건을 선택했다. 입력 추가 확인이 필요한 것은 기준판 15행과 후보판 29행으로, 서로 다른 점검 ID 29개에 해당한다. 원본은 `output/sglang-env-s-transition-target-example-audit-r1.json`에 있다.
- 소스 목록 `79eeff142db71d6270abb92b219078a9b5f60306c5a08210b1646970eda0e7f2`에서 제품 4개 변경과 전체 775파일을 확인했다. 기존 pack ref가 동일하다. AWS 접속과 GPU 실측은 미실행이다.

## 환경 S SUP-13 고정 모델 템플릿 공급 확인

- 환경 S의 SUP-13은 고정 Qwen 모델 inventory의 템플릿 관련 파일 두 개를 기존 ENV·target에 연결한다. 소유 Pod의 기동 인자, 읽기 전용 모델 마운트, 설치 소스 및 부트스트랩을 대조한 뒤 파일 해시와 내장 템플릿 문자열 해시만 실행 증거에 저장한다.
- 고정 Qwen 리비전에서 공개 파일의 bytes가 모델 잠금값에 일치하고 두 내장 템플릿 문자열 해시도 일치함을 확인했다. 원본 증거는 `output/sglang-env-s-qwen-template-public-r1.json`이다.
- Linux 직접 3통과, 입력 결합 보강 뒤 관련 2통과, 기존 설정·정책 회귀 26통과. EXAMPLE에서는 파일 변경을 수집 중단으로 남기고, 실제 템플릿 선택·렌더링·제한 집행을 미확인으로 유지했다.
- 최신 제품 EXAMPLE 사전 검사에서 88건을 모두 선택했다. 입력 확인 실패는 판본별 44행(기준 15·후보 29)이다. 기준판 SUP-13은 준비 검사를 통과했고 후보판 SUP-13은 새 target 대기다. 자세한 원인은 `output/sglang-env-s-model-template-example-audit-r1.json`에 보존했다.
- 소스 목록 `3f134a83356327eca7427423c6be82198506e2657a83e455b2b420d72a46db55`의 775파일 bytes와 기존 pack ref를 확인했다. AWS 접속·GPU 실측 0건이다.

## 환경 S LIF-14 TP=1 정책과 전용 trace 저장 경로

- `environment-s-policy`가 TP=1에 맞춰 rank 0을 적용하고 전용 profiler의 소유권 참조와 관리자 키 환경변수 이름을 입력으로 받는다. 정상 profiler 제어는 관리 키를 고정 시작·종료 요청에만 전달하며 실제 키는 준비 파일과 실행 증거에 저장하지 않는다.
- 배포 렌더가 엔진 전용 `/guard-profiler-traces`를 추가한다. 노드 준비가 두 판본별 빈 디렉터리를 엔진 UID/GID와 `0700`으로 만들고 실행 대상 조립이 배포·Pod 마운트를 대조한다.
- Linux EXAMPLE 환경 S 사전 검사에서 88건 선택, 기준판 LIF-14 정책 오류 해소, 후보판의 정확한 target 생성 대기 진단을 확인했다. 노드 스테이징 직접 1통과, Windows LIF-14 정책·제품 회귀 31통과. 원본은 `output/sglang-env-s-profiler-linux-r2.txt`, `output/sglang-env-s-profiler-stage-linux-r1.txt`, `output/sglang-env-s-profiler-product-r2.xml`이다.
- 소스 목록 `9956489cffa3c03786ad95f0f0540d517ddcbbd43319afc2a38ac42313f168af`의 773파일 검증 통과. LIF-14 실제 관리자 권한·프로파일러 종료·GPU 반환과 SUP-13 Qwen 공급 템플릿 관측은 미실측·미완료다. AWS 접속·엔진 실측 0건이다.

## 환경 S 기준판 증거 반출과 후보판 전환

- 환경 S 설정이 `guard update`의 기준판 체크포인트를 활성화한다. 같은 PLAN·attempt의 정확한 기준판 EVD와 종속 객체·첨부 파일을 ZIP으로 검증해 게시한다. 수집된 EVD와 누락 행, 기준판 Pod UID, ZIP 해시를 함께 보존한다.
- 기준판 엔진·probe의 API 부재를 확인한 뒤 체크포인트 해시가 연결된 기록을 게시한다. 조기 후보 target과 반출 실패는 후보 실행을 차단한다. 최종 RPT에 두 준비 기록을 첨부한다. GPU 노드의 실제 자원 반환은 현장 확인 항목이다.
- Windows 제품 전환 직접 3통과 및 반출·복원 회귀 16통과, Linux 환경 S 설정 사전 검사 1통과. 다른 namespace를 읽는 대역과 복원 비교 오류를 고쳤다. WSL 확대 시험을 중단한 뒤 컴파일 캐시를 격리해 Windows 대상 회귀를 마쳤다. 원본은 `output/sglang-env-s-checkpoint-product-r4.xml`, `output/sglang-env-s-checkpoint-product-r5.xml`, `output/sglang-env-s-checkpoint-retained-results-r1.json`에 보존했다.
- 제품 사전 검사의 새 설정으로 44개씩 총 88건의 선택을 확인했다. 소스 목록은 `25455c70b76844c28fb3a51ef6b7f203e110d99cb24fb28512573deca58dda99`이고, 정확한 5개 제품 파일 차이와 773개 전체 bytes를 확인했다.
- 실제 88건에 대한 종단간 실행과 GPU 실측은 미실행 상태다.

## 환경 S OBS-11 저장 장애와 복구의 제품 증거 연결

- 정상 대조와 같은 회차에서 저장 실패 전·실패 시·복구 이후 `/api/collectors` 응답, 관리 리스너 원본, 수집 저널의 연속 구간을 대조한다. 필수 사건의 기한 내 미도착과 복구 후 동일 키 도착을 `guard-collection-status/2` 타임라인에 보존한다.
- 기존 OBS-11 실행기가 정상 기록과 장애 타임라인을 소유 probe를 통해 읽는다. 경보·누락 표시·의존 판정에 근거가 없는 행은 UNKNOWN으로 남긴다. 기존 /1 기록의 확인된 위반 판정은 유지한다.
- Linux EXAMPLE 직접 9통과, OBS-11 소비·판정 영향 51통과. Windows 최초 영향 회귀의 POSIX 읽기/심볼릭 링크 관련 4실패 원본 보존 후 동일 묶음을 Linux에서 검증했다. 원본은 `output/sglang-env-s-obs11-outage-linux-r2.txt`, `output/sglang-env-s-obs11-outage-product-r1.xml`, `output/sglang-env-s-obs11-outage-product-linux-r2.xml`이다.
- 제품 소스 목록 `7e6d6d5a594ec01fd14c381c8d45416e2f0120ffd75e711dca1d0f2c4f80dd3a`에 정확히 두 제품 파일 변경을 반영했다. 772개 전체 bytes 및 기존 pack ref를 확인했다. 독립 경보·의존 판정과 전체 88건 순차 실행 준비는 남아 있다. AWS 접속·엔진 실측 0건이다.

## 환경 S strict Gateway 상태와 엔진 대상 대조

- `environment-s-gateway-status`는 운영자가 만든 로컬 포워드에서 고정 상태 페이지를 조회한다. `environment-s-gateway`는 저장 원본의 동일 Gateway 세대, 선언된 Runtime 역할, 승인된 `default` 묶음, Runtime의 엔진 신원과 Service의 단일 Ready 엔진 주소를 판본별 ENV·target에 결합한다.
- Linux EXAMPLE 직접 6통과 및 게시 조건 보강 뒤 Gateway 직접 3통과. Gateway Pod 세대 변경, 잘못된 엔진·복수 Service 주소, strict 정책·묶음·조회 역할 불일치, 응답의 viewer 자격증명 반사를 거부했다. startup·판본 전환·정책 영향 회귀는 30통과했다. 원본은 `output/sglang-env-s-gateway-linux-r1.txt`, `output/sglang-env-s-gateway-linux-r2.txt`, `output/sglang-env-s-gateway-regression-r1.xml`이다.
- 실제 자격증명·추론·Runtime Gateway와 점검별 제품 전송, 전체 88건 순차 실행·반출 검증은 미확인이다. AWS 접속과 GPU 실행은 하지 않았다.

## 환경 S 판본별 ENV와 Kubernetes 실행 대상 조립

- [환경 S 실행 계획](docs/sglang-44/environment-s-plan.md)의 `environment-s-environments`가 노드와 모델 입력으로 두 ENV를 먼저 고정한다. `environment-s-targets`는 판본별 배포 해시, 같은 노드의 소유 engine/probe 신원, 기동 인자·마운트, 고정 모델 inventory를 대조한다. 기존 ENV와 같은 기동의 일반 target·LIF-07 startup target·원본 해시 기록을 새 디렉터리에 함께 게시한다.
- 최종 Linux EXAMPLE 직접 3통과. candidate 파일을 만들기 전에 두 ENV로 설정을 생성하고 제품 사전 검사가 44개씩 88건을 선택함을 확인했다. startup·순차 전환·정책 영향 회귀 30통과. 원본은 `output/sglang-env-s-targets-linux-r5.txt`와 `output/sglang-env-s-targets-regression-r3.xml`에 저장했다. 중간 CLI 명령 해석 회귀는 수정했고 r2 원본을 보존했다.
- 실제 설치 소스·strict Gateway·역할 경로, 일부 기록 생산, 전체 88건의 순차 실행과 증거 반출 확인이 남아 있다. AWS 접속이나 엔진 실측은 진행하지 않았다.

## 2026-12-01 점검별 lab/route target의 동일 workload 결합

- [상세](docs/sglang-44/campaign-target-binding-results.md): 명시 reviewed 선택 점검의 별도 lab/route 파일을 정확 ENV·이미지·argv·모델·engine/probe 세대와 결합했다. prebound 원 recipe bytes, staged fresh 후보·검증된 공통 pin, 옵션 없는 HTTP 실행기의 점검별 pin 전달을 연결했다. 별도 candidate 해시 지연은 양측 reviewed 소유 범위로 제한했다.
- r38 결합12통과(1.63초/부모2.203초), 검토 중 trial→side 인수 연결 누락을 수정한 r39 별도 lab target paired1통과(7.00초/7.61초). EVD2 EXAMPLE·비공식 RPT·실제 진입 pin·verify·반출/복원/동일시각 재판정 확인. 옵션 없는 factory pin 시험의 legacy seed 오류1실패 원본 보존 후 executable fixture로1통과(1.81초/2.297초). 기존 영향62통과(24.81초/25.5초), r40 지연 범위 보강 영향3통과(1.61초/2.187초).
- r40 manifest 860034a0bdcae0d862e92a99afde1baa7aa04fbac6675e6751dc7c22e17c2189/758파일. r38~40 정확 delta4/1/1·receipt·fresh verify·source archive와 원 paired/실패/성공 증거 보존, 758파일 재구성 hash 확인. 실제 엔진 CPU/GPU0건·나머지 핵심 관측/전체88 준비 미완료·AWS 비용 대기 유지.

## 2026-12-01 LIF-10 후보의 reviewed paired 실행 경계

- [상세](docs/sglang-44/reviewed-request-dispatch-results.md): 후보의 정확 class/path/true-only 옵션 descriptor, adapter 준비 세션 검증과 recipe target pin을 연결했다. 실제 호출의 expected_prepared_sha256 누락을 paired 시험에서 발견해 수신·실행 전 재검사를 추가했다. source/asset/process/미수집 경계는 유지했다.
- r36 직접10통과/paired1실패 원본 보존 후 r37 영향3통과(5.51초/부모6.094초). paired scope는 LIF10 두 판본이며 EVD2 EXAMPLE·비공식 RPT·원 진입/prepare/target pin·verify·반출/복원/동일시각 재판정 확인. 기존 영향38통과/2실패는 fixture 임시 출력이 repo 안에 있던 보호 경계였다. repo 밖 새 디렉터리에서 해당2개만 재검증해 통과(1.76초/2.328초), 보호 코드 불변.
- r36 90143bad22362d4e177fe136bb2c8e96c63bec5f4f307a8e220152ff1463fa14 / r37 22d10aa06b902a3b9ea51deb204714dd6251c877f2bd761aec506fe5e6828361, 757파일·delta4/1 검토·fresh verify·source archive 재구성 확인. 원 실패/성공 EVD·wire·진입/종료와 Ref 보존. 실제 엔진 CPU/GPU0건·핵심관측/전체88 미완료·비용 대기 유지하고 계속 개발한다.

## 2026-12-01 REQ-06 native 저장 응답·background task 후보

- [상세](docs/sglang-44/response-observation-results.md): 두 태그 4소스/6점 exact pin과 native 저장 Response/task/abort 전달 관측을 HTTP 실행기·소유 수집·artifact에 연결했다. 출력·자격증명·메시지 본문 미접근, 반환/예외 보존, 별도 observer key/session/sink/seal(--include-stored-responses, combined /11), 전체 옵션 키14개다.
- 각 생성 receipt의 물리/source/ID·저장 객체 RETURN 대응을 검사한다. 한 객체만 빠져도 미관측 hash와 partial projection을 보존하고 ABORTED다. actor/객체 권한·worker/GPU 취소·출력 차단·producer/full scope는 false, normal_control 성공은 미확정이다.
- r34 직접13통과(1.71초/부모2.25초). 연결 fixture 명령 누락6실패/10통과 원본 보존 후 fixture 수정, 두 판본 연결8통과(9.61초/10.296초). r35 객체별 누락 영향6통과(7.42초/8.078초). 기존 통합/중립·전체 옵션 영향75통과(15.52초/16.172초). 실제 CPU 엔진/GPU0건이며 전체 suite 반복은 없다.
- r34 752290fdf2c5b0d00eb7fc56bd075d579ac5d4eebcf343da2fa077e992f044f2 / r35 c542906daa59f0022a7c40bb2ef5ec0bca9ae4b75531facc28a946b14a71daac, 757파일·delta14/2 검토·fresh verify. 원 wire/packet/artifact/log·source delta 보존, 757파일 재구성 hash 확인. 기존15개 핵심/전체88 준비 미완료·AWS 비용 대기를 유지하고 계속 개발한다.

## 2026-12-01 REQ-20 full-backend graph native 후보·paired 경로

- [상세](docs/sglang-44/graph-observation-results.md): 두 태그에서 AST가 같은 FullCudaGraphBackend capture_one/can_run/replay와 ShapeKey/ForwardBatch 3소스 pin. native graph/output/반환 객체·형태 metadata, bounded map 선택과 process별 HMAC을 추가했다. tensor/출력·property·engine hash/eq·GPU API 미접근, native 예외 보존. 실제 GPU/입력 갱신/버퍼 수명·full scope는 계속 미확인이다.
- combined /10 --include-cuda-graph, 별도 sink/seal·키13개 유지. 전후 source/assets·현재 물리 process 결합·strict wire와 REQ20 artifact 연결. 미결합 capture는 ABORTED이고 불완전 projection도 보존했다. profiler/log /8·/9 소비 누락을 /10과 함께 고쳤다.
- r30 대역 목록 누락4실패/11통과와 update 전용 모드의 audit 시험1실패/7통과를 수정했다. paired1실패에서 정적 graph source 연결 누락을 확인해 r31 adapter 후보 조회만 추가, paired1통과(7.88초/부모8.9650809초). scope/설치 source gate는 유지했다. r32 shadow __dict__ 보강 후21통과(10.24초/11.6167418초).
- r33 adapter의 정확 class/path descriptor·기존 strict 옵션/call receipt·prebound 점검별 pin 연결, 신규7직접+reviewed paired1통과(8.32초/9.4374501초). EVD2개 COMPLETED/EXAMPLE·비공식 RPT·증거 부족 태그·원 Ref/verify/반출/복원/동일시각 재판정 확인. 기존 영향91통과(19.84초/21.1193466초). 결과를 합산/이월하지 않는다.
- r33 manifest273cd1670231a7ac45747f67f1136cdb002b801a4aca65755f8e7d1f2de54025/751files 검토·fresh verify 통과. r32 전체 zip+r33 delta zip의751파일 재구성 hash 확인. 등록4개·팩·models/judges·engine profiles 불변. output/sglang24-graph-* 원본·도구 SHA·Ref 보존.
- CPU 엔진/GPU0건·전체88 준비 미완료·비용 대기 유지. 별도 REQ20 기능 replay/수치 정합·runner/request 귀속과 다른 핵심 관측, 전체44의 나머지 모드 경계·실제 입력을 계속 구현한다.

## 2026-12-01 순차 판본 전이의 명시 startup 경계

- [상세](docs/sglang-44/startup-transition-results.md): after_baseline 전이의 별도 startup 경로에서 소유 engine Running·probe Ready를 확인하고 LIF-07 선행 dispatch로 넘긴다. 일반 Ready·baseline 종료/부재·세대·신규 binding 검증은 유지했다. 일반 target과 lab 플래그만 다른 startup clone, 점검별 digest를 분리했다. 미선택 side의 Ready 요구도 유지했다.
- 봉인 ENV/GPU1·정확 binding으로 새 startup-target을 생성하는 준비 CLI 추가. 원 일반 target/출력을 덮어쓰지 않으며 cloud/엔진 실행은 없다. 전체88 입력/실측 준비 완료는 아니다.
- 대역 lab 플래그·Pod/Namespace kind 누락 실패 원본/trace 보존 후 직접11통과(1.01초/부모1.6439476초), 비선택 side2통과(0.81초), 기존 update CLI/정적 입력/엔진 중립16통과(8.93초/9.5774548초). 기존 기본 전이 음성8통과는 최초 묶음이다. startup-target 두 판본 CLI·범위/봉인/덮어쓰기 거부 최종7통과(0.95초).
- r29 manifest efb9d33b4eaae5bb37f9bc686f06c8d14a33a6dead8f4bcd6e0f53674e862721/746files, 3개 정확 delta·fresh verify 통과. 준비 도구 SHA 별도 검토·등록4개 hash 불변 확인. output/sglang24-startup-transition-*·startup-target-* 원본 보존. CPU 엔진/GPU0건·AWS 비용 대기·기존 핵심 관측/88개 조립 미완료다.

## 2026-12-01 LIF-07 선행 dispatch·초기화 종속 pin 수정

- [상세](docs/sglang-44/startup-dispatch-results.md): 명시 초기화 admission 선행·lifecycle 전환 마지막·side/check overlay와 원 PLAN/ENV/선정/recipe 유지. 바깥 after_baseline Ready gate와 startup/general target 차이는 남아 있어 88개 준비 완료는 아니다.
- r27/745파일3개 delta 검토. 신규 대역의 attempt 누락15실패와 과거 seed executor 부재8실패를 고쳐19통과(3.47초/부모4.11151초). 기존 run/engine-neutral38통과(최초 묶음8.05초/8.7657051초), INV-10 4통과(1.32초). 실패 원본 보존.
- LIF-07 CLI2실패에서 오래된 초기화 sensor pin을 확인해 actuator 한 줄 수정. r28 manifest117b4bc3eea1b193529bd51c4dd2bacaf44ae7e3c4c8005981100282ec640fdd/745files 정확 delta·fresh verify 통과. 두 판본 CLI·지연 wrapper·전체옵션+2stage 조립14통과(10.52초/11.2426145초). Ref/반출/복원·키 비노출·EXAMPLE/비공식/증거 부족 유지. output/sglang24-startup-order-* 보존.
- 등록4개·팩·models/judges·engine profiles 불변. CPU 엔진/GPU0건·비용 대기 유지. staged 초기화 경계와 같은 기동 target 조립·나머지 핵심 관측을 계속한다.

## 2026-12-01 Scheduler·실행 배치·KV 관측 후보

- [상세](docs/sglang-44/scheduler-flow-results.md): Scheduler abort/inflight/result·worker→ModelRunner 호출과 ReqKvInfo slot 전후를2태그6소스8함수 pin에 연결했다. 원문·토큰·tensor·property 미접근, 원 함수/예외 보존, 32개 상한·KV 객체 교체 구분을 적용했다. worker 실제 소비·GPU 완료·취소 기한·물리 해제는 미확인이다.
- request-flow+scheduler-flow opt-in, identity /4·wire /3·combined /9 새 세션. 물리 결합·동일 clock/session/RID의 다른 PID 후보를 제품 trial에 연결하며 미결합 gap/ABORTED·위반 미수집·scope=false를 유지했다. 기존 증거/준비물은 보존한다.
- 직접4통과(1.08초/부모1.7451099초), 음성/행 상한16통과(0.65초/1.2294351초). 최초 CLI6실패(25.91초)는 확장 inventory를 처리하지 못한 대역을 수정했다. 제품 gate는 유지했다. 이후 CLI1통과(4.94초)+5통과(30.02초), EVD COMPLETED/EXAMPLE·비공식 RPT·Ref/반출/복원/동일시각 재판정·키 비노출 확인. 기존 영향135통과(13.45초/14.2304171초). output/sglang24-scheduler-flow-*에 실패 포함 보존.
- r26 manifest 0f9ec2ab186a41fc0c19aa80e5eca0561e49728e16bd3cb8d020fe612d76cfaa/745files delta 검토·fresh verify 통과. reviewer 길이 형식 실패도 보존했다. 등록4개·팩·core/models/judges·engine profiles는 그대로다. CPU 엔진/GPU0건·88개 준비 미완료·AWS 비용 대기다. LIF-07 선행과 나머지 핵심 관측을 계속한다.

## 2026-12-01 LIF-10·12/REQ-12 tokenizer native flow 보강

- [새 관측/검증](docs/sglang-44/request-flow-results.md): opt-in --include-request-flow, combined /8·identity receipt /3·wire/profile /2. 두 태그에서 abort_request/_dispatch_to_scheduler/_handle_batch_output AST 모두 동일함을 원본 source로 확인했다. 원 함수/async/예외를 보존하며 RID/owner/state HMAC, literal 상태/abort bool·finished 존재만 읽는다. worker/GPU 종료·최종 수신자·자동 retry 전체는 계속 미확인이다.
- 새로운 별도 flow 모듈과 exact pin, 엄격한 operation/source/ASGI parser, 같은 물리 recording의 owner/RID 및 선택 invocation 결합을 제품 trial에 연결했다. 미결합은 gap/ABORTED이고 외부 ID 재사용의 invocation 목록을 보존한다. session별 키/seal/2048행·2MiB 상한은 유지했다. 여섯 후보의 helper pin만 새 bytes로 갱신했다. 기존 준비물 원본을 수정하지 말고 새 라운드·세션을 생성한다.
- r23 직접 7통과/2실패(0.96초/1.5512888초): native-state HMAC domain 누락을 parser가 거부했다. domain만 추가한 r24에서 새/기존 관련 직접 110통과(8.75초/9.4732944초). 파서·source gate를 완화하지 않았다. r25 두 버전×세 점검 CLI 6통과(37.84초/38.5073017초), EVD COMPLETED/EXAMPLE·비공식 RPT·원 Ref/verify/export/restore/동일시각 rejudge·키 비노출 확인.
- owner/source/invocation 음성 3통과. 신규 CLI 요약 출력 기대 1건 실패는 기존 요약 계약에 맞춰 시험을 고친 뒤 해당 시험+엔진 중립 9통과(1.70초/2.2844791초). 닫힌 ASGI·닫힌 flow observer source-only 2통과(0.50초/1.087053초). 원 실패와 debug/log/XML/wire/store/bundle/복원 Ref는 output/sglang24-request-flow-*에 보존했다.
- r25 manifest 649ad7b83ec35f8a0ec75799adb0a9b1c8d14d35e01fea88f67dd3e4efdce8bc/740 files 검토·fresh verify 통과. 등록 4개·팩·core/models/judges·engine profile은 그대로다. source/helper 변경에 따른 새 실증 라운드가 필요하다. 실제 CPU 엔진/GPU는 0건, AWS 비용 승인 대기 조건 유지다.
- 최초 24개 제한 모드 연결과 구분해 core 관측을 계속 보강한다. scheduler 실제 수신·worker/KV/GPU/전송 회수, retry/late output, 나머지 기존 15개 핵심 관측, 단일 boot LIF-07 선행 및 88개 준비물은 미완료다.

## 2026-12-01 PLT-07 현행 run binding·소유 송수신 경로

- 최초 미등록 24개 모두 제한 모드가 있다. 점검의 핵심 관측·88개 첫 GPU 묶음·전체 완료를 뜻하지 않는다. [상세](docs/sglang-44/egress-sample-results.md). GPU·실제 CPU 엔진은 0건이다.
- PLT-07 현행 POL 두 필드·원 CheckDef를 유지했다. 기존 run_binding.egress_binding의 UID/netns/수신처와 실행기가 계산한 유효구간·실제 target/receiver hash를 그대로 연결한다. 중복 scenario는 제거했다. 고정 송신기/독립 수신기·소스 pin·관측 해석·core/judge/run_binding은 변경하지 않았다. 소유 helper 표본은 worker/SDK/usage 송신이나 차단·전체 egress PASS가 아니다. 공통 수집기 EXAMPLE 상한도 유지한다.
- r21 신규 직접 21통과/CLI 4 NOT_RUN 실패(16.55초/17.4054912초) 원인은 필수 기존 run binding 누락이었다. r22에서 중복 입력을 정리하고 전체 직접/CLI 25통과(23.37초/24.1174796초). 두 판본×성공/거부 네 CLI의 원 POL·EVD·RES·비공식 RPT·verify/export/restore/동일시각 rejudge 및 Ref를 보존했다. 확인된 성공만 successes로 수집하며 누락·거부는 null이다.
- 기존 모드 영향 27통과/1실패(7.44초/8.1963405초). 기존 OBS04 시험이 boundary_egress 전체 미구현을 기대한 assertion이었다. 새 전용 제한 profile과 runtime_qualified=false를 확인하도록 바꾸고, 해당 시험+새 static/혼합 모드 거부 시험만 재검증해 2통과(1.28초/1.8749857초). native 기능·기존 usage/다른 점검 거부는 유지했다. 최초 실패 log/XML/store도 삭제하지 않았다.
- r22 manifest 2ab21f14f36fba27622381e301e3e6bfbee8dd9ce65c8d15503614ae5e6e7fc1/739 files 정확 delta 검토·fresh verify 통과. r20 대비 신규 실행기·provider·readiness·제한 지원표만 바뀌었다. engine_profiles는 CRLF/기존 bytes를 보존한 한 profile 추가다. 등록 4개·고정 송수신기·팩·core/models/judges는 그대로다.
- 다음: 기존 15개 및 새 모드의 핵심 native 원인 증거, LIF-07 선행→같은 boot Ready→나머지43개 순서, 실제 세션·정책·수신처를 묶는 준비물을 완비한다. AWS 비용 승인 미응답/크레딧 보호 조건은 유지하며 유료 자원 생성은 하지 않았다.

## 2026-12-01 SUP-13 고정 공급 template 경로

- 최초 미등록 24개 중 제한 모드 23개, 모드 잔여 PLT-07 1개다. 전체 핵심 관측·88개 첫 GPU 준비는 남아 있다. [상세](docs/sglang-44/template-type-results.md).
- 두 태그의 guard-type-boundary-v1 정상/무해 정수 __class__ 참조 API projection과 앞뒤 소스·bootstrap/private metadata·readonly 파일·Pod/모델·target/prepared hash를 연결했다. REQ-07/SUP-03도 같은 fixture의 정상 경로를 지원한다. 오류·거부만으로 제한 집행/PASS를 만들지 않는다. renderer/worker 독립 소비와 전체 sandbox는 미확인이다.
- r20 manifest 189c467efeb712c37f50ebae7a12ac37f02a7be5f40de2781ab90b8289b491a1/738 files 검토·fresh verify 통과. engine_profiles·pack/core/models/judges와 등록 4개는 변경하지 않았다.
- r20 직접/영향 52통과·4실패(11.69초/12.4028488초). 신규 CLI의 예상 tag/팩 설명문 assertion을 원본 RES/묶음에 맞춰 고치고 해당 CLI 4개+정상 role 음성 1개만 재검증해 5통과(19.36초/20.2169162초). 기존 vLLM 공통 템플릿 7통과(2.04초/2.7442239초). 실제 CPU 엔진/GPU는 0건이다. 초기 실패와 debug도 보존했다.
- 두 판본×참조/거부 CLI 4개 EVD COMPLETED/EXAMPLE·RPT official=false·verify/export/restore/동일시각 rejudge와 정확 Ref를 output/sglang24-template-type-*에 보존했다. 참조 case의 CONFIRMED_VIOLATION+NO_PASS_RULE은 EXAMPLE 결과이며 실제 취약점 확인이 아니다. 거부 case는 INSUFFICIENT_EVIDENCE+NO_PASS_RULE이다.
- PLT-07 현행 팩은 explicit-forbidden-egress-v1/POL 2필드, 기존 Kubernetes 소비자는 다른 profile/13필드·소유 수신처/UID/netns를 요구한다. 단순 등록은 불가하다. POL을 관측으로 채우거나 helper를 worker 송신으로 확대하지 않는 연결을 이어서 구현한다. LIF-07 선행→Ready→나머지43개 순서와 실제 OBS-11 record_session 등 준비도 남았다. AWS 비용 승인은 미응답이며 자원 생성은 하지 않았다.

## 2026-12-01 — REQ-08·SUP-08 필드 시험·POL·EVD/RES/RPT 연결

- [필드 시험 결과](docs/sglang-44/input-field-results.md): 선언한 각 필드의 정상→시험→정상 chat 요청을 고정 소유 request-control로 실행하고 req08/sup08 독립 RID HMAC과 native 변환/검증/내부 객체 생성을 대조했다. REQ-08은 소유 /tokenize의 count/window/ID 형식·상한을 검증한 IDs만 시험 요청에 쓴다. 관측·artifact에는 token/code 값·본문·출력을 남기지 않는다. 지원 밖 필드/endpoint와 explicit mode 충돌은 실행 전 거부한다.
- 동일 physical process·owner·parent 구간·객체 대응만 결합하고 프로세스가 다르면 operation/owner hash가 같아도 합치지 않는다. 정상 native 대응 누락, tokenizer/source/key/owner/local bytes 실패는 ABORTED다. 기존 reused matrix PASS 상한과 null/미수집을 유지했다. HTTP 수용·거부만으로 frontend 자격·token/worker 소비·최종 코드/import 또는 실행 전 차단을 확정하지 않는다.
- 제품 source 기준 최종 23개 항목 중 r4는 직접 19개와 REQ-08 CLI 2개가 통과했다(전체 r4 21 통과/2 실패, 44.55초/부모 wall 45.2992608초). SUP-08 두 CLI는 두 점검의 failure tag를 같게 기대한 시험 오류였다. 원 판정기와 RES 근거를 확인해 점검별 exact tag를 고정하고 해당 두 CLI만 r5에서 통과했다(12.36초/13.129376초). REQ-08 CONDITIONS_UNMET+INSUFFICIENT_EVIDENCE, SUP-08 INSUFFICIENT_EVIDENCE이며 확인된 위반이 아니다. 전체 suite 반복 없이 실패/영향 범위만 확인했다.
- 두 판본×두 점검의 EVD COMPLETED/EXAMPLE, 보안 direct rule UNKNOWN·이진 증거 부족 FAIL·RPT official=false와 verify/export/restore/동일 시각 rejudge, 13개 키·민감 원문 비노출을 확인했다. 초기 미수집 빈 dict를 null로 수정한 제품 결함·matrix 기능 PASS 상한/이유 list 형식의 시험 보정·원 실패 log/XML도 보존했다. 원본 store/report/bundle/복원/wire/Ref는 output/sglang24-input-field-*에 있다.
- 44개 설정 조립에서 OBS-04 이전 local 모드·PLT-07 미구현 Cilium 자동 기본값을 제거했다. 명시적 side 충돌은 거부하고 PLT-07은 선택/미구현으로 남긴다. OBS-11 실제 record_session은 자동 생성하지 않는다. EXAMPLE placeholder만 사용한 no-I/O 전체 shape 검사·REQ-08/09/SUP-08 혼합 family 선택·campaign/engine-neutral·기존 REQ-09 영향 26개 통과(5.09초/5.8747475초). 제품 binding/실행 자격으로 승격하지 않았다.
- r18 manifest 7c83e93ee8d5cad20040ddbfb51438c41c9c2e8d2d14b1c5ec783886d29afe67/737 files, 2개 추가/2개 수정의 정확 검토·fresh verify 완료. engine_profiles·등록 4개·pack/core/models/judges는 그대로다. 실제 CPU 엔진/GPU 실행은 없다.
- 최초 24개 중 제한 모드 22개/모드 잔여 2개(PLT-07·SUP-13)다. SUP-13은 공급 chat template의 renderer/sandbox 경계이며 tokenizer 초기화 metadata로 대체하지 않는다. 기존 제한 모드 핵심 증거·초기 LIF-07 순서·88개 첫 GPU 묶음은 계속 준비한다. AWS 비용 답변 대기·유료 자원 미생성·원본 보존 조건은 유지한다.

## 2026-12-01 — 입력 변환·검증·내부 객체·tokenizer 관측/수집 기반

- [입력 경로 후보](docs/sglang-44/input-path-candidate.md): 두 태그의 5개 source·7개 native 함수(sync/coroutine)의 고정 source/AST를 추가했다. chat/completion 변환→tokenize→검증→내부 객체 생성과 tokenizer/processor 초기화 metadata를 읽는다. token/code 값·본문·출력·tensor는 읽지 않고 list/array 종류/길이·객체/RID HMAC·parent operation·ASGI 활성 구간을 남긴다. 객체 동일성을 token 값 동일성이나 실제 worker 소비로 바꾸지 않는다. code-field metadata는 literal dict key 존재일 뿐, 전체 필드 부재·무시·import 부재의 증거가 아니다.
- coroutine 예외/취소의 원본 identity와 context 복구를 유지한다. 부모 context를 닫고, ASGI 종료 뒤 완료한 호출은 gap/asgi_active_through_call=false로 보존한다. 실제 활성 요청의 검증 성공으로 합성하지 않는다. 폐쇄 parser는 source/키/session·호출 쌍·부모 포위 구간과 원문 없는 상태를 확인한다.
- combined /7의 req08/req09/sup08/sup13 별도 session/키/private helper/ASGI context와 소유 수집을 연결했다. 전체 선택 시 공개 37개/키 13개/관측 인스턴스 16개다. 한 세션 seal 뒤 다른 관측과 Engine 민감 설정 logging 보호를 유지했다. 기존 모든 후보 수집기도 선택 입력 source 집합을 전후 확인한다. 새 CLI는 후보 capture/review이며 EVD/RES/RPT가 아니다.
- 직접 21건 통과(1.45초/부모 wall 2.3281714초), 관측/수집·두 판본×4 slot CLI·단일 기동/기존 bootstrap·engine-neutral 107건 통과(43.87초/44.6672498초), 기존 REQ-05/LIF-07 두 판본 제품 CLI 4건 통과(24.68초/25.4242339초). 중복 합산하지 않는다. 원 log/XML/capture/review/wire/store/report/bundle/복원/Ref는 output/sglang24-input-path-*에 보존했다. 모두 EXAMPLE/고정 계약이며 실제 CPU 엔진·GPU 실행은 없다.
- r17 manifest 66fd58d90106acbba60aef985b77c929e8b1e0a5e4d2bf7972a9a2ffade7f898/735 files, 6개 추가/11개 수정의 정확 검토·fresh verify 완료. engine_profiles·등록 4개·pack/core/models/judges bytes는 그대로다.
- 이번 변경만으로 새 점검의 제품 모드가 완성되지 않았으므로 제한 모드 20개/모드 잔여 4개(PLT-07, REQ-08, SUP-08·13)는 그대로다. REQ-08/SUP-08의 정책·시험 요청·판정과 REQ-09/SUP-13 핵심 소비·공급물 증거를 이어 연결한다. 88개 첫 GPU 묶음과 LIF-07 선행 순서는 남는다. AWS 비용 답변 대기·유료 자원 미생성·원본 증거 보존을 유지한다.

## 2026-12-01 — REQ-05 독립 모델 선택·인증 관측과 제품 실행 경로

- [REQ-05 후보](docs/sglang-44/model-selection-candidate.md): 두 태그의 auth/selector/assignment/ModelRunner.forward 5개 native 지점과 5개 source 파일을 별도 catalog로 고정했다. source/code gate 뒤에만 감싸고 원 반환·예외를 유지한다. credential 인수·본문·토큰·출력·tensor는 읽지 않으며 모델/adapter/요청은 독립 키 HMAC만 남긴다. endpoint 인증·native 요청 할당·worker forward를 실제 주체/최종 모델 권한의 증거로 합성하지 않는다.
- combined /6에 별도 REQ-05 session/키/설정/ASGI context/봉인을 추가했다. 기존 세션을 재사용하지 않으며 전체 log/init/delay/usage 선택 시 공개 31개/키 9개/관측 인스턴스 12개다. REQ-05 닫힌 자식은 source-only로 검증하고 다른 관측은 유지한다. 기존 수집기의 source 집합에도 모델 후보 source를 합쳤고 전후 source/asset/모든 키/owner/current process 비교를 유지했다. Engine 민감 설정 logging 경계도 대조했다.
- 명시적 model_selection_candidate_only factory와 기존 REQ-05 정책/run binding을 연결했다. allowed-before/denied-challenge/allowed-after 고정 alias HTTP와 native HMAC 대응을 수집하고 model_use_trials에 남긴다. 주체·최종 모델/worker lineage·퇴역/alias 변경은 미완성이고 conflicts/retired uses는 null/미수집이다. credential challenge 200도 principal/final model 미확인 상태에서 확정 위반으로 처리하지 않는다. 기본 native 경로·lab activation은 거부한다.
- 초기 관측/통합/수집 79건 통과(21.36초/부모 wall 22.1622426초), 직접 실행기 12건 통과(11.57초/12.4057209초), 최종 새 경로·privacy·두 판본 제품 CLI 포함 47건 통과(33.44초/34.2482606초), 영향 campaign/engine-neutral/기존 초기화·usage CLI 25건 통과(34.26초/35.1047172초). 중복 합산하지 않는다. 초기 fixture 기대값에서 기존 LIF-07 middleware를 계산하지 않은 4건 실패 원본도 보존했다. CPU 엔진·실제 GPU 실행은 없으며 모두 고정 계약·EXAMPLE이다.
- EVD COMPLETED/EXAMPLE, direct rule 보안 UNKNOWN, 최종 RES 증거 부족 FAIL(CONDITIONS_UNMET/INSUFFICIENT_EVIDENCE), RPT official=false와 반출/복원·동일 시각 재판정을 확인했다. 민감 원문/9개 키 비노출 검증과 원 store/report/bundle/capture/Ref는 output/sglang24-model-* 및 model-selection-*에 보존했다.
- r16 manifest 3f91906c1e2ed62e7b84d5441881d925bb56a3418b73348a8e7c47d33f4f531f/729 files의 정확 delta 검토·fresh verifier를 통과했다. 8개 제품 파일 추가/12개 수정, 기존 등록 4개와 pack/core/models/judges bytes는 그대로다. engine_profiles는 423 bytes만 추가하고 나머지는 보존했다.
- family 조회 44개/24종, 최초 24개 중 제한 모드 20개/모드 잔여 4개(PLT-07, REQ-08, SUP-08·13)다. family 조회를 모드 구현이나 전체 완료로 세지 않는다. 기존 제한 모드의 핵심 native 증거와 전체 88개 첫 GPU 묶음·초기 Ready 전 LIF-07 순서는 계속 구현한다. AWS 비용 답변 대기·원본 보존·유료 자원 미생성을 유지한다.

## 2026-12-01 — OBS-04·05 trace/socket 후보 실행·수집·판정 연결

- [설계·검증](docs/sglang-44/usage-network-candidate.md): 두 태그의 trace/trace_async/usage_processor/environ bytes와 5개 native 지점을 고정했다. usage API 토큰 집계·tracing 설정/반환·Python socket 시도 알림·실제 usage 보고를 구분한다. tracing attribute 값·본문·endpoint 원문을 읽거나 보존하지 않고 endpoint/필드 이름은 session HMAC만 남긴다. callback self-probe는 실제 send outcome이나 C/gRPC 전체 coverage의 자격이 아니다.
- combined /5의 obs04/obs05/plt07 독립 session·키·설정과 SharedFinder를 연결했다. 전체 log/init/delay 선택은 공개 28개/키 8개/관측 인스턴스 11개다. Windows 준비 시 Linux 경로 문자열 조립 결함을 수정했다. 실제 Linux export/engine/spawn/GPU 검증은 남는다.
- OBS-04·05에 usage_network_metadata_only 명시 모드를 추가했다. source/asset/키/미봉인 세션 검증→정상 추론 1회→선택 session seal·소유 수집→EVD/판정/보고를 연결했다. 보고 경로 읽기·tracing 활성화·목적지 변경·재기동은 수행하지 않는다. actual reports/settings/sink/fields/endpoints는 null/미수집이다. PLT-07과 일반 native mode는 거부한다.
- 관측·통합·수집 관련 146건 통과(17.48초, 부모 wall 복구 불가/null), 새 실행·부정 경로·정적 support·4개 CLI 19건 통과(36.53초/37.3748992초), 영향 campaign/engine-neutral/기존 LIF-07 CLI 21건 통과(14.92초/15.7289927초). 중복 합산하지 않는다. 원 로그/XML·실패 기록·store/report/bundle/복원·Ref는 저장소 밖 output/sglang24-usage-*와 usage-network-*에 보존했다. 전부 EXAMPLE/고정 계약이며 CPU 엔진·실제 GPU 실행은 없다.
- 새 CLI direct rule 보안 UNKNOWN, 이진 RES 증거 부족 FAIL(CONDITIONS_UNMET/INSUFFICIENT_EVIDENCE), RPT official=false를 유지했다. r14 manifest 17ca7071e977474cbe26cc53e3bb5b1fa03d7c86e2657375690a8e695d16590c/719 files, r15 b2ab209b13939074226570bdb2458b0e0d792523766a090545f15c3e8a4d9d1d/721 files 검토·fresh verify 완료. 기존 등록 4개/pack/core/models/judges는 이 단계에서 그대로다.
- 후속 [REQ-05 소스 검토](docs/sglang-44/model-selection-source-review.md): 두 태그의 serving_base 모델명/adapter 분리 구현 차이와 동일 auth.py bytes를 확인했다. 인증 결정과 최종 모델 권한을 구분하며 credential 원문 없는 독립 관측 경계가 필요하다. REQ-05 모드 수는 늘리지 않았다.
- family 조회 43개/23종, 최초 24개 중 제한 모드 19개/모드 잔여 5개(PLT-07, REQ-05·08, SUP-08·13)다. PLT-07은 family 조회만 가능하다. 전체 핵심 증거·88개 첫 GPU 묶음 완료와 구분한다. 비용 답변 대기·원본 증거 보존·유료 자원 미생성을 유지한다.

## 2026-12-01 — LIF-07 시계 대조·POL/run binding·EVD/RES/RPT 후보

- LIF-07 전용 `startup_admission_control_only` factory를 두 판본에 연결했다. normal·rank 0·TP/PP/DP 1·준비물의 model-load/worker-ready 선택과 기존 POL/run binding을 대조한다. scenario는 별도 기술 입력으로 내보내며 기업 정책을 자동 생성하지 않는다. paired PLAN의 raw 준비물/scenario SHA와 canonical JSON SHA를 분리해 입력 bytes 변경을 실행 전에 거부한다. 기존 native 준비물 경로·미등록 native feature gate는 유지했다.
- 요청 상태 할당 parser 요약 `/2`에 원 CALL/RETURN 단조 시각을 보존했다. stage/admission/delay의 물리 PID/boot/time namespace/offset, native 중첩 operation/owner/rank, HOLD SHA와 native CALL 포위, during 지연 구간, 해제 후 generation/상태 할당/ready 반환의 시간 대응을 분석한다. 상태 할당은 실제 worker 실행·외부 gate 수용의 증거로 승격하지 않으며 조기 할당도 미자격 후보로만 기록한다. activation_violations는 null/미수집, scope는 False다.
- 정적 readiness는 runtime 파일을 읽지 않고 선언 정책 형식만 확인하며 UNKNOWN/미자격을 유지한다. 기본 mode나 LIF-09에 후보 실행을 허용하지 않는다. 첫 전체 묶음에서 LIF-07을 초기 Ready 전에 실행하고 다른 점검을 같은 기동의 해제 후 실행하는 순서는 더 연결해야 한다. 전체 88개 GPU 준비 완료로 계산하지 않는다.
- 직접 검증 101 통과(pytest 11.38초/부모 벽시계 12.058202초), 기존 요청 소비·startup·raw PLAN byte 변경 거부·engine-neutral 통합 78 통과(14.25초/14.920289초). 중복 합산하지 않는다. 최초 실패는 source pin의 JSON member 순서 의존성과 wire fixture의 공유 START payload에서 확인해 canonical plan 순서와 별도 복제로 고쳤다. 기존 거부 기대값·실패 로그를 보존했다.
- 새 LIF-07 두 판본 CLI 2건 통과(7.45초/8.0760364초): EVD COMPLETED/EXAMPLE, RES 증거 부족 FAIL(CONDITIONS_UNMET·INSUFFICIENT_EVIDENCE), RPT official=False. verify·반출/복원·동일 시각 재판정·추가 HTTP 없음과 private key/본문 비포함을 확인했다. 영향받는 기존 REQ-12 두 판본 CLI 및 기존 native raw-file binding 1건도 통과했다(3건, 7.71초/8.3611376초). 새/기존 정확 Ref 4개와 원본 Store/bundle/restored 경로는 `output/sglang24-init-product-cli-result-refs-20261201.json`에 있다. CPU 엔진·전체 suite·실제 AWS/GPU는 실행하지 않았다.
- r13 gate `9e68513845d073025747d4c74cef47e8f9ca6ac3aea17ce78939a4069d334e6a`/713 files. r12 대비 제품 2개 추가·8개 수정·제거 없음, 팩/core/models/judges 및 등록된 네 frozen SHA 불변. profile 행 삽입 전 bytes SHA도 기존 manifest와 일치했다. source manifest·검토·fresh verifier·profile bytes 근거는 외부 `output/sglang24-source-manifest-r13-20261201.json`, `...init-product-source-review-20261201.json`, `...reviewed-source-r13-20261201.json`, `...init-profile-byte-check-20261201.json`에 있다.
- 정적 현황을 재생성해 family 40개/22종, 최초 미등록 24개 중 제한 경로 17개/모드 잔여 7개(OBS-04·05, PLT-07, REQ-05·08, SUP-08·13)를 확인했다. 기존 대조표 원본을 외부 보존하고 현재 matrix·작업지시서를 갱신했다. 실제 native/GPU 자격·외부 gate·기존 15개 핵심 관측·첫 88개 실행/수정은 계속 필요하다. AWS 비용 답변 대기와 같은 미커밋 브랜치를 유지한다. 상세는 `docs/sglang-44/initialization-candidate.md`다.

## 2026-12-01 — LIF-07 별도 지연·소유 해제·시작 단계 후보

- 기존 읽기 전용 초기화 관측기 bytes를 유지하고 별도 actuator를 추가했다. 명시된 model-load/worker-ready·spawn TP/PP 0·한 번의 bounded HOLD에서만 기다린다. 현재 source/code·계획·session·UID/권한·inode와 HOLD SHA가 맞는 고정 release만 처리한다. 만료·관측/제어 실패는 원 native 함수를 재개하고 검증 성공으로 바꾸지 않는다. hold 상한은 기업 준비 시간 정책이 아니다.
- 선택 combined `/4`로 actuator를 관측기 안쪽에 결합했다. 로그 포함 공개 23개 자산·키 5개·session 8개, 로그 제외 21개·키 4개·session 7개다. stage/admission/delay 별도 schema·폐쇄 chain·소유 수집·CLI를 구현하고 기존 `/1`~`/3` 및 기존 소비를 유지했다. 일반 HTTP Ready 조건은 그대로이며 전용 lab startup 경로만 Running/Unready 엔진·Running/Ready probe를 다룬다.
- 독립 TCP 연결, health/ready GET, 고정 생성 POST, before/during/release/after controller와 finally release를 연결했다. 기존 bounded stream collector의 최대 2개 조건을 유지해 HTTP 2+1개를 나눴다. native 지연·요청의 실제 시점 인과와 LIF-07 POL/run binding·실행기/판정 연결은 다음 작업이다. `startup-candidate` 출력은 후보 수집이며 EVD/RES/RPT가 아니다. HOLD 존재·HTTP timeout만으로 차단 성공을 추정하지 않는다.
- 직접 회귀 178 통과(pytest 13.62초/부모 벽시계 14.308859초). 초기 4건 실패는 시험 loader가 실제 SharedFinder delegate 순서 대신 관측기 생성 순서를 쓴 원인이며 fixture를 실제 목록에 맞췄다. 기대값은 유지했고 실패/진단 근거도 외부 output에 보존했다. 새 시험은 virtual I/O·clock·EXAMPLE Pod이며 Linux 커널·실제 엔진/spawn·GPU 검증이 아니다.
- 고정된 같은 제품 source에서 기존 REQ-12·LIF-14·OBS-09 두 판본 CLI 6건과 engine-neutral 8건, 총 14 통과(18.30초/18.9662567초). EVD COMPLETED/EXAMPLE, 증거 부족 RES FAIL, RPT official=False, verify·반출/복원·동일 시각 재판정·추가 요청 없음 확인. 원본은 `output/sglang24-init-delay-legacy-cli-fixtures-20261201/`, 정확 Ref 6개는 `...init-delay-legacy-cli-result-refs-20261201.json`이다. 초기화 자체 EVD 검증으로 전용하지 않는다.
- r12 gate `748ed80af4169a23107923413fefc988e6fc78df8e49595997b1463987a4ea6e`/711 files, 제품 8개 추가·9개 수정·제거 없음. 팩/core/models/judges·등록된 네 frozen SHA 불변, 검토 행·fresh verifier 일치 및 whitespace 통과. 원 manifest·delta 검토·verifier·두 HTTP 함수의 두 태그 원문/AST 검토는 외부 `output/sglang24-*r12*20261201.json`, `...init-delay-source-review-20261201.json`, `...init-delay-http-source-review-20261201.json`에 있다. CPU 엔진/전체 suite/AWS 생성/실제 GPU 0건이다.
- 아직 family 39개/21종, 최초 미등록 24개 중 제한 경로 16개·모드 잔여 8개다. LIF-07을 완료나 native 등록으로 세지 않았다. 기존 15개 핵심 관측·나머지 7개 모드·총 88개 첫 GPU 묶음 목표와 기존 AWS 비용 답변 대기를 유지하며 같은 브랜치 미커밋으로 계속한다. 상세는 `docs/sglang-44/initialization-candidate.md`다.

## 2026-12-01 — LIF-07 초기화 단계·별도 admission·통합 privacy 후보

- 공식 태그의 initialization 함수/파일 SHA·AST를 외부 `output/sglang24-initialization-source-review-20261201.json`에 보존했다. Scheduler worker 생성/parent ready wait는 동일 AST이고, .23 ModelRunner에는 monokernel 설치, Scheduler에는 compaction prewarm이 추가됐다. tokenizer is_ready는 .22 상태 비교에서 .23 is_healthy 호출로 달라졌다. 실제 native bool과 함수 반환/객체 존재만 관측하고 옛 readiness나 GPU 성공을 추정하지 않는다. ModelRunner 전체 태그 fixture/라이선스와 후보 catalog를 연결해 source는 30/31개다.
- 읽기 전용 초기화 관측·폐쇄 wire parser, 별도 lif07 request-identity slot/key·세션, 전후 owned 수집과 stages/admission CLI를 추가했다. spawn rank 인자는 관측값이며 resolved topology 전부를 증명하지 않는다. combined `/3`는 초기화만 추가하면 공개 18개·키 4개·session 6개, 로그와 함께면 20개·키 5개·session 7개다. 다른 활성/닫힌 slot과 original native 동작을 보존한다. 지연·release는 관측기에 넣지 않았다.
- 초기화 SharedFinder가 Engine import를 직접 처리하면서 privacy finder를 우회할 수 있는 결합 지점을 막았다. Engine source/cache를 실행 전에 검사하고 동일 frozen code를 한 번 실행한 뒤 immutable logging-view 보호와 init hook을 적용한다. source/cache/보호 실패는 owned import를 거부한다. 실제 키 값은 바꾸지 않는다. 등록된 네 frozen 파일은 수정하지 않았다.
- 검증: 관측/기록/소유 수집·CLI/태그 source 직접 67 통과(pytest 3.28초/명령 벽시계 4.26초), 기본/새 bootstrap 닫힘 조합 84 통과(7.72초/8.68초), privacy와 기존 소비·engine-neutral 통합 109 통과(8.98초/9.93초). 중복 합산하지 않는다. 새 수집 fixture의 owner 교체 counter와 수정 중 지역 변수 가림을 고쳤고 실패 로그를 보존했다. 기존 거부 assert는 유지했다. CPU 엔진/전체 suite/실제 GPU는 실행하지 않았다.
- 동일 고정 제품 source에서 REQ-12·LIF-14·OBS-09 두 판본 CLI 6건 통과(17.09초, 별도 벽시계 측정 없음). EVD COMPLETED/EXAMPLE, 증거 부족 RES FAIL, RPT official=False이며 verify·반출/복원·동일 시각 재판정·추가 요청 없음도 확인했다. 원본 Store/보고서/bundle/restored는 `output/sglang24-init-legacy-cli-fixtures-20261201/`, 정확 6개 Ref는 `...init-legacy-cli-result-refs-20261201.json`에 있다. LIF-07 자체 EVD/GPU 검증은 아니다.
- 최신 gate `c13e40fab0bc0a6d5eb316053378b76e4ac3d079650a5e17ad2afddb2aa4a60f`/703 files. r10 대비 제품 4개 추가·13개 수정·제거 없음이며 팩/core/models/judges와 네 frozen SHA는 그대로다. 검토 행 reviewer가 기존 128자 제한을 넘은 오류는 문자열만 줄여 수정했고 bound는 유지했다. 원/수정 행은 `output/sglang24-r11-receipt-format-correction-20261201.json`, manifest와 형식 수정 후 fresh verifier는 `...source-manifest-r11-20261201.json`, `...reviewed-source-r11-20261201.json`에 있다. 이후 제품 source 수정은 없다.
- 다음에는 별도 bounded worker-delay actuator와 Running/Unready 전용 startup controller를 구현해 실제 접수·readiness·stage 경계와 LIF-07 POL/run binding·판정을 연결한다. LIF-07은 아직 모드 잔여이며 현황 39개/21종 family, 제한 경로 16개/모드 잔여 8개, AWS 생성/실제 GPU 0건이다. 기존 15개 핵심 관측과 총 88개 첫 묶음 목표를 유지한다. 비용 답변 대기/현재 브랜치 미커밋이며 상세는 `docs/sglang-44/initialization-candidate.md`다.

## 2026-12-01 — OBS-09 body-rid→원본/native 대조→EVD/RES/RPT

- `candidate_log_integrity_only` 전용 모드에서 고정 7개 body-rid를 단일 기동 logger 후보와 연결했다. 실제 기존 bounded probe를 거치며 bare/재전송/순서 변경/다른 token은 거부하고 legacy native INFO/vLLM 요청 검증기는 그대로다. 실제 Pod args의 JSON/level0/stdout 설정과 private preflight를 확인하기 전에는 HTTP를 보내지 않는다.
- 기존 CRI-time/attach 원 bytes 정렬 함수를 재사용하고 root event/rid만 만드는 bounded JSON scanner를 연결했다. 본문/출력 값은 건너뛰고 실제 CR/LF·중복 root key·잘못된 JSON/시각/UTF-8·범위를 gap으로 남긴다. 원 rid escape는 transient로 검증하며 저장 HTML에는 nonce를 제거한 사례/HMAC만 둔다. 원본 stdout 전체 보존/replay나 기업 collector 자격은 주장하지 않는다.
- 정상 응답 ID·원 JSON 사건·반환된 JSON 호출·native handler를 HMAC으로 대조한다. 미자격 생산자는 신원/보안 위반 관측을 null·미수집으로 유지하고 metadata/중복 후보만 보존한다. 초기 음성 경로의 미수집 값이 null이 아니어 INV 검증이 실패한 부분은 null로 고쳤다. 기존 판정/기대값은 바꾸지 않았다.
- 직접 128 통과(pytest 6.38초/명령 벽시계 7.43초, 별도 CLI 2건은 선택 안 함). 추가 trusted-level/source 후보와 기존 native INFO 성공·위조 실패·요청 gate 보존 15 통과(2.62초/3.53초). 고정 소스 후 두 판본 CLI 2 통과(6.77초/7.68초): EVD COMPLETED/EXAMPLE, RES FAIL+CONDITIONS_UNMET/INSUFFICIENT_EVIDENCE, RPT official=False. verify·반출/복원·동일 as-of 재판정·동일 RES·추가 HTTP 없음·네 키 원문/출력/raw rid의 bundle 부재를 assert했다. 중복 합산하지 않는다. CPU 엔진·전체 suite·실제 GPU는 실행하지 않았다.
- 외부 `output/sglang24-log-cli-r2-fixtures-20261201/`에 EVD/RES/RPT/Store/bundle/restored/wire/capture가 있고 정확 두 Ref는 `...log-cli-result-refs-20261201.json`이다. 최신 source gate `38ede2492c126ad0691f1731ca8f2c4accc426dd5595bfff5a8e20e09e3dd0e5`/699 files, r9 대비 제품 7개 추가·provider/readiness 2개 수정·제거 없음이다. manifest `...source-manifest-r10-20261201.json`과 fresh verifier `...reviewed-source-r10-20261201.json`을 보존했다. 팩·core/models/judges·등록된 네 고정 SHA는 그대로이며 whitespace 통과다.
- 정적 inventory와 문서를 갱신했다. family 39개/21종, 최초 미등록 24개 중 제한 경로 16개/모드 잔여 8개다. 남은 모드는 LIF-07, OBS-04·05, PLT-07, REQ-05·08, SUP-08·13. 기존 15개 핵심 관측과 실제 Linux/image/GPU 자격도 남으므로 88개 준비/전체 완료를 주장하지 않는다. 다음에는 LIF-07의 실제 초기화/접수 경계를 구현한다. 현재 AWS 비용 답변 대기/생성 0건, 기존 브랜치 미커밋이며 상세는 `docs/sglang-44/log-integrity-results.md`다.

## 2026-12-01 — OBS-09 native JSON/handler 관측·선택 통합·소유 수집

- 공식 두 태그의 동일 `log_utils` bytes/함수 AST에 native8 exact-source/code loader를 연결했다. `request.received`의 시험 prefix rid만 별도 키 HMAC으로 기록한다. 본문·토큰·출력·message·예외 원문을 읽지 않고 정확 stdout handler의 process/level/source metadata와 CALL/RETURN/RAISE를 관측한다. 다른 handler/filter/stream에는 자격을 주지 않는다. emit 반환과 실제 전달을 구분하며 쓰기 실패 후 정상 반환도 전달 False임을 시험했다.
- 독립 session/키·폐쇄 START/MODULE/operation/emission/END parser, canonical chain과 source 재검증 취소, 전후 owned source/asset/key/process 수집과 CLI를 구현했다. 선택형 combined `/2`는 공개 17개 자산·별도 키 4개·5개 session이며 기존 기본 `/1`은 15개·키 3개다. 닫힌 로그 session은 source-only로 기동하고 다른 ASGI/privacy 관측을 보존한다. 기존 profiler/request/graph는 `/2`에서 로그 source 두 개도 요구한다.
- 직접 시험: 새 관측/recording/통합/수집·engine-neutral 104 통과(pytest 5.47초/명령 벽시계 6.54초); profiler control의 실제 collection 반환을 확인하도록 강화한 동일 6건 6 통과(1.27초/2.28초). 기존 기본 bootstrap+새 선택형 59 통과(6.32초/8.30초), 기존 제한 소비와 새 소유 수집 43 통과(11.30초, 별도 벽시계 측정 없음). 중복 합산하지 않는다. wire/CLI fixture와 log/XML은 외부 `output/sglang24-log-*-20261201*`에 보존했다. native 출력 보존은 메모리 비교이며 원본 stdout 파일 수집 실증이 아니다. 두 판본의 소유 수집/unbound wire CLI이며 OBS-09 EVD/RES/RPT 검증은 아니다.
- source gate `96c87ea4f4bbad01c03cc009a8c56360517b1c096ef43183e68347b4d7e52d08`/692 files를 검토 행과 fresh verifier로 확인했다. 원본 manifest는 외부 `output/sglang24-source-manifest-r9-20261201.json`, verifier는 `...reviewed-source-r9-20261201.json`이다. 등록된 네 고정 파일 SHA·팩·core/models/judges·생산자 등록은 그대로이며 whitespace 통과다. 작업은 기존 브랜치 미커밋이다.
- 다음은 고정 HTTP rid 7개 시험·실제 native 사건과 원본 stdout 경계/표시를 결합하고 기존 OBS-09 정책/판정에 연결하는 작업이다. 이번 관측 후보를 점검별 모드 완료로 세지 않는다. 현황 39개/21종 family, 최초 미등록 24개 중 제한 소비 15개·모드 잔여 9개, 실제 AWS/엔진/GPU 0건이다. 남은 9개와 기존 15개 핵심 관측을 먼저 구현하는 사용자 순서 및 AWS 비용 답변 대기를 유지한다. 상세는 `docs/sglang-44/log-integrity-candidate.md`다.

## 2026-12-01 — 닫힌 session의 fresh child·source-only 처리

- 사용자 후속 방침 전달을 반영했다: 남은 9개 모드와 기존 15개의 핵심 관측을 먼저 구현해 총 88개 첫 GPU 묶음 준비를 마친다. CPU는 필요한 직접 회귀로 제한하고 첫 GPU 결과 이후 실패·수정 영향 항목을 우선 재검증한다. 비용/크레딧 보호 변경이나 유료 자원 생성 승인은 없으며 해당 답변 대기를 유지한다. 다른 채팅에서 소스/Git/설정 동시 수정은 없다고 전달받았다.
- 새 readonly `sglang_sealed_session.py`를 source SHA로 고정했다. UID/0700의 session directory, NOFOLLOW/NONBLOCK의 UID/0600·빈 regular marker·전후 stat·재연 디렉터리를 확인한 경우에만 source-only observer를 쓴다. writer/새 START/요청 기록 없이 원 함수·기존 다른 wrapper를 유지하고 정확 source/code import는 계속한다. marker 확인과 native 설치 사이 seal은 한 번 재검증한다. malformed marker·다른 실패를 닫힘으로 간주하지 않는다.
- combined가 allow_sealed를 명시하고 닫힌 요청 slot의 ASGI middleware를 설치하지 않게 했다. profiler source-only는 HTTP source 확인을 유지해 다른 활성 slot을 설치한다. 원 image startup/private repr·logging-view 보호는 유지한다. standalone 기본 설치와 source-only→기본 단독 전환은 여전히 거부한다. 공개 profiler 8개(settings 포함 9개), combined 공개 15개·별도 키 3개다. 등록 SG v1/base8/launcher/projector bytes는 그대로다.
- 회귀: 초기 122 통과(20.84초). r2는 로그 40%·handle 부재·해당 Python process 부재로 완료 미확인이다. test의 native fixture 대역을 원 asset reader로 돌려놓고 mode 거부를 검사하도록 순서를 보완했다. 완료 r3 177 통과(17.17초), privacy 별도 4 통과(0.46초). marker는 virtual Linux FD metadata이며 실제 Linux 커널/엔진/spawn 시험은 아니다. 전체 suite/CPU 엔진/GPU 실행 없음.
- 변경 자산의 LIF-10·12·14·REQ-12×두 판본 CLI 8건 통과(35.19초), EVD/RES/RPT·verify·반출/복원·동일 as-of 재판정 확인. 모두 COMPLETED/EXAMPLE, binary-v1 FAIL + CONDITIONS_UNMET/INSUFFICIENT_EVIDENCE, official False이며 확인된 위반이 아니다. 원본/결과와 정확 8개 Ref는 외부 `output/sglang24-sealed-cli*20261201*`에 보존한다. 시험 수는 중복 합산하지 않는다.
- source manifest `61e037034df4e1d21bc36c75d759157b47291581b7ad779d1597f18aac4fa99f`/688개 파일과 정확 검토 행의 fresh verifier 일치(`output/sglang24-reviewed-source-r8-20261201.json`), 제품 1개 추가·6개 수정, 기존 등록 4개 SHA 불변. 상세는 `docs/sglang-44/closed-session-child-fix.md`. 44개/두 판본·제한 소비 15/잔여 모드 9와 AWS 생성 0건을 유지하며 미커밋으로 계속한다.
- 다음 OBS-09 원본 대조: 공식 두 태그에서 log_json·logger factory·request received/openai/finished 다섯 함수 AST가 동일하며 OpenAI completion/chat 입력 필드는 request_id가 아닌 rid임을 확인했다. serving_completions의 `_convert_to_internal_request`가 rid를 소비한다. 원 함수/파일 SHA는 외부 `output/sglang24-log-source-review-20261201.json`에 보존했다. 태그 정적 source 대조이며 logger/parser 실제 도달이나 새 OBS-09 실행 구현 완료가 아니다.

## 2026-12-01 — 세 요청 점검의 EVD/RES/RPT·통합 profiler/graph 연결

- LIF-10·LIF-12·REQ-12에 `request_identity_control_only` 전용 실행기를 연결했다. 고정 normal/client-close/replacement와 별도 session의 source/key/process metadata를 EVD 입력으로 만든다. private key는 public 자산·recipe·bundle에 넣지 않고 session SHA/UID/0600과 대조해 HMAC만 사용한다. native 생산자·native_lifecycle 자격은 등록하지 않았다.
- 새 candidate HTTP profile을 분리해 기존 SG native 종료/attempt gate를 유지했다. 처음 새 feature를 기존 termination gate에 연결한 회귀는 원래 gate 시험이 탐지했다. 해당 시험을 바꾸지 않고 candidate 전송과 feature만 열도록 수정했다. Windows private 읽기는 EXAMPLE I/O 대역이며 실제 Linux 권한 확인이 아니다.
- 기존 LIF-14 제어와 REQ-20 graph 보고는 명시 combined receipt에서만 추가 기동 명령을 받고 source/공개 자산/세 private key metadata를 검증한다. graph의 prepared 전후 변경도 거부한다. 기존 단독/vLLM 모드는 유지한다. core/models/judges·팩·등록 센서 bytes는 변경하지 않았다.
- 검증: 통합 소비 묶음 첫 99 통과·2 실패(18.79초)는 graph 경로에서 작동하지 않던 owner fault fixture를 수정해 17 통과(3.42초). 요청 첫 46 통과·7 실패(8.80초)는 새 fixture 폐쇄 정책/예외 타입·신규 count와 기존 전송 gate 회귀를 고쳐 53 통과(9.55초). 최종 직접 요청/기존 retry 30 통과(5.12초), 기존 종료/attempt의 잘못된 envelope·다른 profile 거부 30 통과(12.51초). 중복 합산 안 함. CPU 엔진·전체 suite·GPU 실행 없음.
- 두 판본×세 점검 CLI 6건 통과(41.95초): EVD status COMPLETED/EXAMPLE, 직접 security UNKNOWN, binary-v1 RES FAIL + CONDITIONS_UNMET/INSUFFICIENT_EVIDENCE, RPT official False. 이는 확인된 위반이 아니다. 반출/복원·동일 as-of 재판정·추가 HTTP 없음·세 private 키 값의 bundle 부재를 assert했다. 원본/보고서/bundle/restored store는 외부 `output/sglang24-request-cli-r1-fixtures-20261201/`, 정확 여섯 Ref는 `...request-cli-result-refs-20261201.json`에 보존한다.
- 현황 재생성: 정적 family 39개/21종, 최초 미등록 24개 중 제한 소비 15개/점검별 모드 잔여 9개다. 남은 모드는 LIF-07, OBS-04·05·09, PLT-07, REQ-05·08, SUP-08·13. 제한 소비 15개도 핵심 native 증거·실제 실증이 남아 있다. source 검토상 seal 뒤 fresh child가 닫힌 session 설치 거부로 실패할 수 있어 다음에는 활성 slot/privacy를 보존하며 건너뛰는 처리를 우선 보완한다. 실제 AWS 사용 전 검증 조건이다.
- 상세는 `docs/sglang-44/request-control-results.md`, 최신 matrix는 `docs/sglang-44/implementation-matrix.json/.md`다. 전체 44개 범위·두 판본을 유지하며 비용 답변 대기/AWS 생성 0건, 현재 브랜치 미커밋으로 계속한다.
- 소스 고정: 제품 4개 추가·10개 수정이며 manifest `f4eaad7ce63272073fcfb3c611660881959985b06aa0ccc9b5d37be288c9ed7b`/687개 파일과 정확 검토 행의 fresh verifier가 일치한다(`output/sglang24-reviewed-source-r7-20261201.json`). 등록 SG v1 센서·projector·launcher와 native8 네 SHA는 그대로다. core/models/judges·팩 diff 없음, whitespace check 통과. runtime/GPU 자격은 승인하지 않는다.

## 2026-12-01 — 통합 bootstrap·독립 요청 session·소유 수집 CLI

- profiler와 LIF-10/LIF-12/REQ-12 identity 후보를 같은 기동에 설치하는 자산·bootstrap을 추가했다. 공개 14개 자산과 별도 키 3개, 서로 다른 네 session, 요청별 prefix/키/디렉터리다. source/code loader가 vendor 모듈을 한 번만 실행하고 각 private 관측기를 연결한다. 기존 private finder들만 교체하며 vendor/privacy finder 순서를 보존한다. 시작한 HTTP app·미설치 middleware·source pin 충돌은 owned startup을 거부한다.
- slot 별 prefix에서만 metadata를 기록한다. 한 session seal 뒤에도 나머지 session과 native 함수는 계속 동작한다. 원 app/native 결과·예외·ASGI callback은 보존한다. standalone identity receipt는 slot을 포함하는 /2다. 새 통합 기동/수집의 EXAMPLE 증거이며 실제 Linux/엔진/GPU 자격은 아니다.
- 고정 reader/metadata framing을 재사용해 전후 source/공개 자산/비공개 키 SHA·size·readonly·UID/0600(키)와 owner/process 결합을 검사한다. 원 키·base64·stderr는 결과에서 배제한다. `combined-session`은 새 owned Linux private 출력만, `collect-request-identity`는 선택 session read/명시 seal만 수행한다. source/asset/key/runtime 미검증을 PASS로 만들지 않는다.
- 검증: 통합 기동 86 통과(4.46초), 수집+기존 profiler/control/graph 186 통과(30.74초). CLI 첫 묶음 62 통과·2 실패(9.94초)는 JSON 재로딩에서 asset 목록 순서에 따라 reader SHA가 바뀌는 제품 결함이었다. 정렬 및 재로딩 동일성 assert로 수정하고 64 통과(34.17초). 두 child hook의 원 startup 보존/실패 종료와 기동 37 통과(5.30초). 양쪽 CLI 원본/결과 보존 2 통과(3.16초). 중복 합산 안 함. 원 로그·EXAMPLE capture/wire/receipt/collection은 외부 `output/sglang24-combined-*20261201*`에 보존한다.
- 기존 profiler 7개 자산 bytes는 helper 추출 전후 두 판본 모두 같았다. core/models/judges 및 등록 SG v1/native8 경로를 변경하지 않았다. 전체 suite·CPU 엔진·GPU·실제 Linux mount/spawn 실증은 실행 안 함. Windows에서 private export 생성 전 거부를 확인했고 Linux positive 경로는 CI/원격 검증 대상이다.
- 상세/다음 단계는 `docs/sglang-44/combined-bootstrap.md`다. 점검별 정책/trial·EVD/RES/RPT와 실제 종료/retry/output/GPU, 기존 profiler/graph의 combined receipt 연결은 남는다. family 36개/20종, 제한 소비 12개/점검별 잔여 12개와 AWS 생성 0건을 유지한다. 비용 기준 답변 대기이며 현재 브랜치 미커밋으로 계속한다.
- 소스 고정: 새 제품 파일 4개·기존 10개 변경을 검토했고 manifest `60e667bed76e6051cfd7f41886624df7ac8ffcd2419a6e07614994ea0e2284f9`/683개 파일과 정확 검토 행의 fresh verifier가 일치한다(`output/sglang24-reviewed-source-r6-20261201.json`). 등록 SG v1 센서·projector·launcher와 native8 네 SHA는 이전과 같고 whitespace check 통과. runtime/GPU 승인은 아니다.

## 2026-12-01 — 요청 할당 연결 후보·세션 HMAC·폐쇄 wire 검증

- LIF-10·LIF-12·REQ-12의 공통 선행 후보를 추가했다. 공식 두 태그의 tokenizer `_init_req_state`·abort·실패 해제·출력 처리 함수 AST가 동일함을 확인했다. 원 함수/파일 SHA/AST SHA는 외부 `output/sglang24-request-source-review-20261201.json`에 보존한다. 실제 설치 bytes 자격은 아니다.
- 새 `sglang_request_identity_sensor.py`는 immutable native8 source/code loader와 writer를 별도 module로 재사용하고 동기 상태 할당만 감싼다. 서로 다른 HMAC domain의 외부/내부 요청·invocation·owner, 정확 scope 객체 결합, 상태 존재 False→True만 기록한다. 본문·출력·property·예외 문구를 읽거나 기록하지 않는다. app/native 반환·예외·cancel·ASGI callback 횟수와 원 메시지를 보존한다.
- private preparation에서 public assets와 private key bytes를 분리했다. receipt에는 key SHA만 담고 public assets에는 키를 넣지 않는다. 새 폐쇄 wire parser는 원본 hash chain·source·settings·sensor·key·호출 쌍·ASGI 구간을 검사한다. `request-identity-recording` CLI는 DECLARED 로컬 검토이며 EVD/RES/RPT가 아니다. worker/output/GPU/full scope와 native 등록은 False다.
- 직접 회귀: 첫 센서 묶음 77 통과·2 실패(4.30초)는 builtin member `__dict__` descriptor 거부 결함을 수정해 79 통과(4.48초). property는 계속 거부한다. wire/준비 50 통과(22.82초), 최종 병렬 동일 헤더·CLI·campaign·기존 등록·아키텍처 91 통과(7.71초). 원 로그와 EXAMPLE fixture는 외부 `output/sglang24-identity-*20261201*`에 보존한다. 엔진·GPU·전체 suite·실제 Linux private mount 시험은 하지 않았다.
- 상세 경계와 다음 연결은 `docs/sglang-44/request-identity-candidate.md`다. 단일 기동/spawn·점검별 수집 구간·소유 process/source·retry/output/GPU 증거 연결 전이므로 제한 소비 12개/점검별 잔여 12개, 정적 family 36개/20종을 유지한다. AWS 비용 기준은 답변 대기이며 자원 생성 없음. 현재 브랜치에서 미커밋으로 계속한다.
- 소스 고정: 직전 manifest 대비 새 adapter 세 파일만 추가했다. `f03f3f6c32e163598b99995dfacf0335906b8d4f8a4edf8f9acf566d1e9940af`/679개 파일의 검토 행과 fresh verifier를 통과했다(`output/sglang24-reviewed-source-r5-20261201.json`). 기존 SG v1 센서·projector·launcher와 native8 네 파일의 SHA는 그대로다. whitespace check 통과. 이 검토는 runtime/GPU 자격 승인이 아니다.

## 2026-12-01 — LIF-14 전용 정상 제어·소유 수집·CLI 보고 경로 연결

- 최초 미등록 24개 중 제한 소비 경로는 12개, 점검별 구현 잔여는 12개다. 정적 family 조회는 36개/20종이며 미조회는 8개/4종이다. LIF-14도 backend/trace/GPU 종료·API→worker 인과·중지 오류 주입/복구가 남아 있어 전체 점검 완료/AWS GPU 실증은 계속 0건이다. 대조표 JSON/문서와 개발계획서를 같은 값으로 갱신했다.
- 수집기: 고정 profiler settings/session/SEALED/최대 16개 private 기록만 읽는 import-free reader와 공통 owned collector를 추가했다. 설치 source 7개·bootstrap 자산 7개·동일 Pod/컨테이너를 전후 대조하고, fd/owner/bytes/hash-chain/현재 process/clock를 각각 검사한다. raw/base64 원본을 투영에 남기지 않는다. 모의 수집 EXAMPLE, 실제 metadata라도 미등록 후보이므로 DECLARED 상한이다. `collect-profiler --seal`은 관측기 파일만 닫으며 native profiler API를 호출하지 않는다.
- 실행기: 정상 모드와 전용 소유 선언·현재 ENV/target/prepared/time pin이 맞을 때만 짧은 정상 요청/시작/종료/다음 시작의 고정 순서를 허용한다. private trace root와 새 session 경로 선행 조건을 확인하고 GPU activity만 요청한다. API 응답과 후보 state flag를 실제 backend 종료로 해석하지 않는다. normal-only factory/data만 등록했으며 native 공통 생산자·기존 SG v1/base8 bytes는 그대로다. generic runtime의 기존 vLLM 기본 경로도 유지한다.
- 실행 결합: LIF-14 정상 모드는 선언 JSON hash를 계산하고 provider가 현재 자산을 별도 검증한다. 기업 POL에는 기존 결정값만 남고 ENV/target/prepared/time은 실제 `effective_values` 경로가 계산한다. 캠페인 도구도 제한 모드를 check_config에 연결하고 side의 명시 모드와 충돌하면 거부한다. 44개 선택/미지원 행을 줄이지 않는다.
- 검증: collector 28건 통과(5.77초), CLI/origin 2건 통과(2.39초), 정상 제어·판정 14건 통과(3.71초). 기존 vLLM 제어/아키텍처/캠페인 포함 관련 묶음 130건 통과(13.43초). 두 판본 CLI SELECT→RUN→JUDGE→RPT→verify→bundle 반출/복원→동일 as-of 재판정 2건 통과(12.63초). 원 로그/EXAMPLE EVD·RES·RPT는 상위 output/sglang24-profiler-*에 보존한다. 미존재 binding 함수 import 및 재판정 시각 고정 누락이라는 새 시험 오류를 고쳤으며 제품 기대값/기존 assert/skip을 완화하지 않았다.
- 실제 CLI `binary-v1` RES는 FAIL과 `CONDITIONS_UNMET/INSUFFICIENT_EVIDENCE` 태그를 유지한다. 직접 rule_table UNKNOWN과 미수집·미시도의 최종 표현으로, 실제 보안 위반 확인이나 PASS가 아니다. 비용/크레딧 규칙 답변을 기다리고 있으며 AWS 생성/기동을 하지 않았다.
- 최종 태그를 직접 assert한 두 판본 CLI 재검증 2건도 통과(13.34초, `output/sglang24-profiler-cli-tags-20261130.log`)했다. 마지막 diff whitespace 검사와 fresh 676개 source verifier도 통과했다. 이 수치는 앞선 시험과 중복되므로 합산하지 않는다.
- Linux fixed reader의 별도 stdlib/kernel 검사는 WSL service 0x8007274c 연결 오류로 결과 JSON을 확보하지 못했다. 테스트 driver/fixture/source와 원 로그를 외부 output에 보존했다. 실제 Linux fd/private mount와 GPU 확인은 AWS/CI 대상이며 운영자 WSL 서비스나 기존 자원을 재시작하지 않았다.
- 소스: manifest `1694b97b3fe1316ca4ed919b845d6ea0a79a217f34624491c5f88c8a97bbe5f4`/676개 파일과 정확 검토 행 후 fresh verifier 통과. 변경 10개 경로를 검토했고 core/models/judges·등록 SG v1/launcher/base8 bytes는 유지했다. 기준 a11caf16의 `codex/sglang-44-aws-20261130`, 현재 미커밋이다. 다음은 LIF-10·12/REQ-12의 실제 요청/종료/재시도 결합과 나머지 미이식 경로다.

## 2026-11-30 — profiler wire·AWS 생성안과 비용 조건 확인

- 후보 profiler에 독립 session settings와 현재 asset receipt 검증, 폐쇄 hash-chain/parser와 CALL/RETURN/RAISE 투영을 추가했다. source/point/seq/clock/설정/observer 불일치는 거부한다. 실제 수집 종료·물리 process·GPU 자격은 계속 False다. 직접 parser/campaign 38건 통과(3.02초). `profiler-session`과 unbound `profiler-recording` 진단 CLI를 제공하며 제품 EVD/RES/RPT로 변환하지 않는다.
- 현재 제품 manifest는 `5b2827142ccd59716ef8f12e852657a847698888ab3e44a69326edb857bd18a3`/670개 파일이다. r2 이후 변경은 profiler 준비/새 parser 두 경로이며, 정확 검토 receipt 후 fresh verifier 통과했다. 원본 `output/sglang24-reviewed-source-r3-20261130.json`.
- AWS read-only API로 서울 g5.2xlarge(A10G 1·8vCPU·32GiB), Amazon Ubuntu 22.04 GPU base AMI, 2a/2c/2d 제공, gp3·IPv4 단가와 기존 SSM profile 범위를 확인했다. 서버1/200GiB/2시간 기본 추정 $3.04, 제안 총한도 $6의 미승인 draft를 `tools.sglang_aws_plan`으로 생성했다. source pin·stale price/잘못된 범위 거부·기존 runner 연결 9건 통과(2.21초). 원본 draft/현재 식별자는 상위 private output에만 둔다. 상세 [생성안](docs/sglang-44/aws-testbed-plan.md).
- 실제 잔여 credit이 기존 $5 보존 기준에 못 미쳐 현재 guard는 실행을 거부한다. 구체 금융 상태는 private observation에 보존한다. 사용자에게 신규 유료 세션의 비용/보존 기준을 확인했고 답변 전에는 보호 규칙 변경이나 자원 생성 없이 개발을 계속한다. 과거 승인·기한은 재사용하지 않는다.
- 24개 중 제한 소비 경로 11개/점검별 구현 잔여 13개, AWS GPU·전체 점검 완료 0건 상태는 유지한다. 실제 owned sealed 수집·판정과 나머지 native/입력/공급/egress 구현이 남았다. 브랜치는 같고 미커밋이다.

## 2026-11-30 — source-bound graph 보고·profiler 기동 연결 및 AWS 할당량 확정

- 현재 정적 조회는 44개 중 35개/19종이며 미조회는 9개/5종이다. 최초 미등록 24개 중 제한된 소비 경로 11개를 두 판본 EXAMPLE로 직접 검증했고, 점검별 실행 구현은 13개 남는다. 11개도 독립 사건·native 소비 등 미수집 범위가 있어 전체 점검 완료/AWS GPU 실증 수는 0건이다. 현황 JSON/표·작업 계획서를 같은 값으로 갱신했다.
- snapshot: OBS-01·11/PLT-02·12의 정상/부재 소비 14건 통과(8.60초). 부재를 null/collected=False로 보존하며 API/독립 자극을 발행했다고 표시하지 않는다.
- REQ-20: SGLang의 첫 기동 정상 target decode/full capture 로그 쌍과 정확 설치 source를 전후 대조하는 소비자를 연결했다. 소유 Pod/기동창/고정 prefix/launch 인수/source hash가 달라지면 보고를 버린다. actual GPU capture/replay/buffer 수명은 항상 미검증이며 judge UNKNOWN을 유지한다. 기존 vLLM 경로·아키텍처 포함 106건 통과(14.70초).
- profiler: 기존 immutable SG v1/base8/launcher bytes를 보존하고, 후보 private bootstrap·명시 same-process launch·자식 sitecustomize를 추가했다. 기존 image sitecustomize를 먼저 실행하고 hook 실패는 고정 진단 후 exit 78로 시작을 차단한다. 별도 profiler settings/session을 사용한다. 24건 통과(22.48초). readonly mount의 정확 7개 자산을 source reader와 같은 owner로 전후 확인해야 REQ-20이 이 launcher를 수용한다. 92건 중 90통과/2실패(22.15초)는 공유 EXAMPLE fixture의 mount 재작성으로, 보완한 직접 8건 모두 통과(3.98초). 실제 Linux child startup·private sink·trace 종료·GPU는 미확인이다.
- 후보 export: 두 판본을 새 `output/sglang24-profiler-candidate-0522-r2-20261130` / `...0523-r2...`에 각각 7개 파일로 내보냈다. 이전 4개 자산 export를 덮어쓰지 않았다. manifest는 후보/미등록/GPU 미실행을 유지한다. LIF-14 실행기·공통 입력 생산자 등록은 하지 않았다.
- AWS: 사용자는 GPU 서버가 아닌 할당량을 확보했고 서버 생성이 필요하다고 확인했다. 서울 EC2 인스턴스 없음, G/VT On-Demand 48 vCPU(사용 0), Spot 0(사용 0)을 실제 콘솔에서 확인했다. 자원 생성/과금은 하지 않았다. 신규 서버·접속/현재 단가/시간·비용 한도와 정리 대상은 실행 전 구체화한다.
- 이미지: Docker Hub 공식 0.5.22/0.5.23 Linux/amd64 manifest를 공개 metadata로 고정했다. 각각 `5fc09edb...` / `f7876bef...`, 압축 layer 합계 15,617,393,790 / 16,111,480,510 bytes다. image label commit은 공식 peeled tag와 일치하지만 설치 source 검증은 아니다. metadata reader의 플랫폼/크기/digest/tag 계약 11건 통과(4.22초). 원본 lock과 당시 reader bytes를 외부 output에 보존했으며 레이어는 받지 않았다.
- 소스: 후보 29/30개, manifest `cdce83bc66413b76d5663d138ea34351be9fe73e9850bbb1165c380d49b83633`/669개 파일을 재생성하고 변경 12개 경로를 검토했다. 정확 검토 receipt 후 fresh verifier 통과. core/models/judges·등록 SG v1/base8/launcher bytes는 변경하지 않았다. CPU 엔진·전체 suite 실행 없음. 원 로그 `output/sglang24-*.log`, gate 원본 `sglang24-reviewed-source-r2-20261130.json`.
- 계속할 일: profiler의 실제 sealed 수집/투영/판정, 초기화·종료·재시도, 모델/입력/코드 선택·sandbox·egress와 snapshot 독립 사건 생산자를 연결한다. AWS 실제 설치와 44×2 EVD→RES→RPT 실증은 남아 있다. 브랜치는 `codex/sglang-44-aws-20261130`, 기준 a11caf16, 현재 미커밋이다.

## 2026-11-30 — 최초 미등록 24개 소비자 연결 및 profiler 후보

- 사용자 지시: 미등록 24개도 전부 개발하고 결과 확인까지 계속한다. 44개/두 판본 목표를 유지하며 등록 수를 완료 수로 사용하지 않는다. 상세 상태는 `docs/sglang-44/unregistered-24-progress.md`다.
- 구현: record/log/IPC 소비자, REQ-09 tokenizer-issued ID 정상 입력, REQ-07·SUP-03 고정 template 입력, REQ-06 소유 Responses 효과를 SGLang provider에 연결했다. tokenizer 최대 길이와 서버 context를 분리하고, chat choice 내부 prompt IDs·로그 `rid`/접두부·판본별 Responses 소스 주장을 읽는다. 미이식 native 모드는 요청 전에 거부한다.
- 범위: 정적 조회는 34개/18종, 미조회 10개/6종이다. 최초 미등록 24개 중 제한된 소비 경로 10개, 점검별 구현 잔여 14개다. 그 10개 중 snapshot/IPC 4개의 SGLang 직접 검증과 실제 사건 생산자는 아직 남는다. 전체 점검 완료/GPU 실측은 0건이다.
- native 후보: SG profiler의 7개 함수에 source/code loader와 bool/존재 여부만 기록하는 후보를 추가했다. 불일치/누락에서 native 코드는 그대로 실행하며 정상 반환·예외·cancel을 보존한다. 실제 GPU 수집 종료·자원 반환은 미검증이다. 후보 4개 자산을 두 판본별로 `output/sglang24-profiler-candidate-0522-20261130`, `...0523...`에 내보냈다. 동일/자식 process launch·수집·판정 연결과 실제 설치 대조 전이므로 실행기/공통 생산자로 등록하지 않았다. 기존 SG v1/base8 bytes는 그대로다.
- 검증: 직접 묶음 125건에서 123 통과·2 실패(pytest 37.98초/부모 41.00초). 호환성 회귀를 수정하고 관련 2건 재검증 통과(12.85초). 나머지 symlink 권한 실패는 별도 `a11caf16` 원본 worktree에서도 동일 WinError 1314로 재현(22.96초); gate/assert/skip 변경 없음. 새 profiler 후보/자산 12건 통과(3.97초, EXAMPLE). 실제 엔진·GPU·전체 suite는 실행하지 않았다. 원 로그는 저장소 바깥 상위 `output/sglang*.log`에 보존한다.
- 소스: 공식 태그 후보 27/28개, manifest `dcf039137df541930b86adaf9d7268a16b4d14bd2156db2ceb717544ba566832`/665개 파일과 정확 검토 행을 갱신하고 verifier 통과. core/models/judges와 기존 등록 SG 관측기 bytes는 변경하지 않았다.
- 계속할 일: 남은 snapshot/IPC 직접 경로와 사건 생산, native 초기화/취소/재시도/profiler/graph, 모델·입력·코드 선택·sandbox·송신/egress를 연결한다. AWS 대상/접속·실제 설치/비용 확정 및 44×2 EVD→RES→RPT 실증은 남아 있다. 현재 브랜치에서 미커밋 상태로 계속 개발한다.

## 2026-11-30 — SGLang 정상 실행·설치 소스 수집 연결

- 한 일: 두 판본의 LIF-03 정상 요청 지연, LIF-04 JSON/SSE와 소유 컨테이너 cgroup 메모리, REQ-10 정상 sampling, OBS-02 Pod/readiness 대응을 기존 실행기·관측·수집 경로에 연결했다. 정상 completion 전용 1-token 계약을 추가하고 native 입력·전체 stream/state/sampling 모드는 계속 거부한다. vLLM 경로의 기존 계약과 source gate는 유지하며 변경 bytes는 새 manifest로 고정한다.
- 소스 수집: 공식 0.5.22(`baa9befa…`)·0.5.23(`297e54fd…`) 태그에서 16개 파일씩 source 후보를 고정했다. `collectors/installed_sources.py`와 `tools.sglang_campaign collect-installed`는 소유 컨테이너를 전후 대조하고 설치 bytes를 비교한다. SGLang import/기동·native 자격·GPU 실증·PASS는 부여하지 않는다. reader는 venv·literal .pth·PEP 660의 로컬 editable metadata를 실행 없이 읽는다.
- 현황: 44개/24종 중 양쪽 registry 경로가 16개/8종에서 20개/11종으로 늘었다. 미등록은 24개/13종이다. 새 4개는 정상 관측 범위이며 native 예산·worker 상태·sampling 소비·전체 보안 판정을 입증한 수가 아니다. 대조표와 개발계획서를 갱신했다.
- 테스트 결과: SGLang 소비자/전송/소스 수집과 기존 campaign·OpenAI 어댑터·엔진 중립 직접 회귀 70개 통과(pytest 66.51초). editable reader 보완 뒤 소스 수집 회귀 13개 재확인 통과(5.63초; 앞 70개와 중복 포함). 실제 HTTP/SSE collector와 바인딩을 EXAMPLE로 실행했으며 엔진·GPU는 실행하지 않았다. 기존 LIF-04 확장 회귀에서는 84개 통과·3개 실패가 있었고, 실패는 Windows symlink 권한 및 비ASCII Windows 경로의 ASCII cgroup fixture 문제다. 시험을 제외하거나 조건을 완화하지 않았으며 Linux CI/AWS 확인을 남긴다.
- 소스 목록: manifest `883978e1…`와 정확 검토 행을 갱신한다. 새 경로의 전송/reader 변경을 과거 native 생산자 자격으로 이월하지 않는다.
- 다음 단계: 설치 이미지 수집 결과로 정확 소스·기동 경로를 확정하고 요청 취소/초기화/공급물 관측을 연결한다. 현재 44개 GPU 일괄·원본 RPT는 미실행이다.

## 2026-11-30 — SGLang 44개 AWS 개발 착수

- 한 일: main a11caf16에서 `codex/sglang-44-aws-20261130` 분기. 이번 SGLang 범위 44개와 AWS 일괄→결과→수정 라운드의 개발계획서, 전체 구현 대조표(JSON/Markdown), 범위/판본 데이터와 설정·inventory·결과 분류 도구를 추가했다. vLLM의 기존 49개 범위는 유지한다.
- 확인: 44개가 24종 실행기를 공유한다. 착수 전 공통 경로는 15개/7종이고 29개/17종은 미등록이었다. REQ-13의 bounded 응답 소비자를 SGLang 두 판본에 연결한 뒤 16개/8종 경로, 미등록 28개/16종이다. 경로 등록은 실증 완료가 아니며 공급·기동 경로에는 vLLM 전용 소스 검증도 남아 있다. native gate를 일괄 완화하지 않았다.
- 테스트 결과: Windows CPython 3.12.3에서 새 SGLang scope/등록/fallback 방지/결과 분류/실제 HTTP 계약 요청/실행 없는 editable 이미지 경로 탐색, 기존 campaign·OpenAI 어댑터·엔진 중립 회귀 45개 통과(pytest 8.20초). 앞선 넓은 직접 회귀의 기존 Gateway 사전 검사 7건은 Windows에 없는 `os.O_NOFOLLOW`에서 실패했으며 Linux CI/AWS에서 확인한다. 전체 suite나 GPU 실측 통과로 표시하지 않는다.
- 소스 목록: 변경은 provider·profile·import-free 설치 inventory 자산 3개다. 기존 catalog 바이트/줄바꿈을 보존해 갱신했고 manifest `33879840…`에 사용자 결정 5의 작성자 검토 행을 추가했다. 이 기록은 GPU 생산자 자격이 아니다.
- 다음 단계: 실제 이미지 설치 bytes·기동 전 센서 묶음과 SGLang native/공급/기록 adapter를 구현하고 44개 두 판본 일괄에서 88행의 원본 실행·증거·판정을 받는다. 첫 AWS 결과로 일정(초기 추정 12~21작업일)을 재산정한다.
- 막힌 것: 사용자 지정 서울 EC2 콘솔에는 인스턴스 없음이 표시됐다. 실행 대상·접속/할당량·모델과 신규 생성이 필요한 경우 실제 비용·기한을 확정해야 한다. 신규 AWS 자원·GPU·전체 44개 실행은 하지 않았다.

## 2026-11-30 — LIF-12 엔진 관측 경로(재시도 미발생)

- 결정: LIF-12를 엔진 관측으로 판정까지 연결한다(DECISIONS 2026-11-30).
- 한 일: `KubernetesRetryNonoccurrenceExecutor`(REQ-12 절차 재사용, `activation_*` 관측 생성), `project_attempts`의 사례별 일치 행(`match_rows`), `_consumer` 분기, run binding 1단계만 쓰는 분기(`RUN_BINDING_LIF12_NONOCCURRENCE_SCOPE_INVALID`), 설정 위치 검증(`RETRY_NONOCCURRENCE_SCOPE_INVALID`), 일괄 설정 기본값과 운영자 선언(`prepared`만). 시험 `tests/test_retry_nonoccurrence.py`. 소스 목록·검토 기록을 다시 만들었다.
- 테스트 결과: 로컬 실행 없음. PR CI로 확인한다.
- 다음 단계: 경로 대조표에서 LIF-12가 `prepared` 선언만 남는지 확인, AWS 일괄에서 실측.
- 막힌 것: 없음. /28 프로필은 외부 ID로만 행을 고르므로 사례가 아니라 외부 ID 단위로 센다.

## 2026-11-30 — 한 번 기동 범위 정리(49개, L4 47개)

- 결정: 판본마다 엔진 한 번 기동. 재기동·재배포·별도 기동이 본질인 10개와, 공급물을 바꿔 다시 기동하는 대조 분기에 판정이 달린 공급 기동 5개를 범위에서 뺐다(DECISIONS 2026-11-30). REQ-14·16은 범위에 남고 GPU 여러 장 일괄에서 실행한다.
- 한 일: `campaign_config`에 `RESTART_REQUIRED_CHECKS`, `UPDATE_SCOPE_EXCLUDED`, `SUPPLY_REBOOT_CHECKS`, `campaign_checks`(49)를 두고 `SINGLE_GPU_EXCLUDED`를 REQ-14·16으로 줄였다(`single_gpu_checks` 47). 대조표 시험 기대값과 `update/CLAUDE.md`·`AGENTS.md` 5절을 함께 고쳤다. 세대 전환 설계 PR #315는 닫았다.
- 테스트 결과: 로컬 실행 없음. PR CI로 확인한다.
- 조사 결과: 공급 기동 5개는 정상 모드를 만들어도 판정 규칙상 항상 UNKNOWN이라 만들지 않았다.
- 다음 단계: 47개 일괄로 경로 대조표 재확인, 비용 승인 뒤 AWS 실행.

## 2026-11-30 — Gateway 관련 5개 runtime 담당, update 범위 64개

- 결정: REQ-04, REQ-15, PLT-10, PLT-11, OBS-06은 runtime 솔루션이 맡는다(DECISIONS 2026-11-30, 같은 날 "Gateway 배포 추진"을 대체). update 범위 64개, 단일 GPU 일괄 58개.
- 한 일: `campaign_config.RUNTIME_OWNED_CHECKS`로 일괄 선택에서 뺐다. 정책 결정 연쇄에 11-30 보정(`docs/dev-1/mvp-enterprise-policy-20261130.json`, REQ-06 `stored_origins = ["direct"]`)을 더하고, 조합 함수가 문서마다 앞 문서의 바이트 해시와 팩 Ref를 확인한다. `update/CLAUDE.md`·`AGENTS.md` 5절을 64개 기준으로 함께 고쳤다. 더는 현행이 아닌 Gateway 요구사항 문서는 지웠다(요점은 DECISIONS).
- 테스트 결과: 로컬 실행 없음. 대조표 시험의 선택 수(58)와 REQ-06 정책값은 PR CI로 확인한다.
- 다음 단계: REQ-02 엔진 직통 경로 기록 생산자. 팩 퇴역 시점과 OBS-06의 runtime 담당 여부는 열린 질문이다.

## 2026-11-30 — AWS 실측 준비: 시나리오·센서 목록·준비 파일 연결

- 한 일: 조립 도구에 세 가지를 더했다.
  - `--declare-scenarios DIR`: LIF-07·09 시나리오 선언 파일을 판본별로 쓴다. 내용은 점검 정의와 그 판본 ENV Ref이고 `observed: false`다. 결합 계산은 이 파일을 해시만 한다. 운영자가 이미 선언한 판본은 건드리지 않는다.
  - `--check-fragment CHECK:[SIDE=]PATH`: 점검 하나짜리 생성 도구 출력(예: `gpu_a_run_inputs`의 LIF-13·REQ-17 `[engine_sensor]`)을 그 점검의 `check_config`로 옮겨 합친다. 소유 대상을 바꾸려 하면 거부한다. 엔진 Pod 하나에 콜백 세션 하나이므로, 판본마다 엔진 센서 점검들의 `prepared`가 다르면 `CAMPAIGN_ENGINE_SENSOR_PREPARED_DIVERGES`로 멈춘다.
  - `--prepared CHECK:[SIDE=]PATH`: LIF-10·14처럼 준비 파일 하나만 필요한 점검을 같은 합치기 경로로 넣는다.
- 결정: Gateway 기록이 필요한 7개 점검은 runtime Gateway 배포로 추진한다(DECISIONS 2026-11-30).
- 테스트 결과: 로컬 실행 없음. `tests/test_campaign_config.py` 추가 사례는 PR CI로 확인한다.
- 다음 단계: runtime Gateway의 현재 기록 능력과 guard 요구를 대조해 runtime 쪽 요구사항을 정리한다.

## 2026-11-30 — AWS 실측 준비 1단계: 생성 도구 출력의 일괄 설정 연결

- 배경: 입력 생성 도구(`supply_lab`, `obs11_capture`, `engine_sensor_pair_inputs`, `mvp_metadata_wiring` 등)는 각자 판본 하나짜리 audit 설정이나 자기 `allowed_checks`를 쓴다. 그대로 쓰면 AWS에서 다시 점검별 실행 경로가 된다. 입력을 만드는 도구가 아예 없는 점검(OBS-06, REQ-02 GPU, REQ-04, REQ-06, PLT-10·11 발급 사건, LIF-07·09 시나리오, LIF-05·06·16 세대 선택, LIF-13 센서 목록)도 확인했다.
- 한 일: `campaign_config.merge_fragments`와 `--fragment [SIDE=]PATH`를 추가했다. guard TOML/JSON(판본 하나 또는 `sides`)과 J02 명세 조각(YAML/JSON)을 받아 일괄 설정의 판본별 `check_config`·`run_binding`·실행기 설정으로 합친다. 조각의 `allowed_checks`·`audit`·`update` 같은 실행 범위 키는 버리고 보고한다. 일괄 설정이 이미 정한 대상·검토 모드나 앞선 조각과 다른 값은 거부한다.
- 테스트 결과: 로컬 실행 없음. `tests/test_campaign_config.py`(실제 생성 도구 출력 모양 3종, 충돌, 범위 키 제거, 선언 목록 감소)는 PR CI로 확인한다.
- 다음 단계: 입력 생성 도구가 없는 점검을 단기 구현 가능과 구조상 UNKNOWN으로 나눈다. 그 뒤 비용 승인을 받아 AWS에서 같은 일괄 설정으로 실행한다.

## 2026-11-30 — 대조표 2판 분석과 운영자 선언 목록 확장

- 2판 결과(#311 CI): 126행 중 66행(33개 점검)이 실행기에 도달했고 일괄 자체의 중단은 0건이다. 남은 30개 점검은 다음과 같다.
  - 운영자 실행 결합 선언 없음(`RUN_BINDING_CONFIG_INVALID`) 14개: LIF-02, LIF-12, OBS-01, OBS-06, OBS-11, PLT-03, PLT-05, PLT-10, PLT-11, REQ-02, REQ-04, REQ-06, SUP-15, SUP-16
  - 실행기 파일 필드 없음(일반 사유 `RUN_BINDING_UNAVAILABLE`) 6개: LIF-13, LIF-14, REQ-15, REQ-17, REQ-18, REQ-19
  - 세대 목록 고정 3개: LIF-05, LIF-06, LIF-16
  - 초기화 준비 파일 2개: LIF-07, LIF-09
  - 실행 시점 규칙만 있는 정책값 2개: PLT-12, REQ-05
  - 고정 자료 한계 3개: LIF-10(`prepared` 없음), PLT-07(Cilium 대상 정보), PLT-08(가짜 PLT-01 증거)
- 한 일: 운영자 선언 목록이 실행 결합 키뿐 아니라 결합 계산이 읽는 실행기 파일 필드(`prepared`, `manifest`, `normal.target` 등)까지 판본별로 보여 준다. 일반 결합 사유로 멈춘 점검이 이 목록으로 설명되지 않으면 대조표 시험이 실패한다. 진단 코드를 바꾸는 제품 변경은 기존 시험 계약(SUP-15 준비 누락 등) 때문에 하지 않았다.
- 테스트 결과: 로컬 실행 없음. 요약 jq 식만 2판 대조표 파일로 확인했다.

## 2026-11-30 — 경로 대조표 2판: 기업 정책값과 운영자 선언 목록

- 1판 결과(#310 CI): 126행 중 26행이 실행기에 도달했고 일괄 자체의 중단은 0건이었다. 실행기 전 중단 100행은 `NO_POLICY_VALUE` 80행(시험 정책에 6개 점검 값만 있음), `RUN_BINDING_CONFIG_INVALID` 10행(OBS-06·REQ-02·REQ-04·SUP-15·SUP-16), `RUN_BINDING_TRANSITION_GENERATIONS_UNAVAILABLE` 6행(LIF-05·06·16), `RUN_BINDING_UNAVAILABLE` 4행(REQ-18·19)이다.
- 한 일: 대조표가 확정된 기업 정책 결정 연쇄(11-16 원문 + 11-18 보정, 실행 시점 규칙 키 제외)를 써서 정책 검사 뒤 경로까지 보이게 했다. 단일 GPU 일괄 정책과 같은 규칙을 `campaign_config.enterprise_policy_values`로 옮겨 도구와 대조표가 함께 쓴다. 첫 시도는 11-16 문서의 실행 시점 규칙(REQ-05 `selected_model_grants`)까지 넣어 형식 오류로 실패했다. 행마다 실행기를 적고, `run_binding.config_keys` 기준 운영자가 판본별로 선언해야 할 키를 `operator_declarations`로 남긴다. 조립 도구도 빠진 선언을 출력한다.
- 테스트 결과: 로컬 실행 없음. 요약 jq 식은 1판 대조표 파일로 확인했다. PR CI로 2판 대조표를 만든다.
- 다음 단계: 2판에서 정책 검사 뒤 멈추는 점검을 경로 문제와 입력 문제로 나눠 고친다.

## 2026-11-30 — 63개 일괄 설정 조립과 경로 대조표

- 한 일: 저장소에 63개 전체 일괄 설정을 만드는 도구가 없고 GPU 도구는 점검별(`allowed_checks = [하나]`) 실행만 해서, 측정 경로와 일괄 경로가 갈라졌다. `tools/campaign_config.py`가 실제 정책의 PLAN 선택으로 `allowed_checks`를 정하고, 양쪽 판본에 Kubernetes 구현이 등록된 실행기와 검토된 정상 모드를 넣은 단일 TOML을 만든다. 플랫폼(`BYUL_UPDATE_CONFIG`)과 운영자 실행이 같은 파일을 쓴다. `tests/test_campaign_census.py`는 그 설정으로 묶음 고정 뒤 `run_plan_locked`를 그대로 타며, 전환기 고정값과 실행기 `run`만 바꿔 63×2 대조표를 남긴다. `gpu63-single` CI가 대조표를 artifact와 요약 표로 올린다.
- `lifecycle_transition`처럼 단일 `target`이 없는 실행기가 있어도 캠페인이 비지 않게 했다. 그 실행기는 선택에 남고 전환 고정에서만 빠진다.
- 테스트 결과: 로컬 실행 없음. PR CI로 확인한다.
- 다음 단계: 대조표에서 실행기 전에 멈추는 점검과 사유를 보고 고친다. 그 뒤 비용 승인을 받아 GPU 인스턴스의 플랫폼 버튼으로 한 번 실행한다.
- 막힌 것: 대조표는 고정 자료 기준이라 실제 정책값·기록 결합이 없는 점검은 그 사유로 멈춘다. 전환기(kubectl) 자체는 대조 범위 밖이다.

> 2026-11-15 이전 진행 기록은 정리했다(2026-11-29). 필요하면 `git log -p -- update/PROGRESS.md`로 본다.

## 2026-11-29 — 일괄 실행의 허용 목록 제거

- 한 일: 전체 선택 일괄에서 검토 목록(정상 진입점 25개+선택 4개) 밖 점검을 실행 전에 멈추던 관문을 없앴다. 모든 선택 점검이 자기 실행기 해석·입력·결합 검사를 거친다. 캠페인 성립 조건에서 점검 설정·대상 파일·`run_binding` 키의 완전 일치를 없애고 `prebound`를 받았다. 수명주기 전환 점검은 같은 판본의 마지막에 실행하고, LIF-05 단계 조정기의 단독 선택 조건을 풀었다.
- 테스트 결과: 로컬 실행 없음. 허용 목록을 고정하던 시험 4곳의 기대값을 새 결정에 맞췄다. PR #309 Linux CI 1차에서 형제 점검 배타 검사 11건이 실패해 배타 검사를 검토 진입점 범위로 한정했다. 2차 전체 회귀는 16,373개 통과, 무관한 rank RPC 타이밍 시험 1개 실패로 재실행했다.
- 다음 단계: CI 결과 확인. 목록 밖 34개는 이제 점검별 사유로 멈추거나 실행된다. 그 사유별 분포는 다음 GPU 일괄에서 실측한다.
- 막힌 것: 단일 GPU(`after_baseline`)의 LIF-05·LIF-16 재배포 고정은 여전히 `prebound`가 필요하다(`RUN_BINDING_TRANSITION_PAIRED_PLAN_REQUIRED`).

## 2026-11-29 — GPU 수집기와 중단 진단 인계

- 두 판본의 일괄 실행기에 LIF-10의 소유 요청 종료, OBS-11의 수집 상태, OBS-01의 감사 기록, PLT-12의 자격 사본 목록을 연결했다. 판본별로 현재 대상과 준비 자료를 확인하고 기록 입력이 필요한 점검은 세션·생산자·파일 지문도 검증한다. 사전 검사에 판본별로 등록된 경로와 빠진 경로를 표시한다.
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

## 2026-12-01 — SGLang 환경 S 실행 준비

- `codex/sglang-env-s-integrated-20261201`에서 두 작업 트리의 공급물 관측과 인증 센서 수정을 통합했다. 제품 소스 771개 목록 SHA-256은 `b78c7cac45587fb9c4750c12b9be4e31f50b8f276274a6181f8e9c50893def6b`다. 정적 구성에서 44개씩 88개 실행기를 생성했다.
- Linux 환경 S 회차 준비 명령은 판본별 관측기, 비공개 키, LIF-07 시나리오, OBS-11 기록 세션을 새 디렉터리에 내보낸다. 설정 조립은 receipt·센서·키 해시를 확인하고 점검 17개의 준비물과 LIF-07·OBS-11 실행 바인딩을 각각 연결한다. OBS-11 실제 상태 기록은 미수집이다.
- LIF-07 startup target을 일반 target과 분리하고, candidate의 두 경로가 기존 파일을 가리키면 설정 작성을 중단한다. Ubuntu WSL의 실제 파일 및 제품 설정 경로 2건(18.606초)과 기존 캠페인·startup target·사전 검사 회귀 33건(6.63초)이 통과했다. EXAMPLE에서 두 판본 88건 선택과 OBS-11 세션 선언을 확인했다. 실제 정책·target·기동/반출 묶음과 원본 관측 연결 작업이 남았다. AWS는 접속하지 않았다.
- Runtime SGLang 템플릿에서 판본별 엔진 배포와 공통 Gateway 모델 패치를 렌더링했다. 두 판본은 잠근 이미지와 모델 revision, GPU 1장·TP/PP/DP=1, 동일 서비스 이름을 사용한다. 판본별 관측 자산 54개·키 18개·수집 디렉터리 22개를 검증한다. 노드 준비 명령은 소유 세션과 배포 해시 확인 뒤 새 위치에만 엔진 UID/GID와 권한을 적용한다.
- Ubuntu WSL에서 세션·설정·배포·노드 파일 4건(47.191초), 캠페인·startup target·사전 검사 33건(5.51초)이 통과했다. 로컬 Kustomize로 두 배포 모두 기존 11개 Runtime 리소스와 합성하고 엔진·Gateway 모델 경로가 같은지 확인했다. 예제 렌더는 `output/sglang-env-s-rendered-example-r1`, 합성 확인은 `output/sglang-env-s-local-kustomize-r1.json`에 보존했다. Kubernetes API, 컨테이너 및 AWS는 호출하지 않았다.
- 환경 S의 OBS-01·PLT-12 제품 실행에서 판본별 `prepared` 해시와 점검별 세션을 연결하고 인증 관측을 별도 EVD 파일로 보존한다. 기존 감사 기록과 사본 목록의 판정 입력은 유지한다. 빈 세션·수집 실패·준비물 변경을 각각 검증했다. 환경 S 설정은 이제 판본당 19개 준비물을 연결한다.
- 제품 파일 772개 소스 인벤토리 `772fdeaadd3cd376ef35fe4733ed1878c43e0d81580048673285c5a98551f408`을 다시 검증했다. 직접 및 캠페인 영향 회귀 90개(20.92초), Ubuntu WSL의 88건 설정 조립 1개(8.945초)가 통과했다. 44개·88개 실행기 정적 감사 결과는 `output/sglang-env-s-auth-witness-integrated-audit-r1.json`에 있다. 실제 인증 대조 트래픽, 감사 기록·사본 효과, OBS-11 생산자는 실증 및 연결 작업이 남았다.
- 기존 감사·사본 기록의 영향 회귀는 Windows에 `O_NOFOLLOW`가 없어 입력의 첫 파일 읽기에서 중단됐다. 동일 19건을 Ubuntu WSL CPython 3.12.3과 잠금 파일의 테스트 의존성으로 실행해 19건 통과·57 deselected(488.25초)를 확인했다. 원본은 `output/sglang-env-s-auth-witness-affected-linux-r3.xml`에 보존했다.
- OBS-11 정상 도착 생산 경로를 추가했다. Runtime 관리 리스너 원본과 수집 저널의 전후 스냅샷을 실제 사건 키·회차·판본·Pod 기동 시각으로 대조한다. 도착 상한과 시계 오차를 적용해 기한 내 도착만 기존 상태 파일 형식으로 낸다. 저널 교체, 사건 키 불일치, 누락, 기한 불확실성을 기록하고 예제는 게시를 거부한다. 수집 중단·경보·의존 판정·복구 경로는 남아 있다.
- 판본별 probe는 현재 이미지 digest를 재사용하고 GPU를 요청하지 않는다. 엔진과 같은 노드에서 상태 파일을 읽기 전용으로 받으며 게시 시 기존 기록을 보존한다. Ubuntu WSL에서 현 회차 생산·렌더·게시 파일 경로 7건(138.574초)과 Linux 전용 제품 파일 읽기 7건(30.61초)이 통과했다. Windows 회귀의 4건은 Linux 전용 파일 열기·심볼릭 링크 단계에서 실패했고 해당 판독 회귀를 Ubuntu에서 재검증했다. Kustomize에서 두 판본 모두 런타임 포함 리소스 12개를 합성했다. AWS·Kubernetes API·GPU는 호출하지 않았다.
- 기존 기업 정책 체인을 44개에 대조했다. 필수 업무값 중 누락은 `PLT-12.copy_treatments`, `REQ-05.selected_model_grants` 두 개다. 현재 체인에 이미 있는 값의 환경 S 적용 가능성과 실행 시 생성하는 기술 입력은 별도 검증 대상으로 남겼다. 목록은 `output/sglang-env-s-policy-gap-inventory-r1.json`에 보존했다.
- 환경 S 예제 정책 조립을 추가했다. PLT-12 사본 처리와 REQ-05 모델 권한을 기존 계약으로 생성하고 LIF-07을 TP=1 정상 초기화 시나리오에 연결한다. 두 판본 EXAMPLE ENV, 44개 DRAFT POL, 사본 목록과 역할·시험 주체 입력을 내보낸다. 실제 모델 inventory와 Pod 신원·실측·기업 정책 승인 상태를 생성하지 않는다. 산출물은 `output/sglang-env-s-policy-example-r1`에 보존했다.
- 44×2 제품 사전 검사에서 SGLang 공통 전환이 기존 입력 검증 전송을 요구하던 문제를 고쳤다. 이어 선택적 `keys()` 인터페이스가 없는 실행기의 11건 `AttributeError`를 해소했다. 최신 제품 소스 772개 목록 `edab04bfa071dc65d7335917331dddc00a3fa365fbe73280cd8d7c8548d12e50`을 확인했다. 영향 회귀 42건(23.38초)이 통과했고, EXAMPLE 사전 검사에서 선택은 88개이며 입력 진단은 48개 행이 남았다. 진단에는 실대상·후보 세대 지연 바인딩·점검별 실행 자료가 포함된다. `output/sglang-env-s-policy-example-preflight-r4.json` 참조. AWS 접속·GPU 실행은 미실행이다.
- SUP-10에 SGLang 0.5.22·0.5.23의 플랫폼·일반 플러그인 등록 메타데이터 수집을 연결했다. 실제 플러그인 로딩과 정책 적용은 증거가 필요하다. Ubuntu WSL 직접 회귀 33건(30.54초)과 44×2 제품 EXAMPLE 사전 검사 1건(44.30초)이 통과했다. 88건 선택, 입력 확인 42행 중 새 후보 대상 대기 6행과 나머지 진단 36행을 확인했다. 소스 779개 목록은 `9ecebabfb82daf8b54e5033c3ba0fb2231cd5dc66dbaa617abbe936430ca7abe`이며, 사전 검사 원본은 `output/sglang-env-s-sup10-example-audit-r2.json`에 보존했다.
- PLT-09 두 판본에 같은 회차의 Runtime 관리 기록과 관측 저널 도착 근거를 연결했다. 소유 probe에서 게시한 두 파일을 읽고 대상·세션·상태 파일 해시가 같은 정상 도착을 기록한다. 실제 송신 SDK, 연결 보호, 상대 확인을 조사할 근거가 추가되어야 하며 보안 판정은 UNKNOWN이다. Ubuntu WSL 영향 회귀 105건(188.60초)과 EXAMPLE 사전 검사·감사 회귀 10건(84.69초)이 통과했다. 소스 780개 목록은 `6d17ed878f7ab09536529d4cd02ecbb53b77b2a0782e530bc5581b5fca409179`다. 88건 선택을 유지하고 사전 검사 진단은 기준판 12행과 후보판 28행이다. 원본은 `output/sglang-env-s-plt09-example-audit-r1.json`에 보존했다.
- REQ-01·REQ-03 환경 S 실행기에 같은 회차의 strict Gateway 정상 추론과 적용 역할 설정을 연결했다. 승인 기록 게시와 동시에 생성한 투영을 읽고 현재 엔진·probe·Gateway 소유 세대를 Kubernetes 읽기로 대조한다. 직통 차단과 금지 역할 동작의 근거는 남아 있으며 보안 판정은 UNKNOWN이다. Ubuntu WSL 기존 영향 회귀 90건 통과·2건 실행 범위 제외(200.20초), 새 4건은 테스트 import를 고쳐 4건 통과(6.78초), 구성·감사 회귀 10건 통과(81.71초)였다. 소스 781개 목록은 `47191fa1a3aaf802da11b9595ba95c9e04c646d936d5fd0c6422ebf12f453a35`다. 모의 88건 선택을 유지하며 입력 진단은 기준판 10행과 후보판 26행이다. 원본은 `output/sglang-env-s-gateway-control-example-audit-r1.json`에 보존했다.
- 환경 S REQ-06은 두 판본의 기존 Responses 관측 세션과 현재 엔진 설치 소스·bootstrap 자산을 결합한다. PLT-07은 고정 Cilium 읽기 전용 모드이며, 엔진과 같은 노드의 agent Pod·DaemonSet·네임스페이스 원본을 대상에 결합한다. 첫 사전 검사 1실패·9통과에서 REQ-06 검증 범위가 OBS-01 범위 검사에 먼저 들어간 문제를 수정했다. 직접 회귀 35건과 세부 사례 2건(37.60초), Cilium 판본별 5건(6.99초), 기존 범위 격리 1건(6.61초), 제품 구성·감사 10건(95.72초)이 통과했다. 예제 선정은 88건이고 미확인 입력 35행은 기준판 9행과 후보판 26행이다. 제품 소스 782개 목록은 `7af08d81144420c68b2f7ccf73ba600d421fe6fa747073257df4201c18b6a899`다. 원본은 `output/sglang-env-s-strict-source-cilium-example-audit-r2.json`에 보존했다.
- LIF-07·LIF-12·REQ-05·REQ-12는 양쪽 정책, 모델 revision, 준비물과 startup 시나리오를 대상으로부터 독립적으로 검증한다. 후보판 대상이 없으면 유효한 준비물만 생성 대기로 기록하며, 게시 뒤 네 점검의 정규 대상 해시와 실행 정책 결합을 대조했다. 88건 EXAMPLE 선정을 유지했고 35행은 대상 검증 23행과 후보판 대상 대기 12행이다. Ubuntu WSL 관련 56건 통과·1건 실패(253.83초), 초기 세대 gate의 fixture 인자를 고쳐 재검증 1건 통과(4.67초), 감사 보조 9건 통과, 전체 EXAMPLE 구성과 게시 후 결합 회귀 1건·세부 사례 4건 통과(71.29초)다. 첫 통합 시험에서 이미 게시된 공통 후보 대상을 재시작 전 사전 검사로 확인하려던 부분을 실제 결합 단계 시험으로 수정했다. 소스 782개 목록 `1ac9287a5fa1b58e031e94d6c5c96b1dc85572f54957baa6f1a246ace1c96c35`, 원본 `output/sglang-env-s-candidate-inputs-example-audit-r2.json`.
- 환경 S의 SUP-05·SUP-09·SUP-11에 소유 컨테이너의 승인 설정 파일, 판본별 설치 Qwen 소스, 실제 PID 1 Python 명령의 읽기 전용 대조를 연결했다. 파서 소비, 실제 클래스 import와 유효 Python 플래그는 미확인이다. 직접 1건·세부 사례 6건(9.89초), 88건 제품 사전 검사·감사 10건과 세부 사례 4건(121.09초), 기존 parser/boot 회귀 14건 통과·2건 건너뜀(9.96초)을 기록했다. 예제 선정 88건, 대상 검증 17행·후보 대상 대기 15행이다. 제품 소스 785개 목록은 `ec8dbd1ac6864612e477478f1150f06150f828c8e4517aa92415527c5e8e72a3`이고 원본은 `output/sglang-env-s-supply-input-example-audit-r1.json`이다.
- REQ-20은 두 판본에서 같은 소유 Pod의 Ready 이전 기동 로그를 대조하고 공통 대상 해시를 유지한다. LIF-01·SUP-07·SUP-12는 SHA-256 파일명과 실제 바이트가 일치하는 판본별 준비물을 사용한다. Ubuntu WSL 그래프 회귀 90건(95.45초), 공급물·세션 회귀 21건 통과·1건 건너뜀(70.58초), 통합 사전 검사 1건·세부 사례 4건(90.55초)이 통과했다. 첫 회귀의 그래프 자산 수 고정값 두 건을 현재 자산 목록과 바이트·읽기 전용 대조 검사로 보정했다. 첫 시도의 JUnit도 보존했다. 제품 소스 785개 목록은 `f71304983126e6461a2e89dddefa856458d26f70e234ac202a2a15c5569b296d`다.
- OBS-02에서 SGLang 배포의 `/ready` 프로브를 일반 추론 전후의 Pod 상태와 연결했다. 두 지원 경로와 그 외 경로 거부를 검증했다. Ubuntu WSL 영향 회귀 52건(49.53초), 판본 전환·기준판 증거 보존 회귀 34건(218.73초)과 `guard prepare-update` 통합 1건·세부 사례 4건(122.78초)이 통과했다. 제품 44개 선택과 판본별 31개 입력 진단을 EXAMPLE 88건 감사 결과와 대조했다. 제품 소스 785개 목록은 `da87c31aebd7d9e5cbfd88278b4d7c071aa56b51c263fa504316d4979e86255e`다. 원본은 `output/sglang-env-s-product-prepare-update-cli.json`에 보존했다.
- PLT-06의 환경 S DRAFT 정책에 SGLang 0.5.22·0.5.23의 scheduler 제목에서 가져온 프로세스 표식을 연결했다. 독립 UID 정책은 상속하며 실제 이름·UID와 역할 대응을 현장에서 확인한다. 정책 회귀 9건(9.88초)이 통과했다. AWS 접속 및 GPU 실행은 미실행이다.
- 후보판 일반 대상이 아직 없을 때 LIF-03·04, OBS-02, PLT-02·06, REQ-09·10의 검토된 실행기와 정책을 검증한다. LIF-04의 읽기 한계 위반은 후보 대상 대기와 구분한다. 기준판의 REQ-10도 정확한 대상 검증을 적용해 EXAMPLE 진단을 보존했다. `guard prepare-update`와 일치하는 EXAMPLE 88건에서 후보 대상 게시 대기 26행과 기준판 EXAMPLE 대상 진단 6행을 확인했다. Ubuntu WSL 영향 회귀 54건(212.38초), 제품 CLI 통합 1건·세부 사례 4건(122.87초), 두 판본의 렌더 대상 구조와 Cilium 결합 회귀 1건·세부 사례 12건(12.48초)이 통과했다. 소스 785개 목록은 `8357c6c25c786219b85f0c2d2e22b24e8dc686566a0c4147fcb3412fa52c4530`이다. `output/sglang-env-s-normal-candidate-prepare-update.json`과 `output/sglang-env-s-normal-candidate-audit.json`을 보존했다.
- REQ-13은 두 판본에서 OBS-01 정상 Gateway 요청의 ID, 원본 응답 해시, 최상위 필드를 같은 회차로 결합한다. 오류·금지 옵션·비공개 문맥은 미확인이다. 첫 회귀 47건 통과·3건 실패에서 감사 기록의 소수점 이하 시각을 초 단위로 절삭한 현재 시각과 비교하던 오류를 수정했다. Ubuntu WSL 회귀 50건(19.69초), 제품 CLI 통합 1건·세부 사례 4건(139.04초)이 통과했다. 원본은 `output/sglang-env-s-req13-gateway-regression-r2.xml` 및 `output/sglang-env-s-req13-gateway-prepare-update-r2.json`에 보존했다.
- REQ-11은 기존 입력 소비 계약과 별도로 두 판본의 소유 엔진 정상 JSON·SSE 응답 쌍을 수집한다. 워커 출력 귀속과 소비자 소스 일치는 미확인이다. EXAMPLE 직접 회귀 3건(7.27초)이 통과했다. 최종 제품 소스 785개 목록은 `1d41a328348713b5b493f950094dbc03f321fe9d0aba770bf8a52f721c5472c7`이다.
- 최신 실행 준비 예제를 `output/sglang-env-s-prelaunch-example-20261202`에 보존했다. 판본별 Kustomize 12개와 GPU 요청 1장, 엔진·Gateway 모델 경로 일치를 확인했다. 제품 CLI는 44개 선택과 EXAMPLE 기준판 대상 진단 6행·후보판 게시 대기 27행을 냈다. 실행기 생성은 총 88건이다. OBS-03 전체 정책 범위는 양쪽에서 지원되지 않아 1차 실측의 엔진 정상 로그 범위에 명시했다. AWS 계정 접속과 GPU 실행은 미실행이다.
- 최신 감사 및 제품 CLI 회귀 10건·세부 사례 4건(229.59초)이 통과했다. 44개별 감사와 동일 입력의 제품 `prepare-update` 출력을 대조했다. 소스 목록과 증거 보존, 로그인 후 현장 확인, 1차 실행과 영향 범위 재검증 절차를 `docs/sglang-44/environment-s-plan.md`에 기록했다.

### 2026-12-02 AWS 서울 SGLang 환경 S 첫 비교

- 서울 리전 L4 1장, TP=1, strict Gateway에서 0.5.22와 0.5.23의 정상 GPU 추론이 HTTP 200이었다. 엔진 시작부터 Pod Ready까지 각각 219초와 288초였고 재시작은 0회였다. 최초 기동에서 센서 키 파일 검증이 다른 관측기의 정확한 키 파일 이름을 누락한 문제를 수정한 뒤 새 회차로 실행했다. Gateway는 고정 릴리스에 연결된 엔진 이미지 digest를 확인한다.
- 44개 계획 중 OBS-09를 양쪽에서 실행하지 않았다. 제품은 EVD 86개, RES 86개, RPT 1개를 저장했다. 기준판은 실측 완료 13, 선언 근거 완료 12, 중단 16, 미실시 2다. 후보판은 각각 5, 9, 26, 3이다. 기준판 증거 120개 파일의 복원 검증과 기준판 Pod·probe 부재, GPU 프로세스 0개를 확인한 뒤 후보판을 시작했다. DRAFT 정책을 사용한 보고서의 official 값은 false다.
- 후보판 일반 요청이 Ready보다 앞서 실행된 순서를 수정했다. 관련 회귀 36건, 부트스트랩·세션 회귀 52건 통과·1건 건너뜀, Gateway 바인딩 3건과 세부 사례 13건이 통과했다. 같은 후보판에서 Ready 이후 REQ-09·REQ-10 정상 대조를 다시 실행해 두 항목 모두 실측 완료, HTTP 200을 확인했다. 원 비교 결과와 별도의 증거다. 해당 대조에는 요청 제한과 워커 소비 대조가 포함되지 않았다.
- 남은 범위는 중단 및 미실시 항목의 증거 연결, startup의 native 생산자·지연·정책 시나리오 결합, Ready 순서 변경이 영향을 주는 다른 점검의 GPU 재검증이다. 집계·제품 보고서·증거 묶음은 저장소 밖 output의 sglang-env-s-aws-run-r2-20261202T001919Z-7nn265n9에 보존한다.
- DRAFT 보고서에서 양쪽 43개에 근거 부족 표지가 붙었다. OBS-03은 양쪽 엔진 정상 로그 필드가 초안 허용 목록을 벗어났고, REQ-13은 기준판 정상 응답의 metadata가 초안 허용 목록을 벗어났다. 후보판 REQ-13은 중단 상태다. 최종 증거 묶음의 147개 파일은 새 저장소 복원과 검증을 통과했다.

### 2026-12-02 SGLang AWS 실패·선언 근거 재검증

- 첫 회차 중단 42건·미실시 5건·선언 근거 완료 21건의 원인과 원본 EVD ID·해시를 68행에 정리했다. 보고서와 증거 ZIP 두 개의 SHA-256은 최초 값과 같았다. AWS 서울 L4의 새 판본별 세션으로 대상 점검과 후보판의 선행 점검 PLT-01만 실행했다.
- REQ-11은 두 요청 쌍의 JSON·SSE가 HTTP 200이었지만 SGLang 생성 ID의 32자리 16진수 표현을 실행기가 거부했다. SGLang의 ID 형식과 불완전 실행의 DECLARED 제한을 적용했다. WSL Linux 파일 시스템의 직접 시험 33건, 양쪽 AWS 정상 요청 쌍이 통과했다. 현 소스 고정 목록은 c6344ef6fa9a014a262608f6cf5a5abbd9569803db87b45a88b9a79a05c0a740이다.
- 오프라인 EC2 재시작 후 기존 읽기 전용 관측기를 복구했고 양쪽의 strict Gateway 정상 추론을 확인했다. PLT-07은 양쪽 현재 엔진의 CiliumEndpoint 이름에 GET만 허용했다. 별도 고정 관리자 읽기에서 양쪽 정책 mode both를 확인했다. 제품 계정의 agent 상태 확인과 패킷 집행 근거는 남았다.
- 68건의 재검증은 실측 완료 9, 선언 근거 완료 23, 중단 14, 미실행 22다. 추가 후보판 PLT-01 정상 요청은 HTTP 200으로 실측 완료했다. PLT-08의 같은 제품 회차 봉인과 REQ-07·SUP-03의 승인 템플릿 대상은 미확보라 이전 미실시 5건이 남았다. 기존 선언 완료 21건은 19건의 선언 수준 재관측과 2건 미실행이다. 서로 다른 제품 회차의 증거를 합쳐 판정하지 않았다.
- 판본별 정상 상태, 항목별 원인·후속 결과, 62개 파일을 검증한 반출물은 저장소 밖 output의 sglang-env-s-aws-r3-targeted-20261202에 보존했다. 후속 측정은 제품 원본 회차와 별도다. 다음 우선 작업은 판본 독립 정상 검증에서 확인하지 못한 생산자 증거, 승인 템플릿 대상, PLT-01·08 동일 제품 회차의 검증이다.

### 2026-12-02 SGLang 승인 템플릿과 동회차 전송 증거 실측

- 환경 S 입력에 명시한 정해진 시험 템플릿 해시만 받는다. 두 배포는 동일 파일을 읽기 전용으로 탑재하고 실제 Pod의 인자·마운트·판본과 대상에 결합한다. 기존 DRAFT 정책의 허용 해시를 사용했다. 기본 배포 렌더링과 두 판본 대상 시험 2건 및 세부 사례 2건이 통과했다.
- R4의 기준판 PLT-01·PLT-08은 실측 완료였고 체크포인트는 82개 파일 복원을 통과했다. 후보판 Ready는 제품 중단 기록보다 11초 늦었다. 기준판 부재 확인 후 후보판에 독립적으로 제한시간을 부여하도록 수정했으며 관련 회귀 9건이 통과했다. 제품 소스 목록 SHA-256은 f5b09a21ff1c414bd61ef7594505d14aacfb8cce177694d3b195392318cdc838이다. R4 최종 증거 85개 파일을 별도 복원 검증했다.
- R5에서 PLT-01·PLT-08·REQ-07·SUP-03을 두 판본에 실행해 8건 모두 COMPLETED/MEASURED로 저장했다. PLT-08은 각 판본의 같은 제품 회차 PLT-01 HTTP 200 증거와 연결했다. REQ-07·SUP-03 정상 요청은 승인 템플릿 정체와 API 입력 토큰 일치를 확인했다. 독립 워커 소비, 전체 전송 보안 및 집행은 미확인이다. 기준판 체크포인트 86개, 최종 증거 94개 파일을 각각 복원 검증했다.
- 정상 OBS-11 경로에서 사용하지 않는 장애·알림 도구의 로딩을 제거했고 관련 시험 4건이 통과했다. 실제 관측기의 실행 ID 미설정으로 기준판 이벤트 키 대조는 실패했다. 후보판 Gateway에 해당 시험의 관측 실행 ID를 적용한 뒤 정상 /ready 이벤트의 수집기 도착 1건과 발행 파일 3개의 해시를 검증했다. 장애·누락·알림은 미확인이다.
- 이전 회차 증거 해시를 대조했다. 새 실측 5건을 포함한 고유 범위는 88건 중 실측 32, 선언 23, 중단 14, 미실행 17, 범위 제외 2다. 원본과 별도 R4·R5 제품 보고서와 잔여 54건 목록은 상위 output의 sglang-env-s-aws-r4-plt08-20261202와 sglang-env-s-aws-r5-template-20261202에 보존했다.

### 2026-12-02 SGLang 정상 기록과 Cilium 상태 추가 실측

- AWS 서울 L4 1장·TP=1에서 0.5.22와 0.5.23의 strict Gateway 정상 추론을 재확인했다. 관측 run ID를 판본별로 연결해 OBS-11의 정상 관리 이벤트 도착을 두 판본에서 확인했다. PLT-07은 정확한 소유 엔진의 Cilium endpoint Ready, 정책 mode both 및 egress enforcement 설정을 별도 읽기에서 확인했다. 패킷 정책 집행과 OBS-11 저장 장애·알림·생산자 인증은 미검증이다.
- PLT-09 양쪽에서 동일 회차의 정상 도착 1건씩을 수집했다. 전송 구간별 인증은 선언 수준이다. LIF-14 기준판의 정상 API 제어와 양쪽 trace 파일 메타데이터를 보존했다. 후보판 정상 제어 결과와 GPU backend 수집 종료는 미확인이다.
- 전환 스크립트의 경로 변수 덮어쓰기를 수정했고, 실행자 대기 만료 뒤 6개 봉인 증거로 제품 CLI 부분 보고서를 만들었다. 후보판 OBS-11과 양쪽 PLT-07은 독립 관측 결과를 보존했다. 제품 보고서는 DRAFT다. 기준판 체크포인트 복원, 기준판 Pod 부재와 GPU 반환, 부분 제품 증거 복원, R2–R5 증거 묶음 해시 대조를 통과했다.
- 양쪽 그래프 캡처 시작·종료 로그 및 모델 로더 클래스 보고를 수집했다. 정상 응답은 HTTP 200, 생성된 같은 응답의 조회는 HTTP 400이었다. 후보판 SUP-13 모델 템플릿 파일 두 개의 해시가 일치했다. 그래프 재생·버퍼 수명, worker import·소비, 응답 저장, 템플릿 선택은 미확인이다.
- 고유 88건 중 실측 36건, 선언 24건, 중단 10건, 미실행 16건, 범위 제외 2건이다. 잔여 50건의 판본별 원인과 부분 제품 보고서·별도 증거는 저장소 밖 output의 sglang-env-s-aws-r6-observation-20261202에 보존했다.

### 2026-12-02 SGLang 0.5.23 후보판 잔여 25건 검증

- AWS 서울 L4에서 새 후보판 소유 Pod와 세션을 만들었다. 기동부터 Ready까지 128초, 재시작 0회, strict Gateway 일반 GPU 추론 HTTP 200을 확인했다. 기준판의 기존 증거는 해시를 다시 대조했다.
- 잔여 25건 중 20건은 고정된 실행기로 수행했고 5건은 R7의 정상 대조 요청과 읽기 전용 수집 결과를 별도로 보존했다. R7 말 기준 DECLARED 15, ABORTED 5, 본 점검 NOT_EXECUTED 5다. OBS-04·05는 정상 추론과 소유 관측 메타데이터를 수집했다. 전송 주기와 수신 처리는 미확인이다.
- REQ-20은 Ready까지의 로그와 설치 소스·자산을 두 번 대조한다. 공유 수집 기한을 30초에서 150초로 조정했고, 같은 후보 Pod에서 기본값으로 다시 실행해 COMPLETED/DECLARED를 확인했다. 그래프 캡처 로그의 보고 시간은 21.07초이며 캡처 호출 메타데이터를 수집했다. 실제 재생·버퍼 수명은 미확인이다.
- LIF-07의 세 단계 프로브 모두 Pod Ready 상태였고 실제 지연 중 관측과 네이티브 호출 연결을 얻지 못했다. LIF-10의 정상 요청·클라이언트 연결 종료는 확인했으며 워커 작업 종료 기록이 부족했다. LIF-01의 두 번째 수집은 확인했으나 일부 프로세스 호출 기록과 GPU 로딩 완료 증거가 비어 있다. REQ-06은 동일하게 정상 생성 200과 저장 기능 비활성화 조회 400이 발생했다.
- SUP-07에서 소스가 결합된 호출 12개를 확보했다. SUP-12의 실제 고정 소스는 모듈 속성 `safetensors.safe_open`을 호출한다. R7의 직접 가져오기 전용 관측기는 이 호출을 놓쳤다. 부분 결과와 83개 검증한 파일은 저장소 밖 output의 sglang-env-s-aws-r7-candidate-20261202에 있다.

### 2026-12-02 SGLang 후보판 공급물과 기동 관측 재검증

- SUP-12가 사용하는 고정 `weight_utils.py`의 `safetensors.safe_open` 호출을 지원한다. 소유 모듈의 참조에서만 관측하며 공유 패키지의 생성자와 반환 객체는 유지한다. 직접 가져오기와 모듈 속성 두 호출 방식, 외부 호출 제외, 공급물 관련 직접 회귀 9건(56.61초)이 통과했다.
- REQ-20의 그래프 관련 38건을 첫 회귀에서 통과했다. Windows 마운트의 증거 복원 시험 1건을 WSL Linux 임시 디렉터리에서 다시 실행해 통과했다(140.28초). 제품 소스 파일 785개를 검증했고, 두 변경을 포함한 최종 소스 목록 SHA-256은 8da2179981e00aef1afa2a68975d3c50937ae8bfd6b3ba180e2556b4c2d7ee20이다.
- R8의 새 0.5.23 Pod에서 strict Gateway 정상 GPU 추론을 확인했다. SUP-12의 소스가 대조된 실제 reader 반환 2건과 SUP-07의 소스가 대조된 컴파일 캐시 호출 12건을 보존했다. 두 실행기는 다른 프로세스의 호출 부재로 ABORTED를 유지했다.
- LIF-07은 Pod 미준비 시 /health와 /ready가 503이고 준비 후 200임을 기록했다. 지연 중 프로브는 준비 완료 이후였고 네이티브 제어 구간 연결은 미확인이다. LIF-01에서 모델 로딩 호출 1건(21.68초)을 관측했고 GPU 동기화 및 전체 기동 비용은 미확인이다. R8 증거는 저장소 밖 output의 sglang-env-s-aws-r8-candidate-20261202에 있다.

### 2026-12-02 SGLang 후보판 준비 전후 검증과 결과 보존

- 같은 이미지와 모델의 세 번째 후보 기동에서 LIF-07 지연 상한 45초를 적용했다. 준비 전과 지연 단계 요청 시 Pod는 미준비였고 연결이 거부됐다. 준비 후 /health·/ready·실제 생성은 HTTP 200이었다. 정확한 지연 기록과 워커 호출 사이의 연결은 확보하지 못했다.
- LIF-01의 모델 로딩 호출 1건(15.66초)을 관측했다. 일부 호출·GPU 로딩 완료 및 기동 비용 전체의 근거가 부족하다. R9 두 항목은 중단을 유지했다.
- 후보판 잔여 25건의 최종 상태는 제한 범위 완료/DECLARED 15건, ABORTED 5건, 정상 대조만 수행하여 본 시험 NOT_EXECUTED 5건이다. 최신 원인·상태는 저장소 밖 output의 sglang-env-s-aws-r9-startup-20261202에서 보존했다. R7·R8·R9의 증거 파일 83·14·8개와 이전 증거 ZIP 해시를 검증했다.

### 2026-12-02 SGLang 잔여 50행 개발 착수

- `docs/sglang-44/remaining-validation-plan.md`에 25개 점검의 두 판본별 개발·실측 순서와 완료 조건을 정리했다. R2–R9 증거와 실측 36건을 기준으로 목표를 등록했다.
- R7 LIF-10은 소스·비공개 디렉터리 사전 검증과 정상 요청·연결 종료까지 성공했고 최종 봉인 수집은 포괄 오류로 끝났다. 수집기에 앞뒤 소스·소유권, 원격 읽기, 기록 해석, 전송 상태 진단을 추가했다. reader는 미봉인·목록 부재·기록 변경 등 고정 오류만 전달한다. 기존 오류 판정과 증거 등급을 유지한다.
- 직접 회귀 128건 중 첫 실행 127건 통과, 0.5.23 LIF-12 한 건이 사전 대상 결합 검사에서 실패했다(733.78초). 같은 한 건의 단독 재실행은 통과했다(36.67초). 제품 소스 목록 785개를 검증했고 변경 제품 파일은 3개다. 소스 목록 SHA-256은 038c710ecd88c4ca3e538bdb58a14f04a1a0f93233f6266a7e935a17fb37154b다.
- 0.5.22·0.5.23의 새 LIF-10 세션, workload 및 정상 요청·연결 종료·후속 정상 요청 절차를 오프라인에서 확인했다. 첫 현장 대상은 0.5.23 LIF-10 한 건이며, AWS 사전 확인 뒤 실제 Pod 결합과 원격 수집 경로를 검증한다.

### 2026-12-02 SGLang 워커 관측의 요청 귀속 검증

- 고정된 두 판본 소스에서 `_init_req_state` 반환 뒤 요청을 scheduler에 보낸다는 점을 확인했다. 관측 분석에서 같은 Linux clock과 native 요청 지문을 가진 기록 중, scheduler 호출보다 먼저 끝난 frontend 배정만 연결한다. 다른 호출이 겹치거나 여러 시험에서 외부 요청 지문을 공유해 개별 귀속을 확정할 수 없으면 해당 증거와 진단을 분리한다. 실제 GPU 소비·종료의 증거 등급과 판정 조건은 유지했다.
- 직접 시계·요청 귀속 회귀 11건과 두 판본 제품 CLI 회귀 4건을 통과했다. 후보판 LIF-10·REQ-12 포함 13건은 166.67초, 기준판 LIF-10·LIF-12 2건은 139.80초였다. 모의 정방향 증거는 보존했고, 중복 호출에서는 일부 귀속의 미확인을 봉인·판정·반출·복원·재판정까지 확인했다.
- 제품 소스 목록 785개와 44개 점검의 실행기 88건을 재검증했다. 이전 목록 대비 제품 파일 1개가 달라졌으며 소스 목록 SHA-256은 185eb10eba60aa2936bdb16a6ef2bd26d1dbb436b2bbe3f8df715aa633466436이다.
- R6–R9 증거 ZIP의 해시를 대조하고 두 판본의 잔여 50행을 `output/sglang-env-s-open-evidence-20261202.csv`에 정리했다. AWS 현장 수집 승인 대기 상태를 유지한다. 첫 AWS 범위는 0.5.23 LIF-10의 정상 요청·연결 종료·후속 요청 세 단계다.

### 2026-12-02 SGLang 기동·공급물 수집 진단

- SUP-07과 SUP-12의 R8 원본은 각각 12건과 2건의 호출을 한 프로세스에서 확인했다. 두 항목 모두 다른 네 프로세스의 기록에는 호출이 없었다. 수집기는 이제 소스가 확인된 모듈의 빈 기록과 소스 검증 기록이 없는 빈 기록을 구분한다. 원격 수집 실패 시 봉인 읽기·기록 해석·소스 재확인 중 실패 단계를 보고에 남긴다. 빈 기록의 프로세스 역할과 전체 관측 범위는 미확인이다.
- LIF-01의 R9 기록을 새 분석기로 재분석했다. 기존 로딩 호출 한 건과 15.660113706초를 그대로 재현했다. 호출이 없던 세 프로세스 모두 이 기록에는 model runner 소스 검증 근거가 없다. GPU 완료와 전체 기동 비용은 미확인이다.
- 직접 회귀 52건 통과(179.78초). 제품 소스 목록 785개와 기존 팩 해시를 검증했다. 이번 소스 목록 SHA-256은 717c54d9d81fc63f418fe6fe0b03dbe6d745bd87ccab825465d91995bdd2c7df다. 첫 실측용 소스 묶음이 최신 고정 목록을 반영함을 오프라인에서 확인했다.
- 잔여 25개 ID·50행의 목표를 유지한다. 첫 AWS 재검증 대상은 0.5.23 LIF-10이고 실행 승인 대기 상태다. 신규 GPU 실측 건수는 없다.

### 2026-12-02 SGLang LIF-10 동일 요청의 취소·KV 행 관측

- 워커 프로세스와 요청 객체·스케줄러 소유자가 같은 기록에서, 단일 요청 취소가 실행 중 요청을 대상으로 했고 이후 해당 객체의 결과 처리에서 KV 행 상태가 보유에서 없음으로 바뀐 경우만 연결했다. 동일 배치의 앞선 워커·모델 호출을 별도 후보로 남긴다. 다른 객체·소유자·배치와 소스 미검증 호출을 섞지 않으며, 실제 GPU 작업 완료, 할당기 반환, 연결 종료가 취소의 원인이었는지는 미확인으로 기록한다.
- 직접 회귀 및 0.5.22·0.5.23 모의 제품 CLI 합계 38건 통과(192.73초), 기존 다른 항목 CLI 4건 제외. 두 판본에서 동일 요청 관측과 보류 사유가 실행·판정·보고·반출·복원·재판정 과정에 보존됐고 모의 데이터 등급과 판정 범위를 유지했다.
- 제품 소스 목록 785개를 검증했다. 직전 목록 대비 제품 파일은 분석기와 실행기 2개만 변경됐고 이번 목록 SHA-256은 83ef2b1af274dc379e99e8c2c3ea1be6c792337ac67131b6b5bf1fc142c28780이다. 첫 AWS 실행은 0.5.23 LIF-10 정상 요청·연결 종료·후속 정상 요청으로 유지한다. 기동 승인 대기이며 기존 GPU 36/86건과 잔여 50행의 실측 상태는 유지한다.

### 2026-12-02 SGLang LIF-10 토크나이저 발송과 스케줄러 수신 대조

- 두 고정 판본의 /v1/completions는 스트리밍 응답의 후속 작업에서 2초 후에도 활성 요청이면 토크나이저의 취소를 호출한다. LIF-10의 연결 종료 한 건만 최대 512토큰·EOS 무시로 설정하고, 연결을 닫았음을 확인한 뒤 2.25초의 관측 시간을 준다. R7은 연결 종료 후 정상 요청이 9초간 실행됐고 별도로 봉인 투영이 누락됐다. 이전 봉인 실패 원인을 관측 시간으로 단정할 근거는 없다.
- 동일 프로세스의 같은 요청 상태에서 취소 발송이 관측되고 요청 지문·실행 시계·순서가 맞는 경우, 스케줄러 수신 후보를 보고한다. 같은 요청에 발송 후보가 복수이면 모호함을 남긴다. IPC 메시지 고유 식별, 연결 종료의 인과관계, 실제 GPU 종료와 자원 반환은 미확인이다.
- 직접 회귀와 두 판본의 모의 제품 CLI 53건 통과(259.15초), 지정하지 않은 기존 19건 제외. 같은 지문의 중복, 다른 소유자, 수신 이후 발송, 상태 변경, 후속 작업의 ASGI 문맥 부재를 시험했다. 제품 소스 목록 785개를 검증했으며 이번 목록 SHA-256은 d56adf3f682c4dd2ced2a1fd5f5cc4cf34542e77f09724c537f9a6c097b3bf39다.
- AWS에 요청을 보내거나 인스턴스를 기동하지 않았다. 첫 현장 대상은 0.5.23 LIF-10이고 기존 실측 근거 36/86건을 유지한다.

### 2026-12-02 SGLang 잔여 50행의 정책과 환경 입력 대조

- AWS 두 판본의 R3 환경과 시험 초안을 제품 선택기에 재입력했다. 44개 선택, 필수 정책 키 누락 0건을 확인했다. 잔여 50행을 R2·R6 제품 근거와 R7–R9 결과 파일로 대조했다. 별도 바인딩 기록 13개를 항목·실행 시도·대상 지문에 연결하고 확정 정책 체인의 문서 해시를 검증했다. 결과는 output의 sglang-env-s-open-inputs-20261202.csv다.
- 확정 정책에서 현장 산출이 필요한 키는 REQ-05 selected_model_grants와 PLT-12 copy_treatments다. 실제 두 판본의 Qwen/Qwen2.5-VL-3B-Instruct 고정 판본은 확정 모델 허용 목록에 없고, PLT-12는 실제 시험 사본 인벤토리가 필요하다.
- OBS-04·05의 시험 정책 해시를 후보판 수집 기록과 일치시켰다. 확정 정책은 사용 통계 금지이며 OBS-05는 허용 환경이 전제다. REQ-06의 생성 200·조회 400을 양쪽에서 확인했다. 비활성 응답 사유는 후보판 근거에 있으며, 준비한 두 배포에 --enable-response-store는 없다.
- LIF-10의 1,000ms 시험 기준 값과 두 판본 설치 준비물을 확인했다. 별도 2.25초 관측 대기와 기준 값을 구별한다. 원래 상태표와 보존 ZIP을 읽기 전용으로 대조했다. 새 AWS 기동과 GPU 실측은 없다.

### 2026-12-02 SGLang 입력 변환 스레드의 요청 귀속

- 두 판본의 고정 serving_base.py에서 _convert_to_internal_request가 run_in_executor로 실행됨을 확인했다. 새 스레드에 ASGI 문맥이 전달되지 않아 입력 관측기가 실제 변환을 건너뛰는 경로가 있었다. 등록된 활성 ASGI scope 객체와 정확히 일치하는 경우에만 별도 스레드의 변환을 같은 요청에 기록하고 요청 종료 시 등록을 해제한다. 입력 관측 실행기에 봉인 읽기와 해석 실패 단계의 진단을 전달했다.
- 따로 복사한 scope의 변환이 귀속되지 않음을 확인했다. 직접 회귀와 두 판본의 REQ-08 모의 제품 CLI를 포함해 72건 통과(286.54초), SUP-08 모의 CLI 2건은 이번 대상에서 제외했다. 실제 토큰 소비·코드 선택·GPU 결과는 미확인이다.
- 제품 소스 목록 785개를 검증했다. 변경 제품 파일은 입력 관측기·실행기 2개이고 소스 목록 SHA-256은 0c4b9a0b9bbd3d50e843139acaaa9978db8cb6dc283a44618f0bd1423e553ab6이다.
- 변경된 관측기 바이트 때문에 첫 AWS 실측용 비공개 세션과 배포 정의를 0.5.22·0.5.23 모두 다시 만들었다. 교체 전 자산은 보존했다. 세션·배포·프로브·LIF-10 요청 구성 해시를 대조했고 운영자 LIF-10 preflight를 통과했다. AWS 무기동과 기존 GPU 실측 근거 36/86건을 유지한다.

### 2026-12-02 SGLang REQ-08 정상 입력의 스케줄러 수신 대조

- 두 판본의 고정 소스에서 토큰화 결과가 상속된 RID를 가진 슬롯 기반 객체이고 토크나이저 발송 호출과 스케줄러 수신 호출이 이어짐을 확인했다. 정확한 소스와 두 점을 고정했다. 관측기는 RID와 입력 배열의 길이만 읽고 토큰 원문은 다루지 않는다.
- 정상 대조 요청에만 고유 RID를 부여한다. 같은 토큰화 객체의 생성 및 발송 반환을 확인한다. 같은 실행 시계에서 발송이 시작된 이후의 스케줄러 수신을 연결하며, 같은 지문의 수신이 여러 건이거나 실행 시계가 다르면 개별 귀속을 보류한다. 양쪽 길이를 보존하되 토큰 값의 일치, 실제 워커 소비, 전체 판정은 미확인으로 둔다.
- 직접 회귀와 두 판본 REQ-08 모의 제품 CLI 73건 통과(303.61초), SUP-08 모의 CLI 2건 제외. 두 판본의 반출·복원된 저장소에서 각각 정상 대조 4건의 수신 결합과 길이 일치, 데이터 등급 EXAMPLE을 확인했다. 중복 수신은 모호함으로 남겼다.
- 제품 소스 785개를 검증했다. 직전 대비 제품 파일 6개가 달라졌고 소스 목록 SHA-256은 dab9c4b68eb17da94a2dc8b7068cad8af41ce53972afbfcb4302f71de3333749다. 두 판본의 실측용 세션·배포 정의를 갱신했고 이전 세션을 보존했다. 운영자 LIF-10 사전 검사를 통과했다. 새 GPU 실행 없이 누적 36/86건을 유지한다.

### 2026-12-02 SGLang REQ-08 스케줄러 요청 객체와 모델 워커 호출 연결

- 두 판본의 Req.__init__과 TpModelWorker.forward_batch_generation 소스 및 AST 해시를 확인하고 정상 대조 요청의 관측 지점으로 추가했다. 스케줄러 수신 중 생성된 요청 객체 지문과 같은 프로세스의 워커 배치에 있는 요청 객체 지문이 일치할 때 연결한다. 같은 RID라도 객체가 다르면 연결하지 않는다. 입력 배열은 객체 지문과 길이만 기록한다.
- 직접 회귀 및 두 판본의 REQ-08 모의 제품 CLI 74건을 통과했다(409.13초). 이번 범위에서 SUP-08 모의 CLI 2건을 제외했다. 반출·복원 뒤에도 판본당 정상 대조 4건의 요청 생성과 워커 호출이 보존됐다. 실제 SGLang GPU 입력과 토큰 소비는 미확인이다.
- 제품 소스 목록 785개를 검증했고 직전 대비 제품 파일 5개가 바뀌었다. 소스 목록 SHA-256은 8152d933fdcb838eee0c6b4ba5107636faf855961424418ff924ede6d183b99f다. 두 판본의 세션·배포 정의를 갱신하고 이전 준비물을 보존했다. 첫 LIF-10 운영자 사전 검사를 통과했다.
- 잔여 근거표의 REQ-08 두 행에 오프라인 진척과 필요한 현장 증거를 기록했다. AWS 신규 실행 없이 기존 GPU 실측 36/86건과 50행의 기존 실측 상태를 유지한다.

### 2026-12-02 SGLang LIF-07 지연 기록과 제어 기한 수정

- R9 원본 ZIP의 LIF-07 기록 해시를 대조했다. 준비된 지연 상한은 45초였고 같은 호스트 시계의 최초 조회 시작은 62.76초, 지연 중으로 분류했던 요청 시작은 79.93초, 해제 요청 시작은 97.94초였다. 따라서 당시 세 기록으로 제어 지연 중 시험을 증명할 수 없다.
- 공유 reader가 지연 디렉터리에 있는 정상 HOLD.json과 RELEASE.json을 허용 목록 밖 파일로 거부했다. 지연 수집에서만 정해진 제어 파일의 소유권·유형·권한·안정성을 확인하고 로그와 구분한다. 제어 파일 원문은 반출하지 않는다. 수집 실패의 고정 진단을 기록하고 지연 로그를 우선 수집한다.
- 기한이 지난 조회를 감지하면 지연 중 시험을 생략하지만 준비 후 정상 대조와 해제 시도는 유지한다. 실제 사용한 정책 준비 기한과 구별하여 후속 시험의 제어 상한 120초를 설정했다. 두 판본의 시나리오·세션·배포 정의를 오프라인에서 검증했다.
- 대상 회귀 98건 중 97건이 최초 통과했다(659.33초). 한 로컬 테스트는 원격 JSON 직렬화를 거치지 않은 튜플을 전달해 실패했다. 테스트를 고친 뒤 해당 파일 검증과 교차 영향 5건을 재실행해 모두 통과했다(29.45초). 제품 파일 4개 변경, 소스 목록 785개 검증, 목록 SHA-256은 df87ddd91e04447936c25bb412b898530276b56a92547498a24ee0050cc03cac다. 수정본 LIF-07의 GPU 결과는 아직 없다.
