# SGLang 0.5.23 감사 플러그인 시제품 설계

기준: `runtime-v3` `d73523c4`에서 분기. 대상 엔진은 공식 SGLang `v0.5.23` 태그의 Python HTTP 경로다. GPU·실서버 검증은 이 시제품 범위 밖이다.

## 확인한 적재 경로

- [`sglang.srt.plugins`](https://github.com/sgl-project/sglang/blob/v0.5.23/python/sglang/srt/plugins/__init__.py)는 Python distribution의 `sglang.srt.plugins` entry point를 검색하고 `SGLANG_PLUGINS`를 허용 목록으로 사용한다. 등록 함수가 `HookRegistry.register`를 호출하면 `load_plugins()` 끝에서 `HookRegistry.apply_hooks()`가 대상을 감싼다. 같은 프로세스의 중복 로드는 차단한다.
- [`Engine.__init__`와 `_launch_subprocesses`](https://github.com/sgl-project/sglang/blob/v0.5.23/python/sglang/srt/entrypoints/engine.py)는 메인 프로세스에서 플러그인을 적재하고 `TokenizerManager`를 둔다. [`run_scheduler_process`](https://github.com/sgl-project/sglang/blob/v0.5.23/python/sglang/srt/managers/scheduler.py)와 [`run_detokenizer_process`](https://github.com/sgl-project/sglang/blob/v0.5.23/python/sglang/srt/managers/detokenizer_manager.py)도 각각 시작 시 적재한다. 따라서 `sys.addaudithook`는 각 프로세스에서 별도로 설치해야 한다. 이 확인은 일반 Python HTTP 실행 경로이며 Rust server·다중 tokenizer 등 다른 구성은 미검증이다.
- [`TokenizerManager.generate_request`](https://github.com/sgl-project/sglang/blob/v0.5.23/python/sglang/srt/managers/tokenizer_manager.py)는 정규화·요청 상태·토큰화·스케줄러 송신을 담당하는 async generator다. 토큰화 시점의 단일 `obj.rid`와 요청 맥락을 얻는 `_tokenize_one_request`에 요청 범위 훅을 둔다. 최적화된 `_batch_tokenize_and_process`는 모든 `obj.rid`를 배치 후보로 묶는다.
- [`Scheduler.handle_generate_request`](https://github.com/sgl-project/sglang/blob/v0.5.23/python/sglang/srt/managers/scheduler.py)는 수신한 `TokenizedGenerateReqInput.rid`의 단일 요청 처리 진입점이다. [`Scheduler.run_batch`](https://github.com/sgl-project/sglang/blob/v0.5.23/python/sglang/srt/managers/scheduler.py)는 `ScheduleBatch.reqs`를 실행한다. 배치 안의 여러 ID는 `scope=batch`·`batch_request_ids` 후보로만 기록해 단독 귀속을 막는다. `process_batch_result`는 후속 단계이며 이번 시제품의 실행 훅 대상은 아니다.

## 기록·조회 연결

- 기존 `AuditSpanWriter`, `SyncStageSlotTable`, `SysAuditCollector`를 재사용하고 `engine="sglang"`으로 기록한다. `engine-audit-span/1.0` 및 `sys_audit` JSONL 필드, 프로세스별 경로·권한, 비동기 bounded writer를 유지한다. 원문 입력은 저장하지 않는다. `sys.addaudithook`의 실행·민감 경로 파일·소켓 사건은 기존 필터와 최소 detail만 남긴다.
- SGLang은 자체 `rid`를 생성하며 Gateway는 응답의 검증된 `delivery.sglang_response_rid`를 기록한다. 플러그인 행의 `request_id=rid`를 기존 사고 조회 후보에 연결하려면 이 **검증된 응답 rid**를 후보 별칭으로 읽는다. 실패 전 응답 rid가 없는 요청은 이 연결을 추정하지 않으며 단독 귀속하지 않는다. 같은 rid가 둘 이상의 요청에 연결되면 기존 다중 후보 원칙을 유지한다.
- 훅은 관측만 수행한다. 요청 범위에서 발생한 행동은 단일 ID를 기록하고, 스케줄러 공용 배치 범위의 행동은 후보 목록만 기록한다. 별도 PID의 시스템 사건에는 기존 Tetragon 신원·시계·Pod UID·PID 및 감사 기록의 독립 일치가 계속 필요하다.

## 0.5.23 시험 배치 조건

제품 wheel을 엔진 Python 검색 경로에 설치하고 `SGLANG_PLUGINS=byul_audit`, `SGLANG_RUST_SERVER=0`, `BYUL_AUDIT_LOG_PATH=<공유 감사 JSONL 경로>`, `BYUL_AUDIT_POD_UID=<Downward API UID>`를 각 엔진 프로세스가 상속해야 한다. 감사 폴더는 별도 쓰기 UID와 중계 읽기 그룹을 유지한다. 기존 환경 M 매니페스트는 **v0.5.22**와 고정 이미지 digest를 사용하므로 시제품을 그 배치에 자동 적용하지 않는다. 0.5.23 배치의 wheel 해시·이미지 digest·정책 승인값을 별도 검증해야 한다. 공식 loader는 플러그인 함수 예외를 로그로 남기고 다음 로딩을 계속하므로, 실서버 적용 전에는 각 프로세스 감사 JSONL·heartbeat와 훅 적용 로그를 시작 게이트로 확인해야 한다.

## 로컬 완료 기준

1. 제품 wheel에 `sglang.srt.plugins` entry point가 있고, 가짜 SGLang 0.5.23 표면의 HookRegistry가 네 훅을 적용한다.
2. 모의 요청 두 개 중 표식 요청의 단일 요청 범위 `sys_audit` 실행 사건만 기존 Gateway 조회 함수와 실제 `incident attribute` CLI에서 표식으로 연결되고 정상 요청은 단독 지목되지 않는다.
3. 같은 배치에 두 요청이 있으면 `scope=batch` 후보만 나온다. 피드 원본·시계·신원 없는 실행은 현장 합격으로 세지 않는다.

## 로컬 결과 · 2026-12-06

- 구현 전 신규 시험에서 entry point·모듈·응답 rid 연결 3건이 실패했다. 구현 뒤 제품 wheel 안의 entry point와 모듈을 확인했다. 배치 토크나이저 훅의 누락도 실패 시험으로 확인 후 보완했다. 로컬 wheel SHA-256은 `acdbe202a62c4f628bc85769910b109b74bc57f26e9558345537856ffe2727ba`이며 현장 승인값은 아니다.
- 모의 단일 요청의 실행·민감 경로 파일·소켓 `sys_audit`가 `engine=sglang` JSONL에 기록된다. Gateway 조회 함수와 실제 `incident attribute` CLI가 표식 요청만 `plugin_matched`로 판정했고 겹친 정상 요청은 미지목했다. 배치 두 ID와 재사용·충돌 rid는 `plugin_candidates`로 단독 금지했다. SGLang 자체 rid를 `gateway_request_id`로 잘못 표시하지 않도록 사건·span·slot 행에서 그 필드를 비운다.
- 관련 감사·사고 조회 회귀 187 통과·5 건너뜀·20 하위 시험 통과. macOS에서 기준판도 실패하던 `/proc` 심볼릭 링크 시험 4건은 별도 확인 후 이 묶음에서 제외했다. 품질 기준 악화 없음. 실제 SGLang 0.5.23 프로세스·GPU·현장 수집/중계 동작은 미실시다. 응답 전에 엔진이 종료돼 검증된 응답 rid가 없으면 현재 Gateway 기록만으로는 단독 귀속할 수 없다.
- 공식 `v0.5.23` 태그의 `hook_registry.py`를 로컬 임시 파일로 읽고, 가짜 토크나이저·스케줄러 클래스에 실제 `HookRegistry.apply_hooks()`를 실행했다. 네 대상 모두 패치됐고 단일 요청의 `request`, 두 종류의 배치 `batch` 감사 범위와 `tokenize`·`scheduler_accept` span이 나왔다. 이는 공식 registry 코드의 로컬 호환 시험이며 SGLang 엔진 전체 기동 시험은 아니다.
