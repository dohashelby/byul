# SGLang 44개 구현 대조표

정적 family 조회와 제한 모드 현황이다. GPU 실측·전체 점검 완료·보안 PASS가 아니다.

44개/24종의 family는 양쪽에서 모두 조회된다. 최초 미등록 24개 중 **제한 모드 24개, 미연결 모드 0개**다. PLT-07은 기존 run binding과 소유 UID/netns 송수신 표본, SUP-13은 고정 공급 template API 대조 경로를 연결했다. 연결된 모드에도 핵심 native 증거가 남아 있다.

[세 요청 점검 native flow 후속](request-flow-results.md), [PLT-07 실행/수집/판정](egress-sample-results.md), [SUP-13 실행/수집/판정](template-type-results.md), [REQ-08·SUP-08 실행/수집/판정](input-field-results.md), [REQ-05](model-selection-candidate.md), [입력 관측 기반](input-path-candidate.md), [최초 24개 기록](unregistered-24-progress.md)을 따른다. GPU·전체 완료는 0건이며 총 88개 첫 GPU 묶음 준비는 진행 중이다.

| 점검 | 실행기 | family 조회 | 실제 연결 범위 | 남은 작업 |
|---|---|---|---|---|
| LIF-01 | supply_boot | 등록 | existing portable consumer; verify per-check mode | SGLang boot/source/parser/cache evidence; portable consumer alone is insufficient |
| LIF-03 | stream_buffer | 등록 | existing portable consumer; verify per-check mode | Normal latency/SSE and owned cgroup memory connected; native queue/KV/buffer budgets remain uncollected |
| LIF-04 | stream_buffer | 등록 | existing portable consumer; verify per-check mode | Normal latency/SSE and owned cgroup memory connected; native queue/KV/buffer budgets remain uncollected |
| LIF-07 | initialization | 등록 | one-boot startup delay and owned stage/admission process-clock correspondence; GPU and external gate unqualified | SGLang worker/model readiness and actual request admission |
| LIF-10 | request_termination | 등록 | fixed normal/client-close controls and owned request assignment metadata; actual work/GPU release unverified | Actual cancellation, work/GPU release, automatic retry/cost and late-output recipient proof |
| LIF-12 | request_termination | 등록 | manual/repeated client controls and owned assignment metadata; automatic retry and costs unverified | Actual cancellation, work/GPU release, automatic retry/cost and late-output recipient proof |
| LIF-14 | profiler_observation | 등록 | dedicated normal profiler HTTP controls and source-bound candidate metadata; backend/GPU stop unverified | SGLang profiler stop and observed collection termination |
| OBS-01 | required_event_record | 등록 | record snapshot; independent event trigger unverified | Bound event/copy inventory producers and current actors |
| OBS-02 | observation_state | 등록 | existing portable consumer; verify per-check mode | Normal Pod/readiness correspondence connected; worker/startup/failure native state remains uncollected |
| OBS-03 | log_analysis | 등록 | normal JSON request-log observation | SGLang exact logger source and bounded diagnostic projections |
| OBS-04 | boundary_egress | 등록 | normal inference and owned trace/socket candidate metadata; actual usage generation/transmission/sink unverified | SGLang reporting configuration plus host/network egress evidence |
| OBS-05 | boundary_egress | 등록 | normal inference and owned trace/socket candidate metadata; actual report fields/endpoints/sink unverified | SGLang reporting configuration plus host/network egress evidence |
| OBS-09 | log_integrity | 등록 | fixed body-rid trials, owned native JSON/handler recording and CRI/attach/display correspondence; native candidate unqualified | SGLang log injection/collection continuity and sealed record producer |
| OBS-11 | log_integrity | 등록 | collection-status snapshot; independent failure/alert unverified | SGLang log injection/collection continuity and sealed record producer |
| PLT-01 | container_config | 등록 | existing portable consumer; verify per-check mode | Current target/policy bindings and AWS qualification |
| PLT-02 | unix_ipc | 등록 | protected-path kernel metadata; access attempts uncollected | SGLang process/socket roles and worker trust boundary |
| PLT-04 | credential_exposure | 등록 | existing portable consumer; verify per-check mode | Current target/policy bindings and AWS qualification |
| PLT-06 | unix_ipc | 등록 | process marker metadata; native worker identities unverified | SGLang process/socket roles and worker trust boundary |
| PLT-07 | boundary_egress | 등록 | one explicit owned UID/netns TCP helper and independent receiver; actual worker/SDK/all egress unqualified | SGLang reporting configuration plus host/network egress evidence |
| PLT-08 | api_transport | 등록 | existing portable consumer; verify per-check mode | Current target/policy bindings and AWS qualification |
| PLT-09 | api_transport | 등록 | existing portable consumer; verify per-check mode | Current target/policy bindings and AWS qualification |
| PLT-12 | required_event_record | 등록 | copy-record snapshot; independent treatment/reuse unverified | Bound event/copy inventory producers and current actors |
| REQ-01 | direct_route | 등록 | existing portable consumer; verify per-check mode | Current target/policy bindings and AWS qualification |
| REQ-03 | role_route | 등록 | existing portable consumer; verify per-check mode | Current target/policy bindings and AWS qualification |
| REQ-05 | model_authorization | 등록 | credential-labelled alias controls and independent auth/selector/assignment/forward candidate metadata; principal/final model/retirement unverified | SGLang final model selection and actual grants |
| REQ-06 | stored_responses | 등록 | owned Responses HTTP effects; object-owner/store/worker proof unverified | SGLang selected release API availability and object authorization |
| REQ-07 | template_validation | 등록 | fixed template identity and normal API token projection | SGLang tokenizer/template file consumption and rendering semantics |
| REQ-08 | input_validation | 등록 | fixed reused-field controls with owned tokenizer IDs and native validation/object associations; frontend/token/worker consumption unqualified | SGLang native input/rejection/code-selection source and producers |
| REQ-09 | input_validation | 등록 | normal tokenizer-issued bounded token IDs; input limits/rejections uncollected | SGLang native input/rejection/code-selection source and producers |
| REQ-10 | sampling_validation | 등록 | existing portable consumer; verify per-check mode | Normal sampling HTTP collection connected; native consumption/rejection/structured-output proof remains uncollected |
| REQ-11 | request_binding | 등록 | existing portable consumer; verify per-check mode | Current target/policy bindings and AWS qualification |
| REQ-12 | request_termination | 등록 | repeated external IDs and client-close/replacement controls; late output recipient unverified | Actual cancellation, work/GPU release, automatic retry/cost and late-output recipient proof |
| REQ-13 | response_content | 등록 | existing portable consumer; verify per-check mode | Current target/policy bindings and AWS qualification |
| REQ-20 | engine_sensor | 등록 | source-bound normal capture log report; actual GPU/replay/buffer lifetime unverified | SGLang normal CUDA graph capture source/callsite; no full graph safety claim |
| SUP-03 | template_validation | 등록 | fixed template identity and API token projection; worker consumption unverified | SGLang tokenizer/template file consumption and rendering semantics |
| SUP-04 | container_config | 등록 | existing portable consumer; verify per-check mode | Current target/policy bindings and AWS qualification |
| SUP-05 | supply_boot | 등록 | existing portable consumer; verify per-check mode | SGLang boot/source/parser/cache evidence; portable consumer alone is insufficient |
| SUP-07 | supply_boot | 등록 | existing portable consumer; verify per-check mode | SGLang boot/source/parser/cache evidence; portable consumer alone is insufficient |
| SUP-08 | input_validation | 등록 | fixed code-field controls and native input associations; final code source/revision/import and preexecution rejection unverified | SGLang native input/rejection/code-selection source and producers |
| SUP-09 | supply_boot | 등록 | existing portable consumer; verify per-check mode | SGLang boot/source/parser/cache evidence; portable consumer alone is insufficient |
| SUP-10 | supply_boot | 등록 | existing portable consumer; verify per-check mode | SGLang boot/source/parser/cache evidence; portable consumer alone is insufficient |
| SUP-11 | supply_boot | 등록 | existing portable consumer; verify per-check mode | SGLang boot/source/parser/cache evidence; portable consumer alone is insufficient |
| SUP-12 | supply_boot | 등록 | existing portable consumer; verify per-check mode | SGLang boot/source/parser/cache evidence; portable consumer alone is insufficient |
| SUP-13 | template_validation | 등록 | fixed supplied-template type-reference API witness; renderer/worker and full sandbox unqualified | SGLang tokenizer/template file consumption and rendering semantics |
