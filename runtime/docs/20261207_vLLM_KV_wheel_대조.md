# vLLM 0.34.0 wheel KV 대조

[공식 PyPI 배포](https://pypi.org/project/vllm/0.34.0/)의
`vllm-0.34.0-cp38-abi3-manylinux_2_28_aarch64.whl` 전체 238,960,498바이트를 받았다.
SHA-256은 게시값 `7d96231fc141ad4b3a441292b77362b285b335ca7d1b0e2ab441d4ebde82f405`와 일치한다.
아래 줄 번호는 wheel 안의 `vllm/v1/` 기준이다. 플랫폼은 Linux arm64이며 로컬 호스트는 macOS arm64다.

## 실제 함수와 필드

| 항목 | wheel 서명·타입 | 호출 또는 값의 출처 |
| --- | --- | --- |
| `Scheduler.schedule` | `schedule(self, throttle_prefills=False)` | `core/sched/scheduler.py:716`, `engine/core.py:723,785`에서 위치 인자로 throttle 전달 |
| `Scheduler.update_from_output` | `update_from_output(self, scheduler_output, model_runner_output)` | `core/sched/scheduler.py:2301`, `engine/core.py:737,843`에서 두 값을 위치 인자로 전달 |
| `KVCacheManager.allocate_slots` | `allocate_slots(self, request, num_new_tokens, num_new_computed_tokens=0, new_computed_blocks=None, num_lookahead_tokens=0, num_external_computed_tokens=0, delay_cache_blocks=False, num_encoder_tokens=0, full_sequence_must_fit=False, reserved_blocks=0, has_scheduled_reqs=True, skip_zeroing_group_ids=())` | `core/kv_cache_manager.py:401`. `core/sched/scheduler.py:930`의 실행 중 요청에는 두 적중·지연 인자가 없다. 1497의 대기 요청에는 `new_computed_blocks=`와 `delay_cache_blocks=`가 키워드다. 실제 서명은 둘 다 위치 인자로도 허용한다. |
| `BlockPool.cache_full_blocks` | `cache_full_blocks(self, request, blocks, num_cached_blocks, num_full_blocks, block_size, kv_cache_group_id, block_mask=None)` | `core/block_pool.py:203`, `core/single_type_kv_cache_manager.py:537`에서 self 외 전부 키워드 |
| `BlockPool._remove_cached_block_hashes` | `_remove_cached_block_hashes(self, block)` | `core/block_pool.py:605`. 270 등록 교체, 518·527 부분 캐시 처리, 677 재사용, 766 퇴거에서 위치 인자로 호출 |
| `BlockPool.reset_prefix_cache` | `reset_prefix_cache(self)` | `core/block_pool.py:861`. `Scheduler`의 리셋은 `scheduler.py:3346`에서 관리자 리셋으로 이어지고, 관리자는 `kv_cache_manager.py:714`에서 coordinator에 넘긴다. `kv_cache_coordinator.py:402`가 각 풀을 리셋한다. |
| `Scheduler._preempt_request` | `_preempt_request(self, request, timestamp, drop_stale_output=False)` | `core/sched/scheduler.py:1853`, 988의 할당 압박과 3344의 캐시 리셋에서 호출. 압박 감사는 현재 스케줄의 할당 실패에 연결된 선점만 다룬다. |
| `Scheduler._free_request` | `_free_request(self, request, delay_free_blocks=False)` | `core/sched/scheduler.py:3170`, 2541과 3164에서 종료 처리 |
| `Request.num_preemptions` | 정수, 초기 0 | `request.py:226`; 코어 선점 경로 `scheduler.py:1891`에서 증가 |
| `Request.num_stale_output_tokens` | 정수, 초기 0 | `request.py:172`; 선점 경로에서 남은 in-flight 토큰 수를 기록하며, 출처 확인에서 stale 요청을 제외 |
| `Request.external_req_id` | 코어의 `Request`에는 필드가 없다. `EngineCoreRequest.external_req_id`는 `str \| None`이다. | `engine/__init__.py:210`, `engine/input_processor.py:346–359`, `request.py:257–264`. 코어에서는 접미사가 붙은 요청 ID를 전달받으므로 Gateway가 보낸 ID는 기존 접미사 해석 함수로 복원한다. |
| `KVCacheBlock.block_hash` | `BlockHashWithGroupId \| None`. `BlockHashWithGroupId`의 런타임 기반형은 `bytes`다. | `core/kv_cache_utils.py:56,179`. 로그에는 원래 bytes 대신 HMAC을 저장한다. |
| `SchedulerStats.kv_cache_usage` | `float`, 기본 0.0 | `metrics/stats.py:238`, `core/sched/scheduler.py:3428`에서 `kv_cache_manager.usage`를 그대로 대입 |
| `PrefillStats` | `num_cached_tokens`와 `num_external_cached_tokens`는 정수 | `metrics/stats.py:308–340`, `scheduler.py:1293`에서 설정하고 2510에서 결과로 이동. 감사는 스케줄 입장 시 기존 값을 읽는다. |

## 수정과 회귀

- `kv_contract.py::check_kv_signatures`가 파라미터 이름·종류·기본값을 대조한다. 활성화 시 계약 확인이 끝난 뒤에만 해당 KV 훅을 붙인다. 설치 오류는 `kv_hook_install_errors`로 집계한다. 런타임 감사 실패는 `kv_hook_errors`다.
- `allocate_slots`는 `Signature.bind`를 사용해 위치·키워드를 같은 규칙으로 읽는다. `cache_full_blocks`는 `*args, **kwargs`를 원 함수로 그대로 전달한 뒤 감사에만 바인딩을 사용한다.
- 캐시 제거 전에 지문에 필요한 정보만 안전 호출로 읽는다. 원래 제거가 성공한 뒤 감사 상태를 정리한다. 지문 읽기나 정리에 실패하면 감사 출처를 폐기한다. 다른 신규 훅도 전·후처리 예외가 원 호출을 막지 않도록 했다.
- `test_downloaded_wheel_signatures_and_calls`는 wheel 해시와 함수 서명, 할당·발행 호출 형태를 정적으로 확인했다. `test_installed_vllm_034_signatures`는 설치된 배포판에 `inspect.signature`를 사용한다. 이 호스트에서는 vLLM 0.34.0을 설치하지 않아 건너뛰었다.
- CPU 소형 모델 끝-끝은 미실시다. 배포 wheel은 Linux 바이너리이고 로컬은 macOS다. 등록된 로컬 Docker 환경에서도 가동 중인 Linux 런타임에 연결하지 못했다. wheel 정적 대조와 모의 스케줄러 출처 시험을 별개 근거로 보관한다.

관련 회귀는 47건 통과, 3건 건너뜀, 하위 판정 23건 통과다.
건너뛴 시험은 미설치 환경의 inspect 1건과 x86_64 wheel 전용 기존 시험 2건이다.
공식 arm64 wheel 정적 시험은 통과했다.

## 동결판부터의 리뷰 범위

| 파일 | 함수 또는 검토 대상 |
| --- | --- |
| `audit_plugin/kv_contract.py` | `check_kv_signatures`, `load_kv_contract` |
| `audit_plugin/kv_prefix.py` | `_request_id`, `_audit_safely`, `_install_safely`, `PrefixReuseAudit`의 지문·적중·발행·확인·입장, `install_prefix_wrappers`, `install_prefix_audit` |
| `audit_plugin/kv_pressure.py` | `KVPressureAudit.install`, `note_allocation`, `note_preemption` |
| `audit_plugin/resource_usage.py` | `_count_held_blocks`, `_wrap_kv_allocate`, `_wrap_scheduler_free`, `install_resource_usage_hooks` |
| `audit_plugin/process_setup.py`, `audit_plugin/plugin.py` | `install_aux_collectors`, `AuditSpanWriter.health_status`, `_heartbeat_loop` |
| `test_kv_prefix_audit.py`, `test_kv_resource_audit.py`, `test_vllm_kv_contract.py`, `benchmark_kv_prefix_mock.py` | 훅·실패 격리와 wheel 계약, 모의 벤치마크 |
| `docs/plan/07_목표_매핑표.md`, `20261207_KV_감사_검토.md`, 이 문서 | 승인 기록, 최초 시제품, wheel 재검토 |
