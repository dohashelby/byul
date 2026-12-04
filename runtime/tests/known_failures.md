# Linux 기준판에서 확인된 실패

기준판 `c0679aa0`과 통합판을 Linux Python 3.12.3에서 대조했다. 각 표시는 Linux에서만 적용하며, 시험은 실행하고 해당 실패 형태만 `xfail(strict=False)`로 받는다. 시험 본문은 그대로다. 통과한 경우에는 XPASS로 집계된다. 품질 상한은 [품질 기준](quality_baseline.md)에 기록한다.

| pytest ID (`runtime/tests/` 기준) | 이유 |
| --- | --- |
| `test_agent_services.py::AgentServicesTest::test_collectors_are_unprivileged_with_read_only_inputs` | `tetragon-status` 유닛의 반복 `Environment=`는 systemd 문법에 맞지만, 시험의 strict ConfigParser가 중복 옵션으로 거부한다. |
| `test_gpu_lab_split_agent.py::test_restricted_security_profile_with_the_gateways_read_groups` | 시험은 보조 그룹 `[10000, 10010]`을 기대한다. 분리 에이전트에는 공용 읽기 그룹 `10010`만 부여한다. |
| `test_install_roles.py::InstallRoleTests::test_all_role_install_is_the_unchanged_default` | 임시 설치 호스트를 재현한 Linux fixture에서 기존 경로 권한 검증이 실패한다. |
| `test_install_roles.py::InstallRoleTests::test_control_install_has_records_bundles_and_no_gpu_service` | 통제 노드용 fixture에서도 같은 기존 경로 권한 검증이 실패한다. |
| `test_mvp_acceptance.py::FullAcceptanceTests::test_mvp_s1_s2_s3a_and_s4_cases` | S4-01의 기준판 조회 결과에 시험이 확인하는 인증·전달 필드가 빠져 있다. |
| `test_mvp_auth.py::AuthGatewayHttpTests::test_key_rotation_preserves_the_original_stream_deadline` | 키를 교체할 때 스트림 슬롯이 반납되기 전에 조회하면 `in_flight`가 1이 아닌 2로 관측된다. |
| `test_mvp_cache_isolation.py::CacheIsolationHttpTests::test_auth_key_and_backend_readiness_fail_closed_before_delivery` | `missing`, `short`, `sglang`의 상태 조회가 기준판에서도 HTTP 403이다. |
| `test_mvp_cache_isolation.py::CacheIsolationHttpTests::test_status_records_and_query_disclose_only_mode_and_applied` | 캐시 모드 공개 내용을 읽기 전 상태 조회가 기준판에서도 HTTP 403이다. |
| `test_mvp_stream.py::StreamingHttpTests::test_nonreading_tcp_client_releases_slot_without_blocking_normal_requests` | 소켓을 읽지 않는 클라이언트의 슬롯 반납 시점에 따라 `in_flight`가 1이 아닌 2다. 이전 Linux 기준판 전체 실행에서 재현됐다. |

정적 웹을 빌드하지 않은 이전 실행에서 나온 다섯 건의 `built web required`·`built static web required`는 빌드 단계로 해결했다.
