# Linux 기준판 `c0679aa0`과 통합판을 Linux Python 3.12.3에서 대조할 때 아래 두 시험에서 간헐적인 실패가 발생했다. HTTP 응답을 다 읽은 뒤에도 요청 처리 스레드가 동시 처리 슬롯을 반납하기까지 시간이 걸렸다.

현재 시험은 정상 요청의 최종 감사 기록과 슬롯 반납을 확인한 뒤 기존 스트림이 한 자리만 점유하는지 검사한다. 두 시험 모두 예상 실패 표시를 제거했다. 키 교체 후에도 원래 기한을 지키는지, 응답을 읽지 않는 연결이 만료되면 슬롯이 반환되는지 확인한다. [품질 기준](quality_baseline.md)도 함께 확인한다.

| pytest ID (`runtime/tests/` 기준) | 이유 |
| --- | --- |
| `test_mvp_auth.py::AuthGatewayHttpTests::test_key_rotation_preserves_the_original_stream_deadline` | 키를 교체할 때 스트림 슬롯이 반납되기 전에 조회하면 `in_flight`가 1이 아닌 2로 관측된다. |
| `test_mvp_stream.py::StreamingHttpTests::test_nonreading_tcp_client_releases_slot_without_blocking_normal_requests` | 소켓을 읽지 않는 클라이언트의 슬롯 반납 시점에 따라 `in_flight`가 1이 아닌 2다. 이전 Linux 기준판 전체 실행에서 재현됐다. |

정적 웹을 빌드하지 않은 이전 실행에서 나온 다섯 건의 `built web required`·`built static web required`는 빌드 단계로 해결했다.
