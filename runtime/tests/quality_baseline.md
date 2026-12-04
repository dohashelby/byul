# 런타임 품질 기준 (2026-12-04)

기준판은 `c0679aa0`이다. `python3 runtime/scripts/quality_metrics.py --root runtime --check runtime/tests/quality_baseline.json`으로 확인한다.

| 지표 | 종전 상한 | 현재 상한 | 근거 |
| --- | ---: | ---: | --- |
| `cli_add_argument_calls` | 561 | 564 | Tetragon 스트림의 엔진 실행·종료 구독 설정 세 개가 추가됐다. |
| `files_over_800_lines` | 19 | 19 | 엔진 프로세스 설정, Kubernetes 중계 전송, Pod 일치 조건을 역할별 파일로 분리했다. |
| `functions_over_80_lines` | 133 | 133 | 사고 조회의 감사 구간 읽기와 슬롯 병합을 별도 함수로 분리했다. |
| `functions_over_8_args` | 40 | 43 | `attribute_incident_window`, `query_stage_latency_window`, `TetragonStream.__init__`의 기존 호출 형식을 보존한다. 설정 객체 도입과 호출부 통합은 12/8 이후 정리 항목이다. |

## 새 CLI 인자

| 옵션 | 필요한 이유 |
| --- | --- |
| `--engine-process-events` | 정책 이름 없는 exec·exit를 엔진 Pod 범위에서 별도 구독한다. 설치기가 명시적으로 켜고 기존 정책 전용 호출의 기본 동작을 유지한다. |
| `--engine-process-namespace` | 정책 수집 범위와 엔진 Pod 네임스페이스가 다른 배치에서 엔진 구독의 네임스페이스를 지정한다. 생략하면 기본 정책 네임스페이스를 사용한다. |
| `--engine-process-label` | 엔진 Pod를 호스트 및 다른 워크로드와 구분하는 라벨을 지정한다. 배치마다 엔진 라벨이 다를 수 있으며 기본값은 `app=serving-engine`이다. |
