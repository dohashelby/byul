# 런타임 품질 기준 (2026-12-15)

기준판은 `c0679aa0`이다. `python3 runtime/scripts/quality_metrics.py --root runtime --check runtime/tests/quality_baseline.json`으로 확인한다.

| 지표 | 종전 상한 | 현재 상한 | 근거 |
| --- | ---: | ---: | --- |
| `cli_add_argument_calls` | 561 | 564 | Tetragon 스트림의 엔진 실행·종료 구독 설정 세 개가 추가됐다. |
| `files_over_800_lines` | 19 | 6 | Gateway·감사·관측 등 제품 코드와 실험 도구를 분리했다. 아래 표에 남은 범위를 기록한다. |
| `functions_over_80_lines` | 133 | 133 | 사고 조회의 감사 구간 읽기와 슬롯 병합을 별도 함수로 분리했다. |
| `functions_over_8_args` | 40 | 43 | `attribute_incident_window`, `query_stage_latency_window`, `TetragonStream.__init__`의 기존 호출 형식을 보존한다. 설정 객체 도입과 호출부 통합은 후속 정리 항목이다. |

## 800줄 초과 파일의 범위

| 검사 위치 | 개수 | 유지 사유 |
| --- | ---: | --- |
| `src` | 0 | 제품 모듈 분리 |
| `labtools` | 4 | CPU 검사와 B5 도구의 단독 실행, selected 검사와 인수 실행의 원본 검증 유지 |
| `tools` | 2 | 관측 피드와 알림 도구의 단일 파일 실행 유지 |

이 지표는 `src`·`labtools`·`tools`를 집계한다. 별도 설치 코드인 `deploy`에는 800줄을 넘는 `collector_install.py`와 `install_runtime_node.py`가 있다.

## 새 CLI 인자

| 옵션 | 필요한 이유 |
| --- | --- |
| `--engine-process-events` | 정책 이름 없는 exec·exit를 엔진 Pod 범위에서 별도 구독한다. 설치기가 명시적으로 켜고 기존 정책 전용 호출의 기본 동작을 유지한다. |
| `--engine-process-namespace` | 정책 수집 범위와 엔진 Pod 네임스페이스가 다른 배치에서 엔진 구독의 네임스페이스를 지정한다. 생략하면 기본 정책 네임스페이스를 사용한다. |
| `--engine-process-label` | 엔진 Pod를 호스트 및 다른 워크로드와 구분하는 라벨을 지정한다. 배치마다 엔진 라벨이 다를 수 있으며 기본값은 `app=serving-engine`이다. |
