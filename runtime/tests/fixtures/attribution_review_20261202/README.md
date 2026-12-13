# 2026-12-02 귀속 검토 재현 입력

모두 시험용 데이터다. `saturated_review.slots.gz`는 검토 중 만든
`demo.slots`의 원본 바이트를 압축해 보관했다. 압축 해제 SHA-256은
`6fb416384f981df1a593e3eb7b77403345237b69b37433db5144b5d3d3c6392b`다.
그 외 입력은 검토에서 확인한 재현 조건과 결과를 바탕으로 다시 만들었다.
Tetragon 입력은 [공식 이벤트 JSON](https://tetragon.io/docs/concepts/events/)과
[1.7.1 API](https://pkg.go.dev/github.com/cilium/tetragon/api@v1.7.1/v1/tetragon#ProcessExit)의
원본 형식에 맞췄다.

| 입력 | 확인 조건 |
| --- | --- |
| `tetragon_exit.native.jsonl` | 원본 한 줄부터 종료 관측 기록까지 변환. 수정된 경로의 일반 회귀시험 |
| `concurrent_gateway.jsonl`, `corrupt_audit.jsonl` | 겹치는 두 요청에서 한 감사 행이 손상되면 단독 지목 불가 |
| `matching.json` | 서로 다른 감사·단계 후보가 겹치면 단독 지목 불가. exec 사건에 열린 단계 슬롯만으로 귀속 불가 |
| `slot_saturation.json`, `saturated_review.slots.gz` | 65번째 진입과 기존 슬롯 종료의 충돌. 원본 슬롯 테이블로 제어 노드 복사도 시험 |
| `tetragon_exec.native.jsonl` | incident 조회가 원본 중첩 사건 형식에서 종류와 프로세스를 읽음 |
| `relay_inputs.json` | 첫 4 KiB 바깥 동일 길이 슬롯 변경을 수신하거나 누락 표시. 중간 회전 파일 누락 시 수집 공백 표시 |

`test_attribution_review_20261202.py`에서 미해결 조건을 strict xfail로 실행한다.
기준 브랜치에 없는 Phase 2 진입점은 skip한다. 수정이 합쳐져 XPASS가 나오면
해당 표시를 제거하고 일반 회귀시험으로 전환한다.
