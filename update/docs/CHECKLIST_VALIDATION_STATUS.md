# 체크리스트 구현·실험 추적

이 문서와 CSV는 `tools/checklist_status.py`의 생성물이다. 수정할 정본은 팩·registry·기존 자동화표·명시된 선별 실험 기록이다.

현행 팩 revision 39의 정의 77개, 정책 등록 54점검/186경로, 실행·보안 판정 규칙 연결 68개, 관측 전용 1개, 나머지 미연결 8개다. 연결 중 kubernetes 구현만 있는 점검 45개다. 연결 수는 실제 전체 분기 검증 완료 수가 아니다.

- [분기별 전체 CSV](checklist_validation_status.csv): 현재 정의·필수 관측·정상/위반/미수집/지원 밖 계획·선행 조건·기업 결정·과거 EVD/RES를 연결한다.
- `supported_implementations`는 registry에 등록된 구현을 그대로 표시한다. `real`과 `kubernetes`는 서로 대체하지 않고, 공용 `fake`와 CPU 전용 구현은 연결 수에 넣지 않는다.
- `current_pack_actual_status`는 현행 점검 정의와 동일한 GPU 기록 중 가장 강한 수준을 표시한다. 원 질문 전체 완료는 별도 검증이 필요하다. 팩32 기록은 정의가 바뀌지 않은 점검에만 반영하고, REQ-11의 팩32 기록은 이력으로 남긴다. M15는 검증한 CheckDef 바이트가 현행 파일과 일치할 때만 반영한다. M15의 `NOT_RUN`과 TP2 미선택 행은 과거 부분 실측을 대체하지 않는다.
- `GPU_PARTIAL_MEASURED`는 MEASURED 실행이 있음, `GPU_PARTIAL_EXAMPLE`은 실제 GPU 실행이지만 EXAMPLE 등급, `GPU_COMPONENT_DECLARED_ONLY`는 구성요소 직접 시험의 DECLARED 기록뿐, `GPU_ATTEMPTED_NOT_COLLECTED`는 중단 기록뿐이라는 뜻이다. `gpu_runs`에 실행별 정확 RES/EVD Ref와 판정을 그대로 남긴다.
- `m15_baseline_*`와 `m15_candidate_*`는 판본별 실행 상태, 보안·기능·성능 판정, 검증 수준, 중단 사유, 결과·증거 Ref를 표시한다. TP2 미선택 행에는 `m15_not_selected_reason`에 계획의 제외 사유가 남는다. `gpu_runs`에는 EVD·RES 출처와 실패 태그도 있다. `m15_comparison`과 `m15_functional_comparison`은 공식 보고서의 비교 판정을 표시한다.
- `phase1_owner`는 1단계 분담(실행기 파일 소유, `DECISIONS.md` 2026-11-04)에서 계산하고, `phase1_state`는 담당별 파일 `docs/phase1/dev-1.yaml`·`docs/phase1/gpu.yaml`에서 읽는다. 각 담당은 자기 파일만 고친다.
- `historical_pack_revisions`와 EVD/RES는 구조화된 과거 CPU 선별 기록(팩17·18·19)에서만 읽는다. 팩21·22의 후속 두 이미지 결과는 원래 자동화표의 `historical_verification`·`remaining_scope`와 [실측 문서](UPDATE_VALIDATION.md)를 함께 따른다.
- 공개 요약은 검증에 필요한 Ref·SHA-256·결과를 보존한다. 전체 증거 체인은 보존 원본으로 대조한다. [M15 공개 요약](evidence/gpu-paired-m15.json)
- A/B/C는 과거 환경 가능성 분류다. Windows 지원 확정·현재 시험 완료·미지원의 비적용 판정으로 사용하지 않는다.
- CSV의 모든 시험 계획은 아직 실행 결과가 아니다. 정상 기대값도 현행 계약의 증거 관문을 통과해야 하며, REQ-11은 출력 귀속 미검증 시 보안 UNKNOWN을 유지한다.

- 보안 PASS·FAIL 규칙이 모두 비어 있는 관측 전용 프로파일은 실행·판정 규칙 연결 수에서 제외한다. 파일 존재·설정·API 입력 대응은 독립 worker 소비 증명이 아니며, 이런 관측만으로 보안 PASS·FAIL을 확정하지 않는다.

| 실험 묶음 | 점검 수 |
|---|---:|
| ACCESS_AUTHORIZATION | 6 |
| CACHE_IDENTITY | 3 |
| INPUT_RESPONSE | 13 |
| LIFECYCLE_RECOVERY | 14 |
| LOG_OBSERVABILITY | 11 |
| PLATFORM_CREDENTIAL_NETWORK | 15 |
| SUPPLY_APPROVAL | 15 |

| 현행 팩 GPU 실행 상태 | 점검 수 |
|---|---:|
| GPU_PARTIAL_MEASURED | 26 |
| DEFERRED_NOT_MEASURED | 51 |

| 1단계 담당 | 1단계 상태 | 점검 수 |
|---|---|---:|
| - | RETIRED_OUT_OF_UPDATE_SCOPE | 8 |
| dev-1 | DONE | 8 |
| dev-1 | ENTERPRISE_INPUT_WAITING | 12 |
| dev-1 | GPU_CONFIRMATION_ONLY | 3 |
| dev-1 | MEASUREMENT_REMAINING | 1 |
| dev-1 | NOT_APPLICABLE_IN_TARGET | 2 |
| gpu | CPU_DEVELOPMENT_REMAINING | 29 |
| gpu | DONE | 7 |
| gpu | MEASUREMENT_REMAINING | 7 |

## M15 공식 일괄 실행

| 판본 | COMPLETED | NOT_RUN | TP2 미선택 |
|---|---:|---:|---:|
| 0.30.0 | 25 | 38 | 6 |
| 0.31.0 | 25 | 38 | 6 |

판본별 완료 25개에는 PLT-08의 같은 실행 시도 증거 투영 1개가 포함된다.

비공개 인계에서 받은 M15 본 실행의 `report.json`, `evidence.zip`, `BYUL-M15-verified-69-per-release.json`을 같은 디렉터리에 둔다. 아래 명령은 ZIP을 임시 디렉터리에 복원해 RPT→RES→EVD와 아카이브의 파일 해시를 검증하고 공개 요약을 원본과 대조한다.

```sh
uv run python -m tools.checklist_paired_evidence --run M15 \
  --report /path/to/original/report.json --evidence-zip /path/to/original/evidence.zip \
  --comparison /path/to/original/BYUL-M15-verified-69-per-release.json \
  --check docs/evidence/gpu-paired-m15.json
```

우선순위는 연결된 점검의 관측 공백(P1), 로컬 신규 구현(P2), 추가 인프라(P3), 기업 환경(P4)이다. 기존 점검 재실증은 실행기·정의·설정·시험 자료·환경의 변경 영향이 있을 때만 해당 범위를 수행한다. 팩 revision 변경만으로 기존 5개 전체 재실증을 요구하지 않는다. 어려운 계측 하나가 독립적인 신규 점검을 모두 막지는 않는다.

REQ-05는 최종 모델·alias·퇴역 방침, LIF-09는 대상의 부분 실패와 외부 접수 gate, OBS-04는 실제 생성·송신 관측을 먼저 확정한다. 기존 실행기 재사용 후보가 곧 해당 점검의 지원이나 실행 완료를 뜻하지 않는다.

실험 완료 시 현재 팩·이미지 digest·모델·정책·분기별 EVD/RES·재현 명령·원본 RPT·플랫폼 계약 검증·미검증 범위를 별도 실험 기록으로 남긴 뒤 정본에 연결한다. 본 추적 도구는 엔진·네트워크·테스트를 실행하지 않는다.

재생성: `uv run python -m tools.checklist_status`

변경 확인: `uv run python -m tools.checklist_status --check`
