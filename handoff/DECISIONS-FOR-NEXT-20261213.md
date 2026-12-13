# 다음 담당자가 결정할 사항 (2026-12-13)

이 문서는 **다음 담당자가 직접 선택해야 하는 결정**을 모은 것이다. 각 항목에 선택지·영향·권장안·확인 방법을 적었다.
결정 결과는 이 파일 아래 “결정 기록”에 추가하거나, 저장소 `update/DECISIONS.md`에 날짜와 함께 남긴다.

---

## D1. 필드 담당과 접근권 승계

**결정할 것**: REQ-03/06 등 서울 필드 실행을 누가 맡는가.

| 선택지 | 내용 | 영향 |
|---|---|---|
| A | Codex가 필드 계속, 코드 담당은 코드·매트릭스 | 역할 분리가 유지됨. 코드 담당은 AWS 접근 불필요 |
| B | 새 담당자가 필드+코드 모두 | AWS·CloudShell·플랫폼 채널 접근 승계 필요 |
| C | 묶음별 분담(REQ-03/06은 Codex, 나머지는 새 담당) | 인계 비용 증가 |

**권장**: A. 현재 문서·브랜치·증거가 Codex 필드 기준으로 정리되어 있다.

**확인 방법**
```bash
aws sts get-caller-identity            # 계정 834058543745
aws ssm start-session --target i-06d2d5a51bd35814e
kubectl auth can-i list secrets -n serving-lab
```

**주의**: Secret/자격 실제 값은 채팅·문서에 쓰지 않는다. 보호 경로와 이름/Ref만 공유한다.

---

## D2. 플랫폼 입력 요청 채널

**결정할 것**: `PLATFORM-INPUT-REQUEST.md`를 어디로 보내는가.

| 선택지 | 필요한 것 |
|---|---|
| A 세션 링크 | A 담당 세션 URL |
| 플랫폼 채널 | 채널명·담당자 |
| 담당자 이메일 | 수신자 주소 |

**권장**: 플랫폼 채널. 요청서에 이미 입력 목록이 정리되어 있어 링크/채널만 정하면 된다.

**요청 대상 핵심**
- `serving-lab/serving-gateway-auth` Secret, `serving-gateway-backend` ConfigMap
- `byul-req03-probe-0523/0522`, `byul-sglang-stored-0523/0522`
- owner/other 자격, worker bridge+SHA, namespace UID, deployment spec SHA
- `combined-launch.py` 포함 worker assets SHA-256

**확인**: 요청서 발송 후 `site-input-register-4.json`의 4행이 `site_execution_ready=true`로 바뀌는지.

---

## D3. canonical matrix 적용 담당

**결정할 것**: 7단계 매니페스트를 canonical matrix에 누가 적용하는가.

| 선택지 | 내용 |
|---|---|
| A | Codex가 적용·r88 생성 (매트릭스 소유자) |
| B | 새 담당자가 적용하고 Codex가 검토 |
| C | 자동화 스크립트를 만들어 반복 적용 |

**권장**: A + B 검토. 매니페스트는 `handoff/STAGE-EVIDENCE-MANIFEST-20261212.json`에 있고, 적용 대상은 `output/.../code-readiness-88-route-integrated.json`(r87)이다.

**절차**
1. 각 행 `stage_evidence`에 매니페스트 상태 반영
2. `ready` 단계에 `references`(path+sha256) 첨부, evidence root 안에 실제 파일 존재
3. `partial`/`missing`은 `external_input_blocked`에 `blocked_inputs` 이름
4. 실행:
```bash
guard-sglang code-readiness \
  --inputs <수정한 canonical json> \
  --evidence-root <output 루트> \
  --out <r88 json>
```
5. 예상 승격 **0행**. 7단계가 모두 ready인 행만 오른다.

**주의**: 절대경로/`..` 참조는 `SGLANG_READINESS_REFERENCE_OUTSIDE_ROOT`로 거부된다.

---

## D4. PR #341 (SUP-13 Kubernetes)

**결정할 것**: 어떤 방식으로 재개하는가.

| 선택지 | 내용 | 비용 |
|---|---|---|
| A | `kubernetes_http.py` 변경 유지 + reviewed transport 계약 갱신 + **GPU worker-security 재자격** | 재자격 일정 필요 |
| B | 공유 transport 불변, SUP-13 전용 하위 클래스 신설 | 새 transport 코드 리뷰 필요, 이중 구현 위험 |
| C | 보류 유지, SUP-13 K8s는 UNKNOWN으로 남김 | SUP-13 서울 필드 증거 확보 불가 |

**권장**: A. 단, 리터럴만 갱신해 CI를 통과시키는 것은 금지.

**A에서 갱신할 고정 위치**
- `update/src/guard/runtime/reviewed_http_contract.py` `_CURRENT_RAW`
- `sglang-extension/.../native_c/response_execution.py` `UPSTREAM_SOURCE`
- `sglang-extension/.../native_c/role_route_execution.py` `UPSTREAM_SOURCE`
- `update/src/guard/collectors/worker_security.py` 복합 source identity → 재자격

**확인**: `test_reviewed_http_contract.py` green + GPU 자격 증거.

---

## D5. extension CI 정책

**결정할 것**: 세 가지.

| 항목 | 선택지 | 권장 |
|---|---|---|
| required check | 즉시 / 1주 관찰 후 / 계속 비필수 | **1주 관찰 후 required** |
| private fixture | CI에 포함 / 계속 제외 | **계속 제외**, 필요 시 별도 nightly |
| `fastapi` | 시험 의존성 추가 / 2파일 제외 유지 | **추가**, 2파일 목록 복귀 |

**현재 상태**: 298파일, 4,917 passed / 14 skipped. 171파일은 사유와 함께 제외.

**확인**: `.github/sglang-extension-tests.txt`, `.github/sglang-extension-tests-excluded.txt`.

---

## D6. #336 site runner 병합 시점

**결정할 것**: REQ-03/06 실행 전에 언제 병합하는가.

**권장**: 플랫폼 입력 도착 **전에** 병합. 그래야 입력 도착 즉시 사전검증이 가능하다.

**확인**: `9fd5ed19`가 main의 조상인지, `run_seoul_req03_req06.py`가 main에 있는지.

---

## D7. 남은 필드 입력 우선순위

**결정할 것**: 7점검·14행 중 무엇을 먼저 할지.

| 순위 | 점검 | 이유 |
|---|---|---|
| 1 | REQ-03 → REQ-06 | 첫 필드 묶음, 입력 요청서 준비됨 |
| 2 | SUP-04 | 기존 API 감사 원본 재사용 가능, 남은 코드 1건 |
| 3 | OBS-04·05 | 보고 생성기·송신기 입력 |
| 4 | PLT-07·09 | Hubble/DNS, TLS 수집기 |

**권장**: 1 → 2 → 3 → 4. 1이 막히면 2를 먼저.

---

## D8. 결정 기록 양식

결정 후 아래를 채워 `update/DECISIONS.md`에 추가한다.

```text
- 2026-MM-DD · 사용자 결정("<원문>"): <결정 내용>. <이유/영향>.
```

또는 이 파일의 각 항목 아래에:

```text
**결정**: A
**결정자/일시**: ...
**근거**: ...
```

---

## 결정이 끝나기 전에도 할 수 있는 일

- 7개 PR 병합·CI 확인
- 매니페스트 적용(r88)
- extension CI 로컬 실행
- #336 병합
- 문서·경로 정리

즉 **D1·D2만 외부 의존**이고, D3~D7은 저장소 작업과 병행할 수 있다.
