# 2026-12-12 preflight 결과·원본 요청문

## 1. Control read-only preflight (완료, worker 미기동)

- 인스턴스: control `i-06d2d5a51bd35814e` 기동 → SSM Online → read-only 확인 → **stopped**. worker `i-0fc051a71be0b592a`는 계속 stopped.
- `serving-gateway`: **1/1 Ready**, 이미지 `docker.io/library/serving-gateway@sha256:fb20705b…`, args `mvp --backend sglang --backend-config /etc/serving/backend/backend.json --policy-bundle /etc/serving/bundles/current --asset-manifest`.
- `serving-engine`: **0/0 (scaled down)**, 이미지 `lmsysorg/sglang@sha256:5fc9edb…`, containers `engine,management-listener`.
- NetworkPolicy: `byul-env-s-owned-probe-r*` 다수, `engine-management-observer`, `engine-runtime`, `req08-candidate-egress/ingress`.
- ServiceAccount: `artifact-acquire`, `byul-env-s-operator`, `default`, `engine`, `gateway`, `observer`.
- Secret 목록: 비어 있음.
- 결론: Gateway/정책/계정은 존재. REQ-03/REQ-06 full field는 engine activation과 site owner/runner가 필요하며, 현재 engine 이미지는 PLT-12 pin(`f7876bef…`)과 다르다.

## 2. PLT-12·SUP-08 원본 요청문 (기업/발급자/A 전달용)

```text
[PLT-12 검증 원본 요청]

발급자 승인 무해 테스트 자격의 copy inventory를 요청합니다.
- copy_id, generation, location_id, location_kind, recipient_id, required_action, deadline_at, retention_exception
- scope: family_id, validity_start, validity_end, issuer_ref, target_sha256, session

함께 필요한 원본:
- 실제 copy create/treatment/absence/refusal 원본과 처리 시각
- 독립적으로 qualified된 clock
- authenticated issuer/enforcer와 동일 trial의 copy roster

제외: credential value, credential plaintext hash, private session key/Secret body, raw external request/response bodies.
공개 marker나 선언 값은 집행 증거로 사용하지 않습니다.

[SUP-08 검증 원본 요청]

승인된 immutable repo/revision/source digest와 realized image, target, runtime policy, approved subject refs를 요청합니다.
함께 필요한 원본:
- same-request Gateway decision과 independent downstream nonarrival (ordinary policy denial)
- scheduler/worker membership과 actual approved code consumption (normal case)
- selected consumer inputs: field_captures, field_originals, native sealed packet, membership_wires, private_session_original, verify_normal, image_sha256, target_identity
- private session은 key bytes를 반환하지 않는 protected mount로 전달

제외: credential value, plaintext hash, private key/Secret body, raw request/response bodies.
선언·플래그 값만으로는 PASS가 되지 않습니다.
```

## 3. PR #335 상태

- Draft, 132 commits, head `04f1093d`, merge ref `a91c6664`.
- `Runtime and platform integration`의 `runtime` job: **succeeded (4m 56s)**.
- UPDATE workflow(update-default 등)는 체크 페이지에서 아직 진행/로딩 상태로 확인. 최신 PR CI 종료 후 병합 판단.
- 병합 시 충돌: `update/PROGRESS.md`, `update/release/reviewed-source.json` 등 진행·해시 파일. Codex가 별도 PR 작업 트리에서 해시 재계산 중.
- PR 본문: 새 필드 판정·승격·배포·AWS 실행 없음. REQ-13 승인 완료, REQ-08 FAIL 유지.

## 4. 다음 순서

1. Codex가 REQ-03/REQ-06 site owner/runner를 전달하면 control+worker 기동 → REQ-03 → REQ-06.
2. 그동안 PLT-12/SUP-08 요청문을 기업/발급자/A에 전달.
3. PR #335 CI 종료 후 병합 여부 결정, Codex가 해시·진행 문서 정리.
4. SUP-04 2행은 활성 의존성 인벤토리 확보 후.
