# 환경 A · 17-x LAB 오버레이

환경 A의 실제 엔진 handoff에 별도 LAB wheel을 설치하는 initContainer를 더한다. 제품 Gateway와 제품 wheel은 `gpu-lab-split-full`과 같다.

- `deploy/engine-audit/Dockerfile.lab`로 별도 LAB 이미지를 빌드한다. 두 이미지의 베이스는 09에 지정한 고정 digest를 사용한다.
- `lab-wheel.patch.yaml`의 LAB 이미지 태그를 반입할 이미지로 고정하고 initContainer·엔진의 `REPLACE_LAB_WHEEL_SHA256`을 실제 LAB wheel SHA-256으로 바꾼다. 환경 A 승인 정책의 `launch_settings.byul_audit_plugin_sha256`에는 제품 wheel을, `launch_settings.byul_audit_lab_wheel_sha256`에는 LAB wheel을 적는다.
- 엔진 handoff의 Kustomization에 제품 감사 패치를 유지하고 `components`에 이 디렉터리를 추가해 엔진과 함께 렌더한다. 기존 배치를 쓰는 경우에는 제품 감사 패치 적용 뒤 이 디렉터리의 `lab-wheel.patch.yaml`을 환경 A의 `serving-engine`에 strategic merge patch로 적용한다. Gateway는 기존 `deploy/gpu-lab-split-full`로 렌더한다. LAB initContainer는 wheel 해시를 검사한 뒤 기존 읽기 전용 플러그인 볼륨에 별도 패키지로 오프라인 설치한다. 두 initContainer의 패키지 경로가 서로 달라 기존 PYTHONPATH를 유지한다.
- 스위치가 꺼진 상태에서 17-4 게이트를 확인한다. 17-3·17-2에만 `deploy/engine-audit/lab-inject.patch.yaml`로 스위치를 켜고, 회차가 끝나면 해당 환경 변수를 제거한다. 제품 wheel 단독에서는 스위치를 켜도 주입 기능이 로드되지 않으며, 승인이 꺼짐이면 스위치 변경은 드리프트로 남는다.
