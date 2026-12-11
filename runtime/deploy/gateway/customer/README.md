# 고객 Gateway 배포

고객 Gateway는 배포 입력 파일 한 개에서 엔진 연결, 추론 TLS, 자격 Secret, 정책 묶음과 기록 디렉터리를 연결합니다. [입력 예시](customer.example.json)를 복사해 고객 값을 채웁니다. 지정된 고객 namespace에 Cilium과 Tetragon을 준비한 뒤, 운영자가 승인한 사설 HTTPS 주소를 앱에 등록합니다. 기본 운영 조회는 Pod의 loopback에서 시작합니다. 고객 구성은 GPU LAB 배포 패치와 별개로 렌더링할 수 있습니다.

## 설치 전 확인

1. 클러스터의 대상 Gateway·엔진 워커를 지정해 `install-preflight --profile E0|E1|E2`를 실행합니다. Ready 센서가 실제 정책과 엔진 사건을 처리하는지도 현장 인수에서 확인합니다. Gateway 이미지와 엔진 이미지·모델 고정 판본을 기록합니다. Gateway 이미지 입력은 digest로 지정합니다. [클러스터 사전 점검](../../install/README.md#설치-전-클러스터-점검)
2. 기존 고객 namespace에 운영자가 만든 `auth.json` Secret과 TLS Secret을 준비합니다. 서버 인증서 SAN은 클라이언트가 사용할 Service DNS 이름과 일치해야 합니다. 아래 인증 입력 형식의 추론·조회 주체에 세 번째 주체를 추가하고 별도로 발급한 토큰의 SHA-256을 `token_sha256`에 저장합니다. 세 번째 주체의 `roles`에는 `evidence_exporter`를 두고 `route_roles`에 `"GET /api/requests/*/evidence": ["evidence_exporter"]`를 추가합니다. `GET /api/*`에 할당한 조회 역할과 분리합니다. 토큰 원문은 0600 운영 파일과 Platform 서버의 비밀 값으로 관리합니다. [Gateway 인증 입력](../../install/첫_설치_준비.md#2-새-인증-입력-생성) · [Platform 계정 설정](../../../../platform/docs/로그인_계정관리.md)
3. 선택한 Gateway 노드에 `bundle_root`와 기존 `current` 상대 링크, 검토한 `revocations.json`을 준비합니다. 기준·후보의 정책과 대상은 실제 클러스터, namespace, 엔진·모델과 일치해야 합니다. 기존 묶음은 root:GID 10000으로 폴더 0750, 파일 0640을 사용합니다. 외부 승인·UPDATE 증거와 token env 파일은 운영자의 별도 보호 경로에 둡니다. [정책 가드](../../../docs/deployment-evidence-guard.md)
4. `journal.host_path`를 선택하면 Gateway UID/GID 10000:10000이 쓰는 기존 0700 폴더로 배치를 고정합니다. `journal.existing_pvc`는 해당 namespace의 기존 Bound `ReadWriteOncePod` PVC를 사용합니다. 재연결 노드에는 묶음과 선택한 수집기 경로도 준비합니다. 관측 호스트 폴더는 읽기 전용으로 마운트합니다. 수집기의 `hubble.jsonl`, `tetragon.jsonl`과 각 `.heartbeat.json`을 준비합니다. E1에서 프로세스와 노드 시계 근거를 연결할 때는 같은 폴더에 `tetragon-identities.json`을 둡니다. 대상 확인에는 승인 묶음과 같은 `kube_context`의 읽기 전용 `target-pods.json` 스냅샷이 필요합니다. E1에서 직접 Pod 라우팅을 쓰면 `direct_engine_pod_port`에 실제 엔진 포트를 지정합니다. [Gateway 경로와 기록 저장](../../install/고객_경로와_저장.md)

## 입력과 용량 설정

| 고객 입력 | 바꿀 값 |
| --- | --- |
| `engine` | `kind`에 `vllm` 또는 `sglang`, `base_url`에 실제 내부 엔진 주소, `model_map`에 앱 모델과 엔진의 이름을 넣습니다. 엔진 격리와 엔진 연결 보호는 실제 고객 네트워크에서 확인합니다. |
| `tls_secret` / `auth_secret` | 같은 namespace의 기존 TLS 및 인증 Secret 이름을 지정합니다. 앱 자격과 운영자 조회 자격을 분리합니다. 고객판에서 조회와 증거 반출을 분리할 때는 `auth.json`에 조회 역할과 `GET /api/requests/*/evidence` 전용 `evidence_exporter` 역할을 따로 둡니다. |
| `cache_salt_secret` | 선택 값입니다. 승인 정책에서 `per_principal`을 쓰려면 `cache_salt_key`에 UTF-8로 32바이트 이상이고 NUL이 없는 비밀 텍스트를 저장한 기존 Secret의 이름을 지정합니다. 원문을 고객 설정·ConfigMap에 넣지 않습니다. |
| `client_namespace` / `client_labels` | 추론 허용 원본의 namespace와 Pod 라벨을 지정합니다. Cilium의 기존 허용 정책과 합산한 실제 경로를 확인합니다. |
| `bundle_root` / `journal` | 노드의 정책 묶음 부모 경로와 기록 저장 위치를 각각 입력합니다. JSON 예시는 호스트 디스크를 사용합니다. 기존 CSI PVC를 쓸 때는 `journal` 객체에 `{"existing_pvc": "승인된-PVC-이름", "pvc_subpath": "gateway-journal"}`을 지정하고 아래의 준비 절차를 따릅니다. |
| `node_selector`, `tolerations` / `resources` | 저장·수집 인프라가 준비된 노드를 선택합니다. 필요한 toleration과 Kubernetes CPU·메모리 요청·제한만 넣습니다. |
| `observation_scope` | E1 요청과 센서 사건을 대조할 때 `environment`와 실행마다 새 `run_id`를 지정합니다. 같은 두 값을 Gateway 요청 저널과 센서 사건 레코드의 범위에 적용합니다. |
| `capacity` | 활성 추론 `max_concurrent_requests`, 활성 연결 `max_connections`, 헤더·본문 `request_header_timeout_s`·`request_body_timeout_s`, 엔진 중계 `relay_timeout_s`, 스트림 유휴 `stream_idle_timeout_s`, 전체 요청 `request_deadline_s`, 엔진 상태 확인 `status_timeout_s`, 선택형 스트림 유휴 연결 확인 `stream_liveness_interval_s`를 지정할 수 있습니다. |

대상 묶음의 `model.id`는 엔진의 모델 목록에 실제로 보이고, Gateway 정책의 `allowed_models`에 포함되며, 같은 ID를 키로 사용한 `engine.model_map`이 있어야 정책 전환 확인 요청을 보낼 수 있습니다. 추가 앱 별칭은 정책과 매핑에 함께 지정합니다. SGLang 0.5.23 Python 서버에서 판본을 대조하는 배포는 내부 `engine.version_path`를 `/server_info`로 지정하고 응답의 `version`이 등록값과 같은지 확인합니다. 이 주소는 승인된 엔진 내부 연결에서만 조회합니다. 직접 Pod 라우팅에서 등록 판본을 확인하지 못한 Pod는 후보에서 제외됩니다. [SGLang 0.5.23 서버 판본 응답](https://github.com/sgl-project/sglang/blob/v0.5.23/python/sglang/srt/entrypoints/http_server.py#L805-L832)

SGLang의 `per_principal`은 0.5.23 E1 승인 이미지 `sha256:f7876bef696ccf9cf75a2bf7ccb82970f5fac577f082fb8ca95c9a59d2160eb5`를 대상으로 합니다. `direct_engine_pod_port`, 등록 이미지·판본, 갱신 중인 대상 Pod 스냅샷과 서버 판본·모델 조회가 일치해야 합니다. 앱은 캐시 salt를 보내지 않습니다. 준비된 대상이 없으면 요청을 보류합니다. 실제 GPU 캐시 적중 비교는 E1 인수에서 확인합니다. [SGLang 채팅 요청 처리](https://github.com/sgl-project/sglang/blob/v0.5.23/python/sglang/srt/entrypoints/openai/serving_chat.py#L1301-L1305) · [SGLang 캐시 키](https://github.com/sgl-project/sglang/blob/v0.5.23/python/sglang/srt/mem_cache/radix_cache.py#L206-L227)

예시의 `capacity`는 비워 둡니다. 생략하면 현재 Gateway 기본값을 사용합니다. 이 판본에서 `max_concurrent_requests`는 2건이고 `relay_timeout_s`는 5초입니다. 고객 배포에서 다른 값을 시험할 때는 사전에 이 입력에 명시하고 대표 모델·부하와 함께 기록합니다. 고객 환경의 합격 수치와 운영 기본값은 예비 측정 뒤 정합니다. `status_timeout_s`는 엔진 연결 JSON을 통해 설정합니다. 나머지 값은 `serve --config`가 읽는 TOML에서 적용합니다.

vLLM 0.34.0 텍스트 배포에는 [엔진 출력 시퀀스 제한 패치](vllm-text-sequence-limit.patch.yaml)를 승인된 vLLM Deployment에 추가할 수 있습니다. 대상 Deployment와 컨테이너 이름을 먼저 대조합니다. 패치는 엔진의 `VLLM_MAX_N_SEQUENCES`를 문자열 `"1"`로 설정합니다. Gateway의 단일 출력 검사도 계속 적용됩니다. 렌더링 결과에서 vLLM 엔진의 변수 한 건을 확인하고, 승인된 시험 배포의 단일 출력 성공과 두 출력 거부를 확인합니다. [vLLM 0.34.0 환경 변수](https://github.com/vllm-project/vllm/blob/v0.34.0/vllm/envs.py#L1175-L1180)

인증을 설정한 경우 운영 조회에 `GET /api/*` 역할을 선언합니다. 역할이 빠진 구성은 운영 조회가 거부됩니다. 증거 다운로드를 별도 계정에 허용하려면 `GET /api/requests/*/evidence`에 조회와 겹치지 않는 역할을 지정합니다.

토큰과 요청 본문 한도는 승인할 정책 원본의 `runtime.gateway`에서 설정합니다. `allowed_models`, `output_default_tokens`, `output_max_tokens`, `max_body_bytes`는 묶음 빌드 입력입니다. 요청에서 출력 토큰을 생략하면 정책의 `output_default_tokens`를 사용합니다. 지원 정책 판본에서는 `max_context_tokens`, `max_n`, `extra_fields`도 검토합니다. 주체별 빈도 제한은 승인한 `auth.json`에 설정합니다. 토큰 상한과 캐시 정책을 바꾸려면 새 정책 묶음과 해당 배포 승인 근거를 사용합니다. [자격·주체별 빈도·토큰·캐시 설정](요청_및_캐시_설정.md) · [정책 묶음 입력](../../../docs/정책묶음_변환규칙.md)

## 렌더링과 첫 정상 요청

센서와 대상 스냅샷 수집은 Gateway와 같은 노드의 `observation_host_path`에 연결합니다. 승인된 수집용 Kubernetes 자격으로 `runtime/`에서 다음 명령을 실행합니다. `ENGINE_SELECTOR`와 `ENGINE_CONTAINER`는 승인 묶음의 `target.json` 값입니다. 파일은 Gateway의 그룹 10000에서 읽을 수 있어야 합니다.

```sh
.venv/bin/python -B -m tools.k8s_observation_feed --kube-context "$BYUL_CONTEXT" \
  --target-namespace "$BYUL_NAMESPACE" --target-selector "$ENGINE_SELECTOR" --target-container "$ENGINE_CONTAINER" \
  --output-dir "$OBSERVATION_DIR" --hubble-heartbeat-feed-path /srv/serving/observation/hubble.jsonl \
  --reader-group 10000 --hubble-only
.venv/bin/python -B -m tools.tetragon_stream --context "$BYUL_CONTEXT" --namespace "$BYUL_NAMESPACE" \
  --policy "$TETRAGON_POLICY" --output "$OBSERVATION_DIR" \
  --heartbeat-feed-path /srv/serving/observation/tetragon.jsonl --reader-group 10000
```

수집기는 JSONL과 heartbeat를 호스트의 `OBSERVATION_DIR`에 씁니다. 기본값은 `/srv/serving/observation`입니다. 기존 호스트 디렉터리는 `observation_host_path`와 `OBSERVATION_DIR`로 유지할 수 있습니다. 기존 배포를 갱신할 때는 Gateway 설정을 렌더링하고 수집기의 heartbeat 경로 옵션도 위 값으로 바꿉니다. `OBSERVATION_FEED_PATH_MISMATCH`가 표시되면 수집기 heartbeat의 `feed_path`와 Gateway `node.toml`의 `observation_feeds`, 읽기 전용 마운트를 대조합니다. 위 경로 옵션은 heartbeat의 `feed_path`에 Gateway가 마운트해서 읽는 절대 경로를 기록합니다. 실제 Gateway 설정의 feed 경로와 정확히 같아야 합니다. 경로 옵션을 생략하면 기존대로 수집기 출력 파일 경로를 기록합니다.

두 수집 명령은 별도 터미널이나 서비스로 실행합니다. E1에서 시각을 대조할 때는 현재 Gateway Pod와 `/api/status`의 `observation_session_id`를 기준으로 `tools.tetragon_identities`의 `--clock-gateway-pod`, `--clock-gateway-session-id`, `--reader-group 10000`을 지정하고 `tetragon-identities.json`을 같은 경로에 씁니다. Gateway 재시작 후 새 세션으로 다시 수집합니다. 실제 노드별 시각 표본과 센서 상태를 확인합니다. [Tetragon 프로세스 귀속과 상태 확인](../../../docs/Tetragon_운영귀속_복구_20261106.md)

단일 엔진 Pod의 단계 로그를 함께 확인하려면 고객 입력에 `"phase_timeline": true`를 추가합니다. Gateway는 기존 읽기 전용 관측 마운트의 `phase-timeline.json`을 사용합니다. 승인 묶음의 적용된 `enforcement_intent`와 기존 수집 자격의 해당 엔진 Pod 로그 읽기 권한을 먼저 확인합니다. 단계 분류에는 단계 규칙을 지원하는 intent 판본을 사용합니다.

같은 폴더에 이미 쓰는 Hubble·대상 스냅샷 수집 명령에 `--phase-timeline --phase-engine "$BYUL_ENGINE"`을 추가합니다. `BYUL_ENGINE`은 `vllm` 또는 `sglang`입니다. 별도 명령을 같은 폴더에서 병행하면 대상 스냅샷 작성이 겹칩니다. 운영 API `/api/phase-timeline`에서 파일 상태와 시각을 확인합니다. 대상이 여러 Pod이면 수집기는 `multiple_targets`를 표시합니다. 현재 엔진 로그에서 얻은 `engine_signal`의 단계 신뢰 상태는 `unverified`입니다. 수집 오류나 신선한 근거가 없는 분류는 `unknown`입니다.

`runtime/`에서 JSON을 렌더링합니다. 출력은 Kubernetes가 읽는 YAML 스트림입니다. 정책과 Secret, PVC 자체는 각 책임자가 관리합니다.

```sh
python3 -B deploy/gateway/customer/render.py /secure/customer.json > /secure/customer-gateway.yaml &&
kubectl --context "$BYUL_CONTEXT" apply --dry-run=server -f /secure/customer-gateway.yaml &&
kubectl --context "$BYUL_CONTEXT" apply -f /secure/customer-gateway.yaml &&
kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" rollout status deployment/serving-gateway --timeout="${BYUL_GATEWAY_ROLLOUT_TIMEOUT:-180s}"
```

제품 엔진에 `install-byul-audit` 오버레이가 있는 설치·갱신에서는 위 렌더 뒤 `apply` 대신 다음 명령을 사용합니다. 동결 원장으로부터 준비한 릴리스 JSON에 `deployment`, `container`, `image`(digest 고정 OCI 참조), `image_id`(리허설에서 확인한 CRI digest), `wheel_sha256`을 지정합니다. 미리 엔진 노드에서 승인 이미지를 사용할 수 있어야 합니다.

```sh
python3 -B deploy/install/refresh_engine_audit.py \
  --context "$BYUL_CONTEXT" --namespace "$BYUL_NAMESPACE" \
  --release "$BYUL_ENGINE_AUDIT_RELEASE" --gateway-manifest "$BYUL_GATEWAY_MANIFEST" --apply
```

첫 대조는 같은 명령에서 `--apply`를 `--check`로 바꾸어 수행합니다. 불일치가 확인되면 승인된 고정값으로 설치한 뒤 `--check`를 다시 실행합니다. 모드를 생략하면 API 서버 dry-run입니다. `--apply`는 기존 감사 initContainer와 엔진 wheel 고정값을 Kubernetes에서 갱신합니다. 현재 Deployment가 소유한 모든 Ready Pod에서 CRI 이미지 ID와 initContainer가 설치한 wheel의 종료 메시지를 확인한 뒤 Gateway 매니페스트를 적용합니다. 값이 없거나 다르면 종료 1입니다. 기존 오버레이가 없거나 LAB 오버레이가 남아 있으면 갱신을 시작하기 전에 중지합니다. 엔진 rollout 뒤 검증이 실패하면 Gateway 적용은 보류되며 엔진은 승인한 원복 절차로 확인합니다.

생성된 ConfigMap은 두 설정 파일의 해시로 이름을 고정합니다. 파일을 다시 렌더링하면 새 ConfigMap을 참조하고 Gateway를 한 복제본으로 교체합니다. 인증서 회전도 승인된 재시작이 필요합니다. 지정한 클라이언트 Pod에서 인증서를 검증하는 HTTPS 연결과 정상 추론을 확인합니다. 운영자는 로컬 18080에서 별도 조회 경로를 열어 같은 요청 ID의 판정과 처리 엔진을 확인합니다. 이 터널은 Gateway가 재시작한 뒤 다시 연결합니다.

```sh
kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" \
  port-forward deployment/serving-gateway 18080:8080
```

앱 HTTPS와 운영 터널에 접근할 수 있는 승인된 인수 런너에서 `SSL_CERT_FILE`을 고객 CA 검증 경로로 지정합니다. Platform이 운영 터널과 같은 호스트·네트워크 공간에 있으면 `RUNTIME_BASE_URL=http://127.0.0.1:18080`을 사용할 수 있습니다. 다른 곳에서 실행할 때는 Platform에서 접근 가능한 보호된 운영 주소를 사용합니다.

`runtime/`에서 다음과 같이 첫 체크포인트를 남깁니다. `TOKEN_ENV`에는 추론·조회 자격을, 별도 `EXPORT_TOKEN_ENV`에는 승인받은 `RUNTIME_EVIDENCE_EXPORT_TOKEN`을 넣습니다. 두 입력은 0600 파일입니다. `REPORT_DIR`는 기존 0700 폴더로 지정하고 `READY_WAIT_SECONDS`는 배치 후 대상 조회를 기다릴 시간으로 정합니다. TCP 준비 상태에 더해 예상 대상과 정책 묶음이 검증된 뒤 추론 요청을 한 번 보냅니다.

```sh
checkpoint() (
  phase=$1 bundle_id=$2 bundle_sha256=$3
  shift 3
  SSL_CERT_FILE="$CA_FILE" .venv/bin/python -m labtools.customer_flow \
    --phase "$phase" --bundle-id "$bundle_id" --bundle-sha256 "$bundle_sha256" \
    --inference-url "$INFERENCE_URL" --operations-url http://127.0.0.1:18080 \
    --target-id "$TARGET_ID" --model "$MODEL" --token-env-file "$TOKEN_ENV" \
    --evidence-token-env-file "$EXPORT_TOKEN_ENV" \
    --wait-ready-seconds "$READY_WAIT_SECONDS" --evidence-dir "$REPORT_DIR" \
    --out "$REPORT_DIR/$phase.json" "$@"
)
checkpoint installed "$BASE_ID" "$BASE_SHA"
```

체크포인트는 운영 조회 자격의 요청 상세 조회, 같은 자격으로 증거 반출 시 HTTP 403, 독립 반출 자격의 증거 다운로드를 확인합니다. 고객 앱이 `GET /v1/models`를 쓰는 배포에서는 추론 자격으로 허용 모델 별칭이 반환되는지 확인합니다. 실제 앱 경로에서 스트림이 정상 종료하는지, 같은 앱 주소에서 viewer 토큰을 사용해도 운영 경로가 거부되는지를 별도로 확인합니다. 엔진 직접 연결은 승인된 Gateway 경로만 열려 있는지 확인합니다.

## 정책 변경·원복과 사건 확인

vLLM과 SGLang에 공통 요청 규칙을 쓰거나 대상마다 다른 규칙을 적용하려면 `bundle prepare-targets`로 대상별 정책 초안을 준비합니다. Platform에서 각 대상 환경과 정책을 대조해 별도로 승인하고 묶음을 내보냅니다. 고객 배포에 사용할 후보와 복귀 묶음은 아래 절차에서 각각 검증합니다. [대상별 정책 준비](../../../docs/정책묶음_변환규칙.md#e1-대상별-gateway-정책-준비)

묶음 루트가 있는 노드의 Python 환경에 BYUL과 UPDATE 모듈을 준비합니다. 가드 파일, 후보 폴더, 기존 기준 묶음, token env 파일을 준비합니다. 이전 묶음에 대한 현재 외부 승인과 UPDATE 근거까지 확인합니다. 후보는 승인한 플랫폼 정책, 서버 대상 값, 관측 intent로 `bundle build`한 뒤 `bundle verify --bundle-dir`로 정책 파일과 묶음 해시를 다시 확인합니다. `--status-url`의 8080은 Gateway Pod의 운영 포트입니다. 배포 명령은 임시 로컬 포트를 자동으로 열며, 수동 운영 터널 18080은 별도로 유지할 수 있습니다.

```sh
deploy_bundle() {
  sudo -E .venv/bin/python -m serving_runtime bundle deploy \
    --context "$BYUL_CONTEXT" --namespace "$BYUL_NAMESPACE" --kubeconfig "$KUBECONFIG" \
    --bundle-root "$BUNDLE_ROOT" --deployment-guard "$GUARD_FILE" \
    --token-env-file "$TOKEN_ENV" --status-url http://127.0.0.1:8080 "$@"
}
deploy_bundle --bundle-dir "$CANDIDATE_DIR" --dry-run &&
deploy_bundle --existing "$BASE_ID" --dry-run
```

두 검사가 성공하면 승인된 작업 창에서 `deploy_bundle --bundle-dir "$CANDIDATE_DIR"`를 실행합니다. 새 Pod로 운영 포트 전달을 다시 연결하고 `checkpoint applied "$CANDIDATE_ID" "$CANDIDATE_SHA"`로 확인합니다. 이어 `deploy_bundle --existing "$BASE_ID"`를 실행합니다. 기준 정책이 복귀한 Pod에 포트를 다시 연결하고 `checkpoint rolled-back "$BASE_ID" "$BASE_SHA"`를 실행합니다. 각 단계의 적용·조회·추론이 확인되어야 다음 단계로 넘어갑니다.

보호된 운영 화면이나 `GET /api/requests/{id}`에서 요청 ID로 최종 판정을 확인합니다. 대상·정책 해시와 E1 처리 Pod UID·관측 사건의 상세 연결을 확인하려면 승인된 반출 자격으로 증거를 조회합니다. 별도 시험 도구가 원본 기록을 대조할 때도 같은 `RUNTIME_EVIDENCE_EXPORT_TOKEN`을 환경에 제공합니다. 요청별 스케줄러 종료와 GPU 회수는 해당 근거가 들어온 배포에서 확인합니다. 체크포인트의 요청 ID·파일명·SHA-256은 같은 호출에서 받아 저장한 다운로드 바이트를 가리킵니다. 보고서에 적힌 파일의 해시를 대조합니다. 같은 요청을 다시 내려받으면 응답 생성 시각이 달라질 수 있습니다. [증거 목록과 검증](../../../docs/증거목록_생성과플랫폼연결.md)

## 기록 보관

Gateway의 보관 기본값은 7일 또는 관리 대상 기록 합산 5GiB 중 먼저 도달하는 쪽입니다. 삭제 집행이 기본으로 켜져 있으며 1시간마다 `record_retention` 상태를 갱신합니다. 보류 파일을 먼저 연결하고, 삭제 예정량을 확인할 때는 보고 모드로 실행해 `GET /api/collectors`를 조회합니다. 관리 대상은 Gateway 요청·경로 거부, 엔진 수신증, Gateway 관측 저널입니다. 통제 노드에 중계한 엔진 감사 JSONL·슬롯과 원본 센서 피드는 별도로 용량을 계산합니다.

| 옵션 | 값 |
| --- | --- |
| `--retention-max-age-days` | 양수 일수. 예를 들어 7 |
| `--retention-max-bytes` | 양의 정수 바이트. 5GiB는 5368709120 |
| `--retention-hold` | 읽기 전용으로 마운트한 보류 JSON의 컨테이너 내 경로 |
| `--retention-enforce` / `--no-retention-enforce` | 기본값은 삭제 집행입니다. 보고 모드에는 `--no-retention-enforce`를 지정합니다. |

Gateway 실행 인자에서 설정하는 예입니다. 보류 파일 경로는 운영자가 준비한 읽기 전용 마운트와 맞춥니다.

```sh
serving-runtime serve --config "$NODE_CONFIG" \
  --retention-max-age-days 7 --retention-max-bytes 5368709120 \
  --retention-hold "$RETENTION_HOLD_PATH" --no-retention-enforce
```

렌더한 배포에서는 같은 값을 `node.toml` 최상위에 `retention_max_age_days`, `retention_max_bytes`, `retention_hold_path`, `retention_enforce`로 지정할 수 있습니다. 렌더한 ConfigMap은 불변이므로 배포 원본의 새 리비전에서 설정과 참조를 함께 갱신합니다. 보류 파일은 다음 구조로 준비합니다. 실제 보류에는 승인된 ID를 추가합니다.

```json
{"schema":"runtime-retention-hold/1.0","run_ids":[],"request_ids":[]}
```

보류된 기록과 삭제 여부를 판단할 수 없는 기록은 유지되므로 디스크에는 별도 여유가 필요합니다. 장기 보관은 고객 로그 시스템에 권한이 제한된 수집 경로로 반출합니다. 반출 대상, 보존 기간, 조회 권한을 고객이 지정하고 원본과 반출본의 해시를 대조합니다. 사건 분석의 읽기 예산은 [설치 안내의 고정값](INSTALL.md#고정값과-의미)에서 확인합니다. 로컬 보관을 늘려도 오래된 사건의 단독 귀속 범위가 함께 늘어나지는 않습니다.

| 디스크 산정 입력 | 12/10 측정값 | 산정 |
| --- | --- | --- |
| 정상 요청 수·경과 시간 | — | 성공 요청 수 및 측정 초 |
| Gateway 요청·경로 거부·수신증 증가량 | — | 종료 누적 바이트 − 시작 누적 바이트 |
| Gateway 관측 저널 증가량 | — | 같은 방식으로 산정 |
| 엔진 감사 증가량(엔진 노드 / 통제 사본)·슬롯 | — | 두 호스트의 증가량과 슬롯 사용량을 각각 기록 |
| 요청당 관리 저널 바이트 | — | 관리 대상 증가 바이트 ÷ 성공 요청 수 |
| 기본 한도로 보관 가능한 요청 수·시간 | — | 5GiB와 7일 중 먼저 닿는 기준을 관측 처리량으로 환산 |
| 통제 감사의 하루 증가량·필요 디스크 | — | 관측 증가율 × 24시간. 보류·회전·반출 지연 여유를 별도로 합산 |

## 복구 리허설

### 기존 CSI 볼륨 준비

Gateway 저널은 UID 10000 소유의 비공개 디렉터리와 파일을 사용합니다. PVC의 루트에 Gateway 저널을 쓰면 kubelet의 볼륨 그룹 권한 변경과 충돌할 수 있습니다. 기존 Bound `ReadWriteOncePod` PVC에서 미리 만든 하위 디렉터리를 `journal.pvc_subpath`에 지정합니다. Gateway 배포는 이때 `fsGroupChangePolicy: OnRootMismatch`를 사용합니다. 운영자가 선정한 CSI 드라이버가 볼륨 소유권을 직접 설정한다면 재연결 때 하위 디렉터리와 파일의 권한을 어떻게 변경하는지 해당 드라이버에서 확인합니다. [Kubernetes 볼륨 권한 정책](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/#configure-volume-permission-and-ownership-change-policy-for-pods)

Gateway가 PVC를 쓰기 전에 승인된 유지보수 Pod에서 PVC 루트를 단독으로 마운트합니다. 예시의 `/journal-pvc`는 유지보수 Pod 안의 루트 마운트입니다. 하위 디렉터리 이름은 배포 입력과 같게 둡니다. 기존 저널을 이관할 때는 아래의 빈 디렉터리 생성 대신 검증된 사본을 그 디렉터리 이름으로 복원하고 UID:GID 10000:10000, 디렉터리 0700, 파일 0600을 확인합니다.

```sh
chown 0:10000 /journal-pvc
chmod 2770 /journal-pvc
install -d -o 10000 -g 10000 -m 0700 /journal-pvc/gateway-journal
chmod 0700 /journal-pvc/gateway-journal
stat -c '%u:%g %a %n' /journal-pvc /journal-pvc/gateway-journal
```

유지보수 Pod를 종료하고 볼륨이 분리된 다음 Gateway를 배포합니다. Gateway Pod의 `/var/lib/byul/journals`에서 소유권 10000:10000과 권한 0700을, 작성된 저널 파일에서 권한 0600을 확인합니다. 다른 워커에 연결한 뒤 같은 권한을 다시 확인합니다. 운영 중인 파일시스템의 PVC 루트 권한이 바뀌면 재연결을 시작하기 전에 저장 관리자와 재귀 권한 변경 여부를 확인합니다.

### 노드 장애 후 동일 PVC 확인

두 엔진을 같은 클러스터에 설치할 때는 엔진별 namespace, PVC, Secret, 호스트 묶음·관측 경로와 관측 run ID를 사용합니다. 원래 노드와 복구 노드 모두에서 배포 이미지 digest, 기준 묶음의 `current` 링크와 해시, 갱신 중인 엔진별 읽기 전용 스냅샷을 확인합니다. 각 노드의 `bundle_root/revocations.json`에는 같은 대상의 최신 철회 파일을 준비합니다. 이 파일은 묶음 디렉터리와 저널 PVC 밖에 있으므로 두 노드에서 현재 승인본의 해시와 Gateway 읽기 권한을 확인합니다. 한 노드에서 두 대상이 기록할 경우에도 각 Gateway는 자기 PVC의 단일 작성자입니다.

최근 정상 요청 ID와 각 대상의 Pod UID·노드, PVC/PV UID, CSI 볼륨 핸들, 활성 정책 및 묶음 해시를 남깁니다. 승인한 원본 노드가 실제로 종료됐음을 클러스터 밖에서 확인한 뒤 Kubernetes의 비정상 종료 절차를 따릅니다. 이전 연결 해제 뒤 대체 노드로 배치할 때는 고객 입력의 노드 선택만 바꿉니다. 같은 PVC와 볼륨 핸들, 바뀐 Pod UID·노드·Gateway 세션, 이전 요청 상세와 권한별 반출 및 새 HTTPS 추론을 함께 확인합니다. 장애 직전 각 대상에서 정상 추론 체크포인트를 보관하고, 복구 후 같은 대상의 체크포인트를 입력합니다.

새 Gateway의 보호된 `/api/status`에서 `policy_state.gateway_active`가 `true`인지 확인합니다. `POLICY_REVOCATION_UNKNOWN`이면 보호된 `/api/policy`에서 철회 파일의 읽기 상태를 확인합니다. 최신 승인 파일을 준비하고 Gateway를 다시 시작한 뒤 체크포인트를 실행합니다.

```sh
checkpoint recovered "$BASE_ID" "$BASE_SHA" --previous-checkpoint "$REPORT_DIR/rolled-back.json"
```

새 요청 기록의 활성 묶음 해시와 이전 요청의 세션·당시 묶음 해시·최종 레코드 해시를 각각 대조합니다. 새로 내려받은 전체 증거의 생성 시각은 바뀔 수 있어 파일 해시는 다운로드별로 검증합니다. 두 대상이 같은 원본 노드를 쓰는 경우에는 두 볼륨과 두 성공 요청을 각각 확인합니다. [Kubernetes 비정상 노드 종료](https://kubernetes.io/docs/concepts/cluster-administration/node-shutdown/#non-graceful-node-shutdown-handling)

### 별도 백업으로 복원

이전 Gateway의 정상 요청 ID와 상태, 이전 묶음·저널 백업을 보호 경로에 저장합니다. 실행 중인 Gateway 작성자를 모두 정지한 뒤 백업 사본을 새 보호 디렉터리 또는 기존 PVC에 복원합니다. 기존 기록과 정책을 보존하고 새 저장 위치를 JSON의 `journal`에 입력한 뒤 렌더링합니다. 단일 Gateway를 다시 올리고 실제 배치 노드와 마운트, 이전 요청과 같은 정책의 신규 요청을 확인합니다.

```sh
checkpoint recovered "$BASE_ID" "$BASE_SHA" --previous-request-id "$PREVIOUS_REQUEST_ID"
```

복구 체크포인트는 이전·신규 Gateway 세션이 다르고 두 요청의 증거를 모두 조회할 수 있는지 검사합니다. 실제 노드 교체, PVC 재연결과 허용 중단 시간을 함께 기록합니다. [Gateway 백업과 단일 작성자 복구](../../install/README.md#gateway-저널-백업과-복구)

## 12/5–7 독립 리허설

이 문서와 배포 입력만 받은 운영자가 설치, 실제 앱 연결, 정책 변경과 원복, 정확한 요청 ID 조사, 이전 기록 복구를 순서대로 진행합니다. 사용한 판본과 환경, 각 체크포인트 결과, 안내가 부족해 멈춘 단계와 필요한 도움을 기록합니다. 작성자가 대신 수행한 단계는 독립 확인에 포함하지 않습니다.

대표 앱에서 모델 목록과 스트림을 확인하고 현재 고객 정책의 설정값·모델·부하를 함께 기록합니다. 키 교체 중 기존 요청 유지, 알림 전송 결과 조회 및 감사 파일 전달이 고객 운영 절차를 막는지도 확인합니다. 영향과 재현 조건을 기록해 다음 지원 범위를 결정합니다.

### 엔진 Bearer 토큰 Secret

엔진이 별도 Bearer 인증을 요구하면 동일 namespace에 토큰 파일을 `token` 키로 등록하고 고객 입력에 `"backend_credential_secret": "serving-backend-token"`을 넣습니다.

```sh
kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" create secret generic serving-backend-token \
  --from-file=token="$BACKEND_TOKEN_FILE" --dry-run=client -o yaml |
kubectl --context "$BYUL_CONTEXT" apply -f -
```

렌더러는 Secret 디렉터리 전체를 0440으로 읽기 전용 마운트하고 Gateway의 `fsGroup: 10000`으로 읽습니다. 자격 문자열은 ConfigMap에 넣지 않습니다. 시작 후 `/api/status`의 backend credential이 `configured`인지 확인하고 정상 요청으로 전달을 확인합니다. 자격을 교체하면 Gateway를 재시작해 다시 읽습니다. 사고 CLI는 기본적으로 Gateway 데이터 디렉터리의 `observations.jsonl`을 읽습니다. 고객 경로가 기본과 다르면 `--observation-records`에 해당 Gateway 저널을 지정합니다.
