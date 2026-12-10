# BYUL Gateway 설치 순서

**로그인은 기본으로 켜져 있습니다. `BYUL_LOGIN_DISABLED=1`은 개발용입니다. 고객 환경에서는 로그인을 끄지 마세요. 끄면 모든 쓰기가 열립니다.**

대상은 Kubernetes, Cilium/Hubble, Tetragon과 승인된 vLLM 또는 SGLang 엔진이 이미 있는 고객 클러스터다. 고객이 승인한 정책·대상·관측 intent로 새 묶음을 발급한다. 고객 입력은 `customer-bundle-template/`을 참고한다. `gateway_cache_isolation`을 생략하면 제품 기본값인 `per_principal`이 적용된다.

명령은 운영자 단말에서 실행한다. 호스트 명령은 지정한 Gateway 노드에서 실행한다. 토큰·계정·IP·인증서 원문은 설치 기록에 남기지 않는다. 빈 변수나 예시 digest로는 진행하지 않는다.

## 1. 값 고정과 패키지 검증

```sh
export RELEASE=/secure/byul-release
export KUBECONFIG=/secure/customer.kubeconfig
export BYUL_CONTEXT=customer-context
export BYUL_NAMESPACE=byul-serving
export CLIENT_NAMESPACE=byul-apps
export GW_NODE=control-worker-name
export GW_NODE_SSH=operator@control-worker.example
export ENGINE_NODE=engine-worker-name
export ENGINE_NODE_SSH=operator@engine-worker.example
export AGENT_IMAGE='registry.customer.example/byul/python-agent@sha256:REPLACE_PINNED_AGENT_IMAGE_DIGEST'
export ENGINE_SELECTOR='app=serving-engine'
export ENGINE_KIND=vllm                 # 또는 sglang
export ENGINE_CONTAINER=engine         # 승인 대상 Pod의 엔진 컨테이너 이름
export ENGINE_URL='http://engine.byul-serving.svc.cluster.local:8000'
export ENGINE_POD_PORT=8000
export MODEL_ALIAS=approved-model
export MODEL_ID=approved-model
export BYUL_ENVIRONMENT=customer-e1
export BYUL_RUN_ID=customer-rehearsal-01
export IMAGE_REPO='registry.customer.example/byul'
export BUNDLE_ROOT=/srv/byul/bundles
export JOURNAL_ROOT=/srv/byul/journals
export OBS_ROOT=/srv/byul/observation
export CONTROL_MANAGEMENT_ROOT=/srv/byul/management-access
export CONTROL_AUDIT_ROOT=$OBS_ROOT/engine-audit
export CONTROL_ASSET_REPORT_ROOT=/srv/byul/asset-report
export CONTROL_GPU_ROOT=$OBS_ROOT/gpu-status
export CONTROL_RELAY_STATE_ROOT=/srv/byul/relay-state
export CONTROL_APPROVED_ROOT=/srv/byul/approved
export ENGINE_CODE_ROOT=/opt/byul/runtime
export ENGINE_MANAGEMENT_ROOT=/srv/engine/management-access
export ENGINE_GPU_ROOT=/srv/engine/gpu-status
export ENGINE_AUDIT_ROOT=/srv/engine/engine-audit
export ENGINE_MODEL_ROOT=/srv/engine/approved-model
export APPROVED_ASSET_MANIFEST=/secure/asset-manifest.json
export AUTH_FILE=/secure/auth.json
export TLS_CRT=/secure/tls.crt
export TLS_KEY=/secure/tls.key
export CACHE_SALT_FILE=/secure/cache_salt_key
export REVOCATIONS_FILE=/secure/revocations.json
export COLLECTOR_KUBECONFIG=/secure/byul-collector.kubeconfig
export VIEWER_TOKEN_FILE=/secure/byul-viewer-token
export SENSOR_NAMESPACE=kube-system
export TETRAGON_SELECTOR='app.kubernetes.io/name=tetragon'
export HUBBLE_SELECTOR='k8s-app=hubble-relay'
export HUBBLE_SERVICE=hubble-relay
test -f "$RELEASE/SHA256SUMS" && (cd "$RELEASE" && sha256sum -c SHA256SUMS)
kubectl --context "$BYUL_CONTEXT" get nodes
kubectl --context "$BYUL_CONTEXT" get pods -A | grep -E 'cilium|hubble|tetragon'
kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" get pods -l "$ENGINE_SELECTOR" -o wide
```

`GW_NODE`는 Gateway·증거·중계가 있는 통제 노드, `ENGINE_NODE`는 엔진·읽기 전용 노드 에이전트가 있는 별도 노드다. 두 이름이 같으면 렌더러가 거부한다. 각 변수는 실제 승인 기록·live Pod/노드와 대조한다. Gateway는 단일 복제본과 `Recreate` 배치다. 추론 인증서 SAN에 설치할 Service DNS가 들어 있어야 한다. `AUTH_FILE`은 `runtime-auth/1.0`이며 추론·운영 조회 주체를 분리하고 토큰 원문 대신 SHA-256만 넣는다. `REVOCATIONS_FILE`은 승인된 `runtime-mvp-revocations/1.0` 원본이다. 파일 없음이나 임의 빈 목록 생성으로 대체하지 않는다.

## 2. Gateway 노드 이미지 반입과 digest

`GW_NODE`를 Kubernetes의 Gateway 배치 대상으로 확정한다. 노드의 운영체제·CPU 아키텍처와 패키지 이미지의 아키텍처를 대조한다. 고객 값의 `node_selector`에는 `kubernetes.io/hostname`과 이 노드의 라벨 값을 넣는다. 운영 대상이 엔진 노드와 다른지 확인한다.

연결형 환경에서는 패키지 이미지를 승인된 등록소로 가져오고, 등록소의 실제 `@sha256:` 참조를 `GW_IMAGE`에 사용한다. Gateway 노드에서 그 참조를 가져올 수 있는지 확인한다. 오프라인 환경에서는 같은 이미지 tar를 Gateway 노드로 옮겨 kubelet이 사용하는 컨테이너 런타임에 반입한다. containerd는 Kubernetes가 사용하는 `k8s.io` namespace에 반입한다. 이미지를 직접 쓰는 엔진 감사 초기화 컨테이너나 엔진 노드 에이전트가 있으면 해당 엔진 노드에도 같은 방식으로 반입한다.

```sh
sudo ctr --namespace k8s.io images import "$RELEASE/images/gateway-linux-amd64.tar"
sudo ctr --namespace k8s.io images ls
```

배포 전에 컨테이너 런타임에서 렌더에 쓸 고정 참조를 조회한다. tar 체크섬, 이미지 manifest digest, 등록소 digest는 각각 기록한다. Gateway 롤아웃 뒤 Pod의 실제 노드와 `imageID`를 고정값과 대조한다.

## 3. 고객 정책 묶음 발급·검증

고객 플랫폼에서 CONFIRMED 정책의 정확한 파일과 SHA-256, 엔진 실측값을 대입한 `SERVER_VALUES_FILE`, 승인 intent를 준비한다. `SERVER_VALUES_FILE`의 엔진 image digest·모델 revision·제품 wheel SHA-256을 live 엔진과 이 패키지의 wheel 해시에 대조한다. 입력 예시는 `customer-bundle-template/server-values.example.json`이다. `gateway_cache_isolation`을 생략한 고객 입력에서 제품 기본값이 결과에 반영됐는지 검사한다.

```sh
export POLICY_FILE=/secure/approved-policy.json
export POLICY_SHA256=$(sha256sum "$POLICY_FILE" | cut -d' ' -f1)
export SERVER_VALUES_FILE=/secure/approved-server-values.json
export INTENT_FILE=/secure/approved-intent.json
export BUNDLE_ID=customer-approved-revision
python3 - "$SERVER_VALUES_FILE" <<'PY'
import json,sys
assert 'gateway_cache_isolation' not in json.load(open(sys.argv[1])), 'customer bundle must use the product default'
PY
python3.12 -m venv /secure/byul-venv
/secure/byul-venv/bin/pip install --no-index --no-deps "$RELEASE/wheels/serving_runtime-0.0.0.dev0-py3-none-any.whl"
/secure/byul-venv/bin/python -m serving_runtime bundle build \
  --policy "$POLICY_FILE" --policy-sha256 "$POLICY_SHA256" \
  --server-values "$SERVER_VALUES_FILE" --intent "$INTENT_FILE" \
  --output-parent /secure/byul-issued --bundle-id "$BUNDLE_ID"
/secure/byul-venv/bin/python -m serving_runtime bundle verify --bundle-dir "/secure/byul-issued/$BUNDLE_ID"
python3 - "/secure/byul-issued/$BUNDLE_ID/runtime-policy.json" <<'PY'
import json,sys
assert json.load(open(sys.argv[1]))['cache_isolation']=='per_principal'
PY
```


## 4. 노드 저장소와 인증 입력

Gateway가 쓸 노드에서 승인 묶음을 배포한다. 예시의 `sudo`는 고객 운영자가 이미 승인한 노드 관리 절차로 대체할 수 있다.

```sh
ssh "$GW_NODE_SSH" "sudo install -d -o 10000 -g 10000 -m 0700 '$JOURNAL_ROOT'"
ssh "$GW_NODE_SSH" "sudo install -d -o root -g 10000 -m 0750 '$BUNDLE_ROOT' '$BUNDLE_ROOT/$BUNDLE_ID'"
ssh "$GW_NODE_SSH" "sudo install -d -o root -g 10010 -m 2750 '$OBS_ROOT'"
ssh "$GW_NODE_SSH" "sudo install -d -o 10000 -g 10000 -m 0750 '$CONTROL_MANAGEMENT_ROOT' '$CONTROL_AUDIT_ROOT' '$CONTROL_ASSET_REPORT_ROOT' '$CONTROL_GPU_ROOT' '$CONTROL_RELAY_STATE_ROOT' && sudo install -d -o root -g 10000 -m 0750 '$CONTROL_APPROVED_ROOT'"
scp "$APPROVED_ASSET_MANIFEST" "$GW_NODE_SSH:/tmp/byul-asset-manifest.json"
ssh "$GW_NODE_SSH" "sudo install -o root -g 10000 -m 0640 /tmp/byul-asset-manifest.json '$CONTROL_APPROVED_ROOT/asset-manifest.json' && rm /tmp/byul-asset-manifest.json"
ssh "$ENGINE_NODE_SSH" "test -d '$ENGINE_MANAGEMENT_ROOT' && test -d '$ENGINE_GPU_ROOT' && test -d '$ENGINE_AUDIT_ROOT' && test -d '$ENGINE_MODEL_ROOT'"
ssh "$ENGINE_NODE_SSH" "sudo install -d -o root -g 10010 -m 0750 '$ENGINE_CODE_ROOT'"
tar -C "$RELEASE/runtime" -cf - . | ssh "$ENGINE_NODE_SSH" "sudo tar -C '$ENGINE_CODE_ROOT' -xf -"
ssh "$ENGINE_NODE_SSH" "sudo chown -R root:10010 '$ENGINE_CODE_ROOT' && sudo chmod -R g+rX,o-rwx '$ENGINE_CODE_ROOT'"
ssh "$GW_NODE_SSH" 'sudo install -d -m 0755 /opt/byul/runtime /etc/byul'
tar -C "$RELEASE/runtime" -cf - . | ssh "$GW_NODE_SSH" 'sudo tar -C /opt/byul/runtime -xf -'
WHEEL_NAME=serving_runtime-0.0.0.dev0-py3-none-any.whl
BYUL_INSTALL_STAGE=$(ssh "$GW_NODE_SSH" 'umask 077; mktemp -d /tmp/byul-install.XXXXXXXX')
scp "$RELEASE/wheels/$WHEEL_NAME" "$RELEASE/install_collectors.py" \
  "$RELEASE/install_relay.py" "$RELEASE/collector_rbac.py" "$RELEASE/check_install.py" "$GW_NODE_SSH:$BYUL_INSTALL_STAGE/"
ssh "$GW_NODE_SSH" "sudo python3.12 -m venv /opt/byul/runtime/.venv && \
  sudo /opt/byul/runtime/.venv/bin/pip install --no-index --no-deps '$BYUL_INSTALL_STAGE/$WHEEL_NAME' && \
  sudo install -m 0755 '$BYUL_INSTALL_STAGE/install_collectors.py' '$BYUL_INSTALL_STAGE/install_relay.py' '$BYUL_INSTALL_STAGE/check_install.py' /opt/byul/ && \
  sudo install -m 0644 '$BYUL_INSTALL_STAGE/collector_rbac.py' /opt/byul/ && \
  rm '$BYUL_INSTALL_STAGE/$WHEEL_NAME' '$BYUL_INSTALL_STAGE/install_collectors.py' \
     '$BYUL_INSTALL_STAGE/install_relay.py' '$BYUL_INSTALL_STAGE/collector_rbac.py' '$BYUL_INSTALL_STAGE/check_install.py' && \
  rmdir '$BYUL_INSTALL_STAGE'"
tar -C "/secure/byul-issued/$BUNDLE_ID" -cf - . | ssh "$GW_NODE_SSH" "sudo tar -C '$BUNDLE_ROOT/$BUNDLE_ID' -xf -"
scp "$REVOCATIONS_FILE" "$GW_NODE_SSH:/tmp/byul-revocations.json"
ssh "$GW_NODE_SSH" "sudo chown -R root:10000 '$BUNDLE_ROOT/$BUNDLE_ID' && sudo find '$BUNDLE_ROOT/$BUNDLE_ID' -type d -exec chmod 0750 {} + && sudo find '$BUNDLE_ROOT/$BUNDLE_ID' -type f -exec chmod 0640 {} + && sudo install -o root -g 10000 -m 0640 /tmp/byul-revocations.json '$BUNDLE_ROOT/revocations.json' && sudo rm /tmp/byul-revocations.json && cd '$BUNDLE_ROOT' && sudo ln -s '$BUNDLE_ID' current"
kubectl --context "$BYUL_CONTEXT" create namespace "$BYUL_NAMESPACE" --dry-run=client -o yaml | kubectl --context "$BYUL_CONTEXT" apply -f -
kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" create secret generic serving-gateway-auth --from-file=auth.json="$AUTH_FILE" --dry-run=client -o yaml | kubectl --context "$BYUL_CONTEXT" apply -f -
kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" create secret tls serving-gateway-inference-tls --cert="$TLS_CRT" --key="$TLS_KEY" --dry-run=client -o yaml | kubectl --context "$BYUL_CONTEXT" apply -f -
umask 077
python3 - "$CACHE_SALT_FILE" <<'PY'
import os,secrets,sys
path=sys.argv[1]
if not os.path.exists(path):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as out: out.write(secrets.token_bytes(32))
PY
test "$(wc -c < "$CACHE_SALT_FILE")" -ge 32
kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" create secret generic serving-gateway-cache-salt --from-file=cache_salt_key="$CACHE_SALT_FILE" --dry-run=client -o yaml | kubectl --context "$BYUL_CONTEXT" apply -f -
```

`OBS_ROOT`는 수집기 UID가 소유하고 GID 10010이 읽는 구조다. 위 생성 명령 뒤 수집기 설치 시 소유 UID를 지정하고 2750을 확인한다. 고객이 기존 PVC를 쓸 때는 `journal.existing_pvc`와 준비된 private `pvc_subpath`를 설정하고, hostPath 명령은 생략한다.

Gateway는 기본으로 보관 기간과 용량을 적용한다. 먼저 보존할 실행·요청을 기존 `runtime-retention-hold/1.0` 형식으로 지정하고, 저널 폴더의 `retention-hold.json`에 저장한다. 고객 배포 입력의 `retention_hold`를 `true`로 설정하면 Gateway가 해당 파일을 읽는다. 감사 플러그인의 파일 회전은 `BYUL_AUDIT_MAX_BYTES`와 `BYUL_AUDIT_BACKUP_COUNT`로 설정한다. 기본은 파일당 32MiB, 보관본 세 개다.

Gateway 배포 전에 승인된 목록을 저널 경로에 배치한다. 기존 보류 파일이 있으면 승인 목록과 대조하고 필요한 실행·요청을 모두 보존하는 판본을 검토한다. 아래 신규 설치 예시는 기존 파일을 발견하면 중단한다. PVC 환경은 준비된 private subpath 안에 같은 이름의 파일을 배치한다.

```sh
HOLD_FILE=/secure/byul-approved-retention-hold.json
ssh "$GW_NODE_SSH" "sudo test ! -e '$JOURNAL_ROOT/retention-hold.json' && \
  sudo test ! -L '$JOURNAL_ROOT/retention-hold.json' && \
  sudo install -o root -g 10000 -m 0640 /dev/stdin '$JOURNAL_ROOT/retention-hold.json'" < "$HOLD_FILE"
ssh "$GW_NODE_SSH" "sudo /opt/byul/runtime/.venv/bin/python -c 'import sys; from serving_runtime.observation.retention import load_holds; sys.exit(load_holds(sys.argv[1])[2][\"state\"] != \"ok\")' '$JOURNAL_ROOT/retention-hold.json'"
```

## 5. Gateway 렌더·설치

수신증 점검을 위해 배포 전에 승인 엔진이 전달된 요청 ID를 엔진 컨테이너 로그에서 식별할 수 있는지 확인한다. vLLM은 승인된 설정의 `--enable-request-id-headers`와 `--enable-log-requests`를 확인한다. SGLang은 해당 엔진 판본이 전달된 ID를 요청 로그의 `rid`로 기록하는지 확인한다. 실제 연동 확인에는 승인된 정상 카나리를 쓰고 결과에는 요청 ID와 관측 시각만 남긴다. 승인 설정에서 ID를 관측할 수 없으면 설치 인수를 보류한다.

vLLM 엔진에는 제품 wheel만 설치하는 감사 오버레이를 먼저 적용한다. 현재 엔진 Deployment의 컨테이너 이름이 `engine`인지, 이미지 digest와 모델 승인값이 정책 묶음과 일치하는지 확인한다. 패치는 엔진 이미지를 교체하지 않으며 initContainer가 제품 wheel SHA-256을 검증한다. 제품 wheel에는 SGLang 감사 플러그인도 포함된다. 아래 설치 예는 vLLM 오버레이를 적용한다. SGLang 감사는 승인된 SGLang 배포에서 별도로 설치·점검하며, 센서·시계·대상 결속을 확인하기 전에는 단독 귀속을 합격 처리하지 않는다.

```sh
export PRODUCT_WHEEL_SHA256=$(sha256sum "$RELEASE/wheels/serving_runtime-0.0.0.dev0-py3-none-any.whl" | cut -d' ' -f1)
if [ "$ENGINE_KIND" = vllm ]; then
  python3 "$RELEASE/render_engine_audit_patch.py" \
    --gateway-image "$GW_IMAGE" --product-wheel-sha256 "$PRODUCT_WHEEL_SHA256" \
    --engine-audit-host-path "$ENGINE_AUDIT_ROOT" > /secure/customer-engine-audit.patch.yaml
  kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" get deployment serving-engine -o json > /secure/engine-before.json
  kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" patch deployment serving-engine \
    --type strategic --patch-file /secure/customer-engine-audit.patch.yaml --dry-run=server -o json > /secure/engine-after-preview.json
  kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" patch deployment serving-engine \
    --type strategic --patch-file /secure/customer-engine-audit.patch.yaml
  kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" rollout status deployment/serving-engine --timeout=300s
fi
```

```sh
export CUSTOMER_JSON=/secure/customer.json
export SPLIT_JSON=/secure/customer-split.json
export RENDERED=/secure/customer-gateway.yaml
python3 - "$RELEASE/runtime/deploy/gateway/customer/customer.example.json" "$CUSTOMER_JSON" <<'PY'
import json, os, sys
from pathlib import Path
value=json.loads(Path(sys.argv[1]).read_text())
value.update(namespace=os.environ['BYUL_NAMESPACE'], gateway_image=os.environ['GW_IMAGE'],
             node_selector={'kubernetes.io/hostname': os.environ['GW_NODE']},
             client_namespace=os.environ['CLIENT_NAMESPACE'], kube_context=os.environ['BYUL_CONTEXT'],
             bundle_root=os.environ['BUNDLE_ROOT'], journal={'host_path': os.environ['JOURNAL_ROOT']},
             observation_host_path=os.environ['OBS_ROOT'],
             observation_scope={'environment': os.environ['BYUL_ENVIRONMENT'],
                                'run_id': os.environ['BYUL_RUN_ID']},
             phase_timeline=True, retention_hold=True,
             cache_salt_secret='serving-gateway-cache-salt',
             direct_engine_pod_port=int(os.environ['ENGINE_POD_PORT']))
value['engine']={'kind': os.environ['ENGINE_KIND'], 'base_url': os.environ['ENGINE_URL'],
                 'model_map': {os.environ['MODEL_ALIAS']: os.environ['MODEL_ID']}}
if value['engine']['kind'] == 'sglang':
    value['engine']['version_path'] = '/server_info'
Path(sys.argv[2]).write_text(json.dumps(value, indent=2)+'\n')
PY
python3 - "$SPLIT_JSON" <<'PY'
import json,os,sys
split={
 'agent_image':os.environ['AGENT_IMAGE'],
 'engine_node_name':os.environ['ENGINE_NODE'],
 'engine_node_selector':{'kubernetes.io/hostname':os.environ['ENGINE_NODE']},
 'engine_code':os.environ['ENGINE_CODE_ROOT'],
 'engine_management':os.environ['ENGINE_MANAGEMENT_ROOT'],
 'engine_gpu':os.environ['ENGINE_GPU_ROOT'],
 'engine_audit':os.environ['ENGINE_AUDIT_ROOT'],
 'engine_model':os.environ['ENGINE_MODEL_ROOT'],
 'control_management':os.environ['CONTROL_MANAGEMENT_ROOT'],
 'control_asset_report':os.environ['CONTROL_ASSET_REPORT_ROOT'],
 'control_audit':os.environ['CONTROL_AUDIT_ROOT'],
 'control_gpu':os.environ['CONTROL_GPU_ROOT'],
 'control_approved':os.environ['CONTROL_APPROVED_ROOT'],
 'control_relay_state':os.environ['CONTROL_RELAY_STATE_ROOT'],
}
open(sys.argv[1],'w').write(json.dumps(split,indent=2)+'\n')
PY
python3 "$RELEASE/customer_split_full.py" "$CUSTOMER_JSON" "$SPLIT_JSON" > "$RENDERED"
kubectl --context "$BYUL_CONTEXT" apply --dry-run=server -f "$RENDERED"
kubectl --context "$BYUL_CONTEXT" apply -f "$RENDERED"
kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" rollout status deployment/serving-gateway --timeout=180s
kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" rollout status daemonset/byul-node-agent --timeout=180s
```

`ENGINE_POD_PORT`는 엔진 Pod의 실제 수신 포트와 대조한다. 이 설정이 확인된 Pod 주소로 직접 전달하고 요청 기록에 `backend_pod`를 남긴다. Gateway readiness가 TCP만 확인하므로 이어서 `/api/status`의 묶음·대상·수집기 상태와 실제 정상 추론 요청을 확인해야 설치가 끝난다.

## 5-1. 고객 보호 정책 적용

3단계에서 검증한 묶음으로 Cilium·Tetragon 정책의 적용 계획을 생성한다. 승인한 대상·라벨·규칙과 일치하면 같은 이름으로 적용한다. 기존 정책이 있는 환경은 적용 뒤 live spec을 승인 묶음의 렌더와 대조한다. API가 추가한 기본값은 같은 서버 dry-run의 결과로 비교한다.

```sh
/secure/byul-venv/bin/python -m serving_runtime enforce sync \
  --bundle-dir "/secure/byul-issued/$BUNDLE_ID" --context "$BYUL_CONTEXT" \
  --namespace "$BYUL_NAMESPACE" --components tetragon cilium --cilium-apply
/secure/byul-venv/bin/python -m serving_runtime enforce sync \
  --bundle-dir "/secure/byul-issued/$BUNDLE_ID" --context "$BYUL_CONTEXT" \
  --namespace "$BYUL_NAMESPACE" --components tetragon cilium --cilium-apply --execute
```

별도 엔진 관측자가 필요한 구성은 패키지의 `engine-management-observer.yaml`을 사용한다. TCP 8001 정책의 관측자와 엔진 라벨을 실설치와 대조한 뒤 같은 이름으로 적용한다.

```sh
kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" apply --dry-run=server -f "$RELEASE/engine-management-observer.yaml"
kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" apply -f "$RELEASE/engine-management-observer.yaml"
```

## 6. 엔진 노드 중계

엔진 노드 에이전트가 읽은 기록을 Gateway 노드로 복사한다. 4단계에서 Gateway 노드의 `/opt/byul/`에 복사한 `install_relay.py`와 `collector_rbac.py`를 사용한다. Gateway 노드에서 설치를 실행할 운영 자격은 승인된 context를 가진 kubeconfig로 준비한다.

```sh
export RELAY_CONFIG=/secure/byul-relay.json
export INSTALLER_KUBECONFIG_ON_GATEWAY=/secure/approved-installer.kubeconfig
umask 077
python3 - "$RELAY_CONFIG" <<'PY'
import json, os, sys
from pathlib import Path
settings = {
    "python": "/opt/byul/runtime/.venv/bin/python",
    "runtime_root": "/opt/byul/runtime",
    "kubeconfig": "/etc/byul/customer-relay.kubeconfig",
    "context": os.environ["BYUL_CONTEXT"],
    "namespace": os.environ["BYUL_NAMESPACE"],
    "engine_node": os.environ["ENGINE_NODE"],
    "management_dir": os.environ["CONTROL_MANAGEMENT_ROOT"],
    "audit_dir": os.environ["CONTROL_AUDIT_ROOT"],
    "state_dir": os.environ["CONTROL_RELAY_STATE_ROOT"],
    "approved_dir": os.environ["CONTROL_APPROVED_ROOT"],
    "asset_report_dir": os.environ["CONTROL_ASSET_REPORT_ROOT"],
    "gpu_dir": os.environ["CONTROL_GPU_ROOT"],
}
with Path(sys.argv[1]).open("x") as output:
    json.dump(settings, output, indent=2)
PY
ssh "$GW_NODE_SSH" 'sudo install -m 0600 /dev/stdin /etc/byul/customer-relay.json' < "$RELAY_CONFIG"
ssh "$GW_NODE_SSH" "sudo env KUBECONFIG='$INSTALLER_KUBECONFIG_ON_GATEWAY' \
  /opt/byul/runtime/.venv/bin/python /opt/byul/install_relay.py install --config /etc/byul/customer-relay.json"
```

설치기는 현재 Ready 엔진 에이전트 하나를 찾는다. 정책에 허용된 접근으로 Pod 조회와 해당 에이전트의 `pods/exec`에 한정된 Role을 적용하고 전용 단기 자격을 발급한다. 전용 kubeconfig는 relay UID가 읽는 0600 운영 파일로 유지한다. 자격 만료·에이전트 교체 때는 설치기를 다시 실행해 현재 에이전트와 새 자격을 연결한다.

## 7. 센서 피드와 신원 수집

먼저 현재 센서 Pod 이름을 고정해 최소 RBAC를 렌더·검토·적용하고 4시간짜리 CA 고정 kubeconfig를 발급한다. 센서 Pod가 교체되면 새 Pod 이름으로 RBAC를 다시 렌더·적용한다. 고객 namespace의 서비스 계정과 역할만 생성하며 Cilium·Tetragon 설치 자체는 건드리지 않는다.

```sh
export COLLECTOR_RBAC=/secure/byul-collector-rbac.json
python3 - "$RELEASE/collector_rbac.py" "$COLLECTOR_RBAC" <<'PY'
import json, os, pathlib, subprocess, sys
def pods(selector):
    raw=subprocess.check_output(['kubectl','--context',os.environ['BYUL_CONTEXT'],
        '-n',os.environ['SENSOR_NAMESPACE'],'get','pods','-l',selector,'-o','json'], text=True)
    return [row['metadata']['name'] for row in json.loads(raw)['items']]
cmd=['python3',sys.argv[1],'render','--namespace',os.environ['BYUL_NAMESPACE'],
     '--sensor-namespace',os.environ['SENSOR_NAMESPACE'],
     '--hubble-service',os.environ['HUBBLE_SERVICE']]
for name in pods(os.environ['TETRAGON_SELECTOR']): cmd.extend(['--tetragon-pod',name])
for name in pods(os.environ['HUBBLE_SELECTOR']): cmd.extend(['--hubble-pod',name])
pathlib.Path(sys.argv[2]).write_bytes(subprocess.check_output(cmd))
PY
kubectl --context "$BYUL_CONTEXT" apply --dry-run=server -f "$COLLECTOR_RBAC"
kubectl --context "$BYUL_CONTEXT" apply -f "$COLLECTOR_RBAC"
python3 "$RELEASE/collector_rbac.py" issue --namespace "$BYUL_NAMESPACE" --context "$BYUL_CONTEXT" --output "$COLLECTOR_KUBECONFIG"
chmod 0600 "$COLLECTOR_KUBECONFIG"
KUBECONFIG="$COLLECTOR_KUBECONFIG" kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" auth can-i list pods
```

수집기 노드에 `kubectl`, `cilium`, `hubble`, Python 3.12가 있어야 한다. 제품 Gateway UID 10000과 수집기 UID는 분리하고, 수집기만 GID 10010에 쓰기, Gateway는 GID 10010 읽기만 준다. 작업 시간이 토큰 수명에 가까우면 같은 범위로 새 토큰을 발급·재설치하고 예전 파일을 폐기한다.

```sh
export COLLECTOR_USER=byul-collector
export COLLECTOR_UID=10011
export TRACING_POLICIES=approved-tracing-policy  # 여러 개면 쉼표로 연결
ssh "$GW_NODE_SSH" "getent group 10010 >/dev/null || sudo groupadd -g 10010 byul-observe; id '$COLLECTOR_USER' >/dev/null 2>&1 || sudo useradd -u '$COLLECTOR_UID' -g 10010 -m -s /bin/bash '$COLLECTOR_USER'; sudo usermod -aG 10010 '$COLLECTOR_USER'; sudo chown '$COLLECTOR_USER':10010 '$OBS_ROOT'; sudo chmod 2750 '$OBS_ROOT'"
ssh "$GW_NODE_SSH" 'umask 077; cat > /tmp/byul-collector.kubeconfig' < "$COLLECTOR_KUBECONFIG"
ssh "$GW_NODE_SSH" "sudo install -o '$COLLECTOR_USER' -g 10010 -m 0600 /tmp/byul-collector.kubeconfig /etc/byul/customer-collector.kubeconfig && rm /tmp/byul-collector.kubeconfig && sudo loginctl enable-linger '$COLLECTOR_USER' && sudo systemctl start 'user@$COLLECTOR_UID.service'"
python3 - "$RELEASE/collector.example.json" /secure/customer-collector.json <<'PY'
import json, os, sys
from pathlib import Path
cfg=json.loads(Path(sys.argv[1]).read_text())
cfg.update(context=os.environ['BYUL_CONTEXT'], namespace=os.environ['BYUL_NAMESPACE'],
           engine_selector=os.environ['ENGINE_SELECTOR'], output_dir=os.environ['OBS_ROOT'],
           engine_kind=os.environ['ENGINE_KIND'], engine_container=os.environ['ENGINE_CONTAINER'],
           policies=os.environ['TRACING_POLICIES'].split(','))
Path(sys.argv[2]).write_text(json.dumps(cfg, indent=2)+'\n')
PY
```

Gateway가 기동한 뒤 현재 Pod와 운영 조회의 `observation_session_id`를 읽어 신원·시계 수집기를 연결한다. 조회 자격은 0600 `VIEWER_TOKEN_FILE`에서 읽으며 아래 명령은 값을 출력하지 않는다. Gateway 재기동 뒤에도 같은 절차로 새 Pod·세션을 반영한다.

```sh
export GATEWAY_POD=$(kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" get pods -l app=serving-gateway -o jsonpath='{.items[0].metadata.name}')
kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" port-forward deployment/serving-gateway 18080:8080 >/tmp/byul-port-forward.log 2>&1 &
export BYUL_PORT_FORWARD_PID=$!
export GATEWAY_SESSION=$(python3 - <<'PY'
import json, os, pathlib, time, urllib.request
token=pathlib.Path(os.environ['VIEWER_TOKEN_FILE']).read_text().strip()
for attempt in range(20):
    try:
        req=urllib.request.Request('http://localhost:18080/api/status',
                                   headers={'Authorization': 'Bearer '+token})
        with urllib.request.urlopen(req, timeout=3) as response:
            print(json.load(response)['observation_session_id'])
        break
    except OSError:
        if attempt == 19:
            raise
        time.sleep(1)
PY
)
kill "$BYUL_PORT_FORWARD_PID"
python3 - /secure/customer-collector.json <<'PY'
import json, os, pathlib, sys
path=pathlib.Path(sys.argv[1]); data=json.loads(path.read_text())
data.update(gateway_pod=os.environ['GATEWAY_POD'], gateway_session=os.environ['GATEWAY_SESSION'])
path.write_text(json.dumps(data, indent=2)+'\n')
PY
ssh "$GW_NODE_SSH" 'umask 077; cat > /tmp/byul-customer-collector.json' < /secure/customer-collector.json
ssh "$GW_NODE_SSH" "sudo install -o '$COLLECTOR_USER' -g 10010 -m 0600 /tmp/byul-customer-collector.json /etc/byul/customer-collector.json && rm /tmp/byul-customer-collector.json && sudo -u '$COLLECTOR_USER' env XDG_RUNTIME_DIR='/run/user/$COLLECTOR_UID' /opt/byul/runtime/.venv/bin/python /opt/byul/install_collectors.py install --config /etc/byul/customer-collector.json"
```

Gateway 노드에서 운영 포트를 로컬로 연결한다. 승인된 정상 추론 요청이 성공하면 반환된 Gateway 요청 ID를 준비하고 수신증 수집 뒤 즉시 설치 점검을 실행한다. Gateway 노드에서 읽을 조회 토큰 파일을 0600 보호 경로에 둔다. 아래 명령은 그 노드에서 relay의 0600 상태 파일을 읽을 수 있도록 sudo로 실행한다. 현재 대상 Pod의 감사, 이 요청의 새 수신증, 현재 Gateway 세션의 시계 표본, 최근 성공한 중계 주기와 열린 공백, 보관 수집기의 hold 적용 상태를 함께 확인한다.

`gateway_api: false`이면 `code`와 `endpoint`를 먼저 확인한다. 연결 실패는 로컬 운영 포트 연결·TLS 신뢰를, HTTP 401·403은 조회 자격과 Gateway의 읽기 역할을, 응답 형식 오류는 패키지 판본과 실제 조회 대상을 대조한다. 실패 중에는 설치 인수를 보류한다.

```sh
sudo /opt/byul/runtime/.venv/bin/python /opt/byul/check_install.py --gateway-url http://localhost:18080 \
  --gateway-token-file "$VIEWER_TOKEN_FILE" --observation-dir "$OBS_ROOT" \
  --context "$BYUL_CONTEXT" --relay-state "$CONTROL_RELAY_STATE_ROOT/relay-state.json" \
  --receipt-request-id "$CANARY_REQUEST_ID"
```

수집기를 제거할 때 제한 kubeconfig와 RBAC를 회수한다.

```sh
ssh "$GW_NODE_SSH" "sudo -u '$COLLECTOR_USER' env XDG_RUNTIME_DIR='/run/user/$COLLECTOR_UID' /opt/byul/runtime/.venv/bin/python /opt/byul/install_collectors.py remove --config /etc/byul/customer-collector.json"
ssh "$GW_NODE_SSH" 'sudo rm /etc/byul/customer-collector.kubeconfig /etc/byul/customer-collector.json'
kubectl --context "$BYUL_CONTEXT" delete -f "$COLLECTOR_RBAC"
rm "$COLLECTOR_KUBECONFIG"
```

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

렌더한 배포에서는 같은 값을 `node.toml` 최상위에 `retention_max_age_days`, `retention_max_bytes`, `retention_hold_path`, `retention_enforce`로 지정할 수 있습니다. 렌더한 ConfigMap은 불변이므로 배포 원본의 새 리비전에서 설정과 참조를 함께 갱신합니다. 보류 파일은 다음 구조로 준비합니다. 실제 보류에는 승인된 ID를 추가합니다. 실행 단위 증거가 필요하면 해당 실행 ID를 보류하고, 범위 식별자가 없는 원본은 별도 보존합니다.

```json
{"schema":"runtime-retention-hold/1.0","run_ids":[],"request_ids":[]}
```

보류된 기록과 삭제 여부를 판단할 수 없는 기록은 유지되므로 디스크에는 별도 여유가 필요합니다. 장기 보관은 고객 로그 시스템에 권한이 제한된 수집 경로로 반출합니다. 반출 대상, 보존 기간, 조회 권한을 고객이 지정하고 원본과 반출본의 해시를 대조합니다. 사건 분석의 읽기 예산은 아래 설치 안내의 고정값 표에서 확인합니다. 로컬 보관을 늘려도 오래된 사건의 단독 귀속 범위가 함께 늘어나지는 않습니다.

| 디스크 산정 입력 | 현장 측정값 | 산정 |
| --- | --- | --- |
| 정상 요청 수·경과 시간 | — | 성공 요청 수 및 측정 초 |
| Gateway 요청·경로 거부·수신증 증가량 | — | 종료 누적 바이트 − 시작 누적 바이트 |
| Gateway 관측 저널 증가량 | — | 같은 방식으로 산정 |
| 엔진 감사 증가량(엔진 노드 / 통제 사본)·슬롯 | — | 두 호스트의 증가량과 슬롯 사용량을 각각 기록 |
| 요청당 관리 저널 바이트 | — | 관리 대상 증가 바이트 ÷ 성공 요청 수 |
| 기본 한도로 보관 가능한 요청 수·시간 | — | 5GiB와 7일 중 먼저 닿는 기준을 관측 처리량으로 환산 |
| 통제 감사의 하루 증가량·필요 디스크 | — | 관측 증가율 × 24시간. 보류·회전·반출 지연 여유를 별도로 합산 |

### 고정값과 의미

| 입력·조회 | 코드의 고정값 | 한도에 닿으면 |
| --- | --- | --- |
| 엔진 수신증 피드 | 파일당 4 MiB | 상한을 넘는 스냅샷은 무효로 처리합니다. Gateway 저널의 요청 기록과 독립된 근거로 취급합니다. |
| 엔진 감사 heartbeat | 파일당 256 KiB | 작성자의 heartbeat를 상태 집계에서 제외합니다. 집계 누락은 오류 0건의 근거가 될 수 없습니다. |
| Hubble·Tetragon 관측 수신 | JSONL 한 줄당 1 MiB | 초과 행을 정상 사건으로 수집하지 않습니다. 수집 상태와 읽기 범위를 함께 확인합니다. |
| 최근 사건·요청 집계 | 저널별 4 MiB 또는 4,096행 | 읽은 범위를 기준으로 집계합니다. 잘리면 표시된 수치는 하한입니다. |
| 사건 창의 엔진 감사 | 기본 128 MiB 페이지, 최대 4페이지 및 50만 행 | 시간 색인으로 관련 범위를 고릅니다. 끝까지 읽지 못하면 coverage의 잘림을 확인합니다. |
| 엔진의 처리 중 요청 표 | 감사 플러그인 프로세스당 64슬롯, 슬롯당 1,024바이트 | 가득 차면 새 항목을 기록하지 못할 수 있습니다. 표에 항목이 없다는 사실만으로 처리 중 요청이 없다고 판정할 수 없습니다. |

## 8. 인수

승인 intent에서 생성된 Cilium·Tetragon 정책은 dry-run과 기존 정책 diff를 먼저 검토한 뒤 같은 묶음으로 동기화한다. 엔진 8000/8001 직접 차단은 정책 이름뿐 아니라 허용 출발지 연결 성공과 금지 출발지 Hubble `POLICY_DENIED`를 함께 확인한다.

```sh
kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" get deploy,svc,pods -l app=serving-gateway -o wide
kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" port-forward deployment/serving-gateway 18080:8080
# 다른 단말에서 운영자 토큰으로 /api/status와 /api/collectors를 확인하고 정상 추론 1건을 전송한다.
```

기록할 값: 패키지 SHA-256, 등록소 Gateway manifest digest, 제품 wheel 해시, 적용 묶음 ID·해시·만료, 대상 Pod UID·이미지 digest, 센서 feed·시계 상태, 정상 요청 ID와 HTTP 상태. 실제 Cilium 차단은 허용 출발지 연결 성공과 금지 출발지 Hubble `POLICY_DENIED`를 대조한다.


## 플랫폼 설치

Gateway의 운영 조회 주소에 연결할 관리 호스트에서 실행합니다. API와 정적 웹 화면을 함께 제공합니다. 관리 호스트에서 패키지의 파일별 해시를 먼저 검증합니다. 임시 비밀번호 파일과 계정 저장소의 접근을 운영 계정으로 제한합니다.

```sh
umask 077
export PLATFORM_DATA_DIR=/secure/byul-platform
export BYUL_COOKIE_SECURE=1
export RUNTIME_BASE_URL="$APPROVED_RUNTIME_QUERY_URL"
export BYUL_RUNTIME_TARGET_REF="$APPROVED_TARGET_REF"
export RUNTIME_VIEWER_TOKEN="$(cat "$VIEWER_TOKEN_FILE")"
unset BYUL_LOGIN_DISABLED
export PYTHONPATH="$RELEASE/runtime/src"
export BYUL_BUNDLE_RUNTIME_PYTHON="$RELEASE/platform/api/.venv/bin/python"
uv sync --locked --no-dev --project "$RELEASE/platform/api"
uv pip install --python "$BYUL_BUNDLE_RUNTIME_PYTHON" --no-deps "$RELEASE/wheels/serving_runtime-0.0.0.dev0-py3-none-any.whl"
uv run --locked --no-dev --project "$RELEASE/platform/api" python -m byul_platform.accounts_cli create --id "$VIEWER_ID" --role viewer --password-file "$PLATFORM_DATA_DIR/viewer.pw"
uv run --locked --no-dev --project "$RELEASE/platform/api" python -m byul_platform.accounts_cli create --id "$APPROVER_ID" --role approver --password-file "$PLATFORM_DATA_DIR/approver.pw"
uv run --locked --no-dev --project "$RELEASE/platform/api" byul-platform
```

HTTPS를 제공하는 관리용 역방향 프록시 뒤에 두고 로그인 화면과 역할별 권한을 확인합니다. 서명된 승인 정책의 묶음 발급은 승인자 세션에서 수행합니다. 반출 연결을 열 경우 서로 다른 조회·반출 토큰을 운영 비밀 저장소에서 주입합니다.
