# BYUL Gateway 설치 순서

**로그인은 기본으로 켜져 있습니다. `BYUL_LOGIN_DISABLED=1`은 개발용입니다. 고객 환경에서는 로그인을 끄지 마세요. 끄면 모든 쓰기가 열립니다.**

대상은 Kubernetes, Cilium/Hubble, Tetragon과 승인된 vLLM 또는 SGLang 엔진이 이미 있는 고객 클러스터다. 고객이 승인한 정책·대상·관측 intent로 새 묶음을 발급한다. 고객 입력 예시는 배포 묶음의 `customer-bundle-template/`에서 확인한다. 소스 저장소에서는 `runtime/tests/fixtures/bundle-server-vllm.json`과 `runtime/tests/fixtures/bundle-server-sglang.json`으로 입력 구조를 볼 수 있다. 시험 파일의 예시 해시와 대상을 운영에 사용하지 않는다. `gateway_cache_isolation`을 생략하면 제품 기본값인 `per_principal`이 적용된다.

명령은 운영자 단말에서 실행한다. 호스트 명령은 지정한 Gateway 노드에서 실행한다. 토큰·계정·IP·인증서 원문은 설치 기록에 남기지 않는다. 빈 변수나 예시 digest로는 진행하지 않는다.

## 1. 값 고정과 패키지 검증

고객 JSON에서 관리용 `gateway_port`(기본 8080)와 TLS 추론용 `inference_port`(기본 9443)를 변경할 수 있다. 서로 다른 1024~65535 포트를 사용한다. 아래 `BYUL_GATEWAY_PORT`와 `BYUL_INFERENCE_PORT`를 바꾸면 고객 JSON 생성에 반영된다. 추론 Service 포트는 443을 유지한다.

정책 묶음을 발급하는 운영자 단말과 Gateway 노드에서 Python 3.12 및 해당 버전의 `venv` 모듈을 준비한다. Debian·Ubuntu에서는 해당 Python 버전의 venv 패키지(`python3.12-venv`, 배포판 기본 Python이 3.12인 경우 `python3-venv`)를 설치한다. 양쪽에서 `python3.12 -m venv --help`와 임시 환경 생성을 확인한 뒤 설치를 진행한다.

```sh
export RELEASE=/secure/byul-release
export KUBECONFIG=/secure/customer.kubeconfig
export BYUL_CONTEXT=customer-context
export BYUL_NAMESPACE=byul-serving
export BYUL_GATEWAY_PORT=8080 BYUL_INFERENCE_PORT=9443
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
export TETRAGON_CONTAINER=tetragon    # 센서 Pod에서 tetra를 실행하는 컨테이너
export HUBBLE_SELECTOR='k8s-app=hubble-relay'
export HUBBLE_SERVICE=hubble-relay
export HUBBLE_PORT=80  # Relay Service의 spec.ports[].port
export RUNTIME_UID=10000 AGENT_UID=10005 READER_GID=10010 COLLECTOR_UID=10011
python3 - <<'PYIDS' || exit 1
import os
ids = [os.environ[k] for k in ('RUNTIME_UID','AGENT_UID','READER_GID','COLLECTOR_UID')]
if any(not v.isascii() or not v.isdigit() or str(int(v)) != v or not 0 < int(v) < 2**31 for v in ids) or len(set(ids)) != 4:
    raise SystemExit('서비스별로 서로 다른 양의 UID·GID를 지정하세요')
PYIDS
(
set -eu
cd "$RELEASE"
test -s SHA256SUMS || { printf '%s\n' 'Missing package SHA256SUMS' >&2; exit 1; }
sha256sum --strict -c SHA256SUMS
kubectl --context "$BYUL_CONTEXT" get nodes
sensor_pods=$(kubectl --context "$BYUL_CONTEXT" get pods -A) && printf '%s\n' "$sensor_pods" | grep -E 'cilium|hubble|tetragon'
kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" get pods -l "$ENGINE_SELECTOR" -o wide
)
```

`GW_NODE`는 Gateway·증거·중계가 있는 통제 노드, `ENGINE_NODE`는 엔진·읽기 전용 노드 에이전트가 있는 별도 노드다. 두 이름이 같으면 렌더러가 거부한다. 각 변수는 실제 승인 기록·live Pod/노드와 대조한다. Gateway는 단일 복제본과 `Recreate` 배치다. 추론 인증서 SAN에 설치할 Service DNS가 들어 있어야 한다. `AUTH_FILE`은 `runtime-auth/1.0`이며 추론·운영 조회 주체를 분리하고 토큰 원문 대신 SHA-256만 넣는다. `REVOCATIONS_FILE`은 승인된 `runtime-mvp-revocations/1.0` 원본이다. 파일 없음이나 임의 빈 목록 생성으로 대체하지 않는다.

## 2. Gateway 노드 이미지 반입과 digest

`GW_NODE`를 Kubernetes의 Gateway 배치 대상으로 확정한다. 노드의 운영체제·CPU 아키텍처와 패키지 이미지의 아키텍처를 대조한다. 고객 값의 `node_selector`에는 `kubernetes.io/hostname`과 이 노드의 라벨 값을 넣는다. 운영 대상이 엔진 노드와 다른지 확인한다.

연결형 환경에서는 패키지 이미지를 승인된 등록소로 가져오고, 등록소의 실제 `@sha256:` 참조를 `GW_IMAGE`에 사용한다. Gateway 노드에서 그 참조를 가져올 수 있는지 확인한다. 오프라인 환경에서는 같은 이미지 tar를 Gateway 노드로 옮겨 kubelet이 사용하는 컨테이너 런타임에 반입한다. containerd는 Kubernetes가 사용하는 `k8s.io` namespace에 반입한다. 이미지를 직접 쓰는 엔진 감사 초기화 컨테이너나 엔진 노드 에이전트가 있으면 해당 엔진 노드에도 같은 방식으로 반입한다.

```sh
sudo ctr --namespace k8s.io images import "$RELEASE/images/gateway-linux-amd64.tar"
sudo ctr --namespace k8s.io images ls
```

예시 파일의 0으로만 채운 이미지 digest는 렌더링 단계에서 거부한다. 배포 전에 컨테이너 런타임에서 렌더에 쓸 고정 참조를 조회한다. tar 체크섬, 이미지 manifest digest, 등록소 digest는 각각 기록한다. Gateway 롤아웃 뒤 Pod의 실제 노드와 `imageID`를 고정값과 대조한다.

## 3. 고객 정책 묶음 발급·검증

고객 플랫폼에서 CONFIRMED 정책의 정확한 파일과 **독립 승인 해시(`POLICY_SHA256`)**, 엔진 실측값을 대입한 `SERVER_VALUES_FILE`, 승인 intent를 준비한다. 아래 블록을 실행하기 전에 플랫폼 승인 기록의 값을 `POLICY_SHA256` 환경변수로 내보낸다. `SERVER_VALUES_FILE`의 엔진 image digest·모델 revision·제품 wheel SHA-256을 live 엔진과 이 패키지의 wheel 해시에 대조한다. 배포 묶음에서 `customer-bundle-template/server-values.example.json`의 제공 여부를 확인한다. 예시가 없으면 플랫폼 담당자에게 승인된 입력값을 요청한다. `gateway_cache_isolation`을 생략한 고객 입력에서 제품 기본값이 결과에 반영됐는지 검사한다.

플랫폼에서 `BYUL_DEPLOYMENT_REQUIRED_CHECKS`를 지정했다면 정책 승인자가 동일 정책·환경의 공식 audit 보고서를 선택해 묶음을 발급한다. 운영자는 현재 적용된 ID와 새로 승인받은 ID를 구분해 서버 적용을 요청한다. 이 경우 아래 로컬 발급 명령을 건너뛰고 승인된 묶음의 ID와 파일 해시를 발급 기록에 대조한다. 보고서가 누락되거나 실행 세대가 바뀌면 새로 검증한다.

아래는 별도 필수 보고서를 지정하지 않은 설치에서 사용하는 로컬 발급 절차다. `BUNDLE_ID`를 승인한 값으로 바꾸고 같은 셸에서 다음 절을 진행한다. 발급이 실패하면 배포를 중지한다.

```sh
export BUNDLE_ID=customer-approved-revision
(
set -eu
export POLICY_FILE=/secure/approved-policy.json
: "${POLICY_SHA256:?Set POLICY_SHA256 from the independent platform approval record}"

policy_file_sha256=$(python3 - "$POLICY_FILE" <<'PYCODE'
import hashlib, json, sys
from pathlib import Path
policy = json.loads(Path(sys.argv[1]).read_text(encoding='utf-8'))
canonical = json.dumps(policy, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')
print(hashlib.sha256(canonical).hexdigest())
PYCODE
)
if [ "$policy_file_sha256" != "$POLICY_SHA256" ]; then
  printf '%s\n' 'Policy file does not match the independently approved SHA-256' >&2
  exit 1
fi

export SERVER_VALUES_FILE=/secure/approved-server-values.json
export INTENT_FILE=/secure/approved-intent.json
python3 - "$SERVER_VALUES_FILE" <<'PY'
import json,sys
assert 'gateway_cache_isolation' not in json.load(open(sys.argv[1])), 'customer bundle must use the product default'
PY
python3.12 -m venv /secure/byul-venv
/secure/byul-venv/bin/pip install --no-index --no-deps --force-reinstall "$RELEASE/wheels/serving_runtime-0.0.0.dev0-py3-none-any.whl"
/secure/byul-venv/bin/python -m serving_runtime bundle build \
  --policy "$POLICY_FILE" --policy-sha256 "$POLICY_SHA256" \
  --server-values "$SERVER_VALUES_FILE" --intent "$INTENT_FILE" \
  --output-parent /secure/byul-issued --bundle-id "$BUNDLE_ID"
/secure/byul-venv/bin/python -m serving_runtime bundle verify --bundle-dir "/secure/byul-issued/$BUNDLE_ID"
python3 - "/secure/byul-issued/$BUNDLE_ID/runtime-policy.json" <<'PY'
import json,sys
assert json.load(open(sys.argv[1]))['cache_isolation']=='per_principal'
PY
)
```

## 4. 노드 저장소와 인증 입력

### 엔진 KV 및 GPU 관측

vLLM은 `vllm:kv_cache_usage_perc`, SGLang은 `sglang:token_usage`를 KV 풀 사용 비율로 수집한다.
SGLang 운영자는 엔진 승인 입력에 `--enable-metrics`를 포함하고 사용 중인 버전의 `/metrics`에서
위 이름과 gauge 단위를 확인한다. 수집 설정을 바꿀 때 엔진 노출 범위와 기존 인증을 유지한다.
이 매핑의 기본 `verified=false`는 고객 환경에서 지표를 확인하기 전의 상태다.

### GPU 관측 작성기

NVIDIA GPU 노드에는 드라이버와 `nvidia-smi`가 필요하다. 패키지에 포함된 서비스는 기본
`ENGINE_CODE_ROOT=/opt/byul/runtime`와 `ENGINE_GPU_ROOT=/srv/engine/gpu-status`를 사용한다.
경로가 다르면 고객 systemd 설정의 `ExecStart`와 `ReadWritePaths`, split-full의 `engine_gpu`를
함께 맞춘다. 기존 작성기가 있으면 해당 출력 경로에 작성기를 한 개만 유지한다.
최초 설치 시 다음 디렉터리 준비를 노드 저장소 설정의 `test -d` 전에 실행한다.

```sh
ssh "$ENGINE_NODE_SSH" "sudo sh -es -- '$READER_GID'" <<'GPU_IDENTITY'
READER_GID=$1
by_gid=$(getent group ${READER_GID} || test "$?" -eq 2)
by_name=$(getent group byul-observe || test "$?" -eq 2)
test "$by_gid" = "$by_name"
getent group byul-observe >/dev/null || groupadd -g ${READER_GID} byul-observe
id byul-gpu-status >/dev/null 2>&1 || useradd --system --no-create-home -g byul-observe -s /usr/sbin/nologin byul-gpu-status
test "$(id -g byul-gpu-status)" = ${READER_GID}
test "$(getent passwd byul-gpu-status | cut -d: -f7)" = /usr/sbin/nologin
test ! -L /srv/engine/gpu-status
if test -e /srv/engine/gpu-status; then
    test "$(stat -c '%U:%g:%a' /srv/engine/gpu-status)" = byul-gpu-status:${READER_GID}:2750
else
    install -d -o byul-gpu-status -g byul-observe -m 2750 /srv/engine/gpu-status
fi
GPU_IDENTITY
```

아래 노드 저장소 설정에서 엔진 노드에 runtime 파일을 배치한 뒤, 노드 에이전트 기동 전에 서비스를 설치한다.

```sh
ssh "$ENGINE_NODE_SSH" 'sudo sh -ec "
  install -m 0644 /dev/stdin /etc/systemd/system/byul-customer-gpu-status.service
  systemctl daemon-reload
  systemctl enable byul-customer-gpu-status.service
  systemctl restart byul-customer-gpu-status.service
"' < "$RELEASE/byul-customer-gpu-status.service"
```

설치 점검의 `gpu_observation`은 활성 엔진 노드의 신선한 GPU 수치가 Gateway에 도달할
때 통과한다. `gpu_observation_reason`은 미설정, 파일 누락, 만료, 수집 실패, 수치 누락,
중계 근거 불일치를 표시한다. NVIDIA GPU 관측을 지원하지 않는 환경은 이 인수 항목을
미충족으로 기록한다.

### 노드 저장소 설정

Gateway가 쓸 노드에서 승인 묶음을 배포한다. 다른 내용의 묶음은 새 `BUNDLE_ID`로 발급한다.
업데이트 전에 기존 `current`의 실제 대상, Gateway의 이미지·ConfigMap·번들 해시를 기록한다.
wheel은 같은 버전 문자열이어도 재설치한다. 설치 직후 Python import 경로와 패키지의
`runtime/src/serving_runtime/gateway/app.py` 해시를 설치된 파일의 해시와 대조한다.
승인 묶음 원복 시 기록한 기존 디렉터리를 다시 검증하고 아래 링크 교체를 같은 방식으로 실행한다.
Gateway 이미지와 ConfigMap은 앞서 기록한 배포 리비전을 다시 적용해 원복을 검증한다. 소유권을 변경하기 전에 보호 계정 byul-runtime(UID·GID ${RUNTIME_UID})과 그룹 byul-observe(GID ${READER_GID})의 이름과 번호를 양방향으로 확인한다. 충돌 시 작업을 중단하고 승인 목록과 대조한다. 패키지의 제품 소스와 도구는 수집기·중계 UID가 읽을 수 있도록 설치한다. 승인 묶음과 자격은 각 전용 경로의 제한 권한을 적용한다. 엔진 감사 디렉터리는 기존 쓰기 소유자를 유지하고 GID ${READER_GID}과 setgid를 적용한다. 새 감사 파일과 회전·heartbeat 파일이 같은 그룹을 상속해야 읽기 전용 노드 에이전트가 수집할 수 있다. 예시의 `sudo`는 고객 운영자가 이미 승인한 노드 관리 절차로 대체할 수 있다.

```sh
ssh "$GW_NODE_SSH" "sudo sh -es -- '$RUNTIME_UID' '$READER_GID'" <<'RELAY_IDENTITY' || exit 1
RUNTIME_UID=$1
READER_GID=$2
check_entry() {
    by_number=$(getent "$1" "$2" || test "$?" -eq 2)
    by_name=$(getent "$1" "$3" || test "$?" -eq 2)
    test "$by_number" = "$by_name"
}
check_entry group ${RUNTIME_UID} byul-runtime
check_entry group ${READER_GID} byul-observe
check_entry passwd ${RUNTIME_UID} byul-runtime
if id byul-runtime >/dev/null 2>&1; then
    test "$(id -g byul-runtime)" = ${RUNTIME_UID}
    test "$(getent passwd byul-runtime | cut -d: -f7)" = /usr/sbin/nologin
fi
getent group byul-runtime >/dev/null || groupadd -g ${RUNTIME_UID} byul-runtime
getent group byul-observe >/dev/null || groupadd -g ${READER_GID} byul-observe
getent passwd byul-runtime >/dev/null || useradd -u ${RUNTIME_UID} -g ${RUNTIME_UID} -M -s /usr/sbin/nologin byul-runtime
RELAY_IDENTITY
ssh "$GW_NODE_SSH" "sudo install -d -o ${RUNTIME_UID} -g ${RUNTIME_UID} -m 0700 '$JOURNAL_ROOT'"
ssh "$GW_NODE_SSH" "sudo install -d -o root -g ${RUNTIME_UID} -m 0750 '$BUNDLE_ROOT' '$BUNDLE_ROOT/$BUNDLE_ID'"
ssh "$GW_NODE_SSH" "sudo install -d -o root -g ${READER_GID} -m 2750 '$OBS_ROOT'"
ssh "$GW_NODE_SSH" "sudo install -d -o ${RUNTIME_UID} -g ${RUNTIME_UID} -m 0750 '$CONTROL_MANAGEMENT_ROOT' '$CONTROL_AUDIT_ROOT' '$CONTROL_ASSET_REPORT_ROOT' '$CONTROL_GPU_ROOT' '$CONTROL_RELAY_STATE_ROOT' && sudo install -d -o root -g ${RUNTIME_UID} -m 0750 '$CONTROL_APPROVED_ROOT'"
# 같은 셸에서 이어서 사용한다. 전송별 비공개 디렉터리를 만들고 실패해도 정리한다.
byul_install_private() (
    stage=$(ssh "$GW_NODE_SSH" 'umask 077; mktemp -d /tmp/byul-private.XXXXXXXX') || exit 1
    case "$stage" in
        /tmp/byul-private.????????) ;;
        *) exit 1 ;;
    esac
    case "${stage##*/}" in *[!a-zA-Z0-9._-]*) exit 1 ;; esac
    case "${stage#/tmp/byul-private.}" in */*) exit 1 ;; esac
    trap 'ssh "$GW_NODE_SSH" "rm -f -- $stage/input && rmdir -- $stage"' EXIT
    scp "$1" "$GW_NODE_SSH:$stage/input" || exit 1
    ssh "$GW_NODE_SSH" "sudo install -o '$2' -g '$3' -m '$4' '$stage/input' '$5'"
)
byul_install_private "$APPROVED_ASSET_MANIFEST" root "$RUNTIME_UID" 0640 "$CONTROL_APPROVED_ROOT/asset-manifest.json" || exit 1

ssh "$ENGINE_NODE_SSH" "test -d '$ENGINE_MANAGEMENT_ROOT' && test -d '$ENGINE_GPU_ROOT' && test -d '$ENGINE_AUDIT_ROOT' && test -d '$ENGINE_MODEL_ROOT'"
ssh "$ENGINE_NODE_SSH" "sudo chgrp ${READER_GID} '$ENGINE_AUDIT_ROOT' && sudo chmod 2750 '$ENGINE_AUDIT_ROOT'"
ssh "$ENGINE_NODE_SSH" "sudo install -d -o root -g ${READER_GID} -m 0750 '$ENGINE_CODE_ROOT'"
tar -C "$RELEASE/runtime" -cf - . | ssh "$ENGINE_NODE_SSH" "sudo tar -C '$ENGINE_CODE_ROOT' -xf -"
ssh "$ENGINE_NODE_SSH" "sudo chown -R root:${READER_GID} '$ENGINE_CODE_ROOT' && sudo chmod -R g+rX,o-rwx '$ENGINE_CODE_ROOT'"
ssh "$GW_NODE_SSH" 'sudo install -d -m 0755 /opt/byul/runtime /etc/byul'
tar -C "$RELEASE/runtime" -cf - . | ssh "$GW_NODE_SSH" 'sudo sh -ec "
  tar --no-same-owner -C /opt/byul/runtime -xf -
  chmod 0755 /opt/byul/runtime
  chmod -R u=rwX,go=rX /opt/byul/runtime/src /opt/byul/runtime/tools
"'
WHEEL_NAME=serving_runtime-0.0.0.dev0-py3-none-any.whl
BYUL_INSTALL_STAGE=$(ssh "$GW_NODE_SSH" 'umask 077; mktemp -d /tmp/byul-install.XXXXXXXX')
scp "$RELEASE/wheels/$WHEEL_NAME" "$RELEASE/install_collectors.py" \
  "$RELEASE/install_relay.py" "$RELEASE/collector_rbac.py" "$RELEASE/collector_token_mirror.py" \
  "$RELEASE/check_install.py" "$RELEASE/byul-customer-tetragon-status.service.in" \
  "$GW_NODE_SSH:$BYUL_INSTALL_STAGE/"
ssh "$GW_NODE_SSH" "sudo python3.12 -m venv /opt/byul/runtime/.venv && \
  sudo /opt/byul/runtime/.venv/bin/pip install --no-index --no-deps --force-reinstall '$BYUL_INSTALL_STAGE/$WHEEL_NAME' && \
  sudo install -m 0755 '$BYUL_INSTALL_STAGE/install_collectors.py' '$BYUL_INSTALL_STAGE/install_relay.py' '$BYUL_INSTALL_STAGE/check_install.py' /opt/byul/ && \
  sudo install -m 0644 '$BYUL_INSTALL_STAGE/collector_rbac.py' '$BYUL_INSTALL_STAGE/collector_token_mirror.py' '$BYUL_INSTALL_STAGE/byul-customer-tetragon-status.service.in' /opt/byul/ && \
  rm '$BYUL_INSTALL_STAGE/$WHEEL_NAME' '$BYUL_INSTALL_STAGE/install_collectors.py' \
     '$BYUL_INSTALL_STAGE/install_relay.py' '$BYUL_INSTALL_STAGE/collector_rbac.py' \
     '$BYUL_INSTALL_STAGE/collector_token_mirror.py' '$BYUL_INSTALL_STAGE/check_install.py' \
     '$BYUL_INSTALL_STAGE/byul-customer-tetragon-status.service.in' && \
  rmdir '$BYUL_INSTALL_STAGE'"
tar -C "/secure/byul-issued/$BUNDLE_ID" -cf - . | ssh "$GW_NODE_SSH" "sudo tar -C '$BUNDLE_ROOT/$BUNDLE_ID' -xf -"
ssh "$GW_NODE_SSH" "sudo chown -R root:${RUNTIME_UID} '$BUNDLE_ROOT/$BUNDLE_ID' && sudo find '$BUNDLE_ROOT/$BUNDLE_ID' -type d -exec chmod 0750 {} + && sudo find '$BUNDLE_ROOT/$BUNDLE_ID' -type f -exec chmod 0640 {} +" || exit 1
byul_install_private "$REVOCATIONS_FILE" root "$RUNTIME_UID" 0640 "$BUNDLE_ROOT/revocations.json" || exit 1
ssh "$GW_NODE_SSH" "sudo /opt/byul/runtime/.venv/bin/python -m serving_runtime bundle verify --bundle-dir '$BUNDLE_ROOT/$BUNDLE_ID'"
ssh "$GW_NODE_SSH" "sudo sh -es -- '$BUNDLE_ROOT' '$BUNDLE_ID'" <<'SWITCH_BUNDLE'
root=$1
bundle_id=$2
current=$root/current
test ! -e "$current" || test -L "$current"
staging=$(mktemp -d "$root/.activate.XXXXXXXX")
trap 'rm -f "$staging/current"; rmdir "$staging"' EXIT
ln -s "$bundle_id" "$staging/current"
mv -Tf "$staging/current" "$current"
test "$(readlink "$current")" = "$bundle_id"
SWITCH_BUNDLE
kubectl --context "$BYUL_CONTEXT" create namespace "$BYUL_NAMESPACE" --dry-run=client -o yaml | kubectl --context "$BYUL_CONTEXT" apply -f -
kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" create secret generic serving-gateway-auth --from-file=auth.json="$AUTH_FILE" --dry-run=client -o yaml | kubectl --context "$BYUL_CONTEXT" apply -f -
kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" create secret tls serving-gateway-inference-tls --cert="$TLS_CRT" --key="$TLS_KEY" --dry-run=client -o yaml | kubectl --context "$BYUL_CONTEXT" apply -f -
umask 077
python3 - "$CACHE_SALT_FILE" <<'PY'
import os,secrets,sys
from pathlib import Path
path=Path(sys.argv[1])
if not path.exists():
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w',encoding='ascii') as out:
        out.write(secrets.token_urlsafe(32))
key=path.read_bytes()
try:
    key.decode('utf-8')
except UnicodeDecodeError:
    raise SystemExit('cache salt key must be UTF-8 text') from None
if len(key)<32 or b'\x00' in key:
    raise SystemExit('cache salt key requires at least 32 UTF-8 bytes and no NUL')
PY
kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" create secret generic serving-gateway-cache-salt --from-file=cache_salt_key="$CACHE_SALT_FILE" --dry-run=client -o yaml | kubectl --context "$BYUL_CONTEXT" apply -f -
```

`OBS_ROOT`는 수집기 UID가 소유하고 GID ${READER_GID}이 읽는 구조다. 위 생성 명령 뒤 수집기 설치 시 소유 UID를 지정하고 2750을 확인한다. 고객이 기존 PVC를 쓸 때는 `journal.existing_pvc`와 준비된 private `pvc_subpath`를 설정하고, hostPath 명령은 생략한다.

Gateway는 기본으로 보관 기간과 용량을 적용한다. 업그레이드에서는 기존 Gateway를 재시작하거나 저널을 정리하기 전에 보존 대상과 실제 저널 경로를 확인한다. 다음 절차로 hold 파일을 먼저 검증하고, 새 배포에서도 같은 파일을 참조하도록 설정한다. 현재 설정에서 hold가 비활성화되어 있으면 보관 정리를 일시 중지한 상태에서 새 설정을 적용하고, 설치 후 점검에서 hold 적용을 확인한 뒤 보관 정리를 재개한다. 먼저 보존할 실행·요청을 기존 `runtime-retention-hold/1.0` 형식으로 지정하고, 저널 폴더의 `retention-hold.json`에 저장한다. 고객 배포 입력의 `retention_hold`를 `true`로 설정하면 Gateway가 해당 파일을 읽는다. 감사 플러그인의 파일 회전은 `BYUL_AUDIT_MAX_BYTES`와 `BYUL_AUDIT_BACKUP_COUNT`로 설정한다. 기본은 파일당 32MiB, 보관본 세 개다.

Gateway 배포 전에 승인된 목록을 저널 경로에 배치한다. 기존 보류 파일이 있으면 승인 목록과 대조하고 필요한 실행·요청을 모두 보존하는 판본을 검토한다. 아래 신규 설치 예시는 기존 파일을 발견하면 중단한다. PVC 환경은 준비된 private subpath 안에 같은 이름의 파일을 배치한다.

```sh
HOLD_FILE=/secure/byul-approved-retention-hold.json
ssh "$GW_NODE_SSH" "sudo test ! -e '$JOURNAL_ROOT/retention-hold.json' && \
  sudo test ! -L '$JOURNAL_ROOT/retention-hold.json' && \
  sudo install -o root -g ${RUNTIME_UID} -m 0640 /dev/stdin '$JOURNAL_ROOT/retention-hold.json'" < "$HOLD_FILE"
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
    --runtime-uid "$RUNTIME_UID" --engine-audit-host-path "$ENGINE_AUDIT_ROOT" > /secure/customer-engine-audit.patch.yaml
  kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" get deployment serving-engine -o json > /secure/engine-before.json
  kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" patch deployment serving-engine \
    --type strategic --patch-file /secure/customer-engine-audit.patch.yaml --dry-run=server -o json > /secure/engine-after-preview.json
  kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" patch deployment serving-engine \
    --type strategic --patch-file /secure/customer-engine-audit.patch.yaml
  kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" rollout status deployment/serving-engine --timeout="${BYUL_ENGINE_ROLLOUT_TIMEOUT:-300s}"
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
value.update(gateway_port=int(os.environ['BYUL_GATEWAY_PORT']), inference_port=int(os.environ['BYUL_INFERENCE_PORT']),
             runtime_uid=int(os.environ['RUNTIME_UID']), agent_uid=int(os.environ['AGENT_UID']),
             reader_gid=int(os.environ['READER_GID']), namespace=os.environ['BYUL_NAMESPACE'], gateway_image=os.environ['GW_IMAGE'],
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
kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" rollout status deployment/serving-gateway --timeout="${BYUL_GATEWAY_ROLLOUT_TIMEOUT:-180s}"
kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" rollout status daemonset/byul-node-agent --timeout="${BYUL_NODE_AGENT_ROLLOUT_TIMEOUT:-180s}"
```

`ENGINE_POD_PORT`는 엔진 Pod의 실제 수신 포트와 대조한다. 이 설정이 확인된 Pod 주소로 직접 전달하고 요청 기록에 `backend_pod`를 남긴다. Gateway readiness가 TCP만 확인하므로 이어서 `/api/status`의 묶음·대상·수집기 상태와 실제 정상 추론 요청을 확인해야 설치가 끝난다.

## 5-1. 고객 보호 정책 적용

Gateway 노드에 설치된 `current` 묶음으로 Tetragon 관측 정책의 적용 계획을 생성한다. Gateway 노드의 승인 설치 자격 kubeconfig와 0600 토큰 환경 파일을 준비한다. 토큰 환경 파일은 역할별 `RUNTIME_VIEWER_TOKEN`과 `RUNTIME_INFERENCE_TOKEN`을 한 줄씩 담는다. Gateway 노드에서 활성 묶음을 읽어 3단계에서 검증한 묶음과 해시를 대조한다. 승인한 대상·라벨·규칙과 일치하면 같은 이름으로 적용한다. API가 추가한 기본값은 같은 서버 dry-run의 결과로 비교한다. 실행 뒤 데몬별 로드 상태를 최대 180초 동안 반복 확인한다. `BYUL_TETRAGON_LOAD_TIMEOUT_SECONDS`로 1~180초를 지정할 수 있다. 결과 JSON에 정책·데몬 생성 시각, 해당 데몬의 최초 로드 관측과 안전 모드 확인 시각, 마지막 조회 상태를 남긴다. 전체 데몬이 같은 관측 모드를 확인해야 통과한다.

```sh
export INSTALLER_KUBECONFIG_ON_GATEWAY=/secure/approved-installer.kubeconfig
export ENFORCE_TOKEN_ENV_ON_GATEWAY=/secure/approved-gateway-tokens.env
ssh "$GW_NODE_SSH" "sudo env BYUL_TETRAGON_LOAD_TIMEOUT_SECONDS='${BYUL_TETRAGON_LOAD_TIMEOUT_SECONDS:-180}' PYTHONPATH=/opt/byul/runtime/src /opt/byul/runtime/.venv/bin/python -m serving_runtime enforce sync \
  --existing '$BUNDLE_ID' --bundle-root '$BUNDLE_ROOT' --context '$BYUL_CONTEXT' \
  --namespace '$BYUL_NAMESPACE' --sensor-namespace '$SENSOR_NAMESPACE' --kubeconfig '$INSTALLER_KUBECONFIG_ON_GATEWAY' \
  --token-env-file '$ENFORCE_TOKEN_ENV_ON_GATEWAY' --components tetragon"
ssh "$GW_NODE_SSH" "sudo env BYUL_TETRAGON_LOAD_TIMEOUT_SECONDS='${BYUL_TETRAGON_LOAD_TIMEOUT_SECONDS:-180}' PYTHONPATH=/opt/byul/runtime/src /opt/byul/runtime/.venv/bin/python -m serving_runtime enforce sync \
  --existing '$BUNDLE_ID' --bundle-root '$BUNDLE_ROOT' --context '$BYUL_CONTEXT' \
  --namespace '$BYUL_NAMESPACE' --sensor-namespace '$SENSOR_NAMESPACE' --kubeconfig '$INSTALLER_KUBECONFIG_ON_GATEWAY' \
  --token-env-file '$ENFORCE_TOKEN_ENV_ON_GATEWAY' --components tetragon --execute"
```


## 6. 엔진 노드 중계

Relay 설정 JSON에서 전송 간격 `interval_s`(기본 2초), 자산 확인 간격 `asset_interval_s`(60초), 자산 응답 기한 `asset_timeout_s`(900초), GPU 상태 전송 간격 `gpu_interval_s`(5초)을 지정할 수 있다. 각 값은 양의 유한한 초 단위 숫자다. 변경 후 Relay 서비스를 다시 설치한다. Gateway의 Pod 관측 설정은 `/api/target`의 `snapshot_timing`에서 확인한다. 이 값은 지정한 주기이며 실제 수집 성공 여부는 최근 수집 시각과 상태에서 확인한다.

엔진 노드 에이전트가 읽은 기록을 Gateway 노드로 복사한다. 4단계에서 Gateway 노드의 `/opt/byul/`에 복사한 `install_relay.py`와 `collector_rbac.py`를 사용한다. Gateway 노드에서 설치를 실행할 운영 자격은 승인된 context를 가진 kubeconfig로 준비한다.

```sh
export RELAY_CONFIG=/secure/byul-relay.json
export INSTALLER_KUBECONFIG_ON_GATEWAY=/secure/approved-installer.kubeconfig
umask 077
python3 - "$RELAY_CONFIG" <<'PY'
import json, os, sys
from pathlib import Path
settings = {
    "runtime_uid": int(os.environ["RUNTIME_UID"]),
    "reader_gid": int(os.environ["READER_GID"]),
    "python": "/opt/byul/runtime/.venv/bin/python",
    "runtime_root": "/opt/byul/runtime",
    "kubeconfig": "/etc/byul/relay-credentials/collector.kubeconfig",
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
ssh "$GW_NODE_SSH" "sudo install -d -o ${RUNTIME_UID} -g ${RUNTIME_UID} -m 0700 /etc/byul/relay-credentials"
ssh "$GW_NODE_SSH" 'sudo install -m 0600 /dev/stdin /etc/byul/customer-relay.json' < "$RELAY_CONFIG"
ssh "$GW_NODE_SSH" "sudo env KUBECONFIG='$INSTALLER_KUBECONFIG_ON_GATEWAY' \
  /opt/byul/runtime/.venv/bin/python /opt/byul/install_relay.py install --config /etc/byul/customer-relay.json"
```

중계는 Gateway 노드의 승인된 서비스 UID·GID ${RUNTIME_UID}과 보조 그룹 GID ${READER_GID}으로 실행한다. 기존 계정이 있으면 승인된 서비스 계정과 일치하는지 먼저 확인한다. 설치기는 현재 Ready 엔진 에이전트 하나를 찾는다. 정책에 허용된 접근으로 Pod 조회와 해당 에이전트의 `pods/exec`에 한정된 Role을 적용하고 전용 단기 자격을 발급한다. 전용 kubeconfig는 relay UID가 읽는 0600 운영 파일로 유지한다. 아래 회전 Pod가 토큰을 만료 전에 교체한다. 기존 설치를 전환할 때는
회전 Pod가 Ready 상태이고 relay가 현재 엔진 노드의 관측을 다시 중계하는지 확인한다.
기본 DaemonSet에서는 Pod 이름이 바뀔 때 설치기를 다시 실행해 새 이름에 한정된 exec 권한을 적용한다.

고객 단일 엔진 노드에서 정상 Pod 교체를 자동 복구하려면 별도 승인된 설치·전환 시 `customer_split_full.py --stable-agent`를 사용한다. 렌더러는 동일한 엔진 노드·마운트·양방향 네트워크 차단 정책으로 단일 StatefulSet과 headless Service를 구성한다. 기존 DaemonSet 설치의 전환은 이전 수집 식별자·RBAC·릴레이 상태를 보존하고, 승인된 작업 시간에 이전 DaemonSet을 분리한 뒤 새 워크로드를 적용해 Ready를 확인한다. 두 컨트롤러를 중첩 적용하는 절차는 제공하지 않는다.

중계 설정에 `"agent_pod": "byul-node-agent-0"`을 추가해 기존 설치기를 실행한다. 설치기는 단일 StatefulSet과 현재 Pod의 소유 관계를 확인하고 기존과 같은 Pod 이름 한 곳의 exec 권한을 설정한다. 이후 릴레이는 같은 노드와 컨트롤러 UID를 검증하며, 정상 교체 뒤 같은 Pod 이름의 새 UID를 발견하면 원본 파일과 저장 오프셋을 대조해 재수집한다. 실행 중 Pod UID가 바뀐 응답은 버리고 공백을 기록한다. StatefulSet 자체를 삭제·재생성해 컨트롤러 UID가 달라지면 설치 시 수행한 인가 대조가 다시 필요하다. 투영 토큰 회전과 센서 역할은 기존 절차대로 유지한다. [Kubernetes StatefulSet 이름 규칙](https://kubernetes.io/docs/concepts/workloads/controllers/statefulset/#stable-network-id)

```sh
export RELAY_ROTATOR=/secure/byul-relay-token-rotator.json
python3 "$RELEASE/collector_rbac.py" render-rotator --namespace "$BYUL_NAMESPACE" \
  --node "$GW_NODE" --image "$GW_IMAGE" --name byul-relay-token-rotator \
  --service-account byul-relay --relay-config "$RELAY_CONFIG" --uid ${RUNTIME_UID} --gid ${RUNTIME_UID} \
  --host-directory /etc/byul/relay-credentials > "$RELAY_ROTATOR"
kubectl --context "$BYUL_CONTEXT" apply --dry-run=server -f "$RELAY_ROTATOR"
kubectl --context "$BYUL_CONTEXT" apply -f "$RELAY_ROTATOR"
kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" rollout status deployment/byul-relay-token-rotator --timeout=180s
```

## 7. 센서 피드와 신원 수집

설치할 때 `policies`에 구독할 정책 이름을 지정한다. 수집기는 같은 네임스페이스에서 엔진 선택자와 일치할 수 있는 Runtime 규칙의 구독 누락을 검사한다. 규칙 ID 주석이 없는 필수 정책은 `required_policies`에도 이름을 넣는다. 필수 정책이 배포 목록이나 구독 목록에 없으면 설치가 중단된다. 정책을 추가한 뒤에는 구독 목록을 갱신하고 설치 검사를 다시 실행한다.

먼저 현재 센서 Pod 이름을 고정해 최소 RBAC를 렌더·검토·적용하고 초기 접속용 단기 CA 고정 kubeconfig를 발급한다. 수집할 Tetragon 정책 이름은 앞에서 검증한 승인 묶음에서 생성해 적용된 정책과 대조한다. 센서 Pod가 교체되면 새 Pod 이름으로 RBAC를 다시 렌더·적용한다. 고객 namespace의 서비스 계정과 역할만 생성하며 Cilium·Tetragon 설치 자체는 건드리지 않는다. 수집기 호스트의 인증 파일은 아래 회전 Pod가 갱신한다. kubelet은 Pod에 투영한 ServiceAccount 토큰을 만료 전에 교체하고 회전 Pod는 매 15초마다 새 토큰을 읽어 0600 kubeconfig에 원자적으로 반영한다.

```sh
export COLLECTOR_RBAC=/secure/byul-collector-rbac.json
python3 - "$RELEASE/collector_rbac.py" "$COLLECTOR_RBAC" <<'PY'
import json, os, pathlib, subprocess, sys
sys.path.insert(0, str(pathlib.Path(sys.argv[1]).parent))
from collector_rbac import read_kubernetes

def pods(selector):
    raw=read_kubernetes(['kubectl','--context',os.environ['BYUL_CONTEXT'],
        '-n',os.environ['SENSOR_NAMESPACE'],'get','pods','-l',selector,'-o','json']).stdout
    return [row['metadata']['name'] for row in json.loads(raw)['items']]
cmd=['python3',sys.argv[1],'render','--namespace',os.environ['BYUL_NAMESPACE'],
     '--sensor-namespace',os.environ['SENSOR_NAMESPACE'],
     '--hubble-service',os.environ['HUBBLE_SERVICE']]
for name in pods(os.environ['TETRAGON_SELECTOR']): cmd.extend(['--tetragon-pod',name])
for name in pods(os.environ['HUBBLE_SELECTOR']): cmd.extend(['--hubble-pod',name])
pathlib.Path(sys.argv[2]).write_bytes(subprocess.check_output(cmd, timeout=30))
PY
kubectl --context "$BYUL_CONTEXT" apply --dry-run=server -f "$COLLECTOR_RBAC"
kubectl --context "$BYUL_CONTEXT" apply -f "$COLLECTOR_RBAC"
python3 "$RELEASE/collector_rbac.py" issue --namespace "$BYUL_NAMESPACE" --context "$BYUL_CONTEXT" --output "$COLLECTOR_KUBECONFIG"
chmod 0600 "$COLLECTOR_KUBECONFIG"
KUBECONFIG="$COLLECTOR_KUBECONFIG" kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" auth can-i list pods
```

**센서 Pod 교체 및 구독 변경**

최초 설치 시 운영자가 승인한 Tetragon DaemonSet과 Hubble Relay Deployment의 UID를 각각 `TETRAGON_UID`, `HUBBLE_UID`로 보관한다. Pod 교체 후 같은 운영 context에서 아래 명령으로 교체안을 만든다. 승인된 컨트롤러의 Ready Pod만 선택하고 Relay는 Service 선택자와도 대조한다. 수집기 계정에 Role 변경 권한을 부여하지 않는다. 컨트롤러 자체가 교체되면 새 UID를 검토하고 승인한다.

```sh
python3 "$RELEASE/collector_rbac.py" refresh-sensors --context "$BYUL_CONTEXT" \
  --sensor-namespace "$SENSOR_NAMESPACE" --hubble-service "$HUBBLE_SERVICE" \
  --tetragon-uid "${TETRAGON_UID:?}" --hubble-uid "${HUBBLE_UID:?}" > /secure/byul-sensors-next.json &&
kubectl --context "$BYUL_CONTEXT" replace --dry-run=server -f /secure/byul-sensors-next.json
```

운영자는 두 `resourceNames`의 차이를 확인하고 `kubectl --context "$BYUL_CONTEXT" replace -f /secure/byul-sensors-next.json`으로 해당 Role만 갱신한다. 버전 충돌 시 다시 조회한다. 교체 후 수집기 계정에서 feed·stream·identities·tetragon-status 서비스를 재시작하고 새 이벤트와 기존 공백 기록을 각각 확인한다. 승인된 구독 목록이 바뀌면 `policies`를 갱신하고 설치기를 다시 실행한다. Runtime 규칙 주석이 없는 필수 정책은 승인 프로필의 `required_policies`에도 명시한다. 기존 설정으로 복구할 때도 현재 배포 정책과 대조한다.

수집기 노드에 `kubectl`, `cilium`, `hubble`, Python 3.12를 수집기 계정이 실제로 실행할 수 있는 권한으로 설치한다. 공용 CLI 실행 파일에는 예를 들어 0755를 사용하고, 부모 디렉터리의 탐색 권한과 수집기 계정의 실행 경로에서 버전 명령이 성공하는지도 확인한다. 수집기 kubeconfig와 토큰 파일은 해당 계정 소유의 0600으로 유지한다. 제품 Gateway UID ${RUNTIME_UID}과 수집기 UID는 분리하고, 수집기만 GID ${READER_GID}에 쓰기, Gateway는 GID ${READER_GID} 읽기만 준다. 회전 Pod는 이미 승인된 고객 Gateway Python 이미지를 사용하며 전용 호스트 자격 디렉터리만 마운트한다. 읽기 전용 ConfigMap 스크립트와 투영 토큰 외 Kubernetes 자격은 Pod에 주지 않는다.

```sh
export COLLECTOR_USER=byul-collector
TRACING_POLICIES=$(PYTHONPATH="$RELEASE/runtime/src" python3 - "/secure/byul-issued/$BUNDLE_ID/intent.json" "$BYUL_NAMESPACE" <<'PYCODE'
import sys
from serving_runtime.enforcement.intent import load_intent
from serving_runtime.enforcement.tetragon import render_observation_manifests
intent = load_intent(sys.argv[1])
if intent.namespace != sys.argv[2]:
    raise SystemExit("승인 묶음의 namespace가 설치 대상과 다릅니다")
policies = render_observation_manifests(intent)
print(",".join(policy["metadata"]["name"] for policy in policies.values()))
PYCODE
)
test -n "$TRACING_POLICIES"
export TRACING_POLICIES
ssh "$GW_NODE_SSH" "getent group ${READER_GID} >/dev/null || sudo groupadd -g ${READER_GID} byul-observe; id '$COLLECTOR_USER' >/dev/null 2>&1 || sudo useradd -u '$COLLECTOR_UID' -g ${READER_GID} -m -s /bin/bash '$COLLECTOR_USER'; sudo usermod -aG ${READER_GID} '$COLLECTOR_USER'; sudo chown '$COLLECTOR_USER':${READER_GID} '$OBS_ROOT'; sudo chmod 2750 '$OBS_ROOT'"
ssh "$GW_NODE_SSH" "sudo install -d -o '$COLLECTOR_USER' -g ${READER_GID} -m 0700 /etc/byul/collector-credentials" || exit 1
byul_install_private "$COLLECTOR_KUBECONFIG" "$COLLECTOR_USER" "$READER_GID" 0600 /etc/byul/collector-credentials/collector.kubeconfig || exit 1
ssh "$GW_NODE_SSH" "sudo loginctl enable-linger '$COLLECTOR_USER' && sudo systemctl start 'user@$COLLECTOR_UID.service'"
export COLLECTOR_ROTATOR=/secure/byul-collector-token-rotator.json
python3 "$RELEASE/collector_rbac.py" render-rotator --namespace "$BYUL_NAMESPACE" \
  --node "$GW_NODE" --image "$GW_IMAGE" --uid "$COLLECTOR_UID" --gid ${READER_GID} \
  --host-directory /etc/byul/collector-credentials > "$COLLECTOR_ROTATOR"
kubectl --context "$BYUL_CONTEXT" apply --dry-run=server -f "$COLLECTOR_ROTATOR"
kubectl --context "$BYUL_CONTEXT" apply -f "$COLLECTOR_ROTATOR"
kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" rollout status deployment/byul-collector-token-rotator --timeout=180s
KUBECONFIG="$COLLECTOR_KUBECONFIG" kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" auth can-i list pods
python3 - "$RELEASE/collector.example.json" /secure/customer-collector.json <<'PY'
import json, os, sys
from pathlib import Path
cfg=json.loads(Path(sys.argv[1]).read_text())
capacity=json.loads(Path(os.environ["CUSTOMER_JSON"]).read_text()).get("capacity", {})
cfg.update({key:capacity[key] for key in ("collector_interval_s","collector_stale_after_s","target_snapshot_interval_s") if key in capacity})
cfg.update(tetragon_selector=os.environ['TETRAGON_SELECTOR'],
           tetragon_container=os.environ['TETRAGON_CONTAINER'],
           sensor_namespace=os.environ['SENSOR_NAMESPACE'], hubble_service=os.environ['HUBBLE_SERVICE'],
           hubble_port=int(os.environ['HUBBLE_PORT']), reader_gid=int(os.environ['READER_GID']),
           context=os.environ['BYUL_CONTEXT'], namespace=os.environ['BYUL_NAMESPACE'],
           engine_selector=os.environ['ENGINE_SELECTOR'], output_dir=os.environ['OBS_ROOT'],
           engine_kind=os.environ['ENGINE_KIND'], engine_container=os.environ['ENGINE_CONTAINER'],
           policies=os.environ['TRACING_POLICIES'].split(','))
Path(sys.argv[2]).write_text(json.dumps(cfg, indent=2)+'\n')
PY
```

Gateway의 `capacity`에서 `collector_interval_s`, `collector_stale_after_s`, `target_snapshot_interval_s`를 바꾸면 위 단계에서 같은 값으로 수집기 설정을 다시 생성하고 설치한다. 기본 Pod 조회 간격 5초와 조회 제한 4초, Gateway 수집 주기를 합한 시간보다 만료 기준이 길어야 한다.

수집기 설정에 `"gateway_selector": "app=serving-gateway"`와 원하는 `identity_poll_seconds`(기본 2초, 허용 1~10초)를 넣는다. 수집기는 같은 namespace의 준비된 Gateway Pod 하나를 고르고, 현재 컨테이너 기동 로그에서 관측 세션을 읽는다. 새 Pod 또는 컨테이너가 준비되면 해당 세션으로 다시 결속한다. 기존 고객 설정의 고정 `gateway_pod`·`gateway_session`을 자동 결속으로 바꿀 때는 두 필드를 지우고 selector를 넣는다.

```sh
byul_install_private /secure/customer-collector.json "$COLLECTOR_USER" "$READER_GID" 0600 /etc/byul/customer-collector.json || exit 1
ssh "$GW_NODE_SSH" "sudo -u '$COLLECTOR_USER' env XDG_RUNTIME_DIR='/run/user/$COLLECTOR_UID' /opt/byul/runtime/.venv/bin/python /opt/byul/install_collectors.py install --config /etc/byul/customer-collector.json"
```

### Tetragon 정책 상태 서비스

설치기는 `byul-customer-tetragon-status.service`를 수집기 계정의 사용자 systemd에 등록하고 시작한다. `loginctl enable-linger`를 유지하면 로그인 없이 재부팅 시 시작한다. 센서나 토큰 준비가 지연되면 작성기는 오류 상태를 기록하며 다음 주기에 다시 조회한다. 이벤트·신원 수집과 동일한 회전 kubeconfig와 엔진 namespace·selector를 사용한다. 센서는 이벤트 수집기와 같은 `SENSOR_NAMESPACE`에서 조회한다. 재부팅 뒤 센서 Pod 이름이 교체돼 exec가 거부되면 7단계의 승인 RBAC를 현재 Pod 이름으로 갱신한다.

Gateway는 읽기 전용 관측 볼륨에서 `tetragon-status/tetragon-state.json`을 읽는다. 목록에는 현재 엔진 노드의 승인 정책 로드 결과가 포함된다. 서비스 정지·재시작 시 이전 공개 파일을 지우며, 작성기가 멈춰 파일이 남는 경우 Gateway는 20초가 지난 표본을 만료로 판정한다. 정책 상태와 이벤트 수집 상태는 설치 점검에서 각각 통과해야 한다. 정책 조회 성공만으로 운영 복구를 판정하지 않으며, 복구용 기준과 증거가 별도 설정되지 않은 설치에서는 복구 상태 미설정이 표시된다.

기존 설치를 갱신할 때는 4단계에서 새 runtime 파일·설치기·유닛 템플릿을 배치하고, 기존 설정과 승인 묶음으로 5단계 Gateway manifest를 다시 렌더해 적용한다. 7단계 수집기 설정과 회전 kubeconfig를 보존하고 설치기의 `install` 명령을 다시 실행한다. 플랫폼 계정은 아래 재설치 절차에 따라 보존한다. 이벤트·신원 수집기와 함께 상태 서비스가 `enabled`·`active`인지 확인한다.

```sh
ssh "$GW_NODE_SSH" "sudo -u '$COLLECTOR_USER' env XDG_RUNTIME_DIR='/run/user/$COLLECTOR_UID' systemctl --user is-enabled byul-customer-tetragon-status.service && sudo -u '$COLLECTOR_USER' env XDG_RUNTIME_DIR='/run/user/$COLLECTOR_UID' systemctl --user is-active byul-customer-tetragon-status.service"
```

## 7-1. 대상 수집 확인과 Cilium 정책 적용

대상 Pod 수집이 준비된 뒤 Cilium과 Tetragon 정책을 대조한다. Cilium 적용 검증에는 현재 대상의 정상 추론이 포함된다. 새 설치에서는 대상 수집을 먼저 기동해야 Gateway가 지정 포트의 Ready 엔진 Pod에 요청을 전달할 수 있다.

```sh
ssh "$GW_NODE_SSH" "sudo env PYTHONPATH=/opt/byul:/opt/byul/runtime/src /opt/byul/runtime/.venv/bin/python - '$OBS_ROOT' '$BYUL_CONTEXT' '${BYUL_TARGET_COLLECTION_WAIT_SECONDS:-120}'" <<'PY'
from datetime import datetime, timezone
from pathlib import Path
import sys, time
from check_install import _read, ready_pods
path = Path(sys.argv[1]) / 'target-pods.json'
context = sys.argv[2]
wait_seconds = int(sys.argv[3])
if not 1 <= wait_seconds <= 600:
    raise SystemExit('대상 Pod 수집 대기 시간은 1~600초')
deadline = time.monotonic() + wait_seconds
while time.monotonic() < deadline:
    if ready_pods(_read(path), context, datetime.now(timezone.utc)):
        break
    time.sleep(min(2, max(0, deadline - time.monotonic())))
else:
    raise SystemExit('대상 Pod 수집 준비 시간 초과')
PY
```

```sh
export INSTALLER_KUBECONFIG_ON_GATEWAY=/secure/approved-installer.kubeconfig
export ENFORCE_TOKEN_ENV_ON_GATEWAY=/secure/approved-gateway-tokens.env
ssh "$GW_NODE_SSH" "sudo env BYUL_TETRAGON_LOAD_TIMEOUT_SECONDS='${BYUL_TETRAGON_LOAD_TIMEOUT_SECONDS:-180}' PYTHONPATH=/opt/byul/runtime/src /opt/byul/runtime/.venv/bin/python -m serving_runtime enforce sync \
  --existing '$BUNDLE_ID' --bundle-root '$BUNDLE_ROOT' --context '$BYUL_CONTEXT' \
  --namespace '$BYUL_NAMESPACE' --sensor-namespace '$SENSOR_NAMESPACE' --kubeconfig '$INSTALLER_KUBECONFIG_ON_GATEWAY' \
  --token-env-file '$ENFORCE_TOKEN_ENV_ON_GATEWAY' --components tetragon cilium --cilium-apply"
ssh "$GW_NODE_SSH" "sudo env BYUL_TETRAGON_LOAD_TIMEOUT_SECONDS='${BYUL_TETRAGON_LOAD_TIMEOUT_SECONDS:-180}' PYTHONPATH=/opt/byul/runtime/src /opt/byul/runtime/.venv/bin/python -m serving_runtime enforce sync \
  --existing '$BUNDLE_ID' --bundle-root '$BUNDLE_ROOT' --context '$BYUL_CONTEXT' \
  --namespace '$BYUL_NAMESPACE' --sensor-namespace '$SENSOR_NAMESPACE' --kubeconfig '$INSTALLER_KUBECONFIG_ON_GATEWAY' \
  --token-env-file '$ENFORCE_TOKEN_ENV_ON_GATEWAY' --components tetragon cilium --cilium-apply --execute"
```

별도 엔진 관측자를 쓰는 구성은 Cilium의 Gateway→엔진 기본 정책을 적용하고 정상 추론을 확인한 뒤 관리 포트 정책을 추가한다. TCP 8001 정책의 관측자와 엔진 라벨을 실설치와 대조하고 `BYUL_ENABLE_ENGINE_MANAGEMENT_OBSERVER=1`을 지정한다. 관리 포트 정책은 엔진을 선택하는 인그레스 정책이므로 기본 허용 경로가 확인된 뒤 배치한다.

```sh
if [ "${BYUL_ENABLE_ENGINE_MANAGEMENT_OBSERVER:-0}" = 1 ]; then
  kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" apply --dry-run=server -f "$RELEASE/engine-management-observer.yaml"
  kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" apply -f "$RELEASE/engine-management-observer.yaml"
fi
```

## 7-2. 설치 후 점검과 원복

Gateway 노드에서 운영 포트를 로컬로 연결한다. 승인된 정상 추론 요청이 성공하면 반환된 Gateway 요청 ID를 준비하고 수신증 수집 뒤 즉시 설치 점검을 실행한다. Gateway 노드에서 읽을 조회 토큰 파일을 0600 보호 경로에 둔다. 아래 명령은 그 노드에서 relay의 0600 상태 파일을 읽을 수 있도록 sudo로 실행한다. 현재 대상 Pod의 감사, 이 요청의 새 수신증, 현재 Gateway 세션의 시계 표본, 최근 성공한 중계 주기와 열린 공백, 보관 수집기의 hold 적용 상태를 함께 확인한다. `tetragon_policy_status`는 같은 Kubernetes context의 최신 정책 상태가 정상일 때 통과한다.

`gateway_api: false`이면 `code`와 `endpoint`를 먼저 확인한다. 연결 실패는 로컬 운영 포트 연결·TLS 신뢰를, HTTP 401·403은 조회 자격과 Gateway의 읽기 역할을, 응답 형식 오류는 패키지 판본과 실제 조회 대상을 대조한다. 연결 실패, 일시 HTTP 오류와 아직 준비되지 않은 수집 상태는 같은 요청 ID로 최대 45초 확인한다. `BYUL_INSTALL_CHECK_WAIT_SECONDS`로 조절한다. 확인 중 정상으로 바뀐 뒤의 상태만 합격으로 기록하며, 자격·응답 형식 오류에서는 즉시 설치 인수를 보류한다.

```sh
sudo /opt/byul/runtime/.venv/bin/python /opt/byul/check_install.py --gateway-url http://localhost:18080 \
  --gateway-token-file "$VIEWER_TOKEN_FILE" --observation-dir "$OBS_ROOT" \
  --context "$BYUL_CONTEXT" --relay-state "$CONTROL_RELAY_STATE_ROOT/relay-state.json" \
  --receipt-request-id "$CANARY_REQUEST_ID" --wait-seconds "${BYUL_INSTALL_CHECK_WAIT_SECONDS:-45}"
```

수집기를 제거할 때 제한 kubeconfig와 RBAC를 회수한다.

```sh
ssh "$GW_NODE_SSH" "sudo -u '$COLLECTOR_USER' env XDG_RUNTIME_DIR='/run/user/$COLLECTOR_UID' /opt/byul/runtime/.venv/bin/python /opt/byul/install_collectors.py remove --config /etc/byul/customer-collector.json"
kubectl --context "$BYUL_CONTEXT" delete -f "$COLLECTOR_ROTATOR"
ssh "$GW_NODE_SSH" 'sudo rm /etc/byul/collector-credentials/collector.kubeconfig /etc/byul/customer-collector.json && sudo rmdir /etc/byul/collector-credentials'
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

승인 intent에서 생성된 Cilium·Tetragon 정책은 dry-run과 기존 정책 diff를 먼저 검토한 뒤 같은 묶음으로 동기화한다. 설정한 엔진 추론·관리 포트 직접 차단은 정책 이름뿐 아니라 허용 출발지 연결 성공과 금지 출발지 Hubble `POLICY_DENIED`를 함께 확인한다.

```sh
kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" get deploy,svc,pods -l app=serving-gateway -o wide
kubectl --context "$BYUL_CONTEXT" -n "$BYUL_NAMESPACE" port-forward deployment/serving-gateway "18080:${BYUL_GATEWAY_PORT:-8080}"
# 다른 단말에서 운영자 토큰으로 /api/status와 /api/collectors를 확인하고 정상 추론 1건을 전송한다.
```

기록할 값: 패키지 SHA-256, 등록소 Gateway manifest digest, 제품 wheel 해시, 적용 묶음 ID·해시·만료, 대상 Pod UID·이미지 digest, 센서 feed·시계 상태, 정상 요청 ID와 HTTP 상태. 실제 Cilium 차단은 허용 출발지 연결 성공과 금지 출발지 Hubble `POLICY_DENIED`를 대조한다.


## 플랫폼 설치

Gateway의 운영 조회 주소에 연결할 관리 호스트에서 API와 정적 웹을 제공합니다. 승인 기록에서 같은 판본에 대응하는 전체 Git 리비전과 Runtime wheel SHA-256을 각각 `APPROVED_PLATFORM_RELEASE_REVISION`과 `APPROVED_PLATFORM_RUNTIME_WHEEL_SHA256` 환경변수로 내보냅니다. 계정 파일은 운영 계정만 읽을 수 있게 합니다.

관리 호스트에서 승인된 Gateway 조회 주소와 대상 참조를 각각 `APPROVED_RUNTIME_QUERY_URL`, `APPROVED_TARGET_REF`로 지정한다. 계정 세션은 HTTPS로 접속한다. 설치 후 최초 접속 전에는 관리망 외부에 열지 않는다.

UPDATE를 실행하려면 별도로 설치한 UPDATE 루트, Guard Python, 실행 설정을 각각 `BYUL_UPDATE_DIR`, `BYUL_UPDATE_PYTHON`, `BYUL_UPDATE_CONFIG`로 지정한다. 서버의 신규 실행 기록은 `PLATFORM_DATA_DIR/update-runs`에 보관한다. 외부 기록 조회에는 `UPDATE_REPORTS_DIR` 아래에 RPT 파일과 같은 실행에서 보존한 `objects/store.sqlite` 및 `objects/artifacts/`를 함께 둔다. 외부 기록만으로는 배포 승인에 필요한 플랫폼 실행 기록을 대신할 수 없다.

```sh
umask 077
export PLATFORM_DATA_DIR=/secure/byul-platform
export BYUL_COOKIE_SECURE=1
export RUNTIME_BASE_URL="${APPROVED_RUNTIME_QUERY_URL:?승인된 조회 주소 필요}"
export BYUL_RUNTIME_TARGET_REF="${APPROVED_TARGET_REF:?승인 대상 참조 필요}"
RUNTIME_VIEWER_TOKEN="$(cat "$VIEWER_TOKEN_FILE")" || exit 1
test -n "$RUNTIME_VIEWER_TOKEN" || exit 1
export RUNTIME_VIEWER_TOKEN
unset BYUL_LOGIN_DISABLED PYTHONPATH PYTHONHOME
export PYTHONSAFEPATH=1
export BYUL_BUNDLE_RUNTIME_DIR="$RELEASE/runtime"
export BYUL_BUNDLE_RUNTIME_PYTHON="$RELEASE/platform/api/.venv/bin/python"
export BYUL_PLATFORM_RUNTIME_WHEEL="$RELEASE/wheels/serving_runtime-0.0.0.dev0-py3-none-any.whl"

(
set -eu
cd "$RELEASE"
test -s SHA256SUMS || { printf '%s\n' 'Missing package SHA256SUMS' >&2; exit 1; }
sha256sum --strict -c SHA256SUMS
: "${APPROVED_PLATFORM_RELEASE_REVISION:?Set the Git revision from the approval record}"
: "${APPROVED_PLATFORM_RUNTIME_WHEEL_SHA256:?Set the Runtime wheel digest from the approval record}"
printf '%s  %s\n' "$APPROVED_PLATFORM_RUNTIME_WHEEL_SHA256" "$BYUL_PLATFORM_RUNTIME_WHEEL" | sha256sum --strict -c -
uv sync --locked --no-dev --project "$RELEASE/platform/api"
uv pip install --python "$BYUL_BUNDLE_RUNTIME_PYTHON" --no-deps --reinstall "$BYUL_PLATFORM_RUNTIME_WHEEL"
"$BYUL_BUNDLE_RUNTIME_PYTHON" -B "$RELEASE/verify_platform_runtime.py" \
  "$BYUL_BUNDLE_RUNTIME_PYTHON" "$BYUL_PLATFORM_RUNTIME_WHEEL" \
  "$APPROVED_PLATFORM_RELEASE_REVISION" "$APPROVED_PLATFORM_RUNTIME_WHEEL_SHA256"
)
```

점검 출력의 승인 리비전과 wheel SHA-256을 승인 기록에 대조합니다. Python 실행 파일과 실제 모듈은 플랫폼 가상환경의 경로여야 하며, 모듈 파일은 승인 wheel과 일치해야 합니다. 점검이 실패하면 플랫폼 시작을 중단합니다.

### 원증거 조회를 허용하는 환경

Gateway 인증 파일에 전용 주체와 역할 `evidence_exporter`를 추가하고 `route_roles`의 `GET /api/requests/*/evidence`를 이 역할에만 허용한다. 조회 계정과 다른 토큰을 권한 0600 파일에 저장한다. 플랫폼 시작 셸에서 아래 설정을 적용한다. 조회 토큰만 설정하면 반출 계정도 원증거 요청에서 403을 받는다.

```sh
RUNTIME_EVIDENCE_EXPORT_TOKEN="$(cat "${EVIDENCE_TOKEN_FILE:?반출 전용 토큰 파일 필요}")" || exit 1
test -n "$RUNTIME_EVIDENCE_EXPORT_TOKEN" && test "$RUNTIME_EVIDENCE_EXPORT_TOKEN" != "$RUNTIME_VIEWER_TOKEN" || exit 1
export RUNTIME_EVIDENCE_EXPORT_TOKEN BYUL_PROTECT_EVIDENCE_EXPORT=1
```

### 최초 설치에서만 계정 생성

신규 설치에서는 조회자와 승인자의 고유 ID를 `VIEWER_ID`와 `APPROVER_ID`로 지정한다. 원증거 반출을 허용하는 경우에만 `EXPORTER_ID`도 별도로 지정한다. 최초 관리자 임시 비밀번호를 재발급하고 로그인 후 즉시 바꾼다. 비밀번호 파일은 담당자에게 안전하게 전달한 후 운영 보존 정책에 따라 처리한다.

```sh
(
set -eu
umask 077
accounts_file="${BYUL_ACCOUNTS_FILE:-$PLATFORM_DATA_DIR/accounts/accounts.json}"
if [ -e "$accounts_file" ] || [ -L "$accounts_file" ]; then
  printf '%s\n' '기존 계정 파일 발견. 최초 설치 절차 중단' >&2
  exit 1
fi
: "${VIEWER_ID:?조회자 ID 필요}" "${APPROVER_ID:?승인자 ID 필요}"
"$BYUL_BUNDLE_RUNTIME_PYTHON" -m byul_platform.accounts_cli reset-password --id admin --password-file "$PLATFORM_DATA_DIR/admin.pw"
"$BYUL_BUNDLE_RUNTIME_PYTHON" -m byul_platform.accounts_cli create --id "$VIEWER_ID" --role viewer --password-file "$PLATFORM_DATA_DIR/viewer.pw"
"$BYUL_BUNDLE_RUNTIME_PYTHON" -m byul_platform.accounts_cli create --id "$APPROVER_ID" --role approver --password-file "$PLATFORM_DATA_DIR/approver.pw"
if [ -n "${EXPORTER_ID:-}" ]; then
  "$BYUL_BUNDLE_RUNTIME_PYTHON" -m byul_platform.accounts_cli create --id "$EXPORTER_ID" --role evidence_exporter --password-file "$PLATFORM_DATA_DIR/exporter.pw"
fi
)
```

### 재설치에서 기존 계정 유지

기존 `PLATFORM_DATA_DIR`와 계정 파일을 보존합니다. `BYUL_ACCOUNTS_FILE`로 계정 파일을 따로 지정한 환경은 같은 절대 경로를 유지합니다. 기본 계정 경로는 `$PLATFORM_DATA_DIR/accounts/accounts.json`입니다. 기존 계정 파일이 없거나 비어 있으면 시작 전에 데이터 경로와 복구본을 확인합니다.

재설치에서는 위의 환경 설정과 `uv sync`를 다시 실행하고, 동기화 뒤 Gateway wheel을 다시 설치합니다. `accounts_cli create`는 건너뜁니다. 같은 계정 ID 또는 기존 비밀번호 출력 파일을 사용해 다시 생성하면 오류로 중단됩니다. 기존 비밀번호로 로그인해 조회자와 승인자의 역할을 확인합니다.

### 플랫폼 시작

```sh
(
set -eu
unset PYTHONPATH PYTHONHOME
export PYTHONSAFEPATH=1
cd "$RELEASE/platform/api"
"$BYUL_BUNDLE_RUNTIME_PYTHON" -B "$RELEASE/verify_platform_runtime.py" \
  "$BYUL_BUNDLE_RUNTIME_PYTHON" "$BYUL_PLATFORM_RUNTIME_WHEEL" \
  "$APPROVED_PLATFORM_RELEASE_REVISION" "$APPROVED_PLATFORM_RUNTIME_WHEEL_SHA256"
exec "$RELEASE/platform/api/.venv/bin/byul-platform"
)
```

HTTPS를 제공하는 관리용 역방향 프록시 뒤에 두고 로그인 화면과 역할별 권한을 확인합니다. 서명된 승인 정책의 묶음 발급은 승인자 세션에서 수행합니다. 반출 연결을 열 경우 서로 다른 조회·반출 토큰을 운영 비밀 저장소에서 주입합니다.
