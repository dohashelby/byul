#!/usr/bin/env bash
# Prepare a fresh lab node (after 01-host.sh, reboot, 02-cluster.sh) for campaign_update.py.
# Run as the SSH user from this folder. Every input is pinned and checked; nothing is reset.
#
#   bash 03-campaign-node.sh <gateway-image.oci.tar> <model-reference.json> <source.tar.gz>
#
# What the campaign front-end expects (update/docs/dev-1/campaign-measure-aws-setup.md):
#   - one node, one L4, kubeadm admin context `kubernetes-admin@kubernetes`
#   - retained Deployment serving-lab/serving-engine at replicas 0 (old node's baseline objects)
#   - both release images and the lab Gateway image resident in containerd (imagePullPolicy Never)
#   - the approved model at /srv/serving/models/<revision> with exactly the reference files
#   - uv 0.12.11 with a warm cache, so `uv sync --offline` works for every uploaded commit
#   - the pinned grpcurl for the node image proof (SUP-04), openssl for PLT-09 lab certificates
set -euo pipefail
cd "$(dirname "$0")"
[[ $(id -u) -ne 0 ]] || { echo 'Run as the SSH user (sudo is used internally)'; exit 1; }
[[ $# -eq 3 ]] || { echo 'usage: 03-campaign-node.sh GATEWAY_TAR MODEL_REFERENCE SOURCE_TAR'; exit 2; }
gateway_tar=$(realpath "$1") reference=$(realpath "$2") source_tar=$(realpath "$3")
exec 9>.install.lock
flock -n 9 || { echo "Another installation/test is running in this folder."; exit 1; }
export KUBECONFIG=/etc/kubernetes/admin.conf
kc() { sudo -n env KUBECONFIG=$KUBECONFIG kubectl "$@"; }

RELEASE_IMAGES=(
  docker.io/vllm/vllm-openai@sha256:5f5e535216848d0c52159c8c13a0af04be5f6fe1a84e79914300610796f76d40
  docker.io/vllm/vllm-openai@sha256:a4a4c0437bf7240089da5f08aa370c4aee17ae5290f7a3b468825ee26c4c3a6b
)
GATEWAY_IMAGE=docker.io/library/byul-gateway-codex@sha256:0dc282b701783a4aab3fc5dbcca5e094490921d930cf6adb3f1b86a9f3c9f754
GATEWAY_TAR_SHA256=9d3acf6b182767713b2669a88554abbe1ddc1c75e285b55c66f264d15e46bdce
MODEL_ID=Qwen/Qwen2-VL-2B-Instruct
MODEL_REVISION=895c3a49bc3fa70a340399125c650a463535e71c
MODEL_REFERENCE_SHA256=edb49912a757df5b7d6b27a6101a4835541151e2d6d6287a774a79a60ec03c62
MODEL_INVENTORY_SHA256=ad73950ffd6022ad452aef105d66caf2c623a3eeb7dc9eafe983ee416168d432
CONTEXT_SHA256=564fc13e726db4cc3c07d05b43399554e2c64fa8b19056ae6cbf38d63b74ae56
UV_VERSION=0.12.11
GRPCURL_SHA256=62e2e4315bb70fab2e27f86c1f7738d09076a097a2dc8e0f701e386251172e40
GRPCURL_BYTES=24567808
GRPCURL_CANDIDATES=(1.9.3 1.9.2 1.9.1 1.9.0 1.8.9)   # which release the pin came from is not recorded

mkdir -p evidence/campaign-node
log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$1" | tee -a evidence/campaign-node/milestones.log; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# 1. Cluster identity and the retained baseline objects.
[[ $(printf %s "$(kc config current-context)" | sha256sum | cut -d' ' -f1) == "$CONTEXT_SHA256" ]] \
  || { echo 'NODE_CONTEXT_UNEXPECTED'; exit 1; }
[[ $(kc get node byul-gpu-01 -o jsonpath='{.status.allocatable.nvidia\.com/gpu}') == 1 ]] || { echo 'NODE_GPU_NOT_ALLOCATABLE'; exit 1; }
kc apply -f serving-lab-baseline.yaml
[[ $(kc -n serving-lab get deployment serving-engine -o jsonpath='{.spec.replicas}') == 0 ]] || exit 1
log BASELINE_OBJECTS_APPLIED

# 2. Host tools: openssl (PLT-09 certificates), pip for the pinned uv.
sudo apt-get install -y openssl python3-pip
python3 -m pip install --user --break-system-packages "uv==$UV_VERSION"
[[ $("$HOME/.local/bin/uv" --version) == "uv $UV_VERSION"* ]] || { echo 'NODE_UV_VERSION_UNEXPECTED'; exit 1; }
log UV_INSTALLED

# 3. Pinned grpcurl. Install only a release binary whose bytes match the pin; otherwise stop.
found=""
for version in "${GRPCURL_CANDIDATES[@]}"; do
  archive="grpcurl_${version}_linux_x86_64.tar.gz"
  curl -fLsS -o "$work/$archive" "https://github.com/fullstorydev/grpcurl/releases/download/v$version/$archive" || continue
  mkdir -p "$work/g-$version"
  tar -xzf "$work/$archive" -C "$work/g-$version" grpcurl
  digest=$(sha256sum "$work/g-$version/grpcurl" | cut -d' ' -f1)
  printf '%s %s %s\n' "$version" "$(stat -c %s "$work/g-$version/grpcurl")" "$digest" >> evidence/campaign-node/grpcurl-candidates.txt
  if [[ $digest == "$GRPCURL_SHA256" && $(stat -c %s "$work/g-$version/grpcurl") == "$GRPCURL_BYTES" ]]; then
    found=$version; break
  fi
done
[[ -n $found ]] || { echo 'NODE_GRPCURL_PIN_NOT_FOUND (see evidence/campaign-node/grpcurl-candidates.txt)'; exit 1; }
sudo install -o root -g root -m 0755 "$work/g-$found/grpcurl" /usr/local/bin/grpcurl
[[ $(sudo sha256sum /usr/local/bin/grpcurl | cut -d' ' -f1) == "$GRPCURL_SHA256" ]] || exit 1
log "GRPCURL_INSTALLED v$found"

# 4. Images. Release images by digest; the lab Gateway from the saved export of the old node.
for image in "${RELEASE_IMAGES[@]}"; do
  sudo ctr -n k8s.io images pull --platform linux/amd64 "$image" >/dev/null
done
[[ $(sha256sum "$gateway_tar" | cut -d' ' -f1) == "$GATEWAY_TAR_SHA256" ]] || { echo 'NODE_GATEWAY_ARCHIVE_UNEXPECTED'; exit 1; }
sudo ctr -n k8s.io images import --platform linux/amd64 "$gateway_tar" >/dev/null
gateway_ref=${GATEWAY_IMAGE%@*}:amd64-9959cff
sudo ctr -n k8s.io images ls | awk -v r="$gateway_ref" '$1 == r {print $3}' | grep -qx "${GATEWAY_IMAGE#*@}" \
  || { echo 'NODE_GATEWAY_IMAGE_DIGEST_UNEXPECTED'; exit 1; }
# The old node held the digest reference the Pods name (imagePullPolicy Never); make it explicit.
sudo ctr -n k8s.io images tag --force "$gateway_ref" "$GATEWAY_IMAGE" >/dev/null
resident=$(sudo ctr -n k8s.io images ls)
for image in "${RELEASE_IMAGES[@]}" "$GATEWAY_IMAGE"; do
  awk -v r="$image" '$1 == r {print $3}' <<<"$resident" | grep -qx "${image#*@}" || { echo "NODE_IMAGE_NOT_RESIDENT $image"; exit 1; }
done
log IMAGES_RESIDENT

# 5. The approved model: exactly the reference files, each checked by size and SHA-256.
[[ $(sha256sum "$reference" | cut -d' ' -f1) == "$MODEL_REFERENCE_SHA256" ]] || { echo 'NODE_MODEL_REFERENCE_UNEXPECTED'; exit 1; }
[[ $(jq -r .model_id "$reference") == "$MODEL_ID" && $(jq -r .inventory_sha256 "$reference") == "$MODEL_INVENTORY_SHA256" ]] || exit 1
model=/srv/serving/models/$MODEL_REVISION
sudo install -d -m 0755 /srv/serving /srv/serving/models
if [[ ! -d $model ]]; then
  staging=$(sudo mktemp -d /srv/serving/models/.staging-XXXXXX)
  jq -r '.files[] | [.path, (.bytes|tostring), .sha256] | @tsv' "$reference" | while IFS=$'\t' read -r path bytes digest; do
    [[ $path == "$(basename "$path")" && $path != .* ]] || exit 1
    sudo curl -fLsS -o "$staging/$path" "https://huggingface.co/$MODEL_ID/resolve/$MODEL_REVISION/$path"
    [[ $(sudo stat -c %s "$staging/$path") == "$bytes" && $(sudo sha256sum "$staging/$path" | cut -d' ' -f1) == "$digest" ]] \
      || { echo "NODE_MODEL_FILE_MISMATCH $path"; exit 1; }
  done
  sudo chmod 0755 "$staging" && sudo chmod 0644 "$staging"/*
  sudo mv "$staging" "$model"
fi
[[ $(sudo find "$model" -mindepth 1 -maxdepth 1 | wc -l) == $(jq '.files | length' "$reference") ]] || { echo 'NODE_MODEL_FILE_SET_MISMATCH'; exit 1; }
log MODEL_RESIDENT

# 6. Warm the uv cache from one commit so campaign_local_run.sh's `uv sync --offline` works.
mkdir -p "$work/tree"
tar --extract --gzip --no-same-owner --file "$source_tar" --directory "$work/tree"
env UV_PYTHON_DOWNLOADS=never "$HOME/.local/bin/uv" sync --project "$work/tree/update" --frozen --no-dev \
  --no-install-project --python /usr/bin/python3.12
log UV_CACHE_WARM

# 7. Idle GPU and the final state the front-end checks first.
[[ $(nvidia-smi --query-gpu=memory.used --format=csv,noheader,nounits | tr -d ' ') == 0 ]] || { echo 'NODE_GPU_NOT_IDLE'; exit 1; }
{ nvidia-smi --query-gpu=uuid,name,driver_version --format=csv,noheader
  kc get node byul-gpu-01 -o jsonpath='{.status.nodeInfo}'; echo
  sudo ctr -n k8s.io images ls | awk 'NR > 1 {print $1, $3}'
} > evidence/campaign-node/final-state.txt
log CAMPAIGN_NODE_READY
echo "Campaign node ready. Resident model: $model"
