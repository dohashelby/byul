#!/usr/bin/env bash
# Run after 01-host.sh and a reboot, as the SSH user.
set -euo pipefail
cd "$(dirname "$0")"
source ./profile.sh
exec 9>.install.lock
flock -n 9 || { echo "Another installation/test is running in this folder."; exit 1; }
[[ $(id -u) -ne 0 ]] || exit 1
[[ ! -e /etc/kubernetes/admin.conf && ! -e "$HOME/.kube/config" ]] || { echo 'Cluster exists; no reset performed.'; exit 1; }
nvidia-smi
test -r /sys/kernel/btf/vmlinux
sudo containerd config dump | python3 -c '
import sys,tomllib
d=tomllib.loads(sys.stdin.read())
cri=d["plugins"]["io.containerd.cri.v1.runtime"]["containerd"]
assert cri["default_runtime_name"] == "runc"
p=cri["runtimes"]
assert p["runc"]["options"]["SystemdCgroup"] is True
assert "nvidia" in p
assert p["nvidia"]["runtime_type"] == "io.containerd.runc.v2"
assert p["nvidia"]["options"]["BinaryName"].endswith("nvidia-container-runtime")
assert p["nvidia"]["options"].get("SystemdCgroup") is True
'
LAB_NODE_IP=$(ip -4 route get 1.1.1.1 | sed -n 's/.* src \([^ ]*\).*/\1/p' | head -1)
[[ -n "$LAB_NODE_IP" ]] || exit 1
cat > kubeadm-config.yaml <<EOF
apiVersion: kubeadm.k8s.io/v1beta4
kind: InitConfiguration
localAPIEndpoint:
  advertiseAddress: "$LAB_NODE_IP"
  bindPort: 6443
nodeRegistration:
  criSocket: unix:///run/containerd/containerd.sock
  name: byul-gpu-01
---
apiVersion: kubeadm.k8s.io/v1beta4
kind: ClusterConfiguration
kubernetesVersion: v1.36.5
networking:
  podSubnet: 10.244.0.0/16
  serviceSubnet: 10.96.0.0/12
---
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
cgroupDriver: systemd
systemReserved:
  cpu: "1"
  memory: 2Gi
kubeReserved:
  cpu: "1"
  memory: 2Gi
evictionHard:
  memory.available: 1Gi
  nodefs.available: 10%
  imagefs.available: 15%
EOF
sudo kubeadm init --config kubeadm-config.yaml --skip-token-print
mkdir -p "$HOME/.kube"
sudo install -m 0600 -o "$(id -u)" -g "$(id -g)" /etc/kubernetes/admin.conf "$HOME/.kube/config"
kubectl config rename-context kubernetes-admin@kubernetes byul-aws-lab
kubectl taint nodes --all node-role.kubernetes.io/control-plane-
helm repo add cilium https://helm.cilium.io/
helm repo add nvdp https://nvidia.github.io/k8s-device-plugin
helm repo update
helm upgrade --install cilium cilium/cilium --version 1.20.3 -n kube-system -f cilium-values.yaml --wait --timeout 10m
kubectl wait --for=condition=Ready node/byul-gpu-01 --timeout=5m
kubectl -n kube-system rollout status deployment/coredns --timeout=5m
kubectl apply -f foundation.yaml
kubectl label node byul-gpu-01 nvidia.com/gpu.present=true lab-profile="$LAB_PROFILE" --overwrite
helm upgrade --install nvdp nvdp/nvidia-device-plugin --version 0.20.1 -n kube-system \
  --set runtimeClassName=nvidia --set gfd.enabled=false --set nfd.enabled=false --wait --timeout 5m
helm upgrade --install tetragon cilium/tetragon --version 1.7.1 -n kube-system --wait --timeout 5m
mkdir -p evidence
kubectl get nodes -o yaml > evidence/nodes.yaml
kubectl get pods -A -o wide > evidence/pods.txt
kubectl -n kube-system get pods -o json > evidence/system-pods.json
kubectl -n kube-system exec daemonset/cilium -- cilium-dbg status --verbose > evidence/cilium-status.txt
helm get values cilium -n kube-system -a > evidence/cilium-values-effective.yaml
helm get values tetragon -n kube-system -a > evidence/tetragon-values-effective.yaml
for attempt in $(seq 1 60); do
  [[ $(kubectl get node byul-gpu-01 -o jsonpath='{.status.allocatable.nvidia\.com/gpu}') == 1 ]] && break
  sleep 2
done
[[ $(kubectl get node byul-gpu-01 -o jsonpath='{.status.allocatable.nvidia\.com/gpu}') == 1 ]] || {
  echo 'GPU allocatable must be 1. Inspect device plugin logs; cluster setup incomplete.'; exit 1;
}
printf 'GPU allocatable: ' 
kubectl get node byul-gpu-01 -o jsonpath='{.status.allocatable.nvidia\.com/gpu}'
echo
echo 'Expected GPU allocatable=1. Next: README GPU computation and engine smoke test.'
