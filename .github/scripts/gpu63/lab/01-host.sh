#!/usr/bin/env bash
# Fresh Ubuntu 24.04 amd64 test VM only. Run as the SSH user, not as root.
set -euo pipefail
cd "$(dirname "$0")"
exec 9>.install.lock
flock -n 9 || { echo "Another installation/test is running in this folder."; exit 1; }
[[ $(id -u) -ne 0 ]] || { echo 'Run: bash 01-host.sh (sudo is used internally)'; exit 1; }
source /etc/os-release
[[ "$ID" == ubuntu && "$VERSION_ID" == 24.04 && $(uname -m) == x86_64 ]] || exit 1
[[ ! -e /etc/kubernetes/admin.conf && ! -e /etc/containerd/config.toml ]] || {
  echo 'Existing cluster/containerd configuration found. Stop and review; no reset is performed.'; exit 1;
}
sudo -n true  # non-interactive: cloud images grant NOPASSWD, but `sudo -v` still asks for a password
sudo apt-get update
sudo apt-get install -y ca-certificates curl gnupg jq git python3-venv runc \
  socat conntrack iptables ethtool ebtables ubuntu-drivers-common \
  build-essential "linux-headers-$(uname -r)"
test -r /sys/kernel/btf/vmlinux
mkdir -p evidence
sudo ubuntu-drivers list --gpgpu > evidence/driver-options.txt
cat evidence/driver-options.txt
grep -q 'nvidia-driver-580-server' evidence/driver-options.txt || {
  echo 'R580 server driver unavailable in this AMI repository. Review driver/AMI before continuing.'; exit 1;
}
sudo ubuntu-drivers install --gpgpu nvidia:580-server
sudo apt-get install -y nvidia-utils-580-server

# Persist prerequisites across reboot. Swap entries are disabled, not deleted.
sudo swapoff -a
sudo sed -i.bak '/^[^#].*[[:space:]]swap[[:space:]]/s/^/# byul-lab /' /etc/fstab
printf '%s\n' overlay br_netfilter | sudo tee /etc/modules-load.d/byul-lab.conf >/dev/null
sudo modprobe overlay
sudo modprobe br_netfilter
printf '%s\n' 'net.ipv4.ip_forward = 1' 'net.bridge.bridge-nf-call-iptables = 1' \
  'net.bridge.bridge-nf-call-ip6tables = 1' | sudo tee /etc/sysctl.d/99-byul-lab.conf >/dev/null
sudo sysctl --system

lab_tmp=$(mktemp -d)
trap 'rm -rf "$lab_tmp"' EXIT
pushd "$lab_tmp" >/dev/null
archive=containerd-2.3.7-linux-amd64.tar.gz
curl -fL -o "$archive" "https://github.com/containerd/containerd/releases/download/v2.3.7/$archive"
curl -fL -o "$archive.sha256sum" "https://github.com/containerd/containerd/releases/download/v2.3.7/$archive.sha256sum"
sha256sum -c "$archive.sha256sum"
sudo tar -C /usr/local -xzf "$archive"
curl -fL -o containerd.service https://raw.githubusercontent.com/containerd/containerd/v2.3.7/containerd.service
sudo install -m 0644 containerd.service /etc/systemd/system/containerd.service
sudo mkdir -p /etc/containerd
containerd config default | sudo tee /etc/containerd/config.toml >/dev/null
sudo sed -i 's/SystemdCgroup = false/SystemdCgroup = true/g' /etc/containerd/config.toml
sudo systemctl daemon-reload
sudo systemctl enable --now containerd

sudo mkdir -p /etc/apt/keyrings
curl -fsSL https://pkgs.k8s.io/core:/stable:/v1.36/deb/Release.key -o k8s.key
sudo gpg --dearmor --yes -o /etc/apt/keyrings/kubernetes-apt-keyring.gpg k8s.key
printf '%s\n' 'deb [signed-by=/etc/apt/keyrings/kubernetes-apt-keyring.gpg] https://pkgs.k8s.io/core:/stable:/v1.36/deb/ /' \
  | sudo tee /etc/apt/sources.list.d/kubernetes.list >/dev/null
sudo apt-get update
kube_pkg=$(apt-cache madison kubeadm | awk '$3 ~ /^1[.]36[.]5-/ && !found {print $3; found=1}')
[[ -n "$kube_pkg" ]] || { echo 'Kubernetes 1.36.5 package not found. Stop; do not substitute silently.'; exit 1; }
sudo apt-get install -y "kubeadm=$kube_pkg" "kubelet=$kube_pkg" "kubectl=$kube_pkg" kubernetes-cni
sudo apt-mark hold kubeadm kubelet kubectl
test -x /opt/cni/bin/loopback

curl -fsSL https://nvidia.github.io/libnvidia-container/gpgkey -o nvidia.key
sudo gpg --dearmor --yes -o /usr/share/keyrings/nvidia-container-toolkit-keyring.gpg nvidia.key
curl -fsSL https://nvidia.github.io/libnvidia-container/stable/deb/nvidia-container-toolkit.list -o nvidia.list
sed 's#deb https://#deb [signed-by=/usr/share/keyrings/nvidia-container-toolkit-keyring.gpg] https://#g' nvidia.list \
  | sudo tee /etc/apt/sources.list.d/nvidia-container-toolkit.list >/dev/null
sudo apt-get update
sudo apt-get install -y nvidia-container-toolkit=1.20.1-1 nvidia-container-toolkit-base=1.20.1-1 \
  libnvidia-container-tools=1.20.1-1 libnvidia-container1=1.20.1-1
sudo nvidia-ctk runtime configure --runtime=containerd
sudo systemctl restart containerd

helm_archive=helm-v4.3.1-linux-amd64.tar.gz
curl -fL -o "$helm_archive" "https://get.helm.sh/$helm_archive"
curl -fL -o "$helm_archive.sha256sum" "https://get.helm.sh/$helm_archive.sha256sum"
sha256sum -c "$helm_archive.sha256sum"
tar -xzf "$helm_archive"
sudo install -m 0755 linux-amd64/helm /usr/local/bin/helm
popd >/dev/null
bash install-observation-cli.sh
mkdir -p evidence
dpkg-query -W > evidence/packages-before-reboot.txt
uname -a > evidence/kernel-before-reboot.txt
sudo containerd config dump > evidence/containerd-effective.toml
echo 'Host installation complete. Run sudo reboot, reconnect, then bash 02-cluster.sh.'
