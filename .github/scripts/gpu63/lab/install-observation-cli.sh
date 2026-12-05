#!/usr/bin/env bash
# Run on the AWS Ubuntu amd64 host; also supports adding CLIs to an existing lab.
set -euo pipefail
cd "$(dirname "$0")"
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || { echo 'AWS Linux amd64 host only'; exit 1; }
exec 8>.observation-cli.lock
flock -n 8 || exit 1
mkdir -p evidence/cli-lock
cli_tmp=$(mktemp -d)
trap 'rm -rf "$cli_tmp"' EXIT
install_cli() {
  local name=$1 repo=$2 version archive
  if [[ ! -f "evidence/cli-lock/$name.version" ]]; then
    curl -fLsS "https://raw.githubusercontent.com/cilium/$repo/main/stable.txt" -o "$cli_tmp/$name.version"
    version=$(tr -d '\r\n' < "$cli_tmp/$name.version")
    [[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
    printf '%s\n' "$version" > "evidence/cli-lock/$name.version"
  fi
  version=$(cat "evidence/cli-lock/$name.version")
  [[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
  archive="$name-linux-amd64.tar.gz"
  curl -fLsS "https://github.com/cilium/$repo/releases/download/$version/$archive" -o "$cli_tmp/$archive"
  curl -fLsS "https://github.com/cilium/$repo/releases/download/$version/$archive.sha256sum" -o "$cli_tmp/$archive.sha256sum"
  (cd "$cli_tmp"; sha256sum -c "$archive.sha256sum")
  cp "$cli_tmp/$archive.sha256sum" "evidence/cli-lock/$archive.sha256sum"
  tar -xzf "$cli_tmp/$archive" -C "$cli_tmp" "$name"
  sudo install -m 0755 "$cli_tmp/$name" "/usr/local/bin/$name"
}
install_cli cilium cilium-cli
install_cli hubble hubble
cilium version --client > evidence/cli-lock/cilium-version.txt
hubble version > evidence/cli-lock/hubble-version.txt
echo 'Host CLIs installed; retain evidence/cli-lock for reproducible versions.'
