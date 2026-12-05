#!/bin/bash
# One campaign measurement from an operator Mac (2026-12-01: Claude runs AWS directly).
#
# Same provider pattern as the earlier retained-L4 runs: verify the exact stopped
# instance, open SSH for this machine's /32 only, start, upload `git archive` of one
# commit, run `campaign_update.py` as root on the node, fetch `export/`, then always
# stop the instance and remove the SSH rule this script added.
#
# Account-specific values live outside the public repository in a private env file
# (default ~/.byul/aws-campaign.env, mode 0600):
#   BYUL_AWS_PROFILE BYUL_AWS_REGION BYUL_AWS_ACCOUNT BYUL_INSTANCE BYUL_INSTANCE_TYPE
#   BYUL_SECURITY_GROUP BYUL_SSH_KEY BYUL_KNOWN_HOSTS BYUL_HOST_KEY_ALIAS
#   BYUL_CONTEXT_SHA256 BYUL_RESIDENT_MODEL BYUL_MODEL_REFERENCE
#   BYUL_HOURLY_USD BYUL_EXPECTED_HOURS BYUL_BUDGET_USD
#
# Usage: campaign_local_run.sh --commit SHA --confirm-estimate USD [--config FILE] [--out DIR] [--release V[,V...]]
#        --release V[,V...]: instead of the campaign, supported-release boot checks one after
#        another in the same instance start (release_boot_check.py; each exact catalog image
#        is pulled on the node first and removed again if it was not resident).
#        campaign_local_run.sh --estimate [--config FILE]
set -euo pipefail
umask 077

config="$HOME/.byul/aws-campaign.env"
commit="" confirmed="" out="" estimate_only=false release=""
while [ $# -gt 0 ]; do
    case "$1" in
        --config) config=$2; shift 2;;
        --commit) commit=$2; shift 2;;
        --confirm-estimate) confirmed=$2; shift 2;;
        --out) out=$2; shift 2;;
        --estimate) estimate_only=true; shift;;
        --release) release=$2; shift 2;;
        *) echo "CAMPAIGN_ARGUMENT_INVALID: $1" >&2; exit 2;;
    esac
done
[ -f "$config" ] && [ "$(stat -f %Lp "$config" 2>/dev/null || stat -c %a "$config")" = 600 ] \
    || { echo "CAMPAIGN_PRIVATE_CONFIG_REQUIRED (0600): $config" >&2; exit 2; }
# shellcheck disable=SC1090
source "$config"
for name in BYUL_AWS_PROFILE BYUL_AWS_REGION BYUL_AWS_ACCOUNT BYUL_INSTANCE BYUL_INSTANCE_TYPE BYUL_SECURITY_GROUP \
            BYUL_SSH_KEY BYUL_KNOWN_HOSTS BYUL_HOST_KEY_ALIAS BYUL_CONTEXT_SHA256 BYUL_RESIDENT_MODEL \
            BYUL_MODEL_REFERENCE BYUL_HOURLY_USD BYUL_EXPECTED_HOURS BYUL_BUDGET_USD; do
    [ -n "${!name:-}" ] || { echo "CAMPAIGN_CONFIG_MISSING: $name" >&2; exit 2; }
done

# Same rule as the platform and the workflow: hourly x hours, rounded up to a cent, within the budget.
number='^[0-9]+(\.[0-9]+)?$'
for value in "$BYUL_HOURLY_USD" "$BYUL_EXPECTED_HOURS" "$BYUL_BUDGET_USD"; do
    [[ "$value" =~ $number ]] || { echo "CAMPAIGN_PRICE_INVALID: $value" >&2; exit 2; }
done
cents_up() {  # ceil(value * 100) for a non-negative decimal
    local raw whole fraction
    raw=$(echo "scale=12; ($1) * 100" | bc)
    whole=${raw%%.*}; whole=${whole:-0}
    fraction=${raw#"$whole"}; fraction=${fraction#.}
    [[ "$fraction" =~ [1-9] ]] && whole=$((whole + 1))
    echo "$whole"
}
cents=$(cents_up "$BYUL_HOURLY_USD * $BYUL_EXPECTED_HOURS")
budget=$(echo "scale=0; ($BYUL_BUDGET_USD * 100) / 1" | bc)
[ "$cents" -gt 0 ] && [ "$cents" -le "$budget" ] || { echo "CAMPAIGN_ESTIMATE_OVER_BUDGET" >&2; exit 2; }
estimate=$(printf '%d.%02d' $((cents / 100)) $((cents % 100)))
if [ "$estimate_only" = true ]; then
    echo "estimate_usd=$estimate hourly_usd=$BYUL_HOURLY_USD hours=$BYUL_EXPECTED_HOURS budget_usd=$BYUL_BUDGET_USD"
    exit 0
fi
[ "$confirmed" = "$estimate" ] || { echo "CAMPAIGN_ESTIMATE_NOT_CONFIRMED: estimate is $estimate" >&2; exit 2; }
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || { echo "CAMPAIGN_COMMIT_REQUIRED (40 hex)" >&2; exit 2; }
repo=$(git rev-parse --show-toplevel)
git -C "$repo" cat-file -e "$commit^{commit}"
images="-"
if [ -n "$release" ]; then
    [[ "$release" =~ ^[0-9]+\.[0-9]+\.[0-9]+(,[0-9]+\.[0-9]+\.[0-9]+)*$ ]] || { echo "CAMPAIGN_RELEASE_INVALID: $release" >&2; exit 2; }
    images=""
    for version in ${release//,/ }; do
        image=$(git -C "$repo" show "$commit:update/src/guard/adapters/assets/vllm_release_profiles.json" \
            | jq -er --arg v "$version" '[.profiles[] | select(.version == $v)] | if length == 1 then .[0].images[0] else error("ambiguous") end')
        [[ "$image" =~ ^docker\.io/vllm/vllm-openai@sha256:[0-9a-f]{64}$ ]] || { echo "CAMPAIGN_RELEASE_IMAGE_UNPINNED: $version" >&2; exit 2; }
        images="${images:+$images,}$image"
    done
fi

id=$(openssl rand -hex 6)
campaign="campaign-$id"
out=${out:-"$HOME/.byul/runs/$campaign"}
mkdir -p "$out"
receipt() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$1" | tee -a "$out/milestones.log"; }
cloud() {
    AWS_PAGER="" aws --profile "$BYUL_AWS_PROFILE" --region "$BYUL_AWS_REGION" --cli-connect-timeout 8 \
        --cli-read-timeout 32 --output json "$@" 2>>"$out/provider.stderr"
}
describe() { cloud ec2 describe-instances --instance-ids "$BYUL_INSTANCE" | jq -er '.Reservations[0].Instances[0]'; }
state() { describe | jq -er '.State.Name'; }
description="byul-$campaign"
source_cidr="" rule_id="" start_attempted=0

cleanup() {
    rc=$?
    trap - EXIT
    trap '' INT TERM
    set +e
    if [ "$start_attempted" -eq 1 ]; then
        [ "$(state)" != stopped ] && cloud ec2 stop-instances --instance-ids "$BYUL_INSTANCE" >"$out/stop.json"
        cloud ec2 wait instance-stopped --instance-ids "$BYUL_INSTANCE"
    fi
    if [ -n "$rule_id" ]; then
        cloud ec2 revoke-security-group-ingress --group-id "$BYUL_SECURITY_GROUP" \
            --security-group-rule-ids "$rule_id" >"$out/ssh-rule-removed.json"
    fi
    describe >"$out/instance-after.json"
    if jq -e '.State.Name == "stopped"' "$out/instance-after.json" >/dev/null; then
        receipt INSTANCE_STOPPED
    else
        receipt INSTANCE_STOP_UNVERIFIED; rc=4
    fi
    exit "$rc"
}
trap 'exit 130' INT TERM
trap cleanup EXIT

test "$(cloud sts get-caller-identity | jq -er .Account)" = "$BYUL_AWS_ACCOUNT" \
    || { echo "CAMPAIGN_AWS_ACCOUNT_MISMATCH" >&2; exit 3; }
describe >"$out/instance-before.json"
jq -e --arg type "$BYUL_INSTANCE_TYPE" --arg sg "$BYUL_SECURITY_GROUP" \
    '.State.Name == "stopped" and .InstanceType == $type and (.SecurityGroups | map(.GroupId) == [$sg])' \
    "$out/instance-before.json" >/dev/null || { echo "CAMPAIGN_INSTANCE_NOT_READY" >&2; exit 3; }
cloud ec2 describe-instances --filters Name=instance-state-name,Values=pending,running "Name=instance-type,Values=g*" \
    | jq -e '[.Reservations[].Instances[]] | length == 0' >/dev/null || { echo "CAMPAIGN_OTHER_GPU_RUNNING" >&2; exit 3; }
receipt EXACT_STOPPED_INSTANCE_VERIFIED

current_ip=$(curl -4fsS --max-time 10 https://checkip.amazonaws.com)
[[ "$current_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]
source_cidr="$current_ip/32"
if ! cloud ec2 describe-security-group-rules --filters "Name=group-id,Values=$BYUL_SECURITY_GROUP" \
        | jq -e --arg s "$source_cidr" 'any(.SecurityGroupRules[]; .IsEgress == false and .CidrIpv4 == $s and .FromPort == 22)' >/dev/null; then
    permission=$(jq -cn --arg s "$source_cidr" --arg d "$description" \
        '[{IpProtocol:"tcp",FromPort:22,ToPort:22,IpRanges:[{CidrIp:$s,Description:$d}]}]')
    rule_id=$(cloud ec2 authorize-security-group-ingress --group-id "$BYUL_SECURITY_GROUP" --ip-permissions "$permission" \
        | jq -er '.SecurityGroupRules[0].SecurityGroupRuleId')
fi
receipt SSH_FOR_THIS_MACHINE_ONLY

start_attempted=1
AWS_MAX_ATTEMPTS=1 cloud ec2 start-instances --instance-ids "$BYUL_INSTANCE" >"$out/start.json"
receipt INSTANCE_START_SUBMITTED
cloud ec2 wait instance-running --instance-ids "$BYUL_INSTANCE"
host=$(describe | jq -er '.PublicIpAddress')
remote=(ssh -T -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o ClearAllForwardings=yes -o ConnectTimeout=7
    -o StrictHostKeyChecking=yes -o CheckHostIP=no -o UpdateHostKeys=no -o GlobalKnownHostsFile=/dev/null
    -o "UserKnownHostsFile=$BYUL_KNOWN_HOSTS" -o "HostKeyAlias=$BYUL_HOST_KEY_ALIAS"
    -o ServerAliveInterval=10 -o ServerAliveCountMax=6 -i "$BYUL_SSH_KEY" "ubuntu@$host")
for attempt in $(seq 1 30); do
    "${remote[@]}" 'sudo -n true' >>"$out/ssh.stdout" 2>>"$out/ssh.stderr" && break
    grep -qi 'HOST IDENTIFICATION HAS CHANGED\|Host key verification failed' "$out/ssh.stderr" && exit 3
    [ "$attempt" = 30 ] && exit 3
    sleep 5
done
receipt HOST_KEY_AND_SUDO_VERIFIED

stage="/var/tmp/byul-$campaign"
git -C "$repo" archive --format=tar.gz "$commit" >"$out/source.tar.gz"
"${remote[@]}" "mkdir -m 700 $stage" </dev/null
"${remote[@]}" "cat > $stage/source.tar.gz" <"$out/source.tar.gz"
"${remote[@]}" "cat > $stage/model-reference.json" <"$BYUL_MODEL_REFERENCE"
test "$("${remote[@]}" "sha256sum $stage/source.tar.gz" </dev/null | cut -d ' ' -f 1)" = "$(shasum -a 256 "$out/source.tar.gz" | cut -d ' ' -f 1)"
receipt SOURCE_UPLOADED

runner_status=0
"${remote[@]}" bash -s -- "$stage" "$campaign" "$BYUL_CONTEXT_SHA256" "$BYUL_RESIDENT_MODEL" "${release:--}" "$images" >"$out/workload.stdout" 2>"$out/workload.stderr" <<'REMOTE' || runner_status=$?
set -euo pipefail
umask 077
stage=$1 campaign=$2 context=$3 model=$4 releases=$5 images=$6
cd "$stage"
mkdir tree
tar --extract --gzip --no-same-owner --file source.tar.gz --directory tree
uv=$(command -v uv || echo "$HOME/.local/bin/uv")
env UV_PYTHON_DOWNLOADS=never "$uv" sync --project tree/update --frozen --offline --no-dev --no-install-project --python /usr/bin/python3.12
cd tree/update
front() {  # root, front-step script and its own arguments
    local root=$1; shift
    sudo -n install -d -m 0700 "/srv/byul-a/$root"
    sudo -n env PYTHONDONTWRITEBYTECODE=1 KUBECONFIG=/etc/kubernetes/admin.conf \
        BYUL_SESSION_DEADLINE="$(date -u -d '+200 minutes' +%Y-%m-%dT%H:%M:%SZ)" BYUL_GPU63_RUN_ROOT=/srv/byul-a \
        BYUL_EXPECTED_CONTEXT_SHA256="$context" BYUL_VERIFIED_RESIDENT_MODEL="$model" \
        PYTHONPATH="$stage/tree/update/src:$stage/tree/update:$stage/tree/runtime/src:$stage/tree/.github/scripts/gpu63" \
        timeout --signal=TERM --kill-after=210s 190m "$stage/tree/update/.venv/bin/python" -B \
        "$stage/tree/.github/scripts/gpu63/$1" "${@:2}" --root "/srv/byul-a/$root" \
        --kubeconfig /etc/kubernetes/admin.conf --reference "$stage/model-reference.json" --model-root "$model"
}
if [ "$releases" = - ]; then
    front "$campaign" campaign_update.py
    exit 0
fi
# Supported-release boot checks, one after another on the same node: the exact catalog
# image (linux/amd64 manifest digest) is pulled, checked and, if it was not resident
# before, removed again so the next release has room for its unpacked layers.
IFS=, read -r -a versions <<<"$releases"
IFS=, read -r -a refs <<<"$images"
status=0
for index in "${!versions[@]}"; do
    version=${versions[$index]} image=${refs[$index]} root="$campaign-r$((index + 1))"
    resident=false
    sudo -n ctr -n k8s.io images ls -q "name==$image" | grep -qx "$image" && resident=true
    if [ "$resident" = false ]; then
        avail=$(df --output=avail -B1G /var/lib/containerd | tail -n 1 | tr -d " ")
        if [ "$avail" -lt 40 ]; then
            echo "RELEASE_IMAGE_DISK_INSUFFICIENT $version ${avail}G" >&2; status=5; continue
        fi
        sudo -n ctr -n k8s.io images pull --platform linux/amd64 "$image" >/dev/null || { echo "RELEASE_IMAGE_PULL_FAILED $version" >&2; status=5; continue; }
    fi
    echo "RELEASE_CHECK_START $version $root"
    rc=0
    front "$root" release_boot_check.py --version "$version" || rc=$?
    echo "RELEASE_CHECK_EXIT $version $rc"
    [ "$rc" -eq 0 ] || status=$rc
    if [ "$resident" = false ]; then
        sudo -n ctr -n k8s.io images rm "$image" >/dev/null || echo "RELEASE_IMAGE_REMOVE_FAILED $version" >&2
    fi
done
exit "$status"
REMOTE
printf '%s\n' "$runner_status" >"$out/workload.exit"
receipt "FRONT_STEP_EXIT_$runner_status"
roots=("$campaign")
[ -n "$release" ] && { roots=(); n=$(awk -F, '{print NF}' <<<"$release"); for i in $(seq 1 "$n"); do roots+=("$campaign-r$i"); done; }
for root in "${roots[@]}"; do
    if "${remote[@]}" "sudo -n test -d /srv/byul-a/$root/export" </dev/null; then
        name=export.tar.gz
        [ "$root" = "$campaign" ] || name="export-${root##*-}.tar.gz"
        "${remote[@]}" "sudo -n tar -czf - -C /srv/byul-a/$root --ignore-failed-read export store update" </dev/null >"$out/$name"
        receipt "EXPORT_RECEIVED $root"
    fi
done
exit "$runner_status"
