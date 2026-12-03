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
#   optional: BYUL_PREBOOT_EXPECTED_HOURS (estimate hours of a --preboot run; default BYUL_EXPECTED_HOURS)
#
# Usage: campaign_local_run.sh --commit SHA --confirm-estimate USD [--config FILE] [--out DIR] [--preboot]
#        campaign_local_run.sh --estimate [--config FILE] [--preboot]
#
# --preboot: the GPU pre-boot before a campaign (`campaign_update.py --preboot`). Each version boots
# with the campaign render and sensor overlay, is checked for readiness and torn down. No guard
# update runs and nothing is evidence; only the `preboot/` readiness reports are fetched.
set -euo pipefail
umask 077

config="$HOME/.byul/aws-campaign.env"
commit="" confirmed="" out="" estimate_only=false mode=campaign
while [ $# -gt 0 ]; do
    case "$1" in
        --config) config=$2; shift 2;;
        --commit) commit=$2; shift 2;;
        --confirm-estimate) confirmed=$2; shift 2;;
        --out) out=$2; shift 2;;
        --estimate) estimate_only=true; shift;;
        --preboot) mode=preboot; shift;;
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
hours=$BYUL_EXPECTED_HOURS
[ "$mode" = preboot ] && hours=${BYUL_PREBOOT_EXPECTED_HOURS:-$BYUL_EXPECTED_HOURS}
for value in "$BYUL_HOURLY_USD" "$hours" "$BYUL_BUDGET_USD"; do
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
cents=$(cents_up "$BYUL_HOURLY_USD * $hours")
budget=$(echo "scale=0; ($BYUL_BUDGET_USD * 100) / 1" | bc)
[ "$cents" -gt 0 ] && [ "$cents" -le "$budget" ] || { echo "CAMPAIGN_ESTIMATE_OVER_BUDGET" >&2; exit 2; }
estimate=$(printf '%d.%02d' $((cents / 100)) $((cents % 100)))
if [ "$estimate_only" = true ]; then
    echo "mode=$mode estimate_usd=$estimate hourly_usd=$BYUL_HOURLY_USD hours=$hours budget_usd=$BYUL_BUDGET_USD"
    exit 0
fi
[ "$confirmed" = "$estimate" ] || { echo "CAMPAIGN_ESTIMATE_NOT_CONFIRMED: estimate is $estimate" >&2; exit 2; }
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || { echo "CAMPAIGN_COMMIT_REQUIRED (40 hex)" >&2; exit 2; }
repo=$(git rev-parse --show-toplevel)
git -C "$repo" cat-file -e "$commit^{commit}"

id=$(openssl rand -hex 6)
campaign="$mode-$id"  # A pre-boot gets its own run root; the campaign never reuses it.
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
"${remote[@]}" bash -s -- "$stage" "$campaign" "$BYUL_CONTEXT_SHA256" "$BYUL_RESIDENT_MODEL" "$mode" >"$out/workload.stdout" 2>"$out/workload.stderr" <<'REMOTE' || runner_status=$?
set -euo pipefail
umask 077
stage=$1 campaign=$2 context=$3 model=$4 mode=$5
# The pre-boot is two short boots and teardowns; the campaign is the full one-boot run.
extra=() session=200 limit=190m
if [ "$mode" = preboot ]; then
    extra=(--preboot) session=70 limit=60m
fi
cd "$stage"
mkdir tree
tar --extract --gzip --no-same-owner --file source.tar.gz --directory tree
uv=$(command -v uv || echo "$HOME/.local/bin/uv")
env UV_PYTHON_DOWNLOADS=never "$uv" sync --project tree/update --frozen --offline --no-dev --no-install-project --python /usr/bin/python3.12
sudo -n install -d -m 0700 "/srv/byul-a/$campaign"
cd tree/update
sudo -n env PYTHONDONTWRITEBYTECODE=1 KUBECONFIG=/etc/kubernetes/admin.conf \
    BYUL_SESSION_DEADLINE="$(date -u -d "+$session minutes" +%Y-%m-%dT%H:%M:%SZ)" BYUL_GPU63_RUN_ROOT=/srv/byul-a \
    BYUL_EXPECTED_CONTEXT_SHA256="$context" BYUL_VERIFIED_RESIDENT_MODEL="$model" \
    PYTHONPATH="$stage/tree/update/src:$stage/tree/update:$stage/tree/runtime/src:$stage/tree/.github/scripts/gpu63" \
    timeout --signal=TERM --kill-after=210s "$limit" "$stage/tree/update/.venv/bin/python" -B \
    "$stage/tree/.github/scripts/gpu63/campaign_update.py" --root "/srv/byul-a/$campaign" \
    --kubeconfig /etc/kubernetes/admin.conf --reference "$stage/model-reference.json" --model-root "$model" \
    ${extra[@]+"${extra[@]}"}
REMOTE
printf '%s\n' "$runner_status" >"$out/workload.exit"
if [ "$mode" = preboot ]; then
    # Readiness reports only (not evidence, not a run): preboot.json and preboot-<version>.json.
    receipt "PREBOOT_EXIT_$runner_status"
    if "${remote[@]}" "sudo -n test -d /srv/byul-a/$campaign/preboot" </dev/null; then
        "${remote[@]}" "sudo -n tar -czf - -C /srv/byul-a/$campaign preboot" </dev/null >"$out/preboot.tar.gz"
        receipt PREBOOT_REPORT_RECEIVED
    fi
    exit "$runner_status"
fi
receipt "FRONT_STEP_EXIT_$runner_status"
if "${remote[@]}" "sudo -n test -d /srv/byul-a/$campaign/export" </dev/null; then
    "${remote[@]}" "sudo -n tar -czf - -C /srv/byul-a/$campaign --ignore-failed-read export store update" </dev/null >"$out/export.tar.gz"
    receipt EXPORT_RECEIVED
fi
exit "$runner_status"
