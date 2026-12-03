#!/bin/bash
# Build a fresh campaign L4 node in a new AWS account from an operator Mac (2026-12-02).
#
# The retained L4 of the old account could not be copied (the new account's organization
# policy allows one region only), so the node is rebuilt from the lab base scripts that ran
# on it (`lab/01-host.sh`, `lab/02-cluster.sh`, saved from the old node) plus
# `lab/03-campaign-node.sh` for what `campaign_update.py` expects. Same provider pattern as
# campaign_local_run.sh: check the account, open SSH for this machine's /32 only, and always
# stop the instance and remove that SSH rule at the end, whether the build passed or not.
# A failed build leaves the instance stopped (not terminated) for inspection.
#
# Account-specific values live outside the repository in a private env file
# (default ~/.byul/aws-build.env, mode 0600):
#   BYUL_AWS_PROFILE BYUL_AWS_REGION BYUL_AWS_ACCOUNT BYUL_INSTANCE_TYPE BYUL_SSH_KEY
#   BYUL_KNOWN_HOSTS BYUL_HOST_KEY_ALIAS BYUL_GATEWAY_TAR BYUL_MODEL_REFERENCE
#   BYUL_HOURLY_USD BYUL_EXPECTED_HOURS BYUL_BUDGET_USD
#
# Usage: campaign_lab_build.sh --commit SHA --confirm-estimate USD [--config FILE] [--out DIR]
#        campaign_lab_build.sh --estimate [--config FILE]
set -euo pipefail
umask 077

config="$HOME/.byul/aws-build.env"
commit="" confirmed="" out="" estimate_only=false
while [ $# -gt 0 ]; do
    case "$1" in
        --config) config=$2; shift 2;;
        --commit) commit=$2; shift 2;;
        --confirm-estimate) confirmed=$2; shift 2;;
        --out) out=$2; shift 2;;
        --estimate) estimate_only=true; shift;;
        *) echo "BUILD_ARGUMENT_INVALID: $1" >&2; exit 2;;
    esac
done
[ -f "$config" ] && [ "$(stat -f %Lp "$config" 2>/dev/null || stat -c %a "$config")" = 600 ] \
    || { echo "BUILD_PRIVATE_CONFIG_REQUIRED (0600): $config" >&2; exit 2; }
# shellcheck disable=SC1090
source "$config"
for name in BYUL_AWS_PROFILE BYUL_AWS_REGION BYUL_AWS_ACCOUNT BYUL_INSTANCE_TYPE BYUL_SSH_KEY BYUL_KNOWN_HOSTS \
            BYUL_HOST_KEY_ALIAS BYUL_GATEWAY_TAR BYUL_MODEL_REFERENCE BYUL_HOURLY_USD BYUL_EXPECTED_HOURS BYUL_BUDGET_USD; do
    [ -n "${!name:-}" ] || { echo "BUILD_CONFIG_MISSING: $name" >&2; exit 2; }
done

number='^[0-9]+(\.[0-9]+)?$'
for value in "$BYUL_HOURLY_USD" "$BYUL_EXPECTED_HOURS" "$BYUL_BUDGET_USD"; do
    [[ "$value" =~ $number ]] || { echo "BUILD_PRICE_INVALID: $value" >&2; exit 2; }
done
cents_up() {
    local raw whole fraction
    raw=$(echo "scale=12; ($1) * 100" | bc)
    whole=${raw%%.*}; whole=${whole:-0}
    fraction=${raw#"$whole"}; fraction=${fraction#.}
    [[ "$fraction" =~ [1-9] ]] && whole=$((whole + 1))
    echo "$whole"
}
cents=$(cents_up "$BYUL_HOURLY_USD * $BYUL_EXPECTED_HOURS")
budget=$(echo "scale=0; ($BYUL_BUDGET_USD * 100) / 1" | bc)
[ "$cents" -gt 0 ] && [ "$cents" -le "$budget" ] || { echo "BUILD_ESTIMATE_OVER_BUDGET" >&2; exit 2; }
estimate=$(printf '%d.%02d' $((cents / 100)) $((cents % 100)))
if [ "$estimate_only" = true ]; then
    echo "estimate_usd=$estimate hourly_usd=$BYUL_HOURLY_USD hours=$BYUL_EXPECTED_HOURS budget_usd=$BYUL_BUDGET_USD"
    exit 0
fi
[ "$confirmed" = "$estimate" ] || { echo "BUILD_ESTIMATE_NOT_CONFIRMED: estimate is $estimate" >&2; exit 2; }
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || { echo "BUILD_COMMIT_REQUIRED (40 hex)" >&2; exit 2; }
repo=$(git rev-parse --show-toplevel)
git -C "$repo" cat-file -e "$commit^{commit}"
for file in "$BYUL_SSH_KEY" "$BYUL_SSH_KEY.pub" "$BYUL_GATEWAY_TAR" "$BYUL_MODEL_REFERENCE"; do
    [ -f "$file" ] || { echo "BUILD_INPUT_MISSING: $file" >&2; exit 2; }
done
[ ! -s "$BYUL_KNOWN_HOSTS" ] || { echo "BUILD_KNOWN_HOSTS_NOT_EMPTY: a new node gets a new host key file" >&2; exit 2; }

id=$(openssl rand -hex 6)
build="lab-build-$id"
out=${out:-"$HOME/.byul/runs/$build"}
mkdir -p "$out"
receipt() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$1" | tee -a "$out/milestones.log"; }
cloud() {
    AWS_PAGER="" aws --profile "$BYUL_AWS_PROFILE" --region "$BYUL_AWS_REGION" --cli-connect-timeout 8 \
        --cli-read-timeout 32 --output json "$@" 2>>"$out/provider.stderr"
}
instance="" group="" rule_id=""
describe() { cloud ec2 describe-instances --instance-ids "$instance" | jq -er '.Reservations[0].Instances[0]'; }

cleanup() {
    rc=$?
    trap - EXIT
    trap '' INT TERM
    set +e
    if [ -n "$instance" ]; then
        state=$(describe | jq -r '.State.Name')
        [ "$state" != stopped ] && cloud ec2 stop-instances --instance-ids "$instance" >"$out/stop.json"
        cloud ec2 wait instance-stopped --instance-ids "$instance"
        describe >"$out/instance-after.json"
        if jq -e '.State.Name == "stopped"' "$out/instance-after.json" >/dev/null; then
            receipt INSTANCE_STOPPED
        else
            receipt INSTANCE_STOP_UNVERIFIED; rc=4
        fi
    fi
    if [ -n "$rule_id" ]; then
        cloud ec2 revoke-security-group-ingress --group-id "$group" --security-group-rule-ids "$rule_id" >"$out/ssh-rule-removed.json" \
            && receipt SSH_RULE_REMOVED
    fi
    exit "$rc"
}
trap 'exit 130' INT TERM
trap cleanup EXIT

# 1. Account, quota, and nothing else on a GPU.
test "$(cloud sts get-caller-identity | jq -er .Account)" = "$BYUL_AWS_ACCOUNT" || { echo "BUILD_AWS_ACCOUNT_MISMATCH" >&2; exit 3; }
vcpus=$(cloud ec2 describe-instance-types --instance-types "$BYUL_INSTANCE_TYPE" | jq -er '.InstanceTypes[0].VCpuInfo.DefaultVCpus')
quota=$(cloud service-quotas get-service-quota --service-code ec2 --quota-code L-DB2E81BA | jq -er '.Quota.Value')
[ "$(echo "$quota >= $vcpus" | bc)" = 1 ] || { echo "BUILD_GPU_QUOTA_INSUFFICIENT: $quota < $vcpus" >&2; exit 3; }
cloud ec2 describe-instances --filters Name=instance-state-name,Values=pending,running,stopping,stopped "Name=instance-type,Values=g*" \
    | jq -e '[.Reservations[].Instances[]] | length == 0' >/dev/null || { echo "BUILD_OTHER_GPU_INSTANCE_EXISTS" >&2; exit 3; }
receipt ACCOUNT_AND_QUOTA_VERIFIED

# 2. Key pair and an ingress-free security group in the default VPC (created once, then reused).
key_name=byul-campaign
if ! cloud ec2 describe-key-pairs --key-names "$key_name" >/dev/null; then
    cloud ec2 import-key-pair --key-name "$key_name" --public-key-material "fileb://$BYUL_SSH_KEY.pub" >"$out/key-pair.json"
fi
vpc=$(cloud ec2 describe-vpcs --filters Name=is-default,Values=true | jq -er '.Vpcs[0].VpcId')
group=$(cloud ec2 describe-security-groups --filters "Name=vpc-id,Values=$vpc" Name=group-name,Values=byul-campaign \
    | jq -r '.SecurityGroups[0].GroupId // empty')
if [ -z "$group" ]; then
    group=$(cloud ec2 create-security-group --vpc-id "$vpc" --group-name byul-campaign \
        --description "byul campaign node; SSH opened per run for one /32" | jq -er .GroupId)
fi
cloud ec2 describe-security-groups --group-ids "$group" | jq -e '.SecurityGroups[0].IpPermissions == []' >/dev/null \
    || { echo "BUILD_SECURITY_GROUP_HAS_INGRESS" >&2; exit 3; }
receipt KEY_PAIR_AND_GROUP_READY

# 3. Launch: Ubuntu 24.04 amd64, encrypted gp3 300 GiB root, IMDSv2 hop 1, no instance profile.
ami=$(cloud ssm get-parameter --name /aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id \
    | jq -er .Parameter.Value)
# One default subnet per zone that offers the type; a zone without capacity moves on to the next.
zones=$(cloud ec2 describe-instance-type-offerings --location-type availability-zone \
    --filters "Name=instance-type,Values=$BYUL_INSTANCE_TYPE" | jq -r '[.InstanceTypeOfferings[].Location] | sort | .[]')
launched=false
for zone in $zones; do
    subnet=$(cloud ec2 describe-subnets --filters "Name=vpc-id,Values=$vpc" Name=default-for-az,Values=true \
        "Name=availability-zone,Values=$zone" | jq -r '.Subnets[0].SubnetId // empty')
    [ -n "$subnet" ] || continue
    if cloud ec2 run-instances --image-id "$ami" --instance-type "$BYUL_INSTANCE_TYPE" --key-name "$key_name" \
        --security-group-ids "$group" --subnet-id "$subnet" --count 1 --instance-initiated-shutdown-behavior stop \
        --metadata-options HttpTokens=required,HttpPutResponseHopLimit=1,HttpEndpoint=enabled \
        --block-device-mappings '[{"DeviceName":"/dev/sda1","Ebs":{"VolumeSize":300,"VolumeType":"gp3","Encrypted":true,"DeleteOnTermination":true}}]' \
        --tag-specifications 'ResourceType=instance,Tags=[{Key=Name,Value=byul-campaign-l4},{Key=byul:gpu63-session,Value=campaign}]' \
        >"$out/run-instances.json"; then
        launched=true
        break
    fi
    grep -q InsufficientInstanceCapacity "$out/provider.stderr" || break
    receipt "ZONE_CAPACITY_UNAVAILABLE $zone"
    cat "$out/provider.stderr" >>"$out/provider.stderr.capacity"
    : >"$out/provider.stderr"
done
$launched || { echo "BUILD_INSTANCE_LAUNCH_FAILED" >&2; exit 3; }
instance=$(jq -er '.Instances[0].InstanceId' "$out/run-instances.json")
receipt "INSTANCE_LAUNCHED $instance ami=$ami"
cloud ec2 wait instance-running --instance-ids "$instance"
host=$(describe | jq -er '.PublicIpAddress')

# 4. Host key from the instance's own console output, never trust-on-first-use.
for attempt in $(seq 1 40); do
    cloud ec2 get-console-output --instance-id "$instance" --latest | jq -r '.Output // ""' >"$out/console.txt"
    grep -q -- '-----END SSH HOST KEY KEYS-----' "$out/console.txt" && break
    [ "$attempt" = 40 ] && { echo "BUILD_HOST_KEY_UNAVAILABLE" >&2; exit 3; }
    sleep 15
done
host_key=$(sed -n '/-----BEGIN SSH HOST KEY KEYS-----/,/-----END SSH HOST KEY KEYS-----/p' "$out/console.txt" \
    | grep -E '^ssh-ed25519 ' | head -1 | awk '{print $1, $2}')
[ -n "$host_key" ] || { echo "BUILD_HOST_KEY_UNAVAILABLE" >&2; exit 3; }
printf '%s %s\n' "$BYUL_HOST_KEY_ALIAS" "$host_key" >"$BYUL_KNOWN_HOSTS"
receipt HOST_KEY_FROM_CONSOLE

current_ip=$(curl -4fsS --max-time 10 https://checkip.amazonaws.com)
[[ "$current_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]
permission=$(jq -cn --arg s "$current_ip/32" --arg d "byul-$build" \
    '[{IpProtocol:"tcp",FromPort:22,ToPort:22,IpRanges:[{CidrIp:$s,Description:$d}]}]')
rule_id=$(cloud ec2 authorize-security-group-ingress --group-id "$group" --ip-permissions "$permission" \
    | jq -er '.SecurityGroupRules[0].SecurityGroupRuleId')
receipt SSH_FOR_THIS_MACHINE_ONLY

remote=(ssh -T -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o ClearAllForwardings=yes -o ConnectTimeout=7
    -o StrictHostKeyChecking=yes -o CheckHostIP=no -o UpdateHostKeys=no -o GlobalKnownHostsFile=/dev/null
    -o "UserKnownHostsFile=$BYUL_KNOWN_HOSTS" -o "HostKeyAlias=$BYUL_HOST_KEY_ALIAS"
    -o ServerAliveInterval=10 -o ServerAliveCountMax=6 -i "$BYUL_SSH_KEY" "ubuntu@$host")
wait_ssh() {
    for attempt in $(seq 1 60); do
        "${remote[@]}" 'sudo -n true' </dev/null >>"$out/ssh.stdout" 2>>"$out/ssh.stderr" && return 0
        grep -qi 'HOST IDENTIFICATION HAS CHANGED\|Host key verification failed' "$out/ssh.stderr" && exit 3
        sleep 5
    done
    exit 3
}
wait_ssh
receipt HOST_KEY_AND_SUDO_VERIFIED

# 5. Upload the lab folder and inputs from one commit.
git -C "$repo" archive --format=tar.gz "$commit" >"$out/source.tar.gz"
git -C "$repo" archive --format=tar.gz --prefix=byul-lab/ "$commit:.github/scripts/gpu63/lab" >"$out/lab.tar.gz"
"${remote[@]}" 'tar -xzf - -C "$HOME" && mkdir -p "$HOME/byul-lab/evidence/cli-lock" && cp "$HOME"/byul-lab/cli-lock/*.version "$HOME/byul-lab/evidence/cli-lock/"' <"$out/lab.tar.gz"
"${remote[@]}" 'mkdir -p "$HOME/byul-inputs" && cat > "$HOME/byul-inputs/gateway.oci.tar"' <"$BYUL_GATEWAY_TAR"
"${remote[@]}" 'cat > "$HOME/byul-inputs/model-reference.json"' <"$BYUL_MODEL_REFERENCE"
"${remote[@]}" 'cat > "$HOME/byul-inputs/source.tar.gz"' <"$out/source.tar.gz"
receipt INPUTS_UPLOADED

# 6. Host install, reboot, cluster, campaign node.
step() {
    local name=$1; shift
    "${remote[@]}" "$@" </dev/null >"$out/$name.stdout" 2>"$out/$name.stderr" || { receipt "STEP_FAILED $name"; return 1; }
    receipt "STEP_DONE $name"
}
step 01-host 'cd "$HOME/byul-lab" && bash 01-host.sh'
"${remote[@]}" 'sudo -n systemctl reboot' </dev/null >/dev/null 2>&1 || true
sleep 20
wait_ssh
receipt REBOOTED
step 02-cluster 'cd "$HOME/byul-lab" && LAB_PROFILE=dev bash 02-cluster.sh'
step 03-campaign-node 'cd "$HOME/byul-lab" && bash 03-campaign-node.sh "$HOME/byul-inputs/gateway.oci.tar" "$HOME/byul-inputs/model-reference.json" "$HOME/byul-inputs/source.tar.gz"'
"${remote[@]}" 'tar -czf - -C "$HOME/byul-lab" evidence' </dev/null >"$out/lab-evidence.tar.gz"
receipt EVIDENCE_RECEIVED

# 7. Values for the campaign env file (the operator moves them into ~/.byul/aws-campaign.env).
cat >"$out/aws-campaign.env.new" <<EOF
BYUL_AWS_PROFILE=$BYUL_AWS_PROFILE
BYUL_AWS_REGION=$BYUL_AWS_REGION
BYUL_AWS_ACCOUNT=$BYUL_AWS_ACCOUNT
BYUL_INSTANCE=$instance
BYUL_INSTANCE_TYPE=$BYUL_INSTANCE_TYPE
BYUL_SECURITY_GROUP=$group
BYUL_SSH_KEY=$BYUL_SSH_KEY
BYUL_KNOWN_HOSTS=$BYUL_KNOWN_HOSTS
BYUL_HOST_KEY_ALIAS=$BYUL_HOST_KEY_ALIAS
BYUL_CONTEXT_SHA256=564fc13e726db4cc3c07d05b43399554e2c64fa8b19056ae6cbf38d63b74ae56
BYUL_RESIDENT_MODEL=/srv/serving/models/895c3a49bc3fa70a340399125c650a463535e71c
BYUL_MODEL_REFERENCE=$BYUL_MODEL_REFERENCE
BYUL_HOURLY_USD=$BYUL_HOURLY_USD
BYUL_EXPECTED_HOURS=1
BYUL_BUDGET_USD=$BYUL_BUDGET_USD
EOF
receipt CAMPAIGN_NODE_BUILT
