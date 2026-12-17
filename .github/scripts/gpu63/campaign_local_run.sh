#!/bin/bash
# One campaign measurement from an operator Mac (2026-12-01: Claude runs AWS directly).
#
# Same provider pattern as the earlier retained-L4 runs: verify the exact stopped
# instance, open SSH for this machine's /32 only, start, upload `git archive` of one
# commit, run `campaign_update.py` as root on the node, fetch `export/`, then stop the
# instance (only this run's own boot, see below) and remove the SSH rule this script added.
#
# Since 2026-12-03 the workload runs detached on the node as a transient systemd unit
# (`byul-<run>`): this Mac only makes short, retried SSH calls (upload, start, a poll every
# 30 s, fetch), so a dropped connection or a sleeping Mac no longer ends the workload.
#
# Since 2026-12-11 the node also stops itself when this Mac cannot (campaign-c4c7df757751: the provider
# login expired during the run, so the stop and the rule removal were refused and the node kept running).
# A second transient unit (`byul-<run>-selfstop`, this boot only) powers the node off 20 minutes after this
# Mac marked its node work done, or 2 hours after the workload ended without that mark (Mac offline; or 20
# minutes after this Mac's last poll, if that is later). It is armed only when the instance's own shutdown
# behavior is `stop` (never `terminate`), waits while anyone is connected over SSH, and stands down if
# anything else uses the node (other byul units, login scopes, vLLM/SGLang/guard processes, GPU compute apps,
# logged-in users). Because a run can now outlive its boot, the cleanup stops only this run's own boot
# (same LaunchTime). A rule this script could not remove is removed by its next run (own format only).
#
# Account-specific values live outside the public repository in a private env file
# (default ~/.byul/aws-campaign.env, mode 0600):
#   BYUL_AWS_PROFILE BYUL_AWS_REGION BYUL_AWS_ACCOUNT BYUL_INSTANCE BYUL_INSTANCE_TYPE
#   BYUL_SECURITY_GROUP BYUL_SSH_KEY BYUL_KNOWN_HOSTS BYUL_HOST_KEY_ALIAS
#   BYUL_CONTEXT_SHA256 BYUL_RESIDENT_MODEL BYUL_MODEL_REFERENCE
#   BYUL_HOURLY_USD BYUL_EXPECTED_HOURS BYUL_BUDGET_USD
#     BYUL_EXPECTED_HOURS (campaign run): the 2026-12-09 decisions add, per version, a producer-sensor boot
#     (REQ-10·19·20, REQ-08·09 native-input part) and a LIF-14 `--profiler-config torch` variant boot, about
#     20-30 minutes each, i.e. about 80-120 more minutes for the two versions. Neither boot is wired into the
#     campaign yet (the product run accepts no second per-version target for these checks; see DECISIONS
#     2026-12-09 open question), so keep the current value until they are; the REQ-06 store switch adds no boot.
#   optional: BYUL_PREBOOT_EXPECTED_HOURS (estimate hours of a --preboot run; default BYUL_EXPECTED_HOURS)
#   optional: BYUL_REQUALIFY_EXPECTED_HOURS (estimate hours of a --requalify run; default BYUL_EXPECTED_HOURS)
#     Since 2026-12-08 (decision (A)) a --requalify run boots each version twice (main boot, then the REQ-08·09
#     projection boot with the policy window): about 4-5 GPU minutes per boot when ready (requalify-e861976d3e6a:
#     263 s and 242 s per main boot, 542 s workload), up to ROLLOUT_SECONDS (540 s) more for a projection boot
#     that never becomes ready, plus instance start, upload, prepare and fetch. Set it to about 1 hour.
#   optional: BYUL_RELEASE_EXPECTED_HOURS (estimate hours of a --release run; default BYUL_EXPECTED_HOURS)
#
# Usage: campaign_local_run.sh --commit SHA --confirm-estimate USD [--config FILE] [--out DIR] [--preboot|--requalify|--release V[,V...]|--pair BASE,CANDIDATE [--engine ENGINE]]
#        campaign_local_run.sh --estimate [--config FILE] [--preboot|--requalify|--release V[,V...]|--pair BASE,CANDIDATE [--engine ENGINE]]
#
# The three mode flags are mutually exclusive; each mode has its own run root, estimate and fetch.
#
# --preboot: the GPU pre-boot before a campaign (`campaign_update.py --preboot`). Each version boots
# with the campaign render and sensor overlay, is checked for readiness and torn down. No guard
# update runs and nothing is evidence; only the `preboot/` readiness reports are fetched.
#
# --requalify: the producer re-qualification run (`campaign_update.py --requalify`, 2026-12-04 decision).
# Each version boots once with the stock target and the declared re-qualification overlay, receives the
# fixed cases and is torn down; the node then runs the negative controls and writes one bundle per
# producer key. After that teardown each version boots a second time for the REQ-08·09 projection products
# only (2026-12-08 decision (A): same image, model, render and overlay, `--max-model-len` = REQ-09 policy
# input limit + 1 output token), torn down the same way; its bundles go to `requalify/<side>/projections/`.
# No guard update, no RES/EVD/RPT, no store; only `requalify/` is fetched, and the candidate rows are
# made off the node (`update/tools/producer_requalification.py review`).
#
# --release V[,V...]: instead of the campaign, supported-release boot checks one after another in the
# same instance start (release_boot_check.py; each exact catalog image is pulled on the node first and
# removed again if it was not resident). Each release has its own root `<run>-rN`; only their
# `export/` folders are fetched (export-rN.tar.gz). Not a comparison, not a registration.
# --release-variant campaign|stream (with --release only; default campaign): the lifecycle profile each
# release boots with, its campaign composite or its stream variant (catalog releases only).
#
# --pair BASE,CANDIDATE (campaign only; 2026-12-06 user decision "1"): the campaign over a non-MVP pair of
# exact catalog releases (e.g. 0.32.0,0.33.0) instead of the MVP table pair. Each release image comes from
# the commit's release profile; an image not resident on the node is pulled first and removed again after
# the run. The MVP table stays the official pair and the result records `pair.mvp_pair: false`.
#
# --engine ENGINE (with --pair only; default vllm; 2026-12-13 SGLang 0.5.22→0.5.23 one-boot campaign): the engine
# whose release rows (update/src/guard/adapters/assets/<ENGINE>_release_profiles.json of the commit) name the
# pair images, e.g. `--pair 0.5.22,0.5.23 --engine sglang`. The front step gets `--engine ENGINE`; a stock-only
# row (SGLang) boots its stock launch without guard sensors or a supply window. Without --engine (or with
# vllm) every command is the same as before.
set -euo pipefail
umask 077

config="$HOME/.byul/aws-campaign.env"
commit="" confirmed="" out="" estimate_only=false mode=campaign release="" variant=campaign pair="" engine=vllm
while [ $# -gt 0 ]; do
    case "$1" in
        --config) config=$2; shift 2;;
        --commit) commit=$2; shift 2;;
        --confirm-estimate) confirmed=$2; shift 2;;
        --out) out=$2; shift 2;;
        --estimate) estimate_only=true; shift;;
        --preboot) [ "$mode" = campaign ] || { echo "CAMPAIGN_MODE_CONFLICT" >&2; exit 2; }; mode=preboot; shift;;
        --requalify) [ "$mode" = campaign ] || { echo "CAMPAIGN_MODE_CONFLICT" >&2; exit 2; }; mode=requalify; shift;;
        --release) [ "$mode" = campaign ] || { echo "CAMPAIGN_MODE_CONFLICT" >&2; exit 2; }
            [ $# -ge 2 ] || { echo "CAMPAIGN_RELEASE_INVALID: missing value" >&2; exit 2; }
            mode=release; release=$2; shift 2;;
        --release-variant) [ $# -ge 2 ] && [[ "$2" =~ ^(campaign|stream)$ ]] || { echo "CAMPAIGN_RELEASE_VARIANT_INVALID" >&2; exit 2; }
            variant=$2; shift 2;;
        --pair) [ $# -ge 2 ] || { echo "CAMPAIGN_PAIR_INVALID: missing value" >&2; exit 2; }; pair=$2; shift 2;;
        --engine) [ $# -ge 2 ] || { echo "CAMPAIGN_ENGINE_INVALID: missing value" >&2; exit 2; }; engine=$2; shift 2;;
        *) echo "CAMPAIGN_ARGUMENT_INVALID: $1" >&2; exit 2;;
    esac
done
[ "$variant" = campaign ] || [ "$mode" = release ] || { echo "CAMPAIGN_RELEASE_VARIANT_WITHOUT_RELEASE" >&2; exit 2; }
# The digest-pinned image repository of each engine's release rows (the row file is the engine's own).
case "$engine" in
    vllm) image_pin='^docker\.io/vllm/vllm-openai@sha256:[0-9a-f]{64}$';;
    sglang) image_pin='^docker\.io/lmsysorg/sglang@sha256:[0-9a-f]{64}$';;
    *) echo "CAMPAIGN_ENGINE_INVALID: $engine" >&2; exit 2;;
esac
# The MVP table is the vLLM pair: another engine runs only a campaign over its own named pair.
[ "$engine" = vllm ] || [ -n "$pair" ] || { echo "CAMPAIGN_ENGINE_WITHOUT_PAIR" >&2; exit 2; }
if [ -n "$pair" ]; then
    [ "$mode" = campaign ] || { echo "CAMPAIGN_PAIR_WITHOUT_CAMPAIGN" >&2; exit 2; }
    [[ "$pair" =~ ^[0-9]+\.[0-9]+\.[0-9]+,[0-9]+\.[0-9]+\.[0-9]+$ ]] && [ "${pair%,*}" != "${pair#*,}" ] \
        || { echo "CAMPAIGN_PAIR_INVALID: $pair" >&2; exit 2; }
fi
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
[ "$mode" = requalify ] && hours=${BYUL_REQUALIFY_EXPECTED_HOURS:-$BYUL_EXPECTED_HOURS}
[ "$mode" = release ] && hours=${BYUL_RELEASE_EXPECTED_HOURS:-$BYUL_EXPECTED_HOURS}
if [ "$mode" = release ]; then
    [[ "$release" =~ ^[0-9]+\.[0-9]+\.[0-9]+(,[0-9]+\.[0-9]+\.[0-9]+)*$ ]] || { echo "CAMPAIGN_RELEASE_INVALID: $release" >&2; exit 2; }
fi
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
images="-"
if [ "$mode" = release ] || [ -n "$pair" ]; then
    images=""
    for version in $(tr , " " <<<"${release:-$pair}"); do
        image=$(git -C "$repo" show "$commit:update/src/guard/adapters/assets/${engine}_release_profiles.json" \
            | jq -er --arg v "$version" '[.profiles[] | select(.version == $v)] | if length == 1 then .[0].images[0] else error("ambiguous") end')
        [[ "$image" =~ $image_pin ]] || { echo "CAMPAIGN_RELEASE_IMAGE_UNPINNED: $version" >&2; exit 2; }
        images="${images:+$images,}$image"
    done
fi

id=$(openssl rand -hex 6)
campaign="$mode-$id"  # A pre-boot, re-qualification or release check gets its own run root; the campaign never reuses it.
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
source_cidr="" rule_id="" start_attempted=0 workload_running=0 unit="" launch_time="" node_gone=0
relaunched=0 rule_adopted=0 boot_id="" last_contact=0 start_requested=0 start_requested_at="" started_elsewhere=0
selfstop_armed=0 selfstop_retry=0 selfstop_seen_active=0 shutdown_behavior=""
extra_rule_ids=()

cleanup() {
    rc=$?
    trap - EXIT
    trap '' INT TERM
    set +e
    if [ "$workload_running" -eq 1 ] && [ -n "$unit" ]; then
        # Interrupted here or unreachable: stop the detached unit first (its own namespace cleanup runs);
        # if the node cannot be reached, the instance stop below shuts the unit down with the OS.
        "${remote[@]}" "sudo -n systemctl stop $unit" </dev/null >>"$out/ssh.stdout" 2>>"$out/ssh.stderr" \
            && receipt WORKLOAD_STOPPED
    fi
    if [ "$selfstop_armed" -eq 1 ] && [ "$node_gone" -eq 0 ] && [ "$relaunched" -eq 0 ]; then
        # This Mac is done with the node: from here the self-stop waits only its short grace. One attempt;
        # an unreachable node keeps the long one.
        "${remote[@]}" "touch $stage/operator.done" </dev/null >>"$out/ssh.stdout" 2>>"$out/ssh.stderr"
    fi
    # Stop only this run's own boot. A run can outlive its boot (a Mac asleep past the self-stop), and the
    # instance may meanwhile run someone else's boot, with a new LaunchTime and SSH rules that may be in use:
    # then nothing is stopped or revoked. Fail closed: if the boot cannot be looked up, it is stopped only
    # when this Mac confirmed it within the last 15 minutes (its start, or a poll of the same instance boot),
    # which the self-stop cannot have powered off yet (it waits 20 minutes after this Mac's last poll).
    own_boot=0 unverified=0 unconfirmed=0 now=""
    if [ "$started_elsewhere" -eq 1 ]; then
        unconfirmed=1  # someone else's boot (INSTANCE_STARTED_ELSEWHERE): nothing stopped, no rule removed
    elif [ "$start_requested" -eq 1 ] && [ "$start_attempted" -eq 0 ]; then
        # The run ended before the start answer was checked. An answer already on disk decides (a signal right
        # after the call returned); start.json is removed before each call, so it can only be this call's.
        previous=$(jq -nr 'input | .StartingInstances[0].PreviousState.Name // empty' "$out/start.json" 2>/dev/null)
        if [ "$previous" = stopped ]; then
            start_attempted=1  # this call started the boot: stopped below like any boot of this run
        elif [ -n "$previous" ]; then
            started_elsewhere=1 unconfirmed=1
            receipt "INSTANCE_STARTED_ELSEWHERE previous=$previous"
        else
            # No answer. EC2 applies a start that reached it even when the answer is lost, and its reads are
            # eventually consistent: only an instance that stays stopped with the pre-run boot over three reads
            # in about 10 s counts as "nothing started". Anything else may be this run's start or someone
            # else's, so it is neither stopped nor are any rules removed (the operator decides).
            before_launch=$(jq -r '.LaunchTime // ""' "$out/instance-before.json" 2>/dev/null)
            for pause in 0 5 5; do
                sleep "$pause"
                now=$(describe) || now=""
                start_state=$(jq -r '.State.Name // empty' <<<"$now")
                if [ "$start_state" != stopped ] || [ -z "$before_launch" ] \
                        || [ "$(jq -r '.LaunchTime // ""' <<<"$now")" != "$before_launch" ]; then
                    unconfirmed=1
                    receipt "INSTANCE_START_UNCONFIRMED state=${start_state:-unknown} launch=$(jq -r '.LaunchTime // "-"' <<<"$now") requested=$start_requested_at"
                    break
                fi
            done
        fi
    fi
    if [ "$start_attempted" -eq 1 ] && [ "$relaunched" -eq 0 ]; then
        for _ in 1 2 3; do
            now=$(describe) && break
            now=""
            sleep 5
        done
        if [ -n "$now" ] && [ -n "$launch_time" ] && [ "$(jq -r '.LaunchTime // ""' <<<"$now")" != "$launch_time" ]; then
            relaunched=1
        elif [ -n "$now" ] || [ -z "$launch_time" ] || [ $(( $(date +%s) - last_contact )) -lt 900 ]; then
            own_boot=1
        else
            unverified=1
            receipt INSTANCE_IDENTITY_UNVERIFIED
        fi
    fi
    [ "$relaunched" -eq 1 ] && receipt INSTANCE_RELAUNCHED_ELSEWHERE
    if [ "$own_boot" -eq 1 ]; then
        # A boot still pending (the run ended right after its start) cannot be stopped yet: EC2 answers
        # IncorrectInstanceState. Wait until it runs, then stop it.
        [ "$(jq -r '.State.Name // ""' <<<"$now")" = pending ] \
            && cloud ec2 wait instance-running --instance-ids "$BYUL_INSTANCE" && now=$(describe)
        [ "$(jq -r '.State.Name // ""' <<<"$now")" != stopped ] \
            && cloud ec2 stop-instances --instance-ids "$BYUL_INSTANCE" >"$out/stop.json"
        # One wait is 40 x 15 s; the GPU node took 8 minutes to stop after the 16th and 17th campaigns,
        # so a slow stop gets up to two more waits while the instance is still stopping.
        for _ in 1 2 3; do
            cloud ec2 wait instance-stopped --instance-ids "$BYUL_INSTANCE" && break
            [ "$(state)" = stopping ] || break
        done
    fi
    if [ "$relaunched" -eq 0 ] && [ "$unverified" -eq 0 ] && [ "$unconfirmed" -eq 0 ]; then
        if [ -n "$rule_id" ]; then
            cloud ec2 revoke-security-group-ingress --group-id "$BYUL_SECURITY_GROUP" \
                --security-group-rule-ids "$rule_id" >"$out/ssh-rule-removed.json"
        fi
        for extra in ${extra_rule_ids[@]+"${extra_rule_ids[@]}"}; do
            cloud ec2 revoke-security-group-ingress --group-id "$BYUL_SECURITY_GROUP" \
                --security-group-rule-ids "$extra" >>"$out/ssh-rule-removed.json" || receipt "SSH_RULE_REMOVE_FAILED $extra"
        done
    fi
    describe >"$out/instance-after.json"
    if [ "$relaunched" -eq 1 ]; then
        :  # this run's boot has ended; the running boot is not this run's
    elif [ "$unconfirmed" -eq 1 ]; then
        if [ "$started_elsewhere" -eq 0 ]; then
            rc=4
            echo "No answer from the start call was read, and the instance was not confirmed stopped. Stop it only if" \
                 "nobody else started it (compare its LaunchTime with this run's request time in the" \
                 "INSTANCE_START_UNCONFIRMED receipt in milestones.log)." >&2
        fi
    elif [ "$unverified" -eq 0 ] && jq -e '.State.Name == "stopped"' "$out/instance-after.json" >/dev/null; then
        receipt INSTANCE_STOPPED
    else
        receipt INSTANCE_STOP_UNVERIFIED; rc=4
        if tail -n 6 "$out/provider.stderr" 2>/dev/null | grep -qiE 'expired|reauthenticate'; then
            receipt PROVIDER_LOGIN_EXPIRED
            echo "AWS login expired: run 'aws login --profile $BYUL_AWS_PROFILE', then check the instance state." >&2
        fi
        if [ "$selfstop_armed" -eq 1 ] && [ "$selfstop_seen_active" -eq 1 ] && [ "$node_gone" -eq 0 ]; then
            receipt NODE_SELF_STOP_PENDING
            echo "Unless other work uses the node, it powers itself off 20 minutes after the done mark; without the" \
                 "mark, 2 hours after the workload end (or 20 minutes after this run's last poll, if later). A login" \
                 "by someone else delays it to 20 minutes after their last login. See selfstop.log in the run's" \
                 "stage folder on the node. The next run of this script removes this run's SSH rule." >&2
        elif [ "$start_attempted" -eq 1 ]; then
            receipt NODE_SELF_STOP_NOT_CONFIRMED
            where=instance-started.json
            [ -n "$launch_time" ] || where="start.json (the boot this run started; instance-after.json has its LaunchTime)"
            echo "No self-stop is confirmed on the node: check the instance and stop it if it still runs this" \
                 "run's boot (see $where)." >&2
        fi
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
# An earlier run whose cleanup could not reach the provider (campaign-c4c7df757751: login expired) left
# its SSH rule. Only rules in this script's own description format (`byul-<mode>-<12 hex>`) are touched:
# one for this machine's address becomes this run's rule (this run's cleanup removes it; revoking and
# re-adding the same address would race EC2's eventually consistent reads), the others are removed. The
# instance is stopped, so no run of this script is using them: a run whose node stopped itself may still
# be polling, but its boot is gone and its cleanup never stops a later boot (LaunchTime check).
stale=$(cloud ec2 describe-security-group-rules --filters "Name=group-id,Values=$BYUL_SECURITY_GROUP" \
    | jq -r '.SecurityGroupRules[] | select(.IsEgress == false and .FromPort == 22
        and ((.Description // "") | test("^byul-(campaign|preboot|requalify|release)-[0-9a-f]{12}$")))
        | "\(.SecurityGroupRuleId) \(.CidrIpv4 // "-")"')
while read -r id cidr; do
    [ -n "$id" ] || continue
    if [ "$cidr" = "$source_cidr" ] && [ -z "$rule_id" ]; then
        rule_id=$id rule_adopted=1
        receipt STALE_SSH_RULE_ADOPTED
    elif cloud ec2 revoke-security-group-ingress --group-id "$BYUL_SECURITY_GROUP" --security-group-rule-ids "$id" >/dev/null; then
        receipt STALE_SSH_RULE_REMOVED
    else
        receipt STALE_SSH_RULE_REMOVE_FAILED
    fi
done <<<"$stale"
# The node self-stop powers the OS off; only an instance whose own shutdown behavior is `stop` (not
# `terminate`) gets one.
shutdown_behavior=$(cloud ec2 describe-instance-attribute --instance-id "$BYUL_INSTANCE" \
    --attribute instanceInitiatedShutdownBehavior | jq -r '.InstanceInitiatedShutdownBehavior.Value // ""') \
    || shutdown_behavior=""

if [ -z "$rule_id" ] && ! cloud ec2 describe-security-group-rules --filters "Name=group-id,Values=$BYUL_SECURITY_GROUP" \
        | jq -e --arg s "$source_cidr" 'any(.SecurityGroupRules[]; .IsEgress == false and .CidrIpv4 == $s and .FromPort == 22)' >/dev/null; then
    permission=$(jq -cn --arg s "$source_cidr" --arg d "$description" \
        '[{IpProtocol:"tcp",FromPort:22,ToPort:22,IpRanges:[{CidrIp:$s,Description:$d}]}]')
    rule_id=$(cloud ec2 authorize-security-group-ingress --group-id "$BYUL_SECURITY_GROUP" --ip-permissions "$permission" \
        | jq -er '.SecurityGroupRules[0].SecurityGroupRuleId')
fi
receipt SSH_FOR_THIS_MACHINE_ONLY
# This machine's public address can change mid-run (campaign-463d035c114d, 2026-12-10: the workload
# finished at 13:34 but the poll could not reach the node from the new address, so the instance ran
# idle until 15:47). On an unreachable node, look up the address again and allow it if no rule does (same
# description, this machine only): a new address, or this address after its rule was removed under this
# run (an earlier run still polling can revoke a rule this run took over). The cleanup removes them all.
refresh_source() {
    local ip cidr permission id
    ip=$(curl -4fsS --max-time 10 https://checkip.amazonaws.com) || return 0
    [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 0
    cidr="$ip/32"
    if ! cloud ec2 describe-security-group-rules --filters "Name=group-id,Values=$BYUL_SECURITY_GROUP" \
            | jq -e --arg s "$cidr" 'any(.SecurityGroupRules[]; .IsEgress == false and .CidrIpv4 == $s and .FromPort == 22)' >/dev/null; then
        permission=$(jq -cn --arg s "$cidr" --arg d "$description" \
            '[{IpProtocol:"tcp",FromPort:22,ToPort:22,IpRanges:[{CidrIp:$s,Description:$d}]}]')
        id=$(cloud ec2 authorize-security-group-ingress --group-id "$BYUL_SECURITY_GROUP" --ip-permissions "$permission" \
            | jq -er '.SecurityGroupRules[0].SecurityGroupRuleId') || return 0
        extra_rule_ids+=("$id")
        [ "$cidr" = "$source_cidr" ] && receipt SSH_RULE_RESTORED
    fi
    [ "$cidr" = "$source_cidr" ] && return 0
    source_cidr=$cidr
    receipt SSH_SOURCE_ADDRESS_CHANGED
}

rm -f "$out/start.json"
start_requested=1 start_requested_at=$(date -u +%FT%TZ)
# In a subshell, so an exit during the call (set -e, a signal) never runs the cleanup with the one-attempt
# setting or with stdout still going to start.json.
( export AWS_MAX_ATTEMPTS=1; cloud ec2 start-instances --instance-ids "$BYUL_INSTANCE" ) >"$out/start.json"
# Someone else may have started the instance after the stopped check: then the boot is not this run's, and
# the cleanup neither stops it nor removes any rule (one may be the starter's, e.g. a rule it took over).
# Until this answer is read, a running instance is not treated as this run's boot (see the cleanup).
previous=$(jq -er '.StartingInstances[0].PreviousState.Name' "$out/start.json")
if [ "$previous" != stopped ]; then
    started_elsewhere=1
    receipt "INSTANCE_STARTED_ELSEWHERE previous=$previous"
    exit 3
fi
start_attempted=1
receipt INSTANCE_START_SUBMITTED
cloud ec2 wait instance-running --instance-ids "$BYUL_INSTANCE"
describe >"$out/instance-started.json"
launch_time=$(jq -er '.LaunchTime' "$out/instance-started.json")  # this run's boot (a new start has a new one)
last_contact=$(date +%s)
host=$(jq -er '.PublicIpAddress' "$out/instance-started.json")
remote=(ssh -T -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o ClearAllForwardings=yes -o ConnectTimeout=7
    -o StrictHostKeyChecking=yes -o CheckHostIP=no -o UpdateHostKeys=no -o GlobalKnownHostsFile=/dev/null
    -o "UserKnownHostsFile=$BYUL_KNOWN_HOSTS" -o "HostKeyAlias=$BYUL_HOST_KEY_ALIAS"
    -o ServerAliveInterval=10 -o ServerAliveCountMax=6 -i "$BYUL_SSH_KEY" "ubuntu@$host")
# Also records the OS boot id: the polls compare it, since an OS reboot keeps the instance's LaunchTime but
# ends this run's units (the self-stop is then armed again).
for attempt in $(seq 1 30); do
    if boot_id=$("${remote[@]}" 'sudo -n true && cat /proc/sys/kernel/random/boot_id' </dev/null 2>>"$out/ssh.stderr") \
            && [[ "$boot_id" =~ ^[0-9a-f-]{36}$ ]]; then
        break
    fi
    grep -qi 'HOST IDENTIFICATION HAS CHANGED\|Host key verification failed' "$out/ssh.stderr" && exit 3
    [ "$attempt" = 30 ] && exit 3
    refresh_source
    sleep 5
done
last_contact=$(date +%s)
receipt HOST_KEY_AND_SUDO_VERIFIED

stage="/var/tmp/byul-$campaign"
git -C "$repo" archive --format=tar.gz "$commit" >"$out/source.tar.gz"

# Short SSH calls only from here on (2026-12-03: an operator network drop in one long session killed
# the workload mid-boot). Each call retries a dropped connection (ssh exit 255) a few times.
remote_status() {  # one short remote command; returns its status, retrying only ssh failures
    local attempt status
    for attempt in 1 2 3 4 5; do
        status=0
        "${remote[@]}" "$1" </dev/null >>"$out/ssh.stdout" 2>>"$out/ssh.stderr" || status=$?
        [ "$status" -ne 255 ] && return "$status"
        [ "$attempt" -lt 5 ] && { receipt "SSH_RETRY $attempt"; refresh_source; sleep 10; }
    done
    return 255
}
upload() {  # local file -> remote path, verified by SHA-256, a few attempts
    local want got attempt
    want=$(shasum -a 256 "$1" | cut -d ' ' -f 1)
    for attempt in 1 2 3 4; do
        if "${remote[@]}" "cat > $2" <"$1" 2>>"$out/ssh.stderr"; then
            got=$("${remote[@]}" "sha256sum $2" </dev/null 2>>"$out/ssh.stderr" | cut -d ' ' -f 1) || got=""
            [ "$got" = "$want" ] && return 0
        fi
        [ "$attempt" -lt 4 ] && { receipt "UPLOAD_RETRY ${2##*/} $attempt"; refresh_source; sleep 10; }
    done
    return 1
}
fetch() {  # remote command output -> local file (whole or nothing); $2 gzip also checks the archive
    local file=$1 check=$2 attempt
    for attempt in 1 2 3 4 5; do
        if "${remote[@]}" "$3" </dev/null >"$file.part" 2>>"$out/ssh.stderr" \
                && { [ "$check" != gzip ] || gzip -t "$file.part" 2>/dev/null; }; then
            mv -f "$file.part" "$file"
            return 0
        fi
        [ "$attempt" -lt 5 ] && { receipt "FETCH_RETRY ${file##*/} $attempt"; refresh_source; sleep 10; }
    done
    rm -f "$file.part"
    return 1
}

# A fresh stage (never an existing one someone else made); a retried mkdir accepts only its own directory.
remote_status "mkdir -m 700 $stage 2>/dev/null || { test -d $stage && test ! -L $stage && test -O $stage; }" \
    || { receipt UPLOAD_FAILED; exit 3; }
upload "$out/source.tar.gz" "$stage/source.tar.gz" || { receipt UPLOAD_FAILED; exit 3; }
upload "$BYUL_MODEL_REFERENCE" "$stage/model-reference.json" || { receipt UPLOAD_FAILED; exit 3; }
receipt SOURCE_UPLOADED

# Same limits as before: the pre-boot is two short boots and teardowns (60m), the campaign the full
# one-boot run (190m). The re-qualification is two boots with the fixed cases plus the host-side
# controls (100m). A release check is one boot per release (60m each, bounded inside release.sh) plus
# at most 20m per release for its image pull and the check's 3.5m kill-after (85m per release); the
# unit bounds the whole sequence. The unit itself ends
# at most 15 minutes after that (systemd RuntimeMaxSec), and this Mac stops waiting 10 minutes after
# the unit's own end.
release_count=0
[ "$mode" = release ] && release_count=$(awk -F, '{print NF}' <<<"$release")
case "$mode" in
    preboot) limit_minutes=60 session_minutes=70;;
    requalify) limit_minutes=100 session_minutes=110;;
    release) limit_minutes=$((release_count * 85)) session_minutes=$((release_count * 85 + 10));;
    # Campaign: main run plus the per-version supply windows (GPU-less roles, the LIF-01·SUP-07 GPU
    # producer Pod and the SUP-03·04 before-main roles) — about 150-160 minutes expected (14th run: 87
    # minutes with the GPU-less windows only); 240 keeps margin (2026-12-06, raise allowed by the
    # 2026-12-04 supply-window decision).
    *) limit_minutes=240 session_minutes=250;;
esac
# A pair run may first pull its two images (20m each at most, pair.sh).
if [ -n "$pair" ]; then limit_minutes=$((limit_minutes + 40)) session_minutes=$((session_minutes + 40)); fi
runtime_max=$(( (limit_minutes + 15) * 60 ))
unit="byul-$campaign"

# Preparation (as the SSH user, short and repeatable): extract the source and sync the offline venv.
prepare_status=1
for attempt in 1 2 3; do
    prepare_status=0
    "${remote[@]}" bash -s -- "$stage" "$campaign" "$mode" >>"$out/prepare.stdout" 2>>"$out/prepare.stderr" <<'REMOTE' || prepare_status=$?
set -euo pipefail
umask 077
stage=$1 campaign=$2 mode=$3
cd "$stage"
# A retry after a dropped connection waits for any earlier preparation still running, then starts over.
exec 9>"$stage/prepare.lock"
flock 9
# No package upgrade during the run: campaign-4541edbc579e (2026-12-10) lost its baseline window at
# 10:45 when the boot-time apt-daily-upgrade run (unattended-upgrades + needrestart) restarted
# containerd, kubelet and the campaign unit itself (SIGTERM, then REFUSED_SECOND_START). The timers
# are stopped for this boot only (not disabled; the next boot starts them again), and a package run
# already in progress is waited for, never killed mid-dpkg.
sudo -n systemctl stop apt-daily.timer apt-daily-upgrade.timer
# Same test as the node self-stop. The apt services are oneshot units, `activating` for their whole run,
# so `systemctl is-active` never saw a run in progress (2026-12-11 review); and `pgrep unattended-upgr`
# matches the always-running shutdown helper (campaign-b99a22769832 spent the whole 15 minutes here).
package_run() {  # 0: a package run is, or may be, in progress (a failed probe counts as one)
    local states jobs rc=0
    states=$(systemctl show -p ActiveState --value apt-daily.service apt-daily-upgrade.service) || return 0
    grep -qxE 'activating|active|deactivating|reloading' <<<"$states" && return 0
    # A start job queued behind apt-daily.service still shows ActiveState=inactive.
    jobs=$(systemctl list-jobs --no-legend apt-daily.service apt-daily-upgrade.service) || return 0
    [ -z "$jobs" ] || return 0
    pgrep -x dpkg >/dev/null || rc=$?
    [ "$rc" -eq 1 ] || return 0
    rc=0
    # The full command line, so the shutdown helper (unattended-upgrade-shutdown) never matches.
    pgrep -f '^/usr/bin/python3 /usr/bin/unattended-upgrade( |$)' >/dev/null || rc=$?
    [ "$rc" -eq 1 ] || return 0
    return 1
}
for _ in $(seq 1 180); do
    package_run || break
    sleep 5
done
if package_run; then
    echo "NODE_PACKAGE_RUN_STILL_ACTIVE" >&2; exit 1
fi
# An earlier boot's upgrade can replace the NVIDIA user-space libraries while the loaded kernel module
# stays old (campaign-b99a22769832: `nvidia-smi` failed at the host gate, `MAIN_OWNED_PROCESS_UNAVAILABLE`).
# Name that before the workload starts; it clears on the next boot, which loads the new module.
if ! smi=$(nvidia-smi -L 2>&1); then
    echo "NODE_GPU_DRIVER_UNAVAILABLE $(printf "%s" "$smi" | tail -c 300)" >&2; exit 1
fi
rm -rf tree
mkdir tree
tar --extract --gzip --no-same-owner --file source.tar.gz --directory tree
uv=$(command -v uv || echo "$HOME/.local/bin/uv")
sync=(sync --project tree/update --frozen --no-install-project --python /usr/bin/python3.12)
if [ "$mode" = requalify ]; then
    # The re-qualification run prepares the native-input part, whose pinned reviewed-source gate
    # (`tools.verify_req10_consumption.verify`) imports the fixed B helper `tools.b1_integration_cpu`,
    # and that helper imports pytest. Without the dev group the run stopped before any boot
    # (requalify-460715b72684, 2026-12-06: ModuleNotFoundError, `MAIN_CAPTURE_UNAVAILABLE`). The gate and
    # the helper bytes are pinned, so the node venv gets the locked dev group instead: from the warm
    # cache if it has the wheels, else fetched as locked (uv.lock versions and SHA-256 hashes, `--frozen`).
    timeout 900 env UV_PYTHON_DOWNLOADS=never "$uv" "${sync[@]}" --offline --group dev \
        || timeout 900 env UV_PYTHON_DOWNLOADS=never "$uv" "${sync[@]}" --group dev
    tree/update/.venv/bin/python -I -c 'import pytest' || { echo "REQUALIFY_NODE_DEV_GROUP_MISSING" >&2; exit 1; }
else
    timeout 900 env UV_PYTHON_DOWNLOADS=never "$uv" "${sync[@]}" --offline --no-dev
fi
# A release check makes one root per release itself (`<run>-rN`, release.sh); every other mode uses `<run>`.
[ "$mode" = release ] || sudo -n install -d -m 0700 "/srv/byul-a/$campaign"
REMOTE
    [ "$prepare_status" -ne 255 ] && break
    [ "$attempt" -lt 3 ] && { receipt "SSH_RETRY prepare $attempt"; sleep 10; }
done
[ "$prepare_status" -eq 0 ] || { receipt "WORKLOAD_PREPARE_FAILED $prepare_status"; exit 3; }
receipt WORKLOAD_PREPARED

# Detached start: the workload runs on the node as a transient systemd unit, so an SSH drop or a
# sleeping Mac no longer ends it. The unit's main process forwards one SIGTERM (KillMode=mixed) to
# `timeout`, which passes it to the front step (its own namespace cleanup), and records the exit status.
start_status=1
for attempt in 1 2 3; do
    start_status=0
    "${remote[@]}" bash -s -- "$stage" "$campaign" "$BYUL_CONTEXT_SHA256" "$BYUL_RESIDENT_MODEL" "$mode" \
        "$unit" "$runtime_max" "$limit_minutes" "$session_minutes" "${release:-${pair:--}}" "$images" "$variant" \
        "$engine" >>"$out/start.stdout" 2>>"$out/start.stderr" <<'REMOTE' || start_status=$?
set -euo pipefail
umask 077
stage=$1 campaign=$2 context=$3 model=$4 mode=$5 unit=$6 runtime_max=$7 limit=$8 session=$9 releases=${10} images=${11} variant=${12}
engine=${13:-vllm}
# Idempotent: a start retried after a dropped connection never starts a second workload.
if [ -e "$stage/workload.once" ] || [ -e "$stage/workload.started" ] || [ -e "$stage/workload.exit" ] \
        || systemctl is-active --quiet "$unit" \
        || [ "$(systemctl show -p LoadState --value "$unit" 2>/dev/null)" = loaded ]; then
    echo already-started
    exit 0
fi
extra=()
[ "$mode" = preboot ] && extra=(--preboot)
[ "$mode" = requalify ] && extra=(--requalify)
if [ "$mode" = release ]; then
    cat >"$stage/release.sh" <<'RELEASE'
# Supported-release boot checks one after another on the same node (root, inside the transient unit).
# The exact catalog image (linux/amd64 manifest digest) is pulled, checked and, if it was not resident
# before, removed again so the next release has room for its unpacked layers. Each release has its own
# root `<run>-rN`, its own 60m limit and session deadline. One SIGTERM stops the current check (its own
# namespace cleanup) and starts no further release.
set -u
stage=$1 campaign=$2 model=$3 releases=$4 images=$5 variant=$6
IFS=, read -r -a versions <<<"$releases"
IFS=, read -r -a refs <<<"$images"
if [ "${#versions[@]}" -eq 0 ] || [ "${#versions[@]}" -ne "${#refs[@]}" ]; then
    echo "RELEASE_IMAGE_LIST_MISMATCH" >&2; exit 2
fi
child="" stopping=0 status=0
trap 'stopping=1; if [ -n "$child" ]; then kill -TERM "$child" 2>/dev/null || true; fi' TERM
# CRI keeps its own image ID reference (`sha256:<config digest>`) to the content of a pulled name, so removing the
# name alone left every pulled image's layers and snapshots on the node (2026-12-14: the image filesystem reached
# the kubelet's GC threshold, which then removed the lab Gateway and vLLM 0.30.0 images). After the name, the
# references left on the same digest go too, when every one of them is such an ID reference.
remove_image() {  # remove_image IMAGE FAILURE_LINE
    local digest=${1#*@} refs ref
    ctr -n k8s.io images rm "$1" >/dev/null 2>&1 || { echo "$2" >&2; return 1; }
    refs=$(ctr -n k8s.io images ls | awk -v d="$digest" 'NR > 1 && $3 == d {print $1}') || { echo "$2" >&2; return 1; }
    [ -n "$refs" ] || return 0
    grep -qv '^sha256:[0-9a-f]\{64\}$' <<<"$refs" && return 0
    for ref in $refs; do
        ctr -n k8s.io images rm "$ref" >/dev/null 2>&1 || { echo "$2" >&2; return 1; }
    done
}
run_child() {  # run "$@" in the background so one SIGTERM reaches it; returns its exit status
    local rc=0
    "$@" &
    child=$!
    wait "$child" || rc=$?
    while kill -0 "$child" 2>/dev/null; do
        rc=0
        wait "$child" || rc=$?
    done
    child=""
    return "$rc"
}
for index in "${!versions[@]}"; do
    if [ "$stopping" -ne 0 ]; then status=143; break; fi
    version=${versions[$index]} image=${refs[$index]} root="$campaign-r$((index + 1))"
    resident=false
    listed=$(ctr -n k8s.io images ls -q "name==$image") || { echo "RELEASE_IMAGE_LIST_FAILED $version" >&2; status=5; continue; }
    grep -qxF "$image" <<<"$listed" && resident=true
    if [ "$resident" = false ]; then
        avail=$(df --output=avail -B1G /var/lib/containerd | tail -n 1 | tr -d " ")
        if ! [[ "$avail" =~ ^[0-9]+$ ]] || [ "$avail" -lt 40 ]; then
            echo "RELEASE_IMAGE_DISK_INSUFFICIENT $version ${avail}G" >&2; status=5; continue
        fi
        if ! run_child timeout --signal=TERM 20m ctr -n k8s.io images pull --platform linux/amd64 "$image" >/dev/null; then
            echo "RELEASE_IMAGE_PULL_FAILED $version" >&2; status=5
            # A partial pull of an image that was not resident is removed again.
            ctr -n k8s.io images rm "$image" >/dev/null 2>&1 || true
            continue
        fi
    fi
    install -d -m 0700 "/srv/byul-a/$root"
    echo "RELEASE_CHECK_START $version $root"
    rc=0
    run_child env BYUL_SESSION_DEADLINE="$(date -u -d '+70 minutes' +%Y-%m-%dT%H:%M:%SZ)" \
        timeout --signal=TERM --kill-after=210s 60m "$stage/tree/update/.venv/bin/python" -B \
        "$stage/tree/.github/scripts/gpu63/release_boot_check.py" --version "$version" --variant "$variant" --root "/srv/byul-a/$root" \
        --kubeconfig /etc/kubernetes/admin.conf --reference "$stage/model-reference.json" --model-root "$model" || rc=$?
    echo "RELEASE_CHECK_EXIT $version $rc"
    [ "$rc" -eq 0 ] || status=$rc
    if [ "$resident" = false ]; then
        remove_image "$image" "RELEASE_IMAGE_REMOVE_FAILED $version" || true
    fi
done
exit "$status"
RELEASE
    workload=(/bin/bash "$stage/release.sh" "$stage" "$campaign" "$model" "$releases" "$images" "$variant")
elif [ "$releases" != - ]; then
    cat >"$stage/pair.sh" <<'PAIR'
# A campaign over a non-MVP catalog pair (root, inside the transient unit; 2026-12-06 user decision).
# Each exact image (linux/amd64 manifest digest) not resident is pulled first and removed again after
# the front step, so the node keeps only its own images. One SIGTERM stops the pull or the front step
# (its own namespace cleanup); the pulled images are still removed.
set -u
stage=$1 campaign=$2 model=$3 pair=$4 images=$5 engine=${6:-vllm}
IFS=, read -r -a refs <<<"$images"
if [ "${#refs[@]}" -ne 2 ]; then echo "PAIR_IMAGE_LIST_MISMATCH" >&2; exit 2; fi
# The front step reads a vLLM pair from the vLLM rows without being told; another engine is named.
engine_args=()
[ "$engine" = vllm ] || engine_args=(--engine "$engine")
child="" stopping=0 status=0 pulled=()
trap 'stopping=1; if [ -n "$child" ]; then kill -TERM "$child" 2>/dev/null || true; fi' TERM
# Same as in release.sh: CRI's own `sha256:<config digest>` reference kept the pulled content after the name went
# (2026-12-14); after the name, the references left on the same digest go too when all are such ID references.
remove_image() {  # remove_image IMAGE FAILURE_LINE
    local digest=${1#*@} refs ref
    ctr -n k8s.io images rm "$1" >/dev/null 2>&1 || { echo "$2" >&2; return 1; }
    refs=$(ctr -n k8s.io images ls | awk -v d="$digest" 'NR > 1 && $3 == d {print $1}') || { echo "$2" >&2; return 1; }
    [ -n "$refs" ] || return 0
    grep -qv '^sha256:[0-9a-f]\{64\}$' <<<"$refs" && return 0
    for ref in $refs; do
        ctr -n k8s.io images rm "$ref" >/dev/null 2>&1 || { echo "$2" >&2; return 1; }
    done
}
run_child() {  # run "$@" in the background so one SIGTERM reaches it; returns its exit status
    local rc=0
    "$@" &
    child=$!
    wait "$child" || rc=$?
    while kill -0 "$child" 2>/dev/null; do
        rc=0
        wait "$child" || rc=$?
    done
    child=""
    return "$rc"
}
for image in "${refs[@]}"; do
    if [ "$stopping" -ne 0 ]; then status=143; break; fi
    listed=$(ctr -n k8s.io images ls -q "name==$image") || { echo "PAIR_IMAGE_LIST_FAILED" >&2; status=5; break; }
    grep -qxF "$image" <<<"$listed" && continue
    avail=$(df --output=avail -B1G /var/lib/containerd | tail -n 1 | tr -d " ")
    if ! [[ "$avail" =~ ^[0-9]+$ ]] || [ "$avail" -lt 40 ]; then
        echo "PAIR_IMAGE_DISK_INSUFFICIENT ${avail}G" >&2; status=5; break
    fi
    # Recorded before the pull so a partial pull is removed again too.
    pulled+=("$image")
    if ! run_child timeout --signal=TERM 20m ctr -n k8s.io images pull --platform linux/amd64 "$image" >/dev/null; then
        echo "PAIR_IMAGE_PULL_FAILED" >&2; status=5; break
    fi
done
# A SIGTERM during the pulls starts no front step and is reported as the stop it is.
if [ "$stopping" -ne 0 ]; then status=143; fi
# The kubelet removes unused images once the image filesystem passes its high threshold (campaign-59fab93c6f5d,
# 2026-12-14: 85% after the two SGLang pulls; it removed the lab Gateway image, whose Pods then could not start
# with imagePullPolicy Never, and a resident release image). With the pair resident the usage must stay under
# the kubelet's low threshold, so the run's own writes do not reach the high one; otherwise no front step runs.
if [ "$status" -eq 0 ]; then
    low=$(awk -F': *' '$1 == "imageGCLowThresholdPercent" {print $2}' /var/lib/kubelet/config.yaml 2>/dev/null)
    [[ "$low" =~ ^[0-9]+$ ]] || low=80
    used=$(df --output=pcent /var/lib/containerd | tail -n 1 | tr -d " %")
    if ! [[ "$used" =~ ^[0-9]+$ ]] || [ "$used" -ge "$low" ]; then
        echo "PAIR_IMAGE_DISK_OVER_GC_THRESHOLD ${used}% low=${low}%" >&2; status=5
    fi
fi
if [ "$status" -eq 0 ]; then
    echo "PAIR_CAMPAIGN_START $pair pulled=${#pulled[@]}"
    # The front step runs under its own `timeout` (its own process group, as in release.sh): the unit's
    # group SIGTERM then reaches only this script, and the one SIGTERM forwarded here is passed on to the
    # front step and its kubectl children back to back, so its namespace cleanup and result write see a
    # single interrupt, as on the MVP path. 240m is the MVP front-step limit; the other 40m are the pulls'.
    run_child timeout --signal=TERM --kill-after=210s 240m \
        "$stage/tree/update/.venv/bin/python" -B "$stage/tree/.github/scripts/gpu63/campaign_update.py" \
        --root "/srv/byul-a/$campaign" --kubeconfig /etc/kubernetes/admin.conf \
        --reference "$stage/model-reference.json" --model-root "$model" --pair "$pair" \
        ${engine_args[@]+"${engine_args[@]}"} || status=$?
    echo "PAIR_CAMPAIGN_EXIT $status"
fi
for image in ${pulled[@]+"${pulled[@]}"}; do
    remove_image "$image" "PAIR_IMAGE_REMOVE_FAILED $image" || true
done
exit "$status"
PAIR
    workload=(/bin/bash "$stage/pair.sh" "$stage" "$campaign" "$model" "$releases" "$images")
    [ "$engine" = vllm ] || workload+=("$engine")
else
    workload=("$stage/tree/update/.venv/bin/python" -B
        "$stage/tree/.github/scripts/gpu63/campaign_update.py" --root "/srv/byul-a/$campaign"
        --kubeconfig /etc/kubernetes/admin.conf --reference "$stage/model-reference.json" --model-root "$model"
        ${extra[@]+"${extra[@]}"})
fi
cat >"$stage/unit.sh" <<'UNIT'
# Main process of the transient unit (root): run the workload, forward one SIGTERM, record its exit status.
stage=$1
shift
# Run the workload once per run root. A restart of this unit from outside (14th campaign, 2026-12-04:
# the same unit was stopped and started again on the node) must not run the front step a second time
# over the first run's export, nor erase its output. mkdir is the atomic once-marker.
if ! mkdir "$stage/workload.once" 2>/dev/null; then
    printf '%s REFUSED_SECOND_START invocation=%s\n' "$(date -u +%FT%TZ)" "${INVOCATION_ID:-unknown}" >>"$stage/workload.starts"
    exit 0
fi
exec >>"$stage/workload.stdout" 2>>"$stage/workload.stderr" </dev/null
printf '%s START pid=%s invocation=%s\n' "$(date -u +%FT%TZ)" "$$" "${INVOCATION_ID:-unknown}" >>"$stage/workload.starts"
: >"$stage/workload.started"
"$@" &
child=$!
trap 'printf "%s SIGTERM_RECEIVED\n" "$(date -u +%FT%TZ)" >>"$stage/workload.starts"; kill -TERM "$child" 2>/dev/null || true' TERM
status=0
wait "$child" || status=$?
while kill -0 "$child" 2>/dev/null; do
    status=0
    wait "$child" || status=$?
done
printf '%s EXIT status=%s\n' "$(date -u +%FT%TZ)" "$status" >>"$stage/workload.starts"
printf '%s\n' "$status" >"$stage/workload.exit.part"
mv -f "$stage/workload.exit.part" "$stage/workload.exit"
UNIT
# The same environment, limit and command as the earlier `sudo -n env ... timeout ...` call.
# UMask 0022 as under sudo: the engine (uid 2000) must read the sensor chain and lifecycle assets the
# front step writes; private journal folders are set to 0700 for uid 2000 explicitly (2026-12-04 pre-boot).
sudo -n systemd-run --unit="$unit" --collect --quiet --description="byul $campaign" \
    -p RuntimeMaxSec="$runtime_max" -p KillMode=mixed -p TimeoutStopSec=330 -p UMask=0022 \
    -p WorkingDirectory="$stage/tree/update" \
    --setenv=HOME=/root --setenv=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin \
    --setenv=PYTHONDONTWRITEBYTECODE=1 --setenv=KUBECONFIG=/etc/kubernetes/admin.conf \
    --setenv=BYUL_SESSION_DEADLINE="$(date -u -d "+$session minutes" +%Y-%m-%dT%H:%M:%SZ)" \
    --setenv=BYUL_GPU63_RUN_ROOT=/srv/byul-a \
    --setenv=BYUL_EXPECTED_CONTEXT_SHA256="$context" --setenv=BYUL_VERIFIED_RESIDENT_MODEL="$model" \
    --setenv=PYTHONPATH="$stage/tree/update/src:$stage/tree/update:$stage/tree/runtime/src:$stage/tree/.github/scripts/gpu63" \
    /bin/bash "$stage/unit.sh" "$stage" \
    timeout --signal=TERM --kill-after=210s "${limit}m" "${workload[@]}"
# unit.sh writes workload.started itself (as root, before the workload starts); touching it here
# would race that write and fail with EACCES on the root-owned 0600 marker.
echo started
REMOTE
    [ "$start_status" -ne 255 ] && break
    [ "$attempt" -lt 3 ] && { receipt "SSH_RETRY start $attempt"; sleep 10; }
done
[ "$start_status" -eq 0 ] || { receipt "WORKLOAD_START_FAILED $start_status"; exit 3; }
workload_running=1
started_epoch=$(date +%s)
receipt WORKLOAD_STARTED_DETACHED

# Node self-stop (see the header), armed after the start so it only ever waits for this run's unit. Due
# `long` seconds after the workload end, or `short` seconds after this Mac's last poll if that is later (a
# Mac that comes back near the end of the long grace can still fetch), or `short` seconds after this Mac's
# done mark (written in the cleanup, before its own stop) if that is sooner. An export left by a self-stop
# stays on the node's volume. The unit limit only bounds a wait on SSH connections (one day past the rest).
selfstop_short=1200 selfstop_long=7200
selfstop_max=$((runtime_max + selfstop_long + 86400))
arm_selfstop() {  # one idempotent arming call; returns the remote status (255: the connection failed)
    "${remote[@]}" bash -s -- "$stage" "$unit" "$selfstop_short" "$selfstop_long" "$selfstop_max" \
        >>"$out/selfstop.stdout" 2>>"$out/selfstop.stderr" <<'REMOTE'
set -euo pipefail
umask 077
stage=$1 unit=$2 short=$3 long=$4 max=$5
# Idempotent: a retried call after a dropped connection never arms a second one.
if systemctl is-active --quiet "$unit-selfstop" \
        || [ "$(systemctl show -p LoadState --value "$unit-selfstop" 2>/dev/null)" = loaded ]; then
    echo already-armed
    exit 0
fi
# A self-stop of this run that stood down (in any boot) left the stop to that other work for good.
if [ -f "$stage/selfstop.log" ] && grep -q ' STOOD_DOWN ' "$stage/selfstop.log"; then
    echo stood-down
    exit 3
fi
cat >"$stage/selfstop.sh" <<'SELFSTOP'
# Self-stop of one run (root, transient unit `<unit>-selfstop`, this boot only): power the node off once the
# run's workload has ended and the operator Mac has not stopped the instance. Due `long` seconds after the
# workload end, or `short` seconds after the Mac's last poll (operator.seen) if that is later, or `short`
# seconds after the Mac's done mark (operator.done) if that is sooner. It waits while anyone is connected
# over SSH, during a package run, and until `short` seconds after the latest SSH login by someone else; it
# stands down for good if anything else uses the node (that work owns the stop then). A probe that fails
# never counts as "nothing found": the check runs again on the next tick.
set -u
stage=$1 unit=$2 short=$3 long=$4
log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$1" >>"$stage/selfstop.log"; }
mtime() { local t; t=$(stat -c %Y "$1" 2>/dev/null) && [[ "$t" =~ ^[0-9]+$ ]] && printf '%s\n' "$t"; }
package_run() {  # 0: a package run is, or may be, in progress (a failed probe counts as one); as in prepare
    local states jobs rc=0
    states=$(systemctl show -p ActiveState --value apt-daily.service apt-daily-upgrade.service) || return 0
    grep -qxE 'activating|active|deactivating|reloading' <<<"$states" && return 0
    jobs=$(systemctl list-jobs --no-legend apt-daily.service apt-daily-upgrade.service) || return 0
    [ -z "$jobs" ] || return 0
    pgrep -x dpkg >/dev/null || rc=$?
    [ "$rc" -eq 1 ] || return 0
    rc=0
    pgrep -f '^/usr/bin/python3 /usr/bin/unattended-upgrade( |$)' >/dev/null || rc=$?
    [ "$rc" -eq 1 ] || return 0
    return 1
}
trap 'log STOPPED_BY_SIGNAL; exit 0' TERM
log "ARMED short=${short}s long=${long}s"
ended="" deferred=""
while sleep 60; do
    if [ -z "$ended" ]; then
        if [ -e "$stage/workload.exit" ]; then
            ended=$(mtime "$stage/workload.exit") || continue
        else
            # Only a definite "not active" reading ends the wait; a manager or bus error asks again.
            state=$(systemctl show -p ActiveState --value "$unit") || continue
            case "$state" in
                inactive|failed) ended=$(date +%s) ;;  # ended without a recorded status
                *) continue ;;
            esac
        fi
        log WORKLOAD_ENDED
    fi
    due=$(( ended + long )) seen="" done_at=""
    if [ -e "$stage/operator.seen" ]; then
        seen=$(mtime "$stage/operator.seen") || continue
        [ $(( seen + short )) -gt "$due" ] && due=$(( seen + short ))
    fi
    if [ -e "$stage/operator.done" ]; then
        done_at=$(mtime "$stage/operator.done") || continue
        [ $(( done_at + short )) -lt "$due" ] && due=$(( done_at + short ))
    fi
    [ "$(date +%s)" -ge "$due" ] || continue
    # This run's own unit still active (a misread end): wait for its end again.
    if systemctl is-active --quiet "$unit"; then ended=""; continue; fi
    # Never power off in the middle of a package run (the run stops the apt timers, but not every boot).
    if package_run; then continue; fi
    sockets=$(ss -Htn state established '( sport = :22 )') || { log PROBE_FAILED; continue; }
    [ -z "$sockets" ] || continue
    listed=$(systemctl list-units --state=active,activating --no-legend --plain 'byul-*' 'session-*.scope') \
        || { log PROBE_FAILED; continue; }
    units=$(awk -v me="$unit-selfstop.service" '$1 ~ /^byul-/ && $1 != me' <<<"$listed" | wc -l)
    # A login scope that outlives its connection holds detached processes (logind keeps it, abandoned).
    logins=$(awk '$1 ~ /^session-/' <<<"$listed" | wc -l)
    # Case-insensitive (vLLM renames its processes VLLM::EngineCore and VLLM::Worker, SGLang its own
    # sglang::scheduler and sglang::detokenizer); bracketed so a command line holding the pattern text
    # never matches itself.
    processes=$(pgrep -fic 'vll[m]|sglan[g]|guard[ ]update|python3 -m guar[d]|campaign_updat[e]|release_boot_chec[k]')
    [ $? -le 1 ] || { log PROBE_FAILED; continue; }
    gpu=$(nvidia-smi --query-compute-apps=pid --format=csv,noheader) || { log PROBE_FAILED; continue; }
    gpu=$(grep -c . <<<"$gpu")
    sessions=$(who) || { log PROBE_FAILED; continue; }
    sessions=$(grep -c . <<<"$sessions")
    if [ "$units" -gt 0 ] || [ "$logins" -gt 0 ] || [ "$processes" -gt 0 ] || [ "$gpu" -gt 0 ] \
            || [ "$sessions" -gt 0 ]; then
        log "STOOD_DOWN units=$units logins=$logins processes=$processes gpu=$gpu sessions=$sessions"
        exit 0
    fi
    # Nothing else runs, but an SSH login since this Mac's own last call (its done mark when that mark set
    # the due time, else its last poll, else the workload end) is someone else's: an agent working over
    # short per-command SSH calls holds no connection between them. Power off only `short` seconds after
    # the latest such login. This is a delay, never a stand-down. A login before the reference is covered
    # only because the due time is at least `short` seconds after the reference, so a done mark that did
    # not set the due time (a late one) is not the reference: this Mac's own fetches and done mark after
    # its last poll then count too. logind logs every pam_systemd login, PTY or not, with this message id.
    ref=$ended
    [ -n "$seen" ] && ref=$seen
    [ -n "$done_at" ] && [ "$due" -eq $(( done_at + short )) ] && ref=$done_at
    journal=$(journalctl -q --no-pager -o short-unix MESSAGE_ID=8d45620c1a4348dbb17410da57c60c66 \
        --since "@$(( ref + 5 ))") || { log PROBE_FAILED; continue; }
    if [ -n "$journal" ]; then
        last=${journal##*$'\n'}
        login=${last%%.*}
        [[ "$login" =~ ^[0-9]+$ ]] || { log PROBE_FAILED; continue; }
        if [ "$(date +%s)" -lt $(( login + short )) ]; then
            [ "$deferred" = "$login" ] || { log "DEFERRED login=$login"; deferred=$login; }
            continue
        fi
    fi
    log POWEROFF
    systemctl poweroff
    exit 0
done
SELFSTOP
sudo -n systemd-run --unit="$unit-selfstop" --collect --quiet --description="byul self-stop $unit" \
    -p RuntimeMaxSec="$max" /bin/bash "$stage/selfstop.sh" "$stage" "$unit" "$short" "$long"
echo armed
REMOTE
}
selfstop_try() {  # up to three attempts over dropped connections; a node still unreachable is tried on a later poll
    local attempt status=1
    for attempt in 1 2 3; do
        status=0
        arm_selfstop || status=$?
        [ "$status" -ne 255 ] && break
        [ "$attempt" -lt 3 ] && { receipt "SSH_RETRY self-stop $attempt"; refresh_source; sleep 10; }
    done
    selfstop_retry=0
    if [ "$status" -eq 0 ]; then
        selfstop_armed=1 selfstop_seen_active=1
        receipt NODE_SELF_STOP_ARMED
    else
        selfstop_armed=0 selfstop_seen_active=0
        [ "$status" -eq 255 ] && selfstop_retry=1
        receipt "NODE_SELF_STOP_NOT_ARMED status=$status"
    fi
}
if [ "$shutdown_behavior" = stop ]; then
    selfstop_try
else
    receipt "NODE_SELF_STOP_NOT_ARMED shutdown=${shutdown_behavior:-unknown}"
fi

# Poll with short SSH calls. One failed poll is never a workload failure: the Mac may be offline. Each poll
# also marks this Mac as seen for the self-stop and reads the OS boot id and the self-stop's state.
poll() {  # prints "<exit status|none> <unit state> <boot id> <self-stop state>"
    local line
    line=$("${remote[@]}" "touch $stage/operator.seen 2>/dev/null; s=\$(sudo -n cat $stage/workload.exit 2>/dev/null || echo none); a=\$(systemctl is-active $unit 2>/dev/null); b=\$(cat /proc/sys/kernel/random/boot_id); c=\$(systemctl is-active $unit-selfstop 2>/dev/null); echo \"\$s \${a:-unknown} \$b \${c:-unknown}\"" \
        </dev/null 2>>"$out/ssh.stderr") || return 1
    [[ "$line" =~ ^([0-9]+|none)\ [a-z-]+\ [0-9a-f-]{36}\ [a-z-]+$ ]] || return 1
    printf '%s\n' "$line"
}
stop_workload() {  # systemctl stop waits for the unit (TERM -> front-step cleanup, at most TimeoutStopSec)
    local attempt
    for attempt in 1 2 3; do
        if "${remote[@]}" "sudo -n systemctl stop $unit" </dev/null >>"$out/ssh.stdout" 2>>"$out/ssh.stderr"; then
            receipt WORKLOAD_STOPPED
            return 0
        fi
        [ "$attempt" -lt 3 ] && sleep 10
    done
    receipt WORKLOAD_STOP_UNVERIFIED
    return 1
}
runner_status="" failures=0 gone=0
local_deadline=$(( $(date +%s) + runtime_max + 600 ))
last_loop=$(date +%s)
while :; do
    if line=$(poll); then
        [ "$failures" -gt 0 ] && receipt "POLL_RESUMED after $failures"
        failures=0
        last_contact=$(date +%s)
        read -r seen unit_state node_boot selfstop_state <<<"$line"
        rebooted=0
        if [ "$node_boot" != "$boot_id" ]; then
            # The node's OS rebooted (same instance boot and LaunchTime): this run's units died with it.
            receipt NODE_OS_REBOOTED
            boot_id=$node_boot rebooted=1
        fi
        # Arm (again) only when the arming found the node unreachable or an OS reboot ended the self-stop
        # (idempotent on the node). A self-stop that ended in the same boot (stood down for other work,
        # stopped by hand, or at its unit limit) is final: its stop is never taken back.
        if [ "$shutdown_behavior" = stop ] && { [ "$selfstop_retry" -eq 1 ] \
                || { [ "$selfstop_armed" -eq 1 ] && [ "$rebooted" -eq 1 ]; }; }; then
            selfstop_try
        elif [ "$selfstop_state" = active ]; then
            selfstop_seen_active=1
        else
            selfstop_seen_active=0
            case "$selfstop_state" in
                inactive|failed)  # a definite end; unknown (a bus error) keeps the arming for a later reboot
                    if [ "$selfstop_armed" -eq 1 ]; then selfstop_armed=0; receipt NODE_SELF_STOP_ENDED; fi;;
            esac
        fi
        if [ "$seen" != none ]; then
            runner_status=$seen
            receipt WORKLOAD_FINISHED
            break
        fi
        case "$unit_state" in
            active|activating|deactivating|reloading) gone=0;;
            *)  # The unit ended without a recorded status (killed hard): confirm once more first.
                gone=$((gone + 1))
                if [ "$gone" -ge 2 ]; then runner_status=125; receipt WORKLOAD_EXIT_UNRECORDED; break; fi;;
        esac
        if [ "$(date +%s)" -ge "$local_deadline" ]; then
            receipt WORKLOAD_DEADLINE_PASSED
            stop_workload || true
            line=$(poll) && read -r seen unit_state node_boot selfstop_state <<<"$line" || seen=none
            if [ "$seen" != none ]; then runner_status=$seen; else runner_status=124; fi
            break
        fi
    else
        failures=$((failures + 1))
        if [ "$failures" -eq 1 ] || [ $((failures % 10)) -eq 0 ]; then receipt "POLL_RETRY $failures"; fi
        refresh_source
        # Is this run's boot still running? Checked on every tenth failure, after this Mac slept (the clock
        # jumped) and before giving up at the deadline: the node may have stopped itself while this Mac was
        # away, or a later boot may run now. A failed lookup (provider login expired) changes nothing.
        now_s=$(date +%s)
        past=0
        [ "$now_s" -ge $((local_deadline + 600)) ] && past=1
        if { [ $((failures % 10)) -eq 0 ] || [ "$past" -eq 1 ] || [ $((now_s - last_loop)) -gt 300 ]; } \
                && [ -n "$launch_time" ] && now=$(describe); then
            [ "$(jq -r '.LaunchTime' <<<"$now")" != "$launch_time" ] && relaunched=1
            if [ "$relaunched" -eq 1 ] || [ "$(jq -r '.State.Name' <<<"$now")" != running ]; then
                receipt "NODE_BOOT_ENDED state=$(jq -r '.State.Name' <<<"$now")"
                runner_status=255 node_gone=1
                break
            fi
        fi
        # Unreachable well past the deadline: stop waiting; the cleanup stops the instance (and the unit).
        if [ "$past" -eq 1 ]; then
            runner_status=255
            receipt WORKLOAD_UNREACHABLE
            break
        fi
    fi
    last_loop=$(date +%s)
    sleep 30
done
workload_running=0
[ "$runner_status" = 255 ] && [ "$node_gone" -eq 0 ] && workload_running=1  # still possibly running: the cleanup tries a stop
if [ "$node_gone" -eq 1 ]; then
    # Nothing can be fetched from a boot that has ended. Its outputs stay on the node's volume (the run root,
    # or one root per release for a release check) and in the stage folder.
    roots="/srv/byul-a/$campaign"
    [ "$mode" = release ] && roots="/srv/byul-a/$campaign-r1..r$release_count"
    receipt "OUTPUT_LEFT_ON_NODE_VOLUME $roots $stage"
    printf '%s\n' "$runner_status" >"$out/workload.exit"
    exit "$runner_status"
fi
fetch "$out/workload.stdout" plain "sudo -n cat $stage/workload.stdout" || receipt "WORKLOAD_OUTPUT_UNAVAILABLE stdout"
fetch "$out/workload.stderr" plain "sudo -n cat $stage/workload.stderr" || receipt "WORKLOAD_OUTPUT_UNAVAILABLE stderr"
# Who started or stopped the unit (14th campaign: an outside restart ran the front step twice). Reads only.
fetch "$out/workload.starts" plain "sudo -n cat $stage/workload.starts" || receipt "WORKLOAD_OUTPUT_UNAVAILABLE starts"
fetch "$out/node-journal.txt" plain "sudo -n journalctl -o short-iso --no-pager --since @$((started_epoch - 120)) -u $unit -u apt-daily.service -u apt-daily-upgrade.service -u unattended-upgrades.service -u kubelet -u containerd 2>&1 | tail -n 400; echo '--- sudo'; sudo -n journalctl -o short-iso --no-pager --since @$((started_epoch - 120)) _COMM=sudo 2>&1 | tail -n 200; echo '--- needrestart'; sudo -n journalctl -o short-iso --no-pager --since @$((started_epoch - 120)) 2>&1 | grep -iE 'needrestart|unattended|dpkg' | tail -n 100" \
    || receipt "NODE_JOURNAL_UNAVAILABLE"
starts=$(grep -c ' START ' "$out/workload.starts" 2>/dev/null) || true; starts=${starts:-0}
refused=$(grep -c REFUSED_SECOND_START "$out/workload.starts" 2>/dev/null) || true; refused=${refused:-0}
if [ "$starts" -gt 1 ] || [ "$refused" -gt 0 ]; then receipt "WORKLOAD_RESTART_DETECTED starts=$starts refused=$refused"; fi
printf '%s\n' "$runner_status" >"$out/workload.exit"
# A remote folder check that tells "absent" from "unreachable" (ssh 255, recorded under the given name).
remote_dir() {  # remote_dir PATH RECEIPT
    local status=0
    remote_status "sudo -n test -d $1" || status=$?
    [ "$status" -eq 255 ] && receipt "$2 unreachable"
    return "$status"
}
if [ "$mode" = preboot ]; then
    # Readiness reports only (not evidence, not a run): preboot.json and preboot-<version>.json.
    receipt "PREBOOT_EXIT_$runner_status"
    if remote_dir "/srv/byul-a/$campaign/preboot" PREBOOT_REPORT_FETCH_FAILED; then
        if fetch "$out/preboot.tar.gz" gzip "sudo -n tar -czf - -C /srv/byul-a/$campaign preboot"; then
            receipt PREBOOT_REPORT_RECEIVED
        else
            receipt PREBOOT_REPORT_FETCH_FAILED
        fi
    fi
    exit "$runner_status"
fi
if [ "$mode" = requalify ]; then
    # Qualification bundles only (no RES/EVD/RPT, no store, not a run): requalify.json and per version bundles.
    receipt "REQUALIFY_EXIT_$runner_status"
    if remote_dir "/srv/byul-a/$campaign/requalify" REQUALIFY_REPORT_FETCH_FAILED; then
        if fetch "$out/requalify.tar.gz" gzip "sudo -n tar -czf - -C /srv/byul-a/$campaign requalify"; then
            receipt REQUALIFY_REPORT_RECEIVED
        else
            receipt REQUALIFY_REPORT_FETCH_FAILED
        fi
    fi
    exit "$runner_status"
fi
if [ "$mode" = release ]; then
    # Boot-check exports only (not a comparison, not a registration): one export-rN.tar.gz per release root.
    receipt "RELEASE_EXIT_$runner_status"
    for index in $(seq 1 "$release_count"); do
        root="$campaign-r$index"
        if remote_dir "/srv/byul-a/$root/export" "EXPORT_FETCH_FAILED $root"; then
            if fetch "$out/export-r$index.tar.gz" gzip "sudo -n tar -czf - -C /srv/byul-a/$root --ignore-failed-read export store update"; then
                receipt "EXPORT_RECEIVED $root"
            else
                receipt "EXPORT_FETCH_FAILED $root"
            fi
        fi
    done
    exit "$runner_status"
fi
receipt "FRONT_STEP_EXIT_$runner_status"
if remote_dir "/srv/byul-a/$campaign/export" EXPORT_FETCH_FAILED; then
    if fetch "$out/export.tar.gz" gzip "sudo -n tar -czf - -C /srv/byul-a/$campaign --ignore-failed-read export store update"; then
        receipt EXPORT_RECEIVED
    else
        receipt EXPORT_FETCH_FAILED
    fi
fi
# The supply window's retained role records (boot records, receipts, probe stdout and stderr, case rows)
# for diagnosis only, not evidence: the 2026-12-17 SGLang run's per-case rows were on the node alone.
# Only small JSON and log files; the role case copies and native assets are left out.
if remote_dir "/srv/byul-a/$campaign/window" WINDOW_RECORDS_FETCH_FAILED; then
    if fetch "$out/window-records.tar.gz" gzip "sudo -n sh -c \"cd /srv/byul-a/$campaign && find window -type f \( -name '*.json' -o -name '*.log' -o -name '*.tail' -o -name '*.size' \) -size -20M -not -path '*/case-work/*' -not -path '*/native-assets/*' -print0 | tar --null -czf - -T -\""; then
        receipt WINDOW_RECORDS_RECEIVED
    else
        receipt WINDOW_RECORDS_FETCH_FAILED
    fi
fi
exit "$runner_status"
