"""Bracket a node wall clock with the local Gateway host wall clock."""

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
import time

from serving_runtime.enforcement.attribution import CLOCK_SAMPLE_SCHEMA, clock_sample_window, timestamp


NODE_CLOCK_COMMAND = """
set -eu
boot=$(cat /proc/sys/kernel/random/boot_id)
uptime=$(cut -d ' ' -f 1 /proc/uptime)
wall=$(date -u +%s%N 2>/dev/null) || wall=
case "$wall" in ''|*[!0-9]*) wall=;; esac
if [ "${#wall}" -ne 19 ] && [ -x /bin/bash ]; then
    micros=$(unset BASH_ENV ENV; LC_ALL=C /bin/bash --noprofile --norc -c 'printf "%s" "${EPOCHREALTIME-}"') || micros=
    case "$micros" in
        [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]) wall=$micros;;
    esac
fi
if [ -z "$wall" ]; then wall=$(date -u +%s); fi
printf '%s\\n%s\\n%s\\n' "$boot" "$uptime" "$wall"
"""
_MS = 1_000_000
_SECOND = 1_000_000_000
_PROGRESS_TOLERANCE_NS = 100 * _MS
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


@dataclass(frozen=True)
class Bracket:
    gateway_before_ns: int
    gateway_after_ns: int
    gateway_mono_before_ns: int
    gateway_mono_after_ns: int
    node_wall_ns: int
    node_wall_precision_ns: int
    node_uptime_ns: int
    node_boot_id: str


def _stamp():
    return time.time_ns(), time.monotonic_ns()


def read_bracket(read_node, *, stamp=_stamp):
    gateway_before_ns, mono_before_ns = stamp()
    try:
        raw = read_node()
    except (OSError, ValueError):
        return None
    gateway_after_ns, mono_after_ns = stamp()
    if not isinstance(raw, str) or len(raw) > 128:
        return None
    parts = raw.splitlines()
    if len(parts) != 3:
        return None
    boot, uptime, wall = parts
    if (
        not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot)
        or not re.fullmatch(r"[0-9]{1,10}\.[0-9]{2}", uptime)
        or not re.fullmatch(r"(?:[0-9]{10}(?:\.[0-9]{6})?|[0-9]{19})", wall)
    ):
        return None
    uptime_seconds, centiseconds = (int(part) for part in uptime.split("."))
    seconds, decimal, micros = wall.partition(".")
    if decimal:
        wall_ns = int(seconds) * _SECOND + int(micros) * 1_000
        wall_precision = 1_000
    else:
        wall_precision = _SECOND if len(wall) == 10 else 1
        wall_ns = int(wall) * wall_precision
    return Bracket(
        gateway_before_ns,
        gateway_after_ns,
        mono_before_ns,
        mono_after_ns,
        wall_ns,
        wall_precision,
        uptime_seconds * _SECOND + centiseconds * 10 * _MS,
        boot,
    )


def _paired_progress(first, last):
    if first is None or last is None or first.node_boot_id != last.node_boot_id:
        return False
    if not (
        first.gateway_before_ns <= first.gateway_after_ns <= last.gateway_before_ns <= last.gateway_after_ns
        and first.gateway_mono_before_ns
        <= first.gateway_mono_after_ns
        <= last.gateway_mono_before_ns
        <= last.gateway_mono_after_ns
    ):
        return False
    gateway_ranges = (
        (first.gateway_before_ns, last.gateway_after_ns, first.gateway_mono_before_ns, last.gateway_mono_after_ns),
        (first.gateway_before_ns, first.gateway_after_ns, first.gateway_mono_before_ns, first.gateway_mono_after_ns),
        (last.gateway_before_ns, last.gateway_after_ns, last.gateway_mono_before_ns, last.gateway_mono_after_ns),
    )
    if any(
        abs((wall_end - wall_start) - (mono_end - mono_start)) > _PROGRESS_TOLERANCE_NS
        for wall_start, wall_end, mono_start, mono_end in gateway_ranges
    ):
        return False
    node_wall = last.node_wall_ns - first.node_wall_ns
    node_uptime = last.node_uptime_ns - first.node_uptime_ns
    return (
        0 < node_wall <= 30 * _SECOND
        and 0 < node_uptime <= 30 * _SECOND
        and -first.node_wall_precision_ns - _PROGRESS_TOLERANCE_NS
        <= node_uptime - node_wall
        <= last.node_wall_precision_ns + _PROGRESS_TOLERANCE_NS
    )


def _bracket_evidence(reading):
    evidence = asdict(reading)
    evidence["node_boot_sha256"] = hashlib.sha256(evidence.pop("node_boot_id").encode()).hexdigest()
    return evidence


def make_clock_sample(first, last, *, node, session, context, agent_uid, gateway):
    if not _paired_progress(first, last):
        return None
    first_latest_ns = first.node_wall_ns + first.node_wall_precision_ns - 1
    last_latest_ns = last.node_wall_ns + last.node_wall_precision_ns - 1
    first_us = -(-first_latest_ns // 1_000)
    # The parser truncates to microseconds. Qualify only complete time
    # buckets inside the measured node window.
    last_us = (last.node_wall_ns - 999) // 1_000
    if last_us < first_us:
        return None
    evidence = {
        "method": "two_kubernetes_node_reads_on_gateway_host",
        "kube_context": context,
        "tetragon_pod_uid": agent_uid,
        "gateway": gateway,
        "first": _bracket_evidence(first),
        "last": _bracket_evidence(last),
    }
    start = (_EPOCH + timedelta(microseconds=first_us)).isoformat()
    end = (_EPOCH + timedelta(microseconds=last_us)).isoformat()
    # With continuous clocks, every node event between the reads occurred
    # within the outer Gateway bracket. Use the two opposite extrema.
    lower_ns = first.gateway_before_ns - last_latest_ns
    # A Tetragon fractional timestamp can lose 0..999 ns in datetime parsing.
    upper_ns = last.gateway_after_ns - first.node_wall_ns + 999
    sample = {
        "schema_version": CLOCK_SAMPLE_SCHEMA,
        "node": node,
        "gateway_observation_session_id": session,
        "valid_from": start,
        "sampled_at": start,
        "valid_until": end,
        "offset_lower_ms": lower_ns // _MS,
        "offset_upper_ms": -(-upper_ns // _MS),
        "measurement": evidence,
    }
    encoded = json.dumps(sample, sort_keys=True, separators=(",", ":")).encode()
    sample["evidence_sha256"] = hashlib.sha256(encoded).hexdigest()
    return sample if clock_sample_window(sample, node=node, at=timestamp(start)) is not None else None
