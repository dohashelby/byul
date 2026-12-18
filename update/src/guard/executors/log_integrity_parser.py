"""Bounded reference consumer of a byte-reviewed native INFO log profile.

This is not an enterprise collector. Docker CLI UTF-8 text is its input; offsets
and digests refer to re-encoded decoded CLI text, never a daemon log file. The
caller-controlled message remains opaque and never supplies trusted fields.
"""
from __future__ import annotations

import hashlib
import re

from guard.adapters.vllm_native_log_profile import COLLECTOR_PROFILE as PROFILE, TRUSTED_FIELDS

MAX_CAPTURE_BYTES = 131072
MAX_EVENTS = 128
_DOCKER = re.compile(r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z) ")
_PREFIX = re.compile(
    r"^(?P<prefix>\((?P<process>[A-Za-z0-9_. -]{1,64}) pid=(?P<pid>[1-9][0-9]{0,10})\) "
    r"(?P<level>DEBUG|INFO|WARNING|ERROR|CRITICAL) "
    r"(?P<timestamp>[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}) "
    r"\[(?P<source>[A-Za-z0-9_./-]{1,180}):(?P<line>[1-9][0-9]{0,7})\] )(?P<message>.*)$",
    re.DOTALL,
)
# Reviewed non-event line of a stream-wrapper profile (OBS-09 0.30.0, adapters/assets/
# vllm_obs09_030_native_log_review.json "non_event_lines"): the wrapper writes the native process
# prefix before every physical stdout line, so uvicorn access lines arrive as
# "(<process> pid=<pid>) INFO:     <ipv4>:<port> - \"<GET|POST> <fixed path> HTTP/1.1\" <status> <reason>".
# Only these fixed engine paths are accepted; anything else keeps the unsupported-prefix gap.
_WRAPPED_ACCESS = re.compile(
    r"\((?P<process>[A-Za-z0-9_. -]{1,64}) pid=(?P<pid>[1-9][0-9]{0,10})\) INFO:     "
    r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}"
    r":[1-9][0-9]{0,4} - \"(?:GET|POST) (?:/health|/v1/models|/v1/completions) HTTP/1\.1\" "
    r"[1-5][0-9]{2} [A-Z][A-Za-z]{0,30}(?: [A-Z][A-Za-z]{0,30}){0,4}"
)
_PROCESS = re.compile(r"[A-Za-z0-9_. -]{1,64}")


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def parse_native_info(text: str, *, markers: tuple[str, ...] = (), max_events: int = MAX_EVENTS,
                      wrapped_access_process: str | None = None) -> dict:
    """Consume only the fixed uncolored native prefix, preserving CR vs LF.

    Source-reviewed LF formatting inserts CRLF plus the *same* native prefix.
    A pending continuation may join only that prefix. Unknown/missing prefixes,
    replacement characters, bounded capture limits and ambiguous terminal CR
    are evidence gaps, not proof of successful event isolation.

    `wrapped_access_process` names the process of a reviewed stream-wrapper profile. Only then is a
    marker-free, Docker-stamped access line of that exact grammar and process counted as an ignored
    non-event line instead of a gap, and only when its pid is the pid of a parsed native event of the
    same process in this capture. Any other parenthesized or marker-bearing line stays a gap.
    """
    if type(text) is not str or type(max_events) is not int or not 1 <= max_events <= MAX_EVENTS:
        raise ValueError("bounded decoded text and event count required")
    if wrapped_access_process is not None and (type(wrapped_access_process) is not str
                                               or _PROCESS.fullmatch(wrapped_access_process) is None):
        raise ValueError("reviewed wrapper process name required")
    encoded = text.encode("utf-8")
    gaps, events, ignored = [], [], 0
    access_pids = set()
    if len(encoded) >= MAX_CAPTURE_BYTES:
        gaps.append("decoded CLI capture reached the 128 KiB bound")
    if "\ufffd" in text:
        gaps.append("UTF-8 decoding replacement makes original bytes unavailable")
    if text and not text.endswith("\n"):
        gaps.append("decoded CLI capture ends inside a physical line")
    pending = None
    offset = 0

    def finish(event):
        event.pop("prefix", None)
        event.pop("continued", None)
        event["raw_decoded_sha256"] = _sha(text.encode("utf-8")[event["start_offset"]:event["end_offset"]].decode("utf-8"))
        event["message_sha256"] = _sha(event["message"])
        event["event_index"] = len(events)
        events.append(event)

    # splitlines() would erase the CR used by the reviewed formatter.
    physical = text.split("\n")
    for number, segment in enumerate(physical):
        if number == len(physical) - 1 and segment == "":
            continue
        terminated = number < len(physical) - 1
        raw = segment + ("\n" if terminated else "")
        end = offset + len(raw.encode("utf-8"))
        docker = _DOCKER.match(segment)
        native = segment[docker.end():] if docker else segment
        continued = bool(terminated and native.endswith("\r"))
        line = native[:-1] if continued else native
        matched = _PREFIX.match(line) if docker else None
        if pending is not None:
            if matched and matched["prefix"] == pending["prefix"]:
                pending["message"] += "\n" + matched["message"]
                pending["end_offset"] = end
                pending["physical_lines"] += 1
                pending["continued"] = continued
                if not continued:
                    finish(pending)
                    pending = None
                offset = end
                continue
            gaps.append("native continuation has no matching source prefix")
            finish(pending)
            pending = None
        if matched:
            if len(events) >= max_events:
                gaps.append("native event count reached its bound")
                break
            event = {"prefix": matched["prefix"], "process": matched["process"],
                     "pid": int(matched["pid"]), "level": matched["level"],
                     "source": matched["source"], "source_line": int(matched["line"]),
                     "native_timestamp": matched["timestamp"], "docker_timestamp": docker["timestamp"],
                     "message": matched["message"], "message_trust": "untrusted_opaque",
                     "start_offset": offset, "end_offset": end, "physical_lines": 1,
                     "continued": continued}
            if continued:
                pending = event
            else:
                finish(event)
        elif native.strip():
            ignored += 1
            marked = any(marker in native for marker in markers)
            access = (_WRAPPED_ACCESS.fullmatch(native) if wrapped_access_process is not None and docker
                      and not marked else None)
            if access is not None and access["process"] == wrapped_access_process:
                access_pids.add(int(access["pid"]))
            elif native.startswith("(") or marked:
                gaps.append("trial/native-looking physical line has an unsupported prefix")
        offset = end
    if pending is not None:
        gaps.append("capture ends with an unfinished native continuation")
        finish(pending)
    if access_pids - {event["pid"] for event in events if event["process"] == wrapped_access_process}:
        gaps.append("trial/native-looking physical line has an unsupported prefix")
    return {"schema": "guard-native-log-events/1", "collector_profile": PROFILE,
            "parser_version": "0.1.0", "capture_encoding": "UTF-8 decoded Docker CLI text; not daemon bytes",
            "decoded_capture_sha256": _sha(text), "decoded_capture_bytes": len(encoded),
            "trusted_fields": list(TRUSTED_FIELDS), "events": events,
            "ignored_other_format_lines": ignored, "gaps": sorted(set(gaps)), "complete": not gaps}


# Closed bracketed-asctime grammar (2026-12-18, SGLang request log): "[YYYY-MM-DD HH:MM:SS(.mmm)?
# (rank tag)*] <message>" after the CRI line time. A contract can select this grammar; it never supplies
# a pattern. The rank tag is the engine's general logger prefix (" TP0", " DP0 TP0", ...); request log
# records carry none.
_BRACKETED = re.compile(
    r"^\[(?P<timestamp>[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{3})?)"
    r"(?P<tag>(?: (?:DP|PP|ATTN_CP|MOE_DP|TP|EP)[0-9]{1,6})*)\] (?P<message>.*)$")
BRACKETED_GRAMMAR = "bracketed-asctime/1"
TERMINAL_CR_GAP = "native physical line ends with a carriage return"
_TRIAL_SPLIT = re.compile(r"[\r\n]")


def parse_native_log(text: str, *, markers: tuple[str, ...] = (), max_events: int = MAX_EVENTS,
                     wrapped_access_process: str | None = None, profile=None) -> dict:
    """Parse with the line grammar of `profile` (a `native_log_profiles.NativeLogProfile`).

    None or the vLLM grammar is `parse_native_info` unchanged. `bracketed-asctime/1` is the closed
    one-line grammar below; any other grammar is refused.
    """
    if profile is None or profile.line_grammar != BRACKETED_GRAMMAR:
        if profile is not None and not profile.legacy:
            raise ValueError("unsupported native log grammar")
        return parse_native_info(text, markers=markers, max_events=max_events,
                                 wrapped_access_process=wrapped_access_process)
    if wrapped_access_process is not None:
        raise ValueError("the bracketed grammar has no reviewed wrapper profile")
    return _parse_bracketed(text, markers=markers, max_events=max_events, profile=profile)


def _parse_bracketed(text, *, markers, max_events, profile):
    """One event per CRI-stamped bracketed physical line; there is no continuation.

    The engine renders request IDs with repr(), so CR/LF in an ID never splits a record. A physical
    line ending in CR, or an unmatched non-empty line that starts with "[" or carries a fragment of a
    trial ID (IDs split on CR/LF), is an evidence gap. Other unmatched lines (for example uvicorn access
    lines) are counted and ignored. The message stays opaque; the event label comes only from the
    profile's closed event heads.
    """
    if type(text) is not str or type(max_events) is not int or not 1 <= max_events <= MAX_EVENTS:
        raise ValueError("bounded decoded text and event count required")
    if type(markers) is not tuple or any(type(marker) is not str for marker in markers):
        raise ValueError("trial markers must be text")
    fragments = tuple(sorted({part for marker in markers for part in _TRIAL_SPLIT.split(marker) if part}))
    encoded = text.encode("utf-8")
    gaps, events, ignored = [], [], 0
    if len(encoded) >= MAX_CAPTURE_BYTES:
        gaps.append("decoded CLI capture reached the 128 KiB bound")
    if "\ufffd" in text:
        gaps.append("UTF-8 decoding replacement makes original bytes unavailable")
    if text and not text.endswith("\n"):
        gaps.append("decoded CLI capture ends inside a physical line")
    offset = 0
    physical = text.split("\n")
    for number, segment in enumerate(physical):
        if number == len(physical) - 1 and segment == "":
            continue
        terminated = number < len(physical) - 1
        raw = segment + ("\n" if terminated else "")
        end = offset + len(raw.encode("utf-8"))
        docker = _DOCKER.match(segment)
        native = segment[docker.end():] if docker else segment
        if native.endswith("\r"):
            gaps.append(TERMINAL_CR_GAP)
            offset = end
            continue
        matched = _BRACKETED.match(native) if docker else None
        if matched:
            if len(events) >= max_events:
                gaps.append("native event count reached its bound")
                break
            message = matched["message"]
            event = {"tag": matched["tag"], "event": profile.event_label(message),
                     "native_timestamp": matched["timestamp"], "docker_timestamp": docker["timestamp"],
                     "message": message, "message_trust": "untrusted_opaque",
                     "start_offset": offset, "end_offset": end, "physical_lines": 1}
            event["raw_decoded_sha256"] = _sha(encoded[offset:end].decode("utf-8"))
            event["message_sha256"] = _sha(message)
            event["event_index"] = len(events)
            events.append(event)
        elif native.strip():
            ignored += 1
            if native.startswith("[") or any(fragment in native for fragment in fragments):
                gaps.append("trial/native-looking physical line has an unsupported prefix")
        offset = end
    return {"schema": "guard-native-log-events/1", "collector_profile": profile.collector_profile,
            "parser_version": "0.1.0", "line_grammar": BRACKETED_GRAMMAR,
            "capture_encoding": "UTF-8 decoded CLI text; not daemon bytes",
            "decoded_capture_sha256": _sha(text), "decoded_capture_bytes": len(encoded),
            "trusted_fields": list(profile.trusted_fields), "events": events,
            "ignored_other_format_lines": ignored, "gaps": sorted(set(gaps)), "complete": not gaps}
