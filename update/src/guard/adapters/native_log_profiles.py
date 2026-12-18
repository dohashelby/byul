"""OBS-09 native log collection profiles, selected by the reviewed native log contract (2026-12-18).

A profile is the engine data the OBS-09 executors read instead of comparing engine names: the launch
controls the running process must carry, the request carrier and override headers, the trial event of
one request, the line grammar of the native log and the Kubernetes log source. `collection_profile`
maps a reviewed contract to its profile:

- a vLLM `request-info-v1` contract -> `VLLM`, the unchanged constants of `vllm_native_log_profile`;
- a contract that names its own `collector_profile` (the SGLang request log rows,
  `sglang_native_log_rows`) -> a profile built from that contract's closed fields;
- anything else -> None (no reviewed profile: OBS-09 sends no trial).

No regular expression or parser is loaded from data: a contract only selects one of the closed
grammars and Kubernetes sources below.
"""
from __future__ import annotations

from dataclasses import dataclass
import re

from . import vllm_native_log_profile as vllm_log

VLLM_GRAMMAR = "vllm-native-info/1"
BRACKETED_GRAMMAR = "bracketed-asctime/1"
CRI_SOURCE_PROFILE = "kubernetes-cri-time-v1"
ATTACH_SOURCE_PROFILE = vllm_log.KUBERNETES_SOURCE
PIN_STATUSES = frozenset({"candidate_pin", "installed_pin"})
# Fields a bracketed-asctime event can carry outside its message: the formatter's time and the
# engine-written event head label.
BRACKETED_TRUSTED_FIELDS = frozenset({"timestamp", "event"})
BRACKETED_METADATA_KEYS = ("event", "tag")
OTHER_EVENT = "other"
_CONTRACT_KEYS = frozenset({"profile", "collector_profile", "external_request_id_trust", "trusted_fields",
                            "line_grammar", "launch", "environment", "request_id", "trial_event", "event_heads",
                            "kubernetes_source", "request_logger_sha256", "log_utils_sha256", "sources",
                            "custom_config_allowed", "pin_status"})
_ID = re.compile(r"[a-z0-9][a-z0-9.-]{0,63}(?:/[0-9]{1,4})?")
_FLAG = re.compile(r"--[a-z][a-z0-9-]{0,63}")
_VALUE = re.compile(r"[A-Za-z0-9._:-]{1,64}")
_ENV_NAME = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
_HEADER = re.compile(r"[a-z][a-z0-9-]{0,63}")
_FIELD = re.compile(r"[a-z][a-z_]{0,31}")
_LABEL = re.compile(r"[A-Za-z]{1,32}")
_SHA = re.compile(r"[0-9a-f]{64}")
_PATH = re.compile(r"[a-z0-9_][a-z0-9_./-]{0,255}\.py")
_LINES = re.compile(r"[0-9]{1,6}(?:-[0-9]{1,6})?(?:,[0-9]{1,6}(?:-[0-9]{1,6})?)*")


@dataclass(frozen=True)
class NativeLogProfile:
    collector_profile: str
    contract_profile: str
    trusted_fields: tuple
    line_grammar: str
    environment: tuple          # ((name, value), ...): literal values the process must carry
    empty_env: tuple            # names that must be unset or empty
    empty_env_strict: bool      # True: a present but unreadable value (secret reference) counts as set
    argv_once: tuple            # flags present exactly once
    argv_values: tuple          # ((flag, value), ...): present exactly once, followed by value
    argv_forbidden: tuple
    argv_optional: tuple        # ((flag, value), ...): at most once, and then followed by value
    argv_family: str | None     # every argument starting with this prefix must be one of the named flags
    declared_args: tuple | None  # None: vLLM arguments derived from the contract's max_log_len
    body_field: str
    override_headers: tuple
    response_id_prefix: str
    trial_head: str
    id_render: str
    after_id: str
    trial_tail: str
    trial_event: str | None     # bracketed: the trial event label; vLLM: level/source/line instead
    metadata_keys: tuple
    event_heads: tuple          # ((head, label), ...)
    kubernetes_source: str
    pin_status: str | None
    legacy: bool

    @property
    def environment_map(self):
        return dict(self.environment)

    def render_id(self, value):
        """The trial ID as the engine writes it into the trial event (`python_repr`: CPython `repr`)."""
        return repr(value) if self.id_render == "python_repr" else value

    def trial_prefix(self, request_id):
        return self.trial_head + self.render_id(request_id) + self.after_id

    def matches_trial(self, message, request_id):
        return message.startswith(self.trial_prefix(request_id)) and message.endswith(self.trial_tail)

    def trial_source(self, event, request_logger_line):
        """The event is the engine's own trial record (vLLM: INFO at the request logger call line)."""
        if self.legacy:
            return (event["level"] == vllm_log.TRIAL_LEVEL and event["source"] == vllm_log.TRIAL_SOURCE
                    and event["source_line"] == request_logger_line)
        return event["event"] == self.trial_event

    def declared_arguments(self, contract):
        if self.declared_args is None:
            return ["--enable-log-requests", "--max-log-len", str(contract.get("max_log_len"))]
        return list(self.declared_args)

    def pins_ok(self, contract):
        if self.legacy:
            return (contract.get("logger_sha256"), contract.get("formatter_sha256")) in vllm_log.LOG_SOURCE_PINS
        # A non-legacy profile is built only from a contract whose source pins were checked
        # (`_from_contract`), served by a reviewed row reader.
        return True

    def wrapped_access_process(self, contract):
        if not self.legacy:
            return None
        return vllm_log.WRAPPED_ACCESS_PROCESS.get((contract.get("logger_sha256"), contract.get("formatter_sha256")))

    def event_label(self, message):
        """The label of the longest event head the message starts with, else `other`."""
        best = None
        for head, label in self.event_heads:
            if message.startswith(head) and (best is None or len(head) > len(best[0])):
                best = (head, label)
        return best[1] if best is not None else OTHER_EVENT


VLLM = NativeLogProfile(
    collector_profile=vllm_log.COLLECTOR_PROFILE, contract_profile=vllm_log.CONTRACT_PROFILE,
    trusted_fields=vllm_log.TRUSTED_FIELDS, line_grammar=VLLM_GRAMMAR,
    environment=tuple(vllm_log.ENV.items()), empty_env=vllm_log.EMPTY_ENV, empty_env_strict=False,
    argv_once=vllm_log.ARGV_ONCE, argv_values=vllm_log.ARGV_VALUES, argv_forbidden=vllm_log.ARGV_FORBIDDEN,
    argv_optional=vllm_log.ARGV_OPTIONAL, argv_family=None, declared_args=None,
    body_field=vllm_log.BODY_FIELD, override_headers=vllm_log.OVERRIDE_HEADERS,
    response_id_prefix=vllm_log.RESPONSE_ID_PREFIX, trial_head=vllm_log.TRIAL_HEAD, id_render="plain",
    after_id=vllm_log.TRIAL_AFTER_ID, trial_tail=vllm_log.TRIAL_TAIL, trial_event=None,
    metadata_keys=vllm_log.METADATA_KEYS, event_heads=(), kubernetes_source=ATTACH_SOURCE_PROFILE,
    pin_status=None, legacy=True)


def launch_controls_ok(argv, environ, profile):
    """The running process carries exactly the profile's logging launch controls (argv and literal environment).

    For `VLLM` this is the same condition the executors held before (`--enable-log-requests` once,
    `--max-log-len 512` once, no custom logging config, an optional `--log-level INFO`, the fixed
    environment and an empty `VLLM_LOGGING_CONFIG_PATH`).
    """
    def single(flag, value):
        return argv.count(flag) == 1 and argv.index(flag) + 1 < len(argv) and argv[argv.index(flag) + 1] == value

    if (any(argv.count(flag) != 1 for flag in profile.argv_once)
            or any(not single(flag, value) for flag, value in profile.argv_values)
            or any(flag in argv for flag in profile.argv_forbidden)
            or any(flag in argv and not single(flag, value) for flag, value in profile.argv_optional)):
        return False
    if profile.argv_family is not None:
        named = {*profile.argv_once, *(flag for flag, _ in profile.argv_values)}
        if any(type(item) is not str or item.startswith(profile.argv_family) and item not in named for item in argv):
            return False
    if any(environ.get(key) != value for key, value in profile.environment):
        return False
    if profile.empty_env_strict:
        return not any(key in environ and environ[key] != "" for key in profile.empty_env)
    return all(environ.get(key) in (None, "") for key in profile.empty_env)


def collection_profile(contract):
    """The collection profile of a reviewed native log contract, or None."""
    if type(contract) is not dict:
        return None
    if contract.get("profile") == vllm_log.CONTRACT_PROFILE:
        return VLLM
    if "collector_profile" not in contract:
        return None
    try:
        return _from_contract(contract)
    except (AttributeError, KeyError, TypeError, ValueError):
        return None


def _strings(value, pattern, *, empty=False):
    if (type(value) is not list or (not value and not empty) or len(set(value)) != len(value)
            or any(type(item) is not str or pattern.fullmatch(item) is None for item in value)):
        raise ValueError("NATIVE_LOG_CONTRACT_INVALID")
    return tuple(value)


def _from_contract(contract):
    """A bracketed-asctime profile from a closed contract; anything outside the closed shape raises."""
    if (set(contract) != _CONTRACT_KEYS or type(contract["profile"]) is not str
            or _ID.fullmatch(contract["profile"]) is None or type(contract["collector_profile"]) is not str
            or _ID.fullmatch(contract["collector_profile"]) is None
            or contract["collector_profile"] == vllm_log.COLLECTOR_PROFILE
            or contract["external_request_id_trust"] != "untrusted_correlation"
            or contract["line_grammar"] != BRACKETED_GRAMMAR
            or contract["kubernetes_source"] != CRI_SOURCE_PROFILE
            or contract["custom_config_allowed"] is not False or contract["pin_status"] not in PIN_STATUSES):
        raise ValueError("NATIVE_LOG_CONTRACT_INVALID")
    trusted = _strings(contract["trusted_fields"], _FIELD)
    if not set(trusted) <= BRACKETED_TRUSTED_FIELDS:
        raise ValueError("NATIVE_LOG_CONTRACT_INVALID")
    sources = contract["sources"]
    if (type(sources) is not list or not sources
            or any(type(row) is not dict or set(row) != {"path", "sha256", "lines"} or type(row["path"]) is not str
                   or _PATH.fullmatch(row["path"]) is None or type(row["sha256"]) is not str
                   or _SHA.fullmatch(row["sha256"]) is None or type(row["lines"]) is not str
                   or _LINES.fullmatch(row["lines"]) is None for row in sources)
            or len({row["path"] for row in sources}) != len(sources)):
        raise ValueError("NATIVE_LOG_CONTRACT_INVALID")
    pinned = {row["sha256"] for row in sources}
    if any(type(contract[key]) is not str or _SHA.fullmatch(contract[key]) is None or contract[key] not in pinned
           for key in ("request_logger_sha256", "log_utils_sha256")):
        raise ValueError("NATIVE_LOG_CONTRACT_INVALID")
    environment = contract["environment"]
    if (type(environment) is not dict or any(type(key) is not str or _ENV_NAME.fullmatch(key) is None
                                             or type(value) is not str for key, value in environment.items())):
        raise ValueError("NATIVE_LOG_CONTRACT_INVALID")
    launch = contract["launch"]
    if type(launch) is not dict or set(launch) != {"args", "argv_family", "empty_env", "forbidden_args"}:
        raise ValueError("NATIVE_LOG_CONTRACT_INVALID")
    family = launch["argv_family"]
    if type(family) is not str or _FLAG.fullmatch(family) is None:
        raise ValueError("NATIVE_LOG_CONTRACT_INVALID")
    args = launch["args"]
    if type(args) is not list or not args or any(type(item) is not str for item in args):
        raise ValueError("NATIVE_LOG_CONTRACT_INVALID")
    once, values, index = [], [], 0
    while index < len(args):
        flag = args[index]
        if _FLAG.fullmatch(flag) is None or not flag.startswith(family):
            raise ValueError("NATIVE_LOG_CONTRACT_INVALID")
        if index + 1 < len(args) and not args[index + 1].startswith("--"):
            if _VALUE.fullmatch(args[index + 1]) is None:
                raise ValueError("NATIVE_LOG_CONTRACT_INVALID")
            values.append((flag, args[index + 1]))
            index += 2
        else:
            once.append(flag)
            index += 1
    flags = [*once, *(flag for flag, _ in values)]
    if len(set(flags)) != len(flags):
        raise ValueError("NATIVE_LOG_CONTRACT_INVALID")
    empty_env = _strings(launch["empty_env"], _ENV_NAME, empty=True)
    forbidden = _strings(launch["forbidden_args"], _FLAG, empty=True)
    if set(empty_env) & set(environment) or set(forbidden) & set(flags):
        raise ValueError("NATIVE_LOG_CONTRACT_INVALID")
    request = contract["request_id"]
    if (type(request) is not dict or set(request) != {"body_field", "override_headers", "response_id_prefix"}
            or type(request["body_field"]) is not str or _FIELD.fullmatch(request["body_field"]) is None
            or request["body_field"] in {"model", "prompt", "max_tokens", "temperature"}
            or type(request["response_id_prefix"]) is not str or len(request["response_id_prefix"]) > 16
            or any(not character.isascii() or not character.isprintable() for character in request["response_id_prefix"])):
        raise ValueError("NATIVE_LOG_CONTRACT_INVALID")
    headers = _strings(request["override_headers"], _HEADER)
    trial = contract["trial_event"]
    if (type(trial) is not dict or set(trial) != {"label", "head", "id_render", "after_id", "tail"}
            or type(trial["label"]) is not str or _LABEL.fullmatch(trial["label"]) is None
            or trial["label"] == OTHER_EVENT or trial["id_render"] != "python_repr"
            or any(type(trial[key]) is not str or len(trial[key]) > 64 for key in ("head", "after_id", "tail"))
            or not trial["head"] or "\n" in "".join(trial[key] for key in ("head", "after_id", "tail"))):
        raise ValueError("NATIVE_LOG_CONTRACT_INVALID")
    heads = contract["event_heads"]
    if (type(heads) is not dict or not heads
            or any(type(head) is not str or not head or len(head) > 64 or "\n" in head or type(label) is not str
                   or _LABEL.fullmatch(label) is None or label == OTHER_EVENT for head, label in heads.items())):
        raise ValueError("NATIVE_LOG_CONTRACT_INVALID")
    # Every message that starts with the trial head gets the trial label: the longest event head that
    # prefixes the trial head names it, and no event head extends the trial head.
    prefixes = [head for head in heads if trial["head"].startswith(head)]
    if (not prefixes or heads[max(prefixes, key=len)] != trial["label"]
            or any(head.startswith(trial["head"]) and head != trial["head"] for head in heads)):
        raise ValueError("NATIVE_LOG_CONTRACT_INVALID")
    return NativeLogProfile(
        collector_profile=contract["collector_profile"], contract_profile=contract["profile"],
        trusted_fields=trusted, line_grammar=BRACKETED_GRAMMAR,
        environment=tuple(sorted(environment.items())), empty_env=empty_env, empty_env_strict=True,
        argv_once=tuple(once), argv_values=tuple(values), argv_forbidden=forbidden, argv_optional=(),
        argv_family=family, declared_args=tuple(args),
        body_field=request["body_field"], override_headers=headers,
        response_id_prefix=request["response_id_prefix"], trial_head=trial["head"], id_render=trial["id_render"],
        after_id=trial["after_id"], trial_tail=trial["tail"], trial_event=trial["label"],
        metadata_keys=BRACKETED_METADATA_KEYS, event_heads=tuple(heads.items()),
        kubernetes_source=contract["kubernetes_source"], pin_status=contract["pin_status"], legacy=False)
