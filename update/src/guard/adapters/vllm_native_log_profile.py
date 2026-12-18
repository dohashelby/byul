"""vLLM native INFO log collection facts for OBS-09 (moved unchanged from the executors, 2026-12-18).

These are the values the OBS-09 executors compared directly before the native log profile layer
(`native_log_profiles.VLLM`): the fixed `request-info-v1` launch environment, the reviewed
(logger, formatter) installed-source pairs, the stream-wrapper process of the 0.30.0 pair, the reference
collector identity and its trusted fields. The executors keep their old names as aliases of these
objects. Nothing here is new evidence; every value is the one the executors held.
"""
from __future__ import annotations

CONTRACT_PROFILE = "request-info-v1"
COLLECTOR_PROFILE = "guard-vllm-native-info-v1"
TRUSTED_FIELDS = ("process", "level", "source")
KUBERNETES_SOURCE = "kubernetes-cri-time-attach-bytes-v1"

ENV = {"VLLM_CONFIGURE_LOGGING": "1", "VLLM_LOGGING_LEVEL": "INFO", "VLLM_LOGGING_COLOR": "0",
       "VLLM_LOGGING_PREFIX": "", "VLLM_LOGGING_STREAM": "ext://sys.stdout"}
LOGGER_SHA = "4e26afd9feab3448f2af529867b00e8bed6a22690defd81a54d2df6b5afdd010"
FORMATTER_SHA = "cc2153d8edfd59ed401f0c3f3ae985a7dd678799daad6829a2d33ac6ccb20ea5"
# Reviewed (logger, formatter) installed-source pairs; 0.32.0 and 0.33.0 share one pair
# (adapters/vllm.py NATIVE_LOG_RELEASES, docs/dev-1/vllm-032-033-pin-compare.md). The 0.30.0
# pair is served by the reviewed row adapters/assets/vllm_native_log_contract_rows.json; its
# "(APIServer pid=N) " prefix is written by the stdout wrapper reviewed in
# adapters/assets/vllm_obs09_030_native_log_review.json.
LOG_SOURCE_PINS = frozenset({(LOGGER_SHA, FORMATTER_SHA),
    ("316735df005efddfbfe6eae6919e4bbb830757a67e183c543de24046aaab6fad",
     "6f7dadd9d442a3edc291fef0bb9f41254e028214e148e600893ed96829fb0bd6"),
    ("17a9293737985a6e5f68c5d7dd848b4c9ac666e55e9c867ae6a4db84a2c7645c",
     "d8caa69bf25884f6d4f59ca1b3c27e1162f7ab775874b236afc32e0696d5fe7c")})
# Reviewed stream-wrapper profiles by (logger, formatter) pin: the process whose wrapper prefixes
# every physical stdout line, so its uvicorn access lines are reviewed non-event lines (OBS-09 0.30.0,
# adapters/assets/vllm_obs09_030_native_log_review.json "non_event_lines"; raw lines in
# tests/fixtures/obs09-030-wrapped-access). Pairs whose formatter writes the prefix itself are absent.
WRAPPED_ACCESS_PROCESS = {
    ("17a9293737985a6e5f68c5d7dd848b4c9ac666e55e9c867ae6a4db84a2c7645c",
     "d8caa69bf25884f6d4f59ca1b3c27e1162f7ab775874b236afc32e0696d5fe7c"): "APIServer"}

# Launch controls the running process must carry (Docker inspect or the owned Pod spec).
EMPTY_ENV = ("VLLM_LOGGING_CONFIG_PATH",)
ARGV_ONCE = ("--enable-log-requests",)
ARGV_VALUES = (("--max-log-len", "512"),)
ARGV_FORBIDDEN = ("--log-config-file", "--disable-log-requests", "--logging-config")
ARGV_OPTIONAL = (("--log-level", "INFO"),)

# Request carrier and the request logger INFO message of one trial:
# "Received request cmpl-<id>-0: params: ..., lora_request: None." at request_logger.py:<line>.
BODY_FIELD = "request_id"
OVERRIDE_HEADERS = ("x-request-id",)
RESPONSE_ID_PREFIX = "cmpl-"
TRIAL_HEAD = "Received request cmpl-"
TRIAL_AFTER_ID = "-0: params: "
TRIAL_TAIL = ", lora_request: None."
TRIAL_LEVEL = "INFO"
TRIAL_SOURCE = "request_logger.py"
METADATA_KEYS = ("process", "pid", "level", "source", "source_line")
