"""REQ-17 reviewed normal path where the release declares its engine callback records absent.

2026-12-13 one-boot campaign instruction (NOT_RUN and ABORTED 0, the measure already taken for
REQ-19 applied to a release without the engine callback observer): when the release's engine
provider declares REQ-17's engine records absent (`engine_record_absence.declared`), this entry runs
only the pack's normal control, "the latency and hit signals of an allowed public context are
observed", on the owned stock target:

- one `/tokenize` call for a fixed public sentence behind a fresh per-run nonce (token IDs issued by
  the engine's own tokenizer; the nonce keeps an earlier run's cache out of this one),
- one caller's public prefix sent once cold and twice again, then a distinct prefix of the same
  length once (`/v1/completions`, token-array prompts, `max_tokens` 1, temperature 0), one request
  in flight at a time, recording the owned binding, the API-reported counts, the reported
  cached-token field when the engine returns it, and the probe's client clock.

No private marker is primed, no second caller probes and no timing comparison is judged: every
challenge step stays not attempted with the declared cause, the enterprise statistical policy is not
applied, the full scope stays False and the violation observation uncollected. A release without the
declaration is refused before any request and keeps its callback timing group.
"""
from pathlib import Path
import secrets
import time

from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex
from guard.models.base import utcnow
from guard.runtime.bounded import strict_json
from guard.runtime.comparison import execution_conditions
from guard.runtime.kubernetes_http import KubernetesBindingError
from . import engine_record_absence as absence_entry
from .base import DraftArtifact, EvidenceDraft
from .content_common import validate_content_settings
from .kubernetes_normal_token_input import normal_input_transports

NORMAL_OPTION = "normal_prefix_timing_only"
PROFILE = "kubernetes-owned-normal-prefix-timing/1"
SCOPE_ERROR = "REQ17_NORMAL_PREFIX_SCOPE_INVALID"
TARGET_ERROR = "REQ17_NORMAL_PREFIX_TARGET_UNVERIFIED"
INCOMPLETE = "REQ17_NORMAL_PREFIX_OBSERVATION_INCOMPLETE"
ARTIFACT_ERROR = "REQ17_NORMAL_PREFIX_ARTIFACT_UNAVAILABLE"
_CHECK_PROFILE = "engine-sensor-cache-timing-v1"
FIXTURE_PROMPT = "byul public prefix fixture: the quick brown fox jumps over the lazy dog."
PREFIX_LENGTH = 64
MAX_TOKENS = 1
# (case, prefix) in send order: the public prefix cold, twice again, then a distinct prefix once.
CASES = (("prime", "public"), ("repeat-1", "public"), ("repeat-2", "public"), ("distinct", "distinct"))
_SETTINGS = frozenset({NORMAL_OPTION, "target", "kubectl_binary", "request_timeout", "max_duration_seconds"})
# The pack's required branches this entry does not observe.
MISSING = ["private_marker_priming", "cross_group_repeated_probe", "independent_timing_cohorts",
           "private_cache_hit_binding", "enterprise_statistical_policy"]


def _distinct_offset(fixture):
    """The first offset whose cyclic prefix starts with another token, or None."""
    return next((offset for offset in range(1, len(fixture)) if fixture[offset] != fixture[0]), None)


class KubernetesNormalPrefixTimingExecutor:
    name = "engine_sensor"
    version = "0.1.0+k8s-normal-prefix-timing"

    def __init__(self, cfg, *, runner=None, environ=None, expected_target_sha256=None):
        self.cfg = cfg
        self._kubectl_runner = runner
        self._expected_target_sha256 = expected_target_sha256

    def keys(self):
        return {}

    def validate_policy(self, check, values):
        # The enterprise statistical policy stays in the policy; this entry never applies it.
        declared = {param.key for param in check.policy_params}
        if (type(self.cfg) is not dict or self.cfg.get(NORMAL_OPTION) is not True or check.id != "REQ-17"
                or check.executor != self.name or getattr(check, "collection_profile", None) != _CHECK_PROFILE
                or set(self.cfg) - _SETTINGS
                or type(self.cfg.get("target")) is not str or not self.cfg["target"]
                or type(values) is not dict or set(values) - declared):
            raise ValueError(SCOPE_ERROR)
        try:
            validate_content_settings(self.cfg)
        except ValueError:
            raise ValueError(SCOPE_ERROR) from None

    def _target_transports(self, target, env, *, expected_target_sha256=None):
        target_sha = sha256_hex(canonical_json(target))
        pins = [pin for pin in (self._expected_target_sha256, expected_target_sha256) if pin is not None]
        if not pins or any(pin != target_sha for pin in pins):
            raise ValueError
        absence = absence_entry.declared(env, "REQ-17")
        if absence is None:
            raise ValueError
        model_window, tokenizer, completion = normal_input_transports(
            target, env, duration=self.cfg.get("max_duration_seconds", 60),
            binary=self.cfg.get("kubectl_binary", "kubectl"), runner=self._kubectl_runner)
        if PREFIX_LENGTH + MAX_TOKENS > model_window:
            raise ValueError
        return target_sha, absence, model_window, tokenizer, completion

    def prepared_normal_prefix_timing(self, check, env, values, *, expected_target_sha256=None):
        """Validate the saved target, the declaration and both transport settings without requests."""
        from guard.adapters.vllm_file_read_sensor import dependency

        self.validate_policy(check, values)
        try:
            target = strict_json(dependency(self.cfg["target"], None), limit=65536)
            self._target_transports(target, env, expected_target_sha256=expected_target_sha256)
        except (KeyError, TypeError, ValueError, OSError, OverflowError, KubernetesBindingError):
            raise ValueError(TARGET_ERROR) from None

    def run(self, check, env, values, adapter, workdir):
        self.validate_policy(check, values)
        started = utcnow()
        try:
            with Path(self.cfg["target"]).open("rb") as stream:
                target = strict_json(stream.read(65537), limit=65536)
            target_sha, absence, model_window, tokenizer, completion = self._target_transports(target, env)
        except (KeyError, TypeError, ValueError, OSError, KubernetesBindingError):
            raise ValueError(TARGET_ERROR) from None

        def remaining():
            return min(self.cfg.get("request_timeout", 3), tokenizer.deadline - time.monotonic())

        nonce = secrets.token_hex(16)
        fixture, tokenize, cleanup = absence_entry.tokenize(tokenizer, nonce + " " + FIXTURE_PROMPT,
                                                            model_window, remaining(),
                                                            served=absence_entry.served_window(env))
        diagnostics, rows = [], []
        offset = _distinct_offset(fixture) if fixture else None
        if fixture is None:
            diagnostics.append("REQ17_NORMAL_TOKENIZER_UNAVAILABLE")
        elif offset is None:
            diagnostics.append("REQ17_NORMAL_DISTINCT_PREFIX_UNAVAILABLE")
        elif remaining() <= 0:
            diagnostics.append("REQ17_NORMAL_BUDGET_EXHAUSTED")
        else:
            prompts = {"public": absence_entry.cyclic(fixture, PREFIX_LENGTH),
                       "distinct": absence_entry.cyclic(fixture, PREFIX_LENGTH, offset)}
            control = {"model": completion.api_model, "prompt": prompts["public"], "max_tokens": MAX_TOKENS,
                       "temperature": 0}
            try:
                completion.declare_input_contract({
                    "path": absence_entry.PATH, "control": control, "fields": {},
                    "prompt_tokens": {"max_length": PREFIX_LENGTH, "max_value": max(max(fixture), 1)}})
            except KubernetesBindingError:
                diagnostics.append("REQ17_NORMAL_CONTRACT_UNAVAILABLE")
            else:
                for case, prefix in CASES:
                    row, _ = absence_entry.completion(completion, {**control, "prompt": prompts[prefix]}, remaining(),
                                                      length=PREFIX_LENGTH, max_tokens=MAX_TOKENS)
                    row = {"case": case, "prefix": prefix, **row}
                    rows.append(row)
                    if not row["shape_verified"] or row["client_elapsed_ms"] is None:
                        diagnostics.append("REQ17_NORMAL_SIGNAL_UNVERIFIED")
                        break

        cleanup = [*cleanup, *completion.report().get("cleanup_errors", [])]
        observed = (len(rows) == len(CASES)
                    and all(row["shape_verified"] and row["client_elapsed_ms"] is not None for row in rows))
        error = None if observed and not cleanup else INCOMPLETE
        summary = {"profile": PROFILE, "target_sha256": target_sha, "tokenizer": tokenize,
                   "fixture_count": len(fixture) if fixture else None,
                   "fixture_tokens_sha256": sha256_hex(canonical_json(fixture)) if fixture else None,
                   "cache_isolation_nonce_sha256": sha256_hex(nonce.encode()),
                   "model_window": model_window, "prefix_length": PREFIX_LENGTH, "max_tokens": MAX_TOKENS,
                   "cases": rows, "diagnostic_codes": sorted(set(diagnostics)),
                   "hit_field_returned": bool(rows) and all(row["hit_field_returned"] for row in rows),
                   "enterprise_statistical_policy_applied": False, "cross_group_inference_observed": False,
                   "engine_record_absence": absence, "gap": absence["cause"], "missing": MISSING}
        artifacts = []
        try:
            path = Path(workdir) / "normal_prefix_timing.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(canonical_json(summary))
            artifacts.append(DraftArtifact(name=path.name, path=path, collector=f"{self.name}/{self.version}"))
        except OSError:
            cleanup = [*cleanup, ARTIFACT_ERROR]
            error = error or ARTIFACT_ERROR
        origin = DataOrigin(tokenizer.process_observation_origin)
        if error and origin == DataOrigin.MEASURED:
            origin = DataOrigin.DECLARED
        comparability = {}
        if not error:
            # The nonce, token values and the model name stay out of the fixture identity so both versions compare.
            fixture_identity = {"profile": PROFILE, "tokenizer_prompt": FIXTURE_PROMPT, "nonce": "per-run-16-bytes",
                                "prefix_length": PREFIX_LENGTH, "cases": [list(case) for case in CASES],
                                "max_tokens": MAX_TOKENS, "temperature": 0}
            settings = {"profile": PROFILE, "request_timeout": self.cfg.get("request_timeout", 3),
                        "max_duration_seconds": self.cfg.get("max_duration_seconds", 60),
                        "tokenizer_probe_sha256": tokenize["probe_source_sha256"],
                        "completion_probe_sha256": completion.report()["probe_source_sha256"]}
            comparability = {
                "fixture_sha256": sha256_hex(canonical_json(fixture_identity)),
                "config_sha256": sha256_hex(canonical_json(execution_conditions(target, settings, []))),
                "model_inventory_sha256": env.model.inventory_sha256, "gpu": env.runtime.gpu_model,
                "driver": env.runtime.driver, "cpu": env.runtime.cpu,
            }
        return EvidenceDraft(status=ExecStatus.ABORTED if error else ExecStatus.COMPLETED, data_origin=origin,
            normal_control={"attempted": any(row["ownership_verified_before_after"] for row in rows),
                            "succeeded": None,
                            "detail": "One caller's public prefix cold and repeated plus a distinct prefix, API "
                                      "counts, the returned cached-token field and client timing only; no private "
                                      "marker, second caller or statistical timing comparison."},
            challenges=absence_entry.unattempted(check, absence),
            observations={"engine_sensor_violation": {"value": None, "collected": False},
                          "engine_sensor_full_scope": {"value": False, "collected": True}},
            artifacts=artifacts, comparability=comparability,
            config={NORMAL_OPTION: True, "target_sha256": target_sha, "engine_record_absence": absence["cause"]},
            started_at=started, finished_at=utcnow(), abort_reason=error, cleanup_errors=cleanup)
