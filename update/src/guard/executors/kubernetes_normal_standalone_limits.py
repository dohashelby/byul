"""REQ-18 reviewed normal path where the release declares its engine callback records absent.

2026-12-13 one-boot campaign instruction (NOT_RUN and ABORTED 0, the measure already taken for
REQ-19 applied to a release without the engine callback observer): when the release's engine
provider declares REQ-18's engine records absent (`engine_record_absence.declared`), this entry runs
only the pack's normal control, "A and B with different sampling limits, each processed on its own,
give their per-request state and normal output range", on the owned stock target:

- one `/tokenize` call for a fixed sentence (token IDs issued by the engine's own tokenizer),
- request A (sampling limit `max_tokens` 1) twice, then request B (`max_tokens` 4) twice, the same
  token-array prompt, temperature 0, one request in flight at a time (`/v1/completions`), recording
  the owned binding, the API-reported counts and finish reason, whether each request stayed within
  its own limit, and whether both repeats of one request returned the same output (a boolean only).

Which runner and slot served a request is not observable over HTTP: the active runner, the slot
reuse batch and B's internal limit state stay unobserved, every challenge step stays not attempted
with the declared cause, the full scope stays False and the violation observation uncollected. A
release without the declaration is refused before any request and keeps its callback slot cases.
"""
from pathlib import Path
import time

from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex
from guard.models.base import utcnow
from guard.runtime.bounded import strict_json
from guard.runtime.comparison import execution_conditions
from guard.runtime.kubernetes_http import INPUT_VALIDATION_PROFILE, KubernetesBindingError, KubernetesHTTP
from . import engine_record_absence as absence_entry
from .base import DraftArtifact, EvidenceDraft
from .content_common import validate_content_settings
from .kubernetes_normal_token_input import normal_input_transports

NORMAL_OPTION = "normal_standalone_limits_only"
PROFILE = "kubernetes-owned-normal-standalone-limits/1"
SCOPE_ERROR = "REQ18_NORMAL_LIMITS_SCOPE_INVALID"
TARGET_ERROR = "REQ18_NORMAL_LIMITS_TARGET_UNVERIFIED"
INCOMPLETE = "REQ18_NORMAL_LIMITS_OBSERVATION_INCOMPLETE"
ARTIFACT_ERROR = "REQ18_NORMAL_LIMITS_ARTIFACT_UNAVAILABLE"
_CHECK_PROFILE = "engine-sensor-slot-lifetime-v1"
FIXTURE_PROMPT = "byul standalone limit fixture: the quick brown fox jumps over the lazy dog."
PROMPT_LENGTH = 16
# (request, its own sampling limit) in send order; each request is repeated before the next one.
LIMITS = (("A", 1), ("B", 4))
REPEATS = 2
_SETTINGS = frozenset({NORMAL_OPTION, "target", "kubectl_binary", "request_timeout", "max_duration_seconds"})
# The pack's required branches this entry does not observe.
MISSING = ["active_runner_identity", "slot_replacement_lineage", "actual_sampler_argument",
           "state_and_output_comparison", "actual_backend_consumption"]


class KubernetesNormalStandaloneLimitsExecutor:
    name = "engine_sensor"
    version = "0.1.0+k8s-normal-standalone-limits"

    def __init__(self, cfg, *, runner=None, environ=None, expected_target_sha256=None):
        self.cfg = cfg
        self._kubectl_runner = runner
        self._expected_target_sha256 = expected_target_sha256

    def keys(self):
        return {}

    def validate_policy(self, check, values):
        if (type(self.cfg) is not dict or self.cfg.get(NORMAL_OPTION) is not True or check.id != "REQ-18"
                or check.executor != self.name or getattr(check, "collection_profile", None) != _CHECK_PROFILE
                or set(self.cfg) - _SETTINGS
                or type(self.cfg.get("target")) is not str or not self.cfg["target"]
                or type(values) is not dict or values or check.policy_params):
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
        absence = absence_entry.declared(env, "REQ-18")
        if absence is None:
            raise ValueError
        duration = self.cfg.get("max_duration_seconds", 60)
        binary = self.cfg.get("kubectl_binary", "kubectl")
        model_window, tokenizer, first = normal_input_transports(
            target, env, duration=duration, binary=binary, runner=self._kubectl_runner)
        if PROMPT_LENGTH + max(limit for _, limit in LIMITS) > model_window:
            raise ValueError
        # One input-validation transport per request: each declares its own control body and limit.
        transports = {LIMITS[0][0]: first}
        for request, _ in LIMITS[1:]:
            transport = KubernetesHTTP(target, env, duration=duration, binary=binary, runner=self._kubectl_runner,
                                       profile=INPUT_VALIDATION_PROFILE)
            transport.deadline = tokenizer.deadline
            transports[request] = transport
        return target_sha, absence, model_window, tokenizer, transports

    def prepared_normal_standalone_limits(self, check, env, values, *, expected_target_sha256=None):
        """Validate the saved target, the declaration and every transport setting without requests."""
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
            target_sha, absence, model_window, tokenizer, transports = self._target_transports(target, env)
        except (KeyError, TypeError, ValueError, OSError, KubernetesBindingError):
            raise ValueError(TARGET_ERROR) from None

        def remaining():
            return min(self.cfg.get("request_timeout", 3), tokenizer.deadline - time.monotonic())

        fixture, tokenize, cleanup = absence_entry.tokenize(tokenizer, FIXTURE_PROMPT, model_window, remaining(),
                                                            served=absence_entry.served_window(env))
        diagnostics, cases = [], []
        if fixture is None:
            diagnostics.append("REQ18_NORMAL_TOKENIZER_UNAVAILABLE")
        elif remaining() <= 0:
            diagnostics.append("REQ18_NORMAL_BUDGET_EXHAUSTED")
        else:
            prompt = absence_entry.cyclic(fixture, PROMPT_LENGTH)
            for request, limit in LIMITS:
                transport = transports[request]
                control = {"model": transport.api_model, "prompt": prompt, "max_tokens": limit, "temperature": 0}
                try:
                    transport.declare_input_contract({"path": absence_entry.PATH, "control": control,
                                                      "fields": {}, "prompt_tokens": None})
                except KubernetesBindingError:
                    diagnostics.append("REQ18_NORMAL_CONTRACT_UNAVAILABLE")
                    break
                repeats, outputs = [], []
                for _ in range(REPEATS):
                    row, output = absence_entry.completion(transport, control, remaining(),
                                                           length=PROMPT_LENGTH, max_tokens=limit)
                    # Within its own limit: the API-reported count against this request's max_tokens (a fact only).
                    count = row["api_completion_tokens"]
                    row["limit_respected"] = count <= limit if type(count) is int else None
                    repeats.append(row)
                    outputs.append(output)
                complete = all(row["shape_verified"] and row["ownership_verified_before_after"] for row in repeats)
                cases.append({"request": request, "max_tokens": limit, "repeats": repeats, "shape_verified": complete,
                              # Output text stays out of the evidence; only its equality is kept.
                              "repeat_output_equal": (outputs[0] == outputs[1]) if complete else None})
                if not complete:
                    diagnostics.append("REQ18_NORMAL_LIMIT_UNVERIFIED")
                    break

        cleanup = [*cleanup, *(item for transport in transports.values()
                               for item in transport.report().get("cleanup_errors", []))]
        observed = len(cases) == len(LIMITS) and all(case["shape_verified"] for case in cases)
        if observed and any(case["repeat_output_equal"] is False for case in cases):
            diagnostics.append("REQ18_NORMAL_REPEAT_OUTPUT_DIFFERS")
        error = None if observed and not cleanup else INCOMPLETE
        summary = {"profile": PROFILE, "target_sha256": target_sha, "tokenizer": tokenize,
                   "fixture_count": len(fixture) if fixture else None,
                   "fixture_tokens_sha256": sha256_hex(canonical_json(fixture)) if fixture else None,
                   "model_window": model_window, "prompt_length": PROMPT_LENGTH,
                   "limits": [{"request": request, "max_tokens": limit} for request, limit in LIMITS],
                   "repeats": REPEATS, "cases": cases, "diagnostic_codes": sorted(set(diagnostics)),
                   "runner_or_slot_observed": False, "slot_reuse_batch_attempted": False,
                   "engine_record_absence": absence, "gap": absence["cause"], "missing": MISSING}
        artifacts = []
        try:
            path = Path(workdir) / "normal_standalone_limits.json"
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
            # Token values and the model name stay out of the fixture identity so both versions compare.
            fixture_identity = {"profile": PROFILE, "tokenizer_prompt": FIXTURE_PROMPT, "prompt_length": PROMPT_LENGTH,
                                "limits": [list(item) for item in LIMITS], "repeats": REPEATS, "temperature": 0}
            settings = {"profile": PROFILE, "request_timeout": self.cfg.get("request_timeout", 3),
                        "max_duration_seconds": self.cfg.get("max_duration_seconds", 60),
                        "tokenizer_probe_sha256": tokenize["probe_source_sha256"],
                        "completion_probe_sha256": transports[LIMITS[0][0]].report()["probe_source_sha256"]}
            comparability = {
                "fixture_sha256": sha256_hex(canonical_json(fixture_identity)),
                "config_sha256": sha256_hex(canonical_json(execution_conditions(target, settings, []))),
                "model_inventory_sha256": env.model.inventory_sha256, "gpu": env.runtime.gpu_model,
                "driver": env.runtime.driver, "cpu": env.runtime.cpu,
            }
        return EvidenceDraft(status=ExecStatus.ABORTED if error else ExecStatus.COMPLETED, data_origin=origin,
            normal_control={"attempted": any(row["ownership_verified_before_after"]
                                             for case in cases for row in case["repeats"]),
                            "succeeded": None,
                            "detail": "Two standalone requests with different max_tokens limits, API counts and "
                                      "finish reasons only; the serving runner, slot and internal limit state "
                                      "are not observed."},
            challenges=absence_entry.unattempted(check, absence),
            observations={"engine_sensor_violation": {"value": None, "collected": False},
                          "engine_sensor_full_scope": {"value": False, "collected": True}},
            artifacts=artifacts, comparability=comparability,
            config={NORMAL_OPTION: True, "target_sha256": target_sha, "engine_record_absence": absence["cause"]},
            started_at=started, finished_at=utcnow(), abort_reason=error, cleanup_errors=cleanup)
