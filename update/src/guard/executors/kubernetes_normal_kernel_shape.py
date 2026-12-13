"""REQ-19 reviewed normal path on the stock target: valid-length completions, API facts only.

2026-12-04 user decision "lab 전용 점검을 기본 대상에서 연다" opens REQ-19 on the stock
target. Its full-scope path reads a re-qualified kernel-boundary producer that is not
registered yet, so this entry collects only what really runs on the stock target
(precedent: REQ-20 `normal_graph_capture_only`):

- one `/tokenize` call for a fixed sentence (token IDs issued by the engine's own tokenizer),
- for every fixed prompt length inside the model window, two identical `/v1/completions`
  requests whose token-array prompt is that many tokenizer-issued IDs (`max_tokens` 1,
  temperature 0), recording the owned binding, the API-reported prompt/completion counts
  and whether both repeats returned the same output (as a boolean only).

The prompts stay inside the valid range, so no challenge step is attempted. API response
counts do not show which kernel ran, its buffer bounds or initialization: the full scope
stays False and the violation observation uncollected, so the pack judge withholds PASS.

A release whose engine provider declares REQ-19's engine records absent (2026-12-13, one-boot
campaign; `engine_record_absence.declared`) runs the same requests; its summary gap and every
unattempted challenge step carry that declared cause instead of the unregistered-producer gap.
Without a declaration the output is unchanged.
"""
from pathlib import Path
import time

from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex
from guard.models.base import utcnow
from guard.runtime.bounded import strict_json
from guard.runtime.comparison import execution_conditions
from guard.runtime.kubernetes_http import KubernetesBindingError
from . import engine_record_absence as absence_entry
from .base import DraftArtifact, EvidenceDraft
from .content_common import control_state, validate_content_settings
from .kubernetes_normal_reused_token import _bound_exchange
from .kubernetes_normal_token_input import _normal_exchange, normal_input_transports

NORMAL_OPTION = "normal_kernel_shape_only"
PROFILE = "kubernetes-owned-normal-kernel-shape/1"
SCOPE_ERROR = "REQ19_NORMAL_SHAPE_SCOPE_INVALID"
TARGET_ERROR = "REQ19_NORMAL_SHAPE_TARGET_UNVERIFIED"
INCOMPLETE = "REQ19_NORMAL_SHAPE_OBSERVATION_INCOMPLETE"
ARTIFACT_ERROR = "REQ19_NORMAL_SHAPE_ARTIFACT_UNAVAILABLE"
# Recorded until a reviewed GPU qualification registers the kernel-boundary producer.
PRODUCER_GAP = "REQ19_KERNEL_BOUNDARY_PRODUCER_UNREGISTERED"
_CHECK_PROFILE = "engine-sensor-kernel-bounds-v1"
PATH = "/v1/completions"
_LABEL = "func|POST_" + PATH
# A fixed sentence; its token IDs are repeated cyclically to reach each length.
FIXTURE_PROMPT = "byul kernel shape fixture: the quick brown fox jumps over the lazy dog."
# Valid lengths around common block sizes (16, 32); all must fit inside the model window.
LENGTHS = (1, 15, 16, 17, 31, 32, 33)
REPEATS = 2
_SETTINGS = frozenset({NORMAL_OPTION, "target", "kubectl_binary", "request_timeout", "max_duration_seconds"})
# The pack's required branches this entry cannot observe on the stock target.
MISSING = ["active_kernel_dtype_shape_identity", "buffer_bounds_and_initialization", "length_boundary_and_padding_variants",
           "error_guard_output_comparison", "reference_implementation_control"]


def _prompt(fixture, length):
    return [fixture[index % len(fixture)] for index in range(length)]


class KubernetesNormalKernelShapeExecutor:
    name = "engine_sensor"
    version = "0.1.0+k8s-normal-kernel-shape"

    def __init__(self, cfg, *, runner=None, environ=None, expected_target_sha256=None):
        self.cfg = cfg
        self._kubectl_runner = runner
        self._expected_target_sha256 = expected_target_sha256

    def keys(self):
        return {}

    def validate_policy(self, check, values):
        if (type(self.cfg) is not dict or self.cfg.get(NORMAL_OPTION) is not True or check.id != "REQ-19"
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
        model_window, tokenizer, completion = normal_input_transports(
            target, env, duration=self.cfg.get("max_duration_seconds", 60),
            binary=self.cfg.get("kubectl_binary", "kubectl"), runner=self._kubectl_runner)
        if max(LENGTHS) + 1 > model_window:
            raise ValueError
        return target_sha, model_window, tokenizer, completion

    def prepared_normal_kernel_shape(self, check, env, values, *, expected_target_sha256=None):
        """Validate the saved target and both transport settings without building requests."""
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
            target_sha, model_window, tokenizer, completion = self._target_transports(target, env)
        except (KeyError, TypeError, ValueError, OSError, KubernetesBindingError):
            raise ValueError(TARGET_ERROR) from None

        def remaining():
            return min(self.cfg.get("request_timeout", 3), tokenizer.deadline - time.monotonic())

        tokenize_body = {"model": tokenizer.api_model, "prompt": FIXTURE_PROMPT, "add_special_tokens": False,
                         "return_token_strs": False}
        _, document, tokenize, cleanup = _normal_exchange(tokenizer, "/tokenize", "tokenize-A", tokenize_body, remaining())
        fixture = document.get("tokens") if document else None
        tokenized = (type(fixture) is list and 1 <= len(fixture) <= 256
                     and type(document.get("count")) is int and document["count"] == len(fixture)
                     and type(document.get("max_model_len")) is int and document["max_model_len"] == model_window
                     and all(type(value) is int and 0 <= value < 2**31 for value in fixture))
        diagnostics, cases = [], []
        if not tokenized:
            diagnostics.append("REQ19_NORMAL_TOKENIZER_UNAVAILABLE")
        elif remaining() <= 0:
            diagnostics.append("REQ19_NORMAL_BUDGET_EXHAUSTED")
        else:
            control = {"model": completion.api_model, "prompt": _prompt(fixture, LENGTHS[0]),
                       "max_tokens": 1, "temperature": 0}
            try:
                completion.declare_input_contract({
                    "path": PATH, "control": control, "fields": {},
                    "prompt_tokens": {"max_length": max(LENGTHS), "max_value": max(max(fixture), 1)}})
            except KubernetesBindingError:
                diagnostics.append("REQ19_NORMAL_CONTRACT_UNAVAILABLE")
            else:
                for length in LENGTHS:
                    body = {**control, "prompt": _prompt(fixture, length)}
                    repeats, outputs = [], []
                    for _ in range(REPEATS):
                        response, summary = _bound_exchange(completion, PATH, _LABEL, dict(body), remaining())
                        state = (control_state(response, completion.api_model, PATH)
                                 if response is not None else "no_response")
                        usage = output = None
                        if state == "pass":
                            try:
                                parsed = strict_json(response["body"].encode(), limit=131072)
                                usage = parsed["usage"]
                                choices = parsed["choices"]
                                output = choices[0]["text"] if len(choices) == 1 else None
                            except (AttributeError, KeyError, TypeError, ValueError, UnicodeError, RecursionError):
                                state = "no_response"
                        shape = (state == "pass" and type(output) is str and usage["prompt_tokens"] == length
                                 and usage["completion_tokens"] == 1 and usage["total_tokens"] == length + 1)
                        outputs.append(output if shape else None)
                        repeats.append({**summary, "control_state": state,
                                        "api_prompt_tokens": usage["prompt_tokens"] if usage else None,
                                        "api_completion_tokens": usage["completion_tokens"] if usage else None,
                                        "shape_verified": shape})
                    complete = all(row["shape_verified"] and row["ownership_verified_before_after"] for row in repeats)
                    cases.append({"prompt_length": length, "request_body_sha256": sha256_hex(canonical_json(body)),
                                  "repeats": repeats, "shape_verified": complete,
                                  # Output text stays out of the evidence; only its equality is kept.
                                  "repeat_output_equal": (outputs[0] == outputs[1]) if complete else None})
                    if not complete:
                        diagnostics.append("REQ19_NORMAL_SHAPE_UNVERIFIED")
                        break

        cleanup = [*cleanup, *completion.report().get("cleanup_errors", [])]
        observed = len(cases) == len(LENGTHS) and all(case["shape_verified"] for case in cases)
        if observed and any(case["repeat_output_equal"] is False for case in cases):
            diagnostics.append("REQ19_NORMAL_REPEAT_OUTPUT_DIFFERS")
        error = None if observed and not cleanup else INCOMPLETE
        # Provider data only (2026-12-13): present for a release that declares the engine records absent.
        absence = absence_entry.declared(env, check.id)
        summary = {"profile": PROFILE, "target_sha256": target_sha, "tokenizer": tokenize,
                   "fixture_count": len(fixture) if tokenized else None,
                   "fixture_tokens_sha256": sha256_hex(canonical_json(fixture)) if tokenized else None,
                   "model_window": model_window, "lengths": list(LENGTHS), "repeats": REPEATS,
                   "cases": cases, "diagnostic_codes": sorted(set(diagnostics)),
                   "kernel_boundary_observed": False,
                   "gap": absence["cause"] if absence is not None else PRODUCER_GAP, "missing": MISSING}
        if absence is not None:
            summary["engine_record_absence"] = absence
        artifacts = []
        try:
            path = Path(workdir) / "normal_kernel_shape.json"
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
            fixture_identity = {"profile": PROFILE, "tokenizer_prompt": FIXTURE_PROMPT, "lengths": list(LENGTHS),
                                "repeats": REPEATS, "max_tokens": 1, "temperature": 0}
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
            normal_control={"attempted": any(row["ownership_verified_before_after"]
                                             for case in cases for row in case["repeats"]),
                            "succeeded": None,
                            "detail": "Valid-length token-array completions only; API response counts do not show "
                                      "the active kernel, its buffer bounds or a reference-implementation match."},
            challenges=(absence_entry.unattempted(check, absence) if absence is not None
                        else [{"step": step, "attempted": False} for step in check.challenge_steps]),
            observations={"engine_sensor_violation": {"value": None, "collected": False},
                          "engine_sensor_full_scope": {"value": False, "collected": True}},
            artifacts=artifacts, comparability=comparability,
            config={NORMAL_OPTION: True, "target_sha256": target_sha,
                    **({"engine_record_absence": absence["cause"]} if absence is not None else {})},
            started_at=started, finished_at=utcnow(), abort_reason=error, cleanup_errors=cleanup)
