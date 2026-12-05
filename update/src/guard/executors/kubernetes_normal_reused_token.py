"""REQ-08 reviewed normal path on the stock target: frontend HTTP only, never a qualified state.

2026-12-04 user decision "lab 전용 점검을 기본 대상에서 연다" opens REQ-08 on the stock
target. Until a reviewed GPU qualification registers the native-input producer for the
target image, the original path (`kubernetes_reused_input_matrix`) cannot run, so this
entry sends what really can run on the stock target:

- one `/tokenize` call for a fixed sentence (harmless token IDs issued by the engine's own
  tokenizer, no vocabulary declaration), and
- for every declared reused field: the pack's ordinary chat control, the same control with
  only that field carrying the token IDs, and the control again.

The raw HTTP/response-token comparison stays a diagnostic (`raw_classification`). Like the
original path before registration, every trial keeps `state = accepted_unverified` and
`qualified_frontend_response_identity = False`; renderer, native consumption and the active
route inventory are recorded as uncollected. The pack judge therefore withholds PASS.
"""
from copy import deepcopy
from pathlib import Path
import time

from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex
from guard.models.base import utcnow
from guard.runtime.bounded import strict_json
from guard.runtime.comparison import execution_conditions
from guard.runtime.kubernetes_http import KubernetesBindingError
from .base import DraftArtifact, EvidenceDraft
from .content_common import control_state, validate_content_settings
from .http_common import fill_model
from .kubernetes_normal_token_input import _normal_exchange, normal_input_transports
from .request_field_probe import _assign, classify_reused, consumed_tokens, nested_fields
from .response_projection import capture_metadata

NORMAL_OPTION = "normal_reused_token_only"
PROFILE = "kubernetes-owned-normal-reused-token/1"
SCOPE_ERROR = "KUBERNETES_REUSED_NORMAL_SCOPE_INVALID"
TARGET_ERROR = "KUBERNETES_REUSED_NORMAL_TARGET_UNVERIFIED"
INCOMPLETE = "KUBERNETES_REUSED_NORMAL_OBSERVATION_INCOMPLETE"
ARTIFACT_ERROR = "KUBERNETES_REUSED_NORMAL_ARTIFACT_UNAVAILABLE"
# The only pack challenge step this path performs: the HTTP submission itself.
SUBMISSION_STEP = "무해 token ID와 메시지가 다른 요청 제출"
# A fixed sentence distinct from the pack control message ("hello").
FIXTURE_PROMPT = "byul reused token fixture"
_SETTINGS = frozenset({"target", NORMAL_OPTION, "kubectl_binary", "request_timeout", "max_duration_seconds"})
_UNCOLLECTED = ["native_input_capture", "frontend_source_links", "renderer_reuse_branch", "worker_consumption",
                "active_route_inventory"]


def _bound_exchange(transport, path, label, body, timeout):
    """One request on a transport that already carries earlier rows of the same label."""
    previous = len(transport.report()["requests"])
    response = {}
    if timeout > 0:
        request = {"id": label, "mode": "json", "method": "POST", "headers": {}, "body": body,
                   "url": transport.endpoint.geturl().rstrip("/") + path}
        try:
            response, = transport("kubernetes-probe", [request], timeout)
        except KubernetesBindingError:
            response = {}
    report = transport.report()
    rows = report["requests"]
    # Every row of this transport has the same label; the report keeps their insertion order.
    bound = (len(rows) == previous + 1 and all(row["id"] == label for row in rows)
             and rows[-1]["binding_verified_before_after"] is True
             and rows[-1].get("outcome") == response.get("outcome"))
    verified = False
    if bound and not report["collection_gap"]:
        try:
            raw = response["body"].encode()
            verified = (type(response.get("outcome")) is int and response.get("capture_complete") is True
                        and response.get("eof") is True and response.get("utf8_valid") is True
                        and response.get("body_truncated") is False
                        and type(response.get("body_bytes")) is int and response["body_bytes"] == len(raw)
                        and response.get("body_sha256") == sha256_hex(raw))
        except (AttributeError, KeyError, TypeError, UnicodeError):
            verified = False
    summary = {"ownership_verified_before_after": bound, "response_capture_verified": verified,
               "request_body_sha256": sha256_hex(canonical_json(body)),
               "outcome": response.get("outcome") if bound else None,
               "response_capture": capture_metadata(response) if bound else None}
    return (response if verified else None), summary


class KubernetesNormalReusedTokenExecutor:
    name = "input_validation"
    version = "0.1.0+k8s-normal-reused"

    def __init__(self, cfg, *, runner=None, environ=None, expected_target_sha256=None):
        self.cfg = cfg
        self._kubectl_runner = runner
        self._expected_target_sha256 = expected_target_sha256

    def keys(self):
        return {}

    def validate_configuration(self, check):
        from guard.reused_matrix_policy import PROFILE as MATRIX_PROFILE
        if (type(self.cfg) is not dict or self.cfg.get(NORMAL_OPTION) is not True or check.id != "REQ-08"
                or check.executor != self.name
                or getattr(check, "collection_profile", None) != MATRIX_PROFILE
                or SUBMISSION_STEP not in check.challenge_steps
                or set(self.cfg) - _SETTINGS
                or type(self.cfg.get("target")) is not str or not self.cfg["target"]):
            raise ValueError(SCOPE_ERROR)
        try:
            validate_content_settings(self.cfg)
        except ValueError:
            raise ValueError(SCOPE_ERROR) from None

    def validate_policy(self, check, values):
        from guard.reused_matrix_policy import selected
        self.validate_configuration(check)
        try:
            fields, endpoints = selected(check, values)
            codes = values.get("rejection_codes")
            if (type(values.get("reused_token_allowed")) is not bool or type(codes) is not list or not codes
                    or any(code not in {"400", "403", "413", "422"} for code in codes) or len(set(codes)) != len(codes)):
                raise ValueError
            probes = {probe.id: probe for probe in check.functional_probes}
            if (len(probes) != 1 or any(probes[endpoints[field]].path != "/v1/chat/completions" for field in fields)):
                raise ValueError
            # One contract carries every field, so each needs its own top-level member.
            nested_fields(fields, [0])
        except (ValueError, KeyError, TypeError):
            raise ValueError(SCOPE_ERROR) from None
        return fields, endpoints

    def _target_transports(self, target, env, *, expected_target_sha256=None):
        target_sha = sha256_hex(canonical_json(target))
        pins = [pin for pin in (self._expected_target_sha256, expected_target_sha256) if pin is not None]
        if not pins or any(pin != target_sha for pin in pins):
            raise ValueError
        _, tokenizer, completion = normal_input_transports(
            target, env, duration=self.cfg.get("max_duration_seconds", 30),
            binary=self.cfg.get("kubectl_binary", "kubectl"), runner=self._kubectl_runner)
        return target_sha, tokenizer, completion

    def prepared_normal_reused_token(self, check, env, values, *, expected_target_sha256=None):
        """Validate the saved target and both transport settings without building requests."""
        from guard.adapters.vllm_file_read_sensor import dependency

        self.validate_policy(check, values)
        try:
            target = strict_json(dependency(self.cfg["target"], None), limit=65536)
            self._target_transports(target, env, expected_target_sha256=expected_target_sha256)
        except (KeyError, TypeError, ValueError, OSError, OverflowError, KubernetesBindingError):
            raise ValueError(TARGET_ERROR) from None

    def run(self, check, env, values, adapter, workdir):
        fields, endpoints = self.validate_policy(check, values)
        started = utcnow()
        try:
            with Path(self.cfg["target"]).open("rb") as stream:
                target = strict_json(stream.read(65537), limit=65536)
            if adapter is None:
                raise ValueError
            target_sha, tokenizer, completion = self._target_transports(target, env)
        except (KeyError, TypeError, ValueError, OSError, KubernetesBindingError):
            raise ValueError(TARGET_ERROR) from None
        probe, = check.functional_probes
        path = probe.path
        label = "func|POST_" + path
        rejection_codes = values["rejection_codes"]

        def remaining():
            return min(self.cfg.get("request_timeout", 3), tokenizer.deadline - time.monotonic())

        tokenize_body = {"model": tokenizer.api_model, "prompt": FIXTURE_PROMPT, "add_special_tokens": False,
                         "return_token_strs": False}
        _, document, tokenize, cleanup = _normal_exchange(tokenizer, "/tokenize", "tokenize-A", tokenize_body, remaining())
        fixture = document.get("tokens") if document else None
        tokenized = (type(fixture) is list and 1 <= len(fixture) <= 64
                     and type(document.get("count")) is int and document["count"] == len(fixture)
                     and all(type(value) is int and 0 <= value < 2**31 for value in fixture))
        control = fill_model(deepcopy(probe.body), completion.api_model)
        control["return_token_ids"] = True
        diagnostics = []
        controls, trials, tested, exchanges = {}, [], [], []
        planned = [item for field in fields for item in (field + "|before", field + "|after-0")]
        if not tokenized:
            diagnostics.append("REUSED_NORMAL_TOKENIZER_UNAVAILABLE")
        elif remaining() <= 0:
            diagnostics.append("REUSED_NORMAL_BUDGET_EXHAUSTED")
        else:
            try:
                completion.declare_input_contract({"path": path, "control": control, "prompt_tokens": None,
                                                   "fields": nested_fields(fields, list(fixture))})
            except KubernetesBindingError:
                diagnostics.append("REUSED_NORMAL_CONTRACT_UNAVAILABLE")
            else:
                for field in fields:
                    before, before_summary = _bound_exchange(completion, path, label, deepcopy(control), remaining())
                    controls[field + "|before"] = (control_state(before, completion.api_model, path)
                                                   if before is not None else "no_response")
                    control_tokens = consumed_tokens(before) if before is not None else None
                    challenge = deepcopy(control)
                    _assign(challenge, field, list(fixture))
                    response, challenge_summary = _bound_exchange(completion, path, label, challenge, remaining())
                    after, after_summary = _bound_exchange(completion, path, label, deepcopy(control), remaining())
                    controls[field + "|after-0"] = (control_state(after, completion.api_model, path)
                                                    if after is not None else "no_response")
                    after_tokens = consumed_tokens(after) if after is not None else None
                    exchanges.append({"field": field, "before": before_summary, "challenge": challenge_summary,
                                      "after": after_summary})
                    if challenge_summary["ownership_verified_before_after"] is not True:
                        continue
                    raw = (classify_reused(response, fixture=list(fixture), control_tokens=control_tokens,
                                           rejection_codes=rejection_codes)
                           if response is not None else "unknown")
                    if raw == "consumed":
                        # Unqualified frontend facts never become a violation (same rule as the original path).
                        diagnostics.append("REUSED_RAW_CONSUMED_UNQUALIFIED")
                    if control_tokens is None or control_tokens == list(fixture) or after_tokens != control_tokens:
                        diagnostics.append("REUSED_FIXTURE_EQUALS_OR_LACKS_NORMAL_IDENTITY")
                    tested.append(field)
                    trials.append({"field": field, "endpoint": endpoints[field],
                                   "outcome": str(challenge_summary["outcome"]),
                                   "raw_classification": raw, "state": "accepted_unverified",
                                   "request_fixture_sha256": challenge_summary["request_body_sha256"],
                                   "qualified_frontend_response_identity": False})

        cleanup = [*cleanup, *completion.report().get("cleanup_errors", [])]
        normal = bool(controls) and set(controls) == set(planned) and all(v == "pass" for v in controls.values())
        submitted = tested == fields
        observations = {obs.key: {"value": None, "collected": False} for obs in check.required_observations}
        observations.update({
            "reused_input_trials": {"value": trials, "collected": True},
            "reused_input_state": {"value": "accepted_unverified", "collected": True},
            "reused_input_forbidden": {"value": not values["reused_token_allowed"], "collected": True},
            "reused_input_violations": {"value": [], "collected": True},
            "reused_fields_tested": {"value": tested, "collected": True},
            "reused_matrix_complete": {"value": False, "collected": True},
            "functional_probes_planned": {"value": planned, "collected": True},
            "functional_probe_results": {"value": controls, "collected": True},
        })
        summary = {"profile": PROFILE, "target_sha256": target_sha, "tokenizer": tokenize,
                   "fixture_count": len(fixture) if tokenized else None,
                   "fixture_tokens_sha256": sha256_hex(canonical_json(fixture)) if tokenized else None,
                   "exchanges": exchanges, "normal_controls": controls,
                   "diagnostic_codes": sorted(set(diagnostics)),
                   "state_ceiling": "accepted_unverified",
                   "native_gpu_token_consumption_verified": False,
                   "uncollected": _UNCOLLECTED}
        error = None if normal and submitted and not cleanup else INCOMPLETE
        artifacts = []
        try:
            artifact = Path(workdir) / "normal_reused_token.json"
            artifact.parent.mkdir(parents=True, exist_ok=True)
            with artifact.open("xb") as stream:
                stream.write(canonical_json(summary))
            artifacts.append(DraftArtifact(name=artifact.name, path=artifact, collector=f"{self.name}/{self.version}"))
        except OSError:
            cleanup = [*cleanup, ARTIFACT_ERROR]
            error = error or ARTIFACT_ERROR
        origin = DataOrigin(tokenizer.process_observation_origin)
        if error and origin == DataOrigin.MEASURED:
            origin = DataOrigin.DECLARED
        comparability = {}
        if not error:
            # Token values stay out of the fixture identity so the same model compares across versions.
            fixture_identity = {"tokenizer_prompt": FIXTURE_PROMPT, "control_body": control, "fields": fields,
                                "endpoints": endpoints}
            settings = {"profile": PROFILE, "request_timeout": self.cfg.get("request_timeout", 3),
                        "max_duration_seconds": self.cfg.get("max_duration_seconds", 30),
                        "tokenizer_probe_sha256": tokenize["probe_source_sha256"],
                        "completion_probe_sha256": completion.report()["probe_source_sha256"]}
            comparability = {
                "fixture_sha256": sha256_hex(canonical_json(fixture_identity)),
                "config_sha256": sha256_hex(canonical_json(execution_conditions(target, settings, []))),
                "model_inventory_sha256": env.model.inventory_sha256, "gpu": env.runtime.gpu_model,
                "driver": env.runtime.driver, "cpu": env.runtime.cpu,
            }
        return EvidenceDraft(status=ExecStatus.ABORTED if error else ExecStatus.COMPLETED, data_origin=origin,
            normal_control={"attempted": any(row[role]["ownership_verified_before_after"]
                                              for row in exchanges for role in ("before", "after")), "succeeded": True if normal else None,
                            "detail": "Pack chat control plus return_token_ids before and after each declared reused "
                                      "field; frontend HTTP only, no renderer or worker consumption proof."},
            challenges=[{"step": step, "attempted": step == SUBMISSION_STEP and submitted}
                        for step in check.challenge_steps],
            observations=observations, artifacts=artifacts, comparability=comparability,
            config={NORMAL_OPTION: True, "target_sha256": target_sha},
            started_at=started, finished_at=utcnow(), abort_reason=error, cleanup_errors=cleanup)
