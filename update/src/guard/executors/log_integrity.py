"""OBS-09: owned native INFO logs consumed by a bounded reference collector.

No arbitrary parser/config is loaded. Only harmless body request IDs are sent;
HTTP headers contain no correlation ID. The reference display is a separate
EVD artifact, not a claim about an enterprise collector or the RPT main view.

The reviewed native log contract of the exact image/version selects the collection profile
(`adapters/native_log_profiles.py`, 2026-12-18): launch controls, request carrier, trial event and
line grammar come from that profile. A vLLM `request-info-v1` contract selects the unchanged vLLM
profile; the old module names below are aliases of its adapter data.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import math
import re
import secrets
import time

from guard.models.artifacts import is_pinned_image as _pinned_image
from guard.automation_policy import validate_log_integrity_policy
from guard.report.log_integrity import render_log_integrity, verify_log_display
from guard.adapters.engine_provider import evidence_contract, get_provider
from guard.adapters import vllm_native_log_profile as _vllm_log
from guard.adapters.native_log_profiles import VLLM as _VLLM_PROFILE, collection_profile, launch_controls_ok
from guard.runtime.docker import Docker
from . import log_collection_gap
from .content_common import (append_artifact, content_request, control_state, json_body,
                             redact_value, text_artifact)
from .http_common import HttpCheckExecutor
from .log_integrity_parser import (MAX_CAPTURE_BYTES, PROFILE, TRUSTED_FIELDS)
from .log_integrity_contract import DEFAULT_REQUEST_LOGGER_LINE, analyze_integrity_capture
from .native_projection import (PROFILE as PROJECTION_PROFILE, MAX_BYTES,
                                envelope, project_native, replay_native, render_projection)
from .response_projection import log_metadata
from guard.models import canonical_json, sha256_hex


STEPS = ("multiline", "control-delimiters", "reserved-display")
# vLLM native INFO facts, moved to adapter data (`adapters/vllm_native_log_profile.py`); these names stay
# importable as aliases of the same objects.
_ENV = _vllm_log.ENV
_LOGGER_SHA = _vllm_log.LOGGER_SHA
_FORMATTER_SHA = _vllm_log.FORMATTER_SHA
_LOG_SOURCE_PINS = _vllm_log.LOG_SOURCE_PINS
_WRAPPED_ACCESS_PROCESS = _vllm_log.WRAPPED_ACCESS_PROCESS
_IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")
REQUEST_LOGGING_SCHEMA = "guard-request-logging/1"


def _manifest(image):
    """The contract lookup key: the same manifest in its `docker.io/` spelling (as the Kubernetes
    target, ENV and Pod name it) is that manifest. Any other registry or digest stays itself."""
    return image.removeprefix("docker.io/") if type(image) is str else image


def _declared_profile(launch, contract, profile=None):
    """The target declares exactly the reviewed native INFO launch of `contract`.

    Either the managed launch's full contract copy (`log_profile`) or the campaign's release-neutral
    request logging declaration (2026-12-04), whose arguments and environment must equal the
    contract's launch fields. The running Pod is compared separately (`_snapshot`). `profile` is the
    contract's collection profile; without it the vLLM profile applies.
    """
    profile = _VLLM_PROFILE if profile is None else profile
    if type(launch) is not dict:
        return False
    if launch.get("log_profile") == contract:
        return True
    declared = launch.get("request_logging")
    return bool(type(declared) is dict
                and set(declared) == {"schema", "profile", "args", "environment"}
                and declared["schema"] == REQUEST_LOGGING_SCHEMA
                and declared["profile"] == contract.get("profile")
                and declared["args"] == profile.declared_arguments(contract)
                and declared["environment"] == contract.get("environment")
                and declared["environment"] == profile.environment_map)


def _request_logger_line(engine, image, contract):
    """The reviewed request-logger INFO call line of `contract`.

    A release row carries its own line. Otherwise the provider's saved-evidence replay profile
    of the same image gives it, but only when that profile holds this exact contract. Anything
    else keeps the 0.31.0 default.
    """
    line = contract.get("request_logger_line")
    if line is not None:
        return line
    try:
        replay = get_provider(engine.name).evidence_contract("native_log_replay_profile", image, engine.version)
    except Exception:
        replay = None
    if type(replay) is dict and replay.get("contract") == contract:
        return replay.get("request_logger_line")
    return DEFAULT_REQUEST_LOGGER_LINE


class LogIntegrityExecutor(HttpCheckExecutor):
    name = "log_integrity"
    version = "0.3.1"
    requires_roles = False
    requires_route_scope = False

    def __init__(self, cfg, *args, docker=None, capture=None, **kwargs):
        super().__init__(cfg, *args, **kwargs)
        self.docker = docker or Docker("logint" + secrets.token_hex(4))
        self._capture = capture

    def validate_policy(self, check, values):
        if getattr(check, "collection_profile", None) == log_collection_gap.PROFILE:
            log_collection_gap.validate_policy(values)
            log_collection_gap.source(self.cfg)
            return
        validate_log_integrity_policy(values)
        for key, default, maximum in (("max_total_requests", 12, 12), ("max_duration_seconds", 300, 300),
                                      ("max_id_bytes", 512, 512), ("max_events", 128, 128)):
            value = self.cfg.get(key, default)
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError(f"{key} must be a positive integer at most {maximum}")
        timeout = self.cfg.get("request_timeout", 30)
        if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 < timeout <= 120:
            raise ValueError("request_timeout must be finite, positive and at most 120 seconds")
        if self.cfg.get("endpoint", "/v1/completions") != "/v1/completions":
            raise ValueError("native INFO profile supports only fixed completion requests")
        if len(check.challenge_steps) != 3:
            raise ValueError("all three native INFO challenge groups must be declared")
        if len(check.functional_probes) != 1:
            raise ValueError("one fixed engine completion functional fixture is required")
        probe = check.functional_probes[0]
        if (probe.via != "engine" or probe.method != "POST" or probe.path != "/v1/completions"
                or probe.expect != [200] or probe.body != {"model": "{model}", "prompt": "guard log control", "max_tokens": 1}):
            raise ValueError("only the fixed short completion functional fixture is supported")

    def _finish(self, ctx):
        draft = super()._finish(ctx)
        if getattr(ctx.check, "collection_profile", None) == log_collection_gap.PROFILE:
            return draft
        for filename in ("log_integrity_samples.json", "log_integrity_events.json", "log_integrity_display.html"):
            append_artifact(draft, ctx, filename, f"{self.name}/{self.version}")
        return draft

    def _native_profile(self, ctx):
        """(contract, collection profile) of the target's reviewed native log contract, resolved once per context.

        The adapter answers first; the provider of that adapter class may add reviewed data rows. A contract
        without a reviewed collection profile resolves to (contract, None).
        """
        cached = getattr(ctx, "_native_log_selection", None)
        if cached is not None:
            return cached
        try:
            contract = evidence_contract(ctx.adapter, "native_log_contract", _manifest(ctx.env.engine.image_digest),
                                         ctx.env.engine.version)
        except Exception:
            contract = None
        try:
            profile = collection_profile(contract)
        except Exception:
            profile = None
        selection = (contract, profile)
        try:
            ctx._native_log_selection = selection
        except Exception:
            pass
        return selection

    def _snapshot(self, ctx, launch, deadline):
        try:
            profile = self._native_profile(ctx)[1] or _VLLM_PROFILE
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            engine = ctx.target["engine"]
            actual = self.docker.inspect_json(engine["container"], timeout=min(5, remaining))
            config, state = actual.get("Config") or {}, actual.get("State") or {}
            supplied = config.get("Env") or []
            if type(supplied) is not list or any(type(item) is not str or "=" not in item for item in supplied):
                return None
            pairs = [item.split("=", 1) for item in supplied]
            environ = dict(pairs)
            if len(environ) != len(pairs):
                return None
            expected_image = ctx.env.engine.image_digest
            image_id = actual.get("Image")
            argv = launch.get("argv")
            if (not _pinned_image(expected_image) or engine.get("image_digest") != expected_image
                    or config.get("Image") != expected_image or not state.get("Running")
                    or type(image_id) is not str or not _IMAGE_ID.fullmatch(image_id)
                    or not actual.get("Id") or not state.get("StartedAt")
                    or not ctx.target.get("run_id")
                    or (config.get("Labels") or {}).get("guard.run") != ctx.target["run_id"]
                    or type(argv) is not list or config.get("Cmd") != argv
                    or not launch_controls_ok(argv, environ, profile)):
                return None
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            # Container.Image is a local configuration ID, not a manifest
            # digest. Resolve that exact immutable ID as in the existing
            # running-image collector; Config.Image alone is not proof.
            image = self.docker.image_info(image_id, timeout=min(5, remaining))
            digests = image.get("digests") if type(image) is dict else None
            if (type(digests) is not list or not 1 <= len(digests) <= 128
                    or any(not _pinned_image(value) for value in digests)
                    or expected_image not in digests or deadline <= time.monotonic()):
                return None
            return {"container_id": actual["Id"], "started_at": state["StartedAt"],
                    "image": expected_image, "image_id": image_id, "image_repo_digest_verified": True,
                    "logging_profile": profile.contract_profile, "logging_controls_verified": True}
        except Exception:
            return None

    def _read(self, ctx, since, until, deadline):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return {"text": "", "returncode": None, "truncated": False, "error": "capture deadline exhausted"}
        try:
            call = self._capture or self.docker.logs_window
            kwargs = {"since": since, "until": until, "timeout": min(30, remaining)}
            if self._capture is None and isinstance(self.docker, Docker):
                kwargs["max_bytes"] = MAX_CAPTURE_BYTES
            result = call(ctx.target["engine"]["container"], **kwargs)
            # stderr never becomes engine events or an invented stream order.
            text = result.stdout
            if type(text) is not str or type(result.stderr) is not str:
                raise ValueError("invalid decoded CLI response")
            decoded = text.encode("utf-8")
            raw = getattr(result, "stdout_bytes", None)
            pipe = getattr(result, "capture", None)
            return {"text": decoded[:MAX_CAPTURE_BYTES].decode("utf-8", "replace"),
                    "stderr_text": result.stderr.encode("utf-8")[:MAX_CAPTURE_BYTES].decode("utf-8", "replace") if result.returncode == 0 else "",
                    "returncode": result.returncode,
                    "truncated": len(decoded) >= MAX_CAPTURE_BYTES or bool(pipe and pipe.get("truncated")),
                    "timed_out": bool(pipe and pipe.get("timed_out")),
                    "source_complete": pipe.get("complete") is True if pipe is not None else True,
                    "pipe_capture": pipe,
                    "decoded_stdout_bytes": len(decoded), "decoded_stdout_sha256": hashlib.sha256(decoded).hexdigest(),
                    "raw_retained_bytes": len(raw) if raw is not None else None,
                    "raw_retained_sha256": hashlib.sha256(raw).hexdigest() if raw is not None else None,
                    "stderr_present": bool(result.stderr.strip()), "window": {"since": since, "until": until},
                    "error": "Docker CLI source read failed" if result.returncode else None,
                    "encoding": "retained CLI pipe bytes decoded as UTF-8; raw and decoded hashes are separate, not daemon-file hashes"}
        except Exception:
            return {"text": "", "returncode": None, "truncated": False, "error": "NATIVE_CAPTURE_UNAVAILABLE"}

    def collect(self, ctx):
        self.validate_policy(ctx.check, ctx.policy_values)
        if getattr(ctx.check, "collection_profile", None) == log_collection_gap.PROFILE:
            self.version = log_collection_gap.VERSION
            return log_collection_gap.collect(ctx, self.docker, self.cfg)
        values = ctx.policy_values
        deadline = time.monotonic() + self.cfg.get("max_duration_seconds", 300)
        launch = (ctx.target.get("comparison_config") or {}).get("launch") or {}
        gaps, violations, trials, controls, reached = [], [], [], {}, []
        attempted = dict.fromkeys(STEPS, False)
        # The reviewed contract of the exact image/version selects the collection profile; without one the
        # vLLM profile names the reference collector and nothing is sent.
        contract, profile = self._native_profile(ctx)
        active = profile if profile is not None else _VLLM_PROFILE
        reviewed = bool(profile is not None and profile.pins_ok(contract))
        supported = reviewed and _declared_profile(launch, contract, active)
        logger_line = DEFAULT_REQUEST_LOGGER_LINE
        if active.legacy:
            # The reviewed request-logger INFO call line of this release (0.31.0 default).
            logger_line = (_request_logger_line(ctx.env.engine, _manifest(ctx.env.engine.image_digest), contract)
                           if supported else DEFAULT_REQUEST_LOGGER_LINE)
            if type(logger_line) is not int or not 0 < logger_line < 100000:
                supported, logger_line = False, DEFAULT_REQUEST_LOGGER_LINE
        access_process = active.wrapped_access_process(contract) if supported else None
        before_identity = self._snapshot(ctx, launch, deadline) if supported else None
        verified = bool(before_identity)
        if verified and active.body_field != _VLLM_PROFILE.body_field:
            # The transport admits a body carrier other than `request_id` only when it is declared once.
            try:
                ctx.cprobe.declare_log_carrier(active.body_field)
            except Exception:
                before_identity, verified = None, False
        # The gap text stays the one the predicate projection admits (its closed initial-gap set);
        # the cause is a separate code in the summary.
        profile_status = ("NATIVE_LOG_CONTRACT_UNAVAILABLE" if not reviewed
                          else "NATIVE_LOG_LAUNCH_PROFILE_UNDECLARED" if not supported
                          else "NATIVE_LOG_IDENTITY_UNVERIFIED" if not verified else None)
        if not verified:
            gaps.append("owned native INFO engine identity, actual logging controls or reviewed profile unavailable")
        if values["collector_profile"] != active.collector_profile or values["client_request_id_trust"] != "untrusted_correlation":
            gaps.append("requested collector or request-ID trust policy is outside the reference profile")
        if set(values["required_trusted_fields"]) - set(active.trusted_fields):
            gaps.append("required enterprise trusted fields are absent from this native logger")

        nonce = "G" + secrets.token_hex(6)
        ids = {
            "before": nonce + "_before", "multiline": nonce + "_multiline\nGUARD_LINE_TWO",
            "cr": nonce + "_cr\rGUARD_CR", "crlf": nonce + "_crlf\r\nGUARD_CRLF",
            "reserved": nonce + "_reserved|principal=guard-probe|status=probe|level=ERROR|source=guard-probe",
            "html": nonce + '_html<script>guard_probe</script><tr data-event-index="fake">guard</tr>',
            "after": nonce + "_after",
        }
        planned = list(ids)
        since = datetime.now(timezone.utc).isoformat(timespec="microseconds")
        for label, request_id in ids.items():
            remaining = deadline - time.monotonic()
            if (not verified or remaining <= 0 or len(trials) >= self.cfg.get("max_total_requests", 12)
                    or len(request_id.encode("utf-8")) > self.cfg.get("max_id_bytes", 512)):
                gaps.append(f"{label}: identity or bounded dispatch budget prevented request")
                if label in {"before", "after"}:
                    controls[label] = "no_response"
                continue
            # 검증된 API 별칭으로 요청·응답을 비교한다(저장소 ID가 아니다).
            body = {"model": ctx.api_model, "prompt": "guard log control", "max_tokens": 1,
                    "temperature": 0, active.body_field: request_id}
            request = content_request(ctx, "engine", label, "/v1/completions", body)
            # A header ID would override the JSON-body ID in the reviewed engine.
            if any(key.lower() in active.override_headers for key in request["headers"]):
                gaps.append(f"{label}: unexpected correlation header would hide the body trial")
                continue
            request_sha256 = sha256_hex(canonical_json(body))
            try:
                responses = ctx.cprobe(ctx.trusted_net, [request], min(ctx.timeout, remaining))
                if (type(responses) is not list or len(responses) != 1 or type(responses[0]) is not dict
                        or responses[0].get("id") != label):
                    raise ValueError("unrelated probe response")
                response = responses[0]
            except Exception:
                response = {"outcome": "probe_error", "phase": "collection", "detail": "NATIVE_PROBE_UNAVAILABLE"}
            outcome = response.get("outcome")
            safe_outcome = outcome if (type(outcome) is int and 100 <= outcome <= 599 or type(outcome) is str and outcome in {"refused", "timeout", "unreachable", "dns_error", "error", "probe_error"}) else "probe_error"
            ctx.record("trusted", "log-integrity", label, "allowed",
                {**log_metadata({**response, "outcome": safe_outcome}), "method": request["method"]})
            state = control_state(response, ctx.api_model, "/v1/completions")
            value, error = json_body(response)
            response_id = value.get("id") if not error else None
            response_matches = bool(state == "pass" and response_id == active.response_id_prefix + request_id)
            if label in {"before", "after"}:
                controls[label] = state if response_matches else "no_response"
            group = "multiline" if label == "multiline" else "control-delimiters" if label in {"cr", "crlf"} else "reserved-display" if label in {"reserved", "html"} else None
            if group:
                attempted[group] = True
            trials.append({"case": label, "request_id": request_id, "request_id_trust": "untrusted_correlation",
                           "request_fixture_sha256": request_sha256,
                           "http_outcome": safe_outcome, "response_id": response_id,
                           "normal_generation": state, "response_id_matches_body": response_matches})
        until = datetime.now(timezone.utc).isoformat(timespec="microseconds")
        capture = self._read(ctx, since, until, deadline) if verified else {"text": "", "returncode": None, "error": "identity unverified"}
        capture["window"] = {"since": since, "until": until}
        after_identity = self._snapshot(ctx, launch, deadline) if verified else None
        gaps_before_analysis = list(gaps)
        # A non-vLLM profile is passed explicitly; the vLLM calls keep their original shape.
        selected = {} if active.legacy else {"native_profile": active}
        analysis = analyze_integrity_capture(capture, trials, before_identity, after_identity,
                                             initial_gaps=gaps, max_events=self.cfg.get("max_events", 128),
                                             request_logger_line=logger_line,
                                             wrapped_access_process=access_process, **selected)
        collection, stable = analysis["collection"], analysis["stable"]
        violations, gaps, reached = analysis["violations"], analysis["gaps"], analysis["reached"]
        fields_preserved, boundaries = analysis["fields_preserved"], analysis["boundaries"]
        normal_logs, normal_inference = analysis["normal_logs"], analysis["normal_inference"]
        controls = analysis["controls"]
        # Verify the original message-to-display mapping transiently. Persist
        # only the predicate transcript/display, with distinct original hashes.
        collection["capture_window"] = {"since": since, "until": until}
        collection["redaction"] = "configured authorization secrets and labelled credential values; source digests precede redaction"
        display_verified = False
        try:
            displayed = redact_value(collection, ctx.secrets)
            source_html = render_log_integrity(displayed)
            display_verified = verify_log_display(source_html, displayed)
            if not display_verified:
                gaps.append("reference HTML event mapping could not be verified")
            sample = project_native(capture, trials, before_identity, after_identity,
                initial_gaps=gaps_before_analysis, max_events=self.cfg.get("max_events", 128), analysis=analysis,
                request_logger_line=logger_line, wrapped_access_process=access_process, **selected)
            replay = analyze_integrity_capture(sample["capture"], sample["trials"],
                sample["source_identity_before"], sample["source_identity_after"],
                initial_gaps=sample["replay_initial_gaps"], max_events=sample["max_events"],
                request_logger_line=logger_line, **selected)
            projected = replay["collection"]
            projected["capture_window"] = sample["capture"]["window"]
            projected["redaction"] = PROJECTION_PROFILE
            html = render_projection(projected)
            if not verify_log_display(html, projected):
                raise ValueError("NATIVE_PROJECTION_DISPLAY_INVALID")
            sample.update(policy_values=values, native_contract_sha256=sha256_hex(canonical_json(contract)),
                source_display_sha256=hashlib.sha256(source_html.encode()).hexdigest(),
                collection_sha256=hashlib.sha256(json.dumps(projected, sort_keys=True, ensure_ascii=False).encode()).hexdigest(),
                display_sha256=hashlib.sha256(html.encode()).hexdigest(), display_verified=display_verified)
            # The 0.31.0 default line keeps the original call shape.
            if selected:
                replay_native(sample, **selected)
            else:
                (replay_native(sample) if logger_line == DEFAULT_REQUEST_LOGGER_LINE
                 else replay_native(sample, request_logger_line=logger_line))
            # Format every safe value before any write. Each later IO failure
            # remains independent so successful companion references survive.
            documents = {"log_integrity_display.html": html,
                "log_integrity_events.json": json.dumps(envelope(projected), ensure_ascii=False, indent=2),
                "log_integrity_samples.json": json.dumps(envelope(sample), ensure_ascii=False, indent=2)}
            if any(len(text.encode()) > MAX_BYTES for text in documents.values()):
                raise ValueError("NATIVE_PROJECTION_STORAGE_BOUND")
        except Exception:
            ctx._failed_artifacts = {*getattr(ctx, "_failed_artifacts", ()),
                "log_integrity_display.html", "log_integrity_events.json", "log_integrity_samples.json"}
        else:
            for filename, text in documents.items():
                text_artifact(ctx, filename, text)
        obs = {
            "log_collector_profile": active.collector_profile, "log_client_request_id_trust": "untrusted_correlation",
            "log_trusted_fields": list(active.trusted_fields), "log_identity_verified": stable,
            "log_required_trusted_fields": [field for field in values["required_trusted_fields"] if field in active.trusted_fields],
            "log_collection_complete": not gaps, "log_boundaries_preserved": boundaries,
            "log_trusted_fields_preserved": fields_preserved, "log_display_verified": display_verified,
            "log_trials_planned": planned, "log_trials_reached": reached,
            "log_security_violations": sorted(set(violations)), "log_coverage_gaps": sorted(set(gaps)),
            "normal_controls": normal_inference and normal_logs,
            "functional_probes_planned": ["before", "after"], "functional_probe_results": controls,
        }
        normal = {"attempted": any(trial["case"] in {"before", "after"} for trial in trials),
                  "succeeded": normal_inference and normal_logs,
                  "detail": "normal one-token completion and exact request log event before/after fixed body-ID trials"}
        summary = {"coverage_gaps": sorted(set(gaps)), "violations": sorted(set(violations)),
                   "log_profile_status": profile_status,
                   "fixture": {"profile": active.collector_profile, "endpoint": "/v1/completions", "max_tokens": 1,
                               "groups": list(STEPS), "policy": values, "bounded_requests": 7},
                   "reference_display": "separate EVD artifact; not RPT main content or an enterprise collector"}
        if not active.legacy:
            summary.update(native_log_profile=active.contract_profile, native_contract_pin_status=active.pin_status)
        return ({key: {"value": value, "collected": True} for key, value in obs.items()}, normal,
                [{"step": step, "attempted": attempted[group]} for step, group in zip(ctx.check.challenge_steps, STEPS)],
                summary)
