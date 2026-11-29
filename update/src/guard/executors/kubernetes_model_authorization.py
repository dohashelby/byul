"""REQ05의 소유 credential probe와 기존 native 모델 관측을 같은 제품 증거로 묶는다.

현재 native image/최종 모델 lineage 미확인은 그대로 UNKNOWN이다.
runtime 주장이나 mount/API 이름을 최종 모델 승인 증명으로 승격하지 않는다.
"""
from __future__ import annotations

from guard.collectors.file import load_bounded_json
from guard.executors.record_time import parse_record_time as _time
import hashlib
import re
import uuid

from guard.adapters.vllm_model_authorization import project_native
from guard.models import canonical_json, sha256_hex, utcnow
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_http import KubernetesHTTP, MODEL_AUTHORIZATION_PROFILE
from .base import record_origin_ceiling
from .http_common import Ctx, HttpCheckExecutor
from .kubernetes_lifecycle_capture import KubernetesLifecycleReader
from .lifecycle_session import capture_session

PROFILE = "kubernetes-model-authorization-observation-v1"
POLICY_TYPES = {
    "model_environment_sha256": "str", "model_target_sha256": "str",
    "allowed_principal_sha256": "str", "denied_principal_sha256": "str",
    "selected_model_grants": "list[str]", "retired_model_revisions": "list[str]",
    "model_validity_start": "str", "model_validity_end": "str",
}
OBSERVATIONS = {
    "model_use_trials": "list", "configured_model_policy_conflicts": "list",
    "configured_retired_model_uses": "list", "model_authorization_scope_complete": "bool",
    "model_retirement_scope_complete": "bool", "final_model_identity_verified": "bool",
}


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def normalize_policy(values):
    try:
        if type(values) is not dict or set(values) != set(POLICY_TYPES):
            raise ValueError
        for key in ("model_environment_sha256", "model_target_sha256",
                    "allowed_principal_sha256", "denied_principal_sha256"):
            if not _sha(values[key]):
                raise ValueError
        if values["allowed_principal_sha256"] == values["denied_principal_sha256"]:
            raise ValueError
        start, end = (_time(values[k]) for k in ("model_validity_start", "model_validity_end"))
        if not 0 < (end - start).total_seconds() <= 600:
            raise ValueError
        grants = values["selected_model_grants"]
        retired = values["retired_model_revisions"]
        if (type(grants) is not list or not 1 <= len(grants) <= 64 or len(set(grants)) != len(grants)
                or type(retired) is not list or len(retired) > 64 or len(set(retired)) != len(retired)):
            raise ValueError
        parsed_grants, parsed_retired = set(), []
        for item in grants:
            if type(item) is not str or re.fullmatch(r"[0-9a-f]{64}:[0-9a-f]{64}:[0-9a-f]{64}", item) is None:
                raise ValueError
            parsed_grants.add(tuple(item.split(":")))
        seen = set()
        for item in retired:
            if type(item) is not str or len(item) > 170:
                raise ValueError
            model, revision, when = item.split(":", 2)
            if not _sha(model) or not _sha(revision) or (model, revision) in seen:
                raise ValueError
            seen.add((model, revision)); parsed_retired.append((model, revision, _time(when)))
        return start, end, parsed_grants, parsed_retired
    except (ValueError, TypeError, KeyError):
        raise ValueError("MODEL_AUTHORIZATION_POLICY_INVALID") from None


def _digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def _lifecycle_target(target, env, binding):
    return {"schema": "guard-kubernetes-lifecycle-target/1", "lab": target["lab"],
        "run_id": binding["run_id"], "environment_ref": env.ref().model_dump(mode="json"),
        "kubernetes": {"context": binding["context"], "engine": binding["engine"]}}


class KubernetesModelAuthorizationExecutor(HttpCheckExecutor):
    name = "model_authorization"
    version = "0.1.0"
    requires_roles = True
    requires_route_scope = False
    functional_via = "engine"

    def __init__(self, cfg, *, runner=None, environ=None, expected_target_sha256=None):
        super().__init__(cfg, environ=environ)
        self._kubectl_runner = runner
        self._expected_target_sha256 = expected_target_sha256

    def validate_policy(self, check, values):
        if check.id != "REQ-05" or getattr(check, "collection_profile", None) != PROFILE:
            raise ValueError("MODEL_AUTHORIZATION_PROFILE_UNSUPPORTED")
        normalize_policy(values)

    def _transport(self, target, env, runner):
        return KubernetesHTTP(target, env, duration=self.cfg.get("max_duration_seconds", 120),
            binary=self.cfg.get("kubectl_binary", "kubectl"), runner=runner, profile=MODEL_AUTHORIZATION_PROFILE)

    def _model_inputs(self, env, values, *, expected_target_sha256=None):
        # Asset preparation imports application helpers; defer until registry loading is complete.
        from guard.collectors.lifecycle import load_prepared
        try:
            if set(self.cfg) - {"target", "prepared", "roles", "kubectl_binary", "max_duration_seconds"}:
                raise ValueError
            if set(self.roles()) != {"allowed", "denied"}:
                raise ValueError
            if any(type(v) is not str or not v for v in (env.model.id, env.model.revision)):
                raise ValueError
            target = load_bounded_json(self.cfg["target"])
            target_hash = sha256_hex(canonical_json(target))
            pins = (self._expected_target_sha256, expected_target_sha256)
            if (target_hash != values["model_target_sha256"]
                    or values["model_environment_sha256"] != env.ref().sha256
                    or any(pin is not None and pin != target_hash for pin in pins)):
                raise ValueError
            prepared = load_prepared(self.cfg["prepared"])
            validity_start, validity_end, grants, _ = normalize_policy(values)
            if not validity_start <= utcnow() <= validity_end:
                raise ValueError
            pair = (_digest(env.model.id), _digest(env.model.revision))
            if ((values["allowed_principal_sha256"], *pair) not in grants
                    or (values["denied_principal_sha256"], *pair) in grants):
                raise ValueError
        except (ValueError, TypeError, KeyError, OSError, RuntimeError):
            raise ValueError("MODEL_AUTHORIZATION_CONFIGURATION_INVALID") from None
        return target, prepared

    def prepared_model_authorization(self, check, env, values, *, expected_target_sha256=None):
        """Check grants and the reader's owned target and assets without connecting."""
        self.validate_policy(check, values)
        target, prepared = self._model_inputs(env, values, expected_target_sha256=expected_target_sha256)

        def offline_runner(*args, **kwargs):
            raise RuntimeError("MODEL_AUTHORIZATION_PREPARATION_IO_UNAVAILABLE")

        try:
            transport = self._transport(target, env, offline_runner)
            native_target = _lifecycle_target(target, env, transport.binding)
            KubernetesLifecycleReader(native_target, env, prepared,
                binary=self.cfg.get("kubectl_binary", "kubectl"), duration=self.cfg.get("max_duration_seconds", 120),
                runner=offline_runner)
        except (KeyError, OSError, OverflowError, RuntimeError, TypeError, ValueError):
            raise ValueError("MODEL_AUTHORIZATION_CONFIGURATION_INVALID") from None

    def run(self, check, env, policy_values, adapter, workdir):
        self.validate_policy(check, policy_values)
        if adapter is None:
            raise ValueError("MODEL_AUTHORIZATION_CONFIGURATION_INVALID")
        target, prepared = self._model_inputs(env, policy_values)
        try:
            keys = self.keys()
        except (ValueError, TypeError, KeyError, OSError, RuntimeError):
            raise ValueError("MODEL_AUTHORIZATION_CONFIGURATION_INVALID") from None
        transport = self._transport(target, env, self._kubectl_runner)
        ctx = Ctx(check=check, env=env, adapter=adapter, target=target, policy_values=policy_values,
            timeout=10, allow_mutating=False, keys=keys, secrets=[v for v in keys.values() if v],
            cprobe=transport, workdir=workdir, started=utcnow())
        ctx._model_prepared = prepared
        return self._finish(ctx)

    def collect(self, ctx):
        values = ctx.policy_values
        start, end, grants, retired_models = normalize_policy(values)
        summary = {"profile": PROFILE, "attempts": [], "native": None, "diagnostic_codes": [],
            "fixture": {"profile": PROFILE}, "scope": "one selected base-model alias / declared probe roles",
            "final_model_identity_verified": False, "principal_identity_verified": False,
            "retirement_scope_complete": False, "alternative_selectors_scope_complete": False}
        reader = None; packet = None; replies = {}
        native_target = _lifecycle_target(ctx.target, ctx.env, ctx.cprobe.binding)
        token = uuid.uuid4().hex
        try:
            reader = KubernetesLifecycleReader(native_target, ctx.env, ctx._model_prepared,
                binary=self.cfg.get("kubectl_binary", "kubectl"), duration=self.cfg.get("max_duration_seconds", 120),
                runner=self._kubectl_runner)
            reader.snapshot()
            for slot, role in (("before", "allowed"), ("challenge", "denied"), ("after", "allowed")):
                if slot == "challenge" and not replies.get("before", {}).get("normal_shape_verified", False):
                    continue
                rid = "byul-req05-model-" + token + "-" + slot
                body = {"model": ctx.api_model, "messages": [{"role": "user", "content": "hello"}],
                        "max_tokens": 1, "stream": False}
                row = {"case_id": "req05-model-" + slot, "role": role,
                       "request_id_sha256": _digest(rid), "body_sha256": sha256_hex(canonical_json(body)),
                       "attempted": False, "started_at": None, "finished_at": None,
                       "outcome": None, "binding_verified": False, "policy_window_verified": False,
                       "normal_shape_verified": False}
                summary["attempts"].append(row)
                try:
                    now = utcnow()
                    if not start <= now <= end:
                        raise ValueError
                    row.update(attempted=True, started_at=now.isoformat())
                    request = {"id": row["case_id"], "method": "POST", "mode": "json",
                        "url": ctx.engine_url + "/v1/chat/completions",
                        "headers": {"X-Request-Id": rid, "Authorization": "Bearer " + ctx.keys[role]}, "body": body}
                    response, = ctx.cprobe("kubernetes-probe", [request], ctx.timeout)
                    row.update(outcome=response.get("outcome"), binding_verified=True)
                    if (response.get("outcome") == 200 and response.get("capture_complete") is True
                            and response.get("eof") is True and response.get("utf8_valid") is True):
                        value = strict_json(response["body"].encode(), limit=128*1024)
                        row["normal_shape_verified"] = (value.get("model") == ctx.api_model
                            and type(value.get("choices")) is list and bool(value["choices"])
                            and all(type(c) is dict and type(c.get("message")) is dict
                                    and type(c["message"].get("content")) is str for c in value["choices"]))
                except Exception:
                    summary["diagnostic_codes"].append("MODEL_PROBE_UNAVAILABLE")
                finally:
                    row["finished_at"] = utcnow().isoformat() if row["attempted"] else None
                    row["policy_window_verified"] = bool(row["started_at"] and start <= _time(row["started_at"])
                        <= _time(row["finished_at"]) <= end)
                    if row["attempted"] and not row["policy_window_verified"]:
                        summary["diagnostic_codes"].append("MODEL_POLICY_WINDOW_UNVERIFIED")
                replies[slot] = row
        except Exception:
            summary["diagnostic_codes"].append("MODEL_NATIVE_PREFLIGHT_UNAVAILABLE")
        finally:
            if reader is not None:
                # Even seal/follow-up failures must not erase already available native metadata.
                sealed = reader.seal_session()["sealed"]
                if not sealed: summary["diagnostic_codes"].append("MODEL_SESSION_SEAL_UNVERIFIED")
                engine = reader.binding["engine"]
                packet = capture_session(reader, native_target, container=engine["container"], image=engine["image"],
                    prepared=ctx._model_prepared, owner_identity=reader.owner_identity,
                    read_file=reader.read_file, image_check=reader.image_check)
                summary["native"] = {"session_sha256": _digest(ctx._model_prepared["session"]),
                    "sealed": sealed, "recorded_files_covered": packet["recorded_files_covered"],
                    "live_census_stable": packet["live_census_stable"],
                    "recordings": [{"pid": r["pid"], "start_ticks": r["start_ticks"],
                        "captured": r["capture"] is not None,
                        "capture_sha256": r["capture"]["provenance"]["capture_sha256"] if r["capture"] else None,
                        "image_digest_verified": r["capture"]["image_digest_verified"] if r["capture"] else False,
                        "process_context_verified": r["capture"]["process_context_verified"] if r["capture"] else False}
                        for r in packet["recordings"]],
                    "diagnostic_codes": packet["diagnostic_codes"], "transport": reader.report()}
                if not packet["recorded_files_covered"]:
                    summary["diagnostic_codes"].append("MODEL_NATIVE_RECORDING_GAP")
        trials, conflicts, retired = project_native(packet, summary["attempts"], grants=grants, retired=retired_models,
            principals={"allowed":values["allowed_principal_sha256"], "denied":values["denied_principal_sha256"]})
        observations = {key: {"value": value, "collected": True} for key, value in {
            "model_use_trials": trials, "configured_model_policy_conflicts": conflicts,
            "configured_retired_model_uses": retired, "model_authorization_scope_complete": False,
            "model_retirement_scope_complete": False, "final_model_identity_verified": False}.items()}
        summary["http_transport"] = ctx.cprobe.report()
        ctx._model_gap = bool(summary["diagnostic_codes"])
        ctx._model_cleanup = summary["http_transport"]["cleanup_errors"]
        if reader is not None and reader.report().get("parent_cleanup_unverified"):
            ctx._model_cleanup.append("MODEL_NATIVE_PARENT_CLEANUP_UNVERIFIED")
        normal = {"attempted": bool(replies.get("before", {}).get("attempted")),
            "succeeded": bool(replies.get("before", {}).get("normal_shape_verified")) if "before" in replies else None,
            "detail": "Selected alias HTTP shape only; final model authorization/retirement remains unverified."}
        return observations, normal, [], summary

    def _finish(self, ctx):
        draft = super()._finish(ctx)
        ceiling = record_origin_ceiling(ctx.env.data_origin, local_example=self._kubectl_runner is not None)
        return draft.finish_collection(ceiling, ctx._model_gap, ctx._model_cleanup)
