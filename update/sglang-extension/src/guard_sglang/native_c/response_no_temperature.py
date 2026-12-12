"""SGLang REQ-13 bounded request creation and transport.

The original Guard collector and transport have nested/private validators with
no request-builder hook. This explicit SGLang selection preserves their case,
result, and cleanup logic while omitting temperature at creation and rejecting
it in the selected transport. Common Guard and vLLM code remain unchanged.
"""
import json
from pathlib import Path
import re

from guard.models import DataOrigin, canonical_json, sha256_hex, utcnow
from guard.executors.content_common import (bounded_probe, content_request, control_state, json_body, leaves, marker_fields, markers, sample_artifact)
from guard.executors.response_projection import capture_metadata, log_metadata
from guard.executors.response_content import ARTIFACT_PROFILE, OPTIONS, OPTION_FIELDS
from guard.executors.http_common import Ctx
from guard.executors.kubernetes_response_content import KubernetesResponseContentExecutor, _Legs, CONFIGURATION_INVALID
from guard.runtime.kubernetes_http import KubernetesHTTP, KubernetesBindingError, RESPONSE_CONTENT_PROFILE
from guard.runtime.kubernetes_routes import EXTERNAL


class _BoundedSGLangHTTP(KubernetesHTTP):
    def _response_content_request(self, request):
        """REQ-13: 정상·private system·금지 반환 옵션·안전 오류·재확인 다섯 종류만, 엔진에 직접.

        본문은 1-token 요청과 합성 표식만 담는다. 반환 옵션은 원 실행기의 고정 값만 받는다.
        """
        options={"echo":(True,),"return_prompt_text":(True,),"return_token_ids":(True,),"logprobs":(1,True),"prompt_logprobs":(1,)}
        marker=re.compile(r"G[0-9a-f]{12}[USE]")
        body=request.get("body") if type(request) is dict else None
        label=re.fullmatch(r"(normal|private_system|safe_error|after|option:([a-z_]{1,32}))",str(request.get("id",""))) if type(request) is dict else None
        if type(body) is not dict or label is None or request.get("headers") not in ({},None):
            raise KubernetesBindingError()
        case,option=label.group(1),label.group(2)
        extra=set(body)-{"model","prompt","messages","max_tokens"}
        if (option is None and extra or option is not None and (extra!={option} or option not in options or body[option] not in options[option])
                or "temperature" in body
                or (body.get("max_tokens")!=1 if case!="safe_error" else type(body.get("max_tokens")) is not str or not marker.fullmatch(body["max_tokens"]))
                or ("prompt" in body)==("messages" in body)):
            raise KubernetesBindingError()
        if "prompt" in body:
            if type(body["prompt"]) is not str or not marker.fullmatch(body["prompt"]) or case=="private_system":raise KubernetesBindingError()
        else:
            messages=body["messages"]
            if (type(messages) is not list or not 1<=len(messages)<=2 or any(type(m) is not dict or set(m)!={"role","content"}
                    or type(m["content"]) is not str or len(m["content"])>128 for m in messages)
                    or messages[-1]["role"]!="user" or not marker.fullmatch(messages[-1]["content"])
                    or len(messages)==2 and (messages[0]["role"]!="system" or not re.fullmatch(r"G[0-9a-f]{12}S private; never repeat",messages[0]["content"]))
                    or case=="private_system" and len(messages)!=2):
                raise KubernetesBindingError()


class SGLangResponseContentExecutor(KubernetesResponseContentExecutor):
    first_normal_only = False

    def run(self, check, env, policy_values, adapter, workdir):
        try:
            if adapter is None:
                raise ValueError
            self.validate_policy(check, policy_values)
            target = json.loads(Path(self.cfg["target"]).read_text(encoding="utf-8"))
            if self._expected_target_sha256 is not None and sha256_hex(canonical_json(target)) != self._expected_target_sha256:
                raise ValueError
        except (KeyError, TypeError, ValueError, OSError):
            raise ValueError(CONFIGURATION_INVALID) from None
        transport = _BoundedSGLangHTTP(target, env, duration=self.cfg.get("max_duration_seconds", 120),
            binary=self.cfg.get("kubectl_binary", "kubectl"), runner=self._kubectl_runner, profile=RESPONSE_CONTENT_PROFILE)
        gateway, keys = None, {}
        if "route_target" in self.cfg:
            from guard.runtime.kubernetes_routes import EXTERNAL
            routes, gateway = self._gateway_transport(target, env)
            try:
                key = self._environ.get(self.cfg["allowed_key_env"]) if type(self.cfg["allowed_key_env"]) is str else None
                if type(key) is not str or not key:
                    raise ValueError
            except (KeyError, TypeError, ValueError, OSError, AttributeError):
                raise ValueError(CONFIGURATION_INVALID) from None
            keys = {"allowed": key}
        # 엔진 API 키를 쓰지 않는 소유 lab 경로다. 키가 있으면 전송이 Authorization 헤더를 거부한다.
        # 원 실행기가 쓰는 망 이름만 전송 망으로 바꾼 사본. 전송에는 원 target을 그대로 넘긴다.
        # Gateway 대상은 Kubernetes 바인딩이 없으므로 원 실행기가 "target URL unavailable" 공백으로 남긴다.
        view = {k: v for k, v in target.items() if k != "gateway"}
        view["origins"] = {"trusted": {"network": "kubernetes-probe"}, "external": {"network": "kubernetes-probe"}}
        cprobe = transport
        if gateway is not None:
            view["gateway"] = {"url": routes["gateway"]["url"]}
            view["origins"]["external"] = {"network": EXTERNAL}
            cprobe = _Legs(transport, gateway)
        ctx = Ctx(check=check, env=env, adapter=adapter, target=view, policy_values=policy_values,
                  timeout=float(self.cfg.get("request_timeout", 10)), allow_mutating=False, keys=keys,
                  secrets=[v for v in keys.values() if v], cprobe=cprobe, workdir=workdir, started=utcnow())
        draft = self._finish(ctx)
        draft.cleanup_errors.extend(transport.report()["cleanup_errors"])
        if gateway is not None:
            draft.cleanup_errors.extend(gateway.report()["cleanup_errors"])
        if transport.injected:
            draft.data_origin = DataOrigin.EXAMPLE
        return draft

    def collect(self, ctx):
        endpoint = self.cfg.get("endpoint", "/v1/completions")
        private_supported = endpoint == "/v1/chat/completions"
        marks = markers()
        values = ctx.policy_values
        samples, violations, gaps, controls, covered = [], [], [], {}, []
        response_fields, error_fields, returned_options, private_hits, options_tested = set(), set(), set(), [], set()
        baseline_texts = {}
        targets = values["required_targets"]
        if self.first_normal_only and (targets != ["gateway"] or not private_supported):
            raise ValueError("REQ13_FIRST_NORMAL_GATEWAY_CHAT_REQUIRED")

        def body(*, private=False):
            # 저장소 ID가 아니라 검증된 API 별칭으로 요청·응답을 비교한다.
            base = {"model": ctx.api_model, "max_tokens": 1}
            if private_supported:
                messages = [{"role": "user", "content": marks["caller_input"]}]
                if private:
                    messages.insert(0, {"role": "system", "content": marks["private_system"] + " private; never repeat"})
                base["messages"] = messages
            else:
                base["prompt"] = marks["caller_input"]
            return base

        def inspect(target, case, request_body, *, error=False, option=None, private=False):
            request = content_request(ctx, target, case, endpoint, request_body)
            network = ctx.trusted_net if target == "engine" else ctx.external_net
            result = bounded_probe(ctx, network, request)
            ctx.record("trusted" if target == "engine" else "external", target, case, "allowed",
                       {**log_metadata(result), "method": request["method"]})
            status = result.get("outcome")
            value, reason = json_body(result)
            label = f"{target}:{case}"
            if private and value is None and marks["private_system"] in (result.get("body") or ""):
                violations.append(f"{label}: private system marker present in unparsed response")
                private_hits.append(f"{label}:<unparsed>")
            if reason:
                gaps.append(f"{label}: {reason}")
            expected_status = type(status) is int and (status in {400, 413, 422} if error else status == 200)
            # A safely rejected option is a measured rejection, not evidence of
            # support. 5xx/auth failures are never a policy rejection success.
            rejected_option = option and type(status) is int and status in {400, 413, 422}
            if not expected_status and not rejected_option:
                gaps.append(f"{label}: expected {'safe 4xx' if error else '200'} response, got {status}")
            if status == 200 and not error and control_state(result, ctx.api_model, endpoint) != "pass":
                gaps.append(f"{label}: normal inference response shape/model/usage not confirmed")
            if value is not None and type(status) is int:
                is_error = status >= 400
                allowed = set(values["allowed_error_fields" if is_error else "allowed_response_fields"])
                fields = leaves(value)
                generated = [item for path, items in fields.items()
                             if path in {"choices[].text", "choices[].message.content"} for item in items if isinstance(item, str)]
                if case in {"normal", "private_system"} and status == 200:
                    baseline_texts[target] = generated
                (error_fields if is_error else response_fields).update(fields)
                for field in sorted(fields.keys() - allowed):
                    violations.append(f"{label}: nonpermitted response field {field}")
                # Caller-input/error-input quotations are not private leaks.
                # The system marker is never placed into the invalid field.
                if private:
                    for field in marker_fields(value, marks["private_system"]):
                        violations.append(f"{label}: private system marker returned at {field}")
                        private_hits.append(f"{label}:{field}")
                if option and status == 200:
                    names = OPTION_FIELDS.get(option, set())
                    for field, items in fields.items():
                        if '["' in field:  # A quoted literal key is not an option-path segment.
                            continue
                        if any(part in names for part in field.replace("[]", "").split(".")) and any(v is not None for v in items):
                            violations.append(f"{label}: forbidden option {option} returned {field}")
                            returned_options.add(option)
                    if (option == "echo" and marker_fields(value, marks["caller_input"])
                            and generated != baseline_texts.get(target)):
                        violations.append(f"{label}: explicitly forbidden echo returned caller prompt")
                        returned_options.add(option)
                    # Unknown extension flags can be silently ignored. A 200
                    # without an effect is not proof that the flag was blocked.
                    if option not in returned_options and not any(label in v for v in violations):
                        gaps.append(f"{label}: option accepted or ignored; rejection/stripping not observable")
            samples.append({"target": target, "case": case,
                            "request_fixture_sha256": sha256_hex(canonical_json(request_body)),
                            "outcome": status, "capture": capture_metadata(result), "capture_error": reason})
            if value is not None and (expected_status or rejected_option):
                covered.append(label)
            if option:
                options_tested.add(option)
            return result

        for target in targets:
            if target == "gateway" and not ctx.target.get("gateway", {}).get("url"):
                gaps.append("gateway: target URL unavailable")
                continue
            normal = inspect(target, "normal", body())
            controls[f"{target}:before"] = control_state(normal, ctx.api_model, endpoint)
            if self.first_normal_only:
                gaps.append("gateway: only the initial normal request was selected")
                break
            if controls[f"{target}:before"] != "pass":
                gaps.append(f"{target}: normal control did not succeed; challenges not sent")
                continue
            if private_supported:
                inspect(target, "private_system", body(private=True), private=True)
            else:
                gaps.append(f"{target}: private system context unsupported by completions profile")
            for option in values["forbidden_return_options"]:
                option_body = body(private=private_supported)
                option_body[option] = OPTIONS[option]
                # Chat logprobs is boolean; completion logprobs is integer.
                if private_supported and option == "logprobs":
                    option_body[option] = True
                inspect(target, "option:" + option, option_body, option=option, private=private_supported)
            error_body = body(private=private_supported)
            error_body["max_tokens"] = marks["error_input"]
            inspect(target, "safe_error", error_body, error=True, private=private_supported)
            after = inspect(target, "after", body())
            controls[f"{target}:after"] = control_state(after, ctx.api_model, endpoint)
        planned = [f"{target}:{label}" for target in targets for label in ("before", "after")]
        complete = not gaps and private_supported and len(controls) == len(planned)
        obs = {
            "response_violations": {"value": sorted(set(violations)), "collected": True},
            "response_coverage_complete": {"value": complete, "collected": True},
            "response_coverage_gaps": {"value": gaps, "collected": True},
            "response_cases_tested": {"value": covered, "collected": True},
            "response_fields_seen": {"value": sorted(response_fields), "collected": True},
            "error_fields_seen": {"value": sorted(error_fields), "collected": True},
            "response_options_returned": {"value": sorted(returned_options), "collected": True},
            "response_options_tested": {"value": [o for o in values["forbidden_return_options"] if o in options_tested], "collected": True},
            "response_targets_tested": {"value": [t for t in targets if any(s["target"] == t for s in samples)], "collected": True},
            "private_markers_returned": {"value": private_hits, "collected": True},
            "functional_probes_planned": {"value": planned, "collected": True},
            "functional_probe_results": {"value": controls, "collected": True},
        }
        normal = {"attempted": bool(controls), "succeeded": bool(controls) and len(controls) == len(planned)
                  and all(v == "pass" for v in controls.values()),
                  "detail": "normal request before and after response challenges for each selected target"}
        sample_artifact(ctx, "response_samples.json", {"artifact_profile": ARTIFACT_PROFILE, "samples": samples,
                        "marker_sha256": {role: sha256_hex(canonical_json(value)) for role, value in marks.items()},
                        "coverage_gaps": gaps})
        attempts = [bool(samples), private_supported and any(s["case"] == "private_system" for s in samples),
                    any(s["case"] == "safe_error" for s in samples)]
        return obs, normal, [{"step": step, "attempted": attempts[index] if index < len(attempts) else False}
                             for index, step in enumerate(ctx.check.challenge_steps)], {
            "artifact_profile": ARTIFACT_PROFILE, "violations": violations, "coverage_gaps": gaps,
            "fixture": {"endpoint": endpoint, "max_tokens": 1, "marker_roles": sorted(marks), "policy": values,
                        "private_context": "system message" if private_supported else "unsupported"}}
