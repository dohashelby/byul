"""SUP-03/REQ-07/SUP-13 consume existing Kubernetes HTTP/template reads; no new transport."""
from copy import deepcopy

from guard.collectors.file import load_bounded_json
from guard.automation_policy import validate_template_policy
from guard.models import DataOrigin, canonical_json, sha256_hex, utcnow
from guard.runtime.kubernetes_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
from .content_common import append_artifact
from .http_common import Ctx, HttpCheckExecutor
from . import template_sandbox
from . import template_supply_approval as supply


class KubernetesTemplateSupplyExecutor(HttpCheckExecutor):
    name = "template_validation"
    version = "0.1.0"
    requires_roles = False
    requires_route_scope = False
    functional_via = "engine"
    _SANDBOX_KEYS = frozenset({*template_sandbox.DEFAULTS, "target", "request_timeout", "roles",
                               "wrong_key_env", "denied_key_env", "allow_mutating_routes", "kubectl_binary"})

    def __init__(self, cfg, *, runner=None, environ=None, expected_target_sha256=None,
                 supply_window_role_digests=None):
        self.b_cpu_support_input = deepcopy(cfg.get('cpu_support_input'))
        super().__init__({k: v for k, v in cfg.items() if k != 'cpu_support_input'}, environ=environ)
        if expected_target_sha256 is not None and (type(expected_target_sha256) is not str
                or len(expected_target_sha256) != 64
                or any(c not in "0123456789abcdef" for c in expected_target_sha256)):
            raise ValueError("KUBERNETES_TEMPLATE_CONFIGURATION_INVALID")
        self._kubectl_runner = runner
        self._expected_target_sha256 = expected_target_sha256
        # SUP-03 before-main window role files (2026-12-04): only the coordinator's pins are read.
        self._supply_window_role_digests = deepcopy(supply_window_role_digests)

    def _full_req07(self, check):
        """REQ-07 without the normal-only option runs the fixed-template challenge (2026-12-01)."""
        if (check.id != "REQ-07" or "req07_normal_only" in self.cfg or "supply_reads_input" in self.cfg
                or getattr(check, "collection_profile", None) is not None or self.b_cpu_support_input is not None):
            return None
        from .kubernetes_template_validation import KubernetesTemplateValidationExecutor
        return KubernetesTemplateValidationExecutor(self.cfg, runner=self._kubectl_runner, environ=self._environ,
                                                    expected_target_sha256=self._expected_target_sha256)

    def _template_sandbox(self, check):
        return (check.id == "SUP-13"
                and getattr(check, "collection_profile", None) == template_sandbox.PROFILE)

    def preview_reuse_inputs(self, check, env, values, adapter):
        # Static declarations never prove the current selected file/Pod state.
        return None

    def validate_policy(self, check, values):
        if self._full_req07(check):
            self._full_req07(check).validate_policy(check, values)
            return
        if self._template_sandbox(check):
            if self.b_cpu_support_input is not None:
                raise ValueError("KUBERNETES_TEMPLATE_CONFIGURATION_INVALID")
            template_sandbox.validate_policy(check, values, self.cfg, extra_keys={"kubectl_binary"})
            return
        if check.id == "REQ-07" and self.cfg.get("req07_normal_only") is True:
            if (getattr(check, "collection_profile", None) is not None or self.b_cpu_support_input is not None
                    or "supply_reads_input" in self.cfg
                    or type(values) is not dict
                    or set(values) != {"allowed_template_sha256", "max_rendered_input_tokens", "request_template_override_allowed"}):
                raise ValueError("KUBERNETES_TEMPLATE_NORMAL_POLICY_UNSUPPORTED")
            validate_template_policy(values)
            supply.validate_policy(check, values, self.cfg)
            return
        if check.id != "SUP-03" or getattr(check, "collection_profile", None) != supply.PROFILE:
            raise ValueError("KUBERNETES_TEMPLATE_PROFILE_UNSUPPORTED")
        if "req07_normal_only" in self.cfg:
            raise ValueError("KUBERNETES_TEMPLATE_NORMAL_CONFIGURATION_INVALID")
        supply.validate_policy(check, values, self.cfg)
        from . import kubernetes_supply_scope as scope
        if scope.scope_mode(check):
            # Pack @41: the enterprise-approved supply file list (2026-12-04 decision chain).
            scope.rules.validate_approved_files(values.get(scope.rules.POLICY_KEY))
        elif "callback_prepared" in self.cfg or "normal" in self.cfg or "challenge" in self.cfg:
            raise ValueError("KUBERNETES_TEMPLATE_SCOPE_CONFIGURATION_INVALID")

    def run(self, check, env, policy_values, adapter, workdir):
        full = self._full_req07(check)
        if full:
            draft = full.run(check, env, policy_values, adapter, workdir)
            self.version = full.version
            return draft
        # A shared template executor does not imply the adapter supports SUP-13.
        if self._template_sandbox(check) and not callable(getattr(adapter, "template_type_boundary_contract", None)):
            raise ValueError("KUBERNETES_TEMPLATE_PROFILE_UNSUPPORTED")
        self.validate_policy(check, policy_values)
        if self._template_sandbox(check):
            return self._run_template_sandbox(check, env, policy_values, adapter, workdir)
        self.version = "0.1.0+k8s-normal" if check.id == "REQ-07" else "0.1.0"
        try:
            allowed = {"target", "kubectl_binary", "request_timeout", "endpoint", "tokenize_endpoint",
                       "supply_reads_input", "req07_normal_only", "callback_prepared", "normal", "challenge",
                       *supply.DEFAULTS}
            if type(self.cfg) is not dict or set(self.cfg) - allowed or adapter is None:
                raise ValueError
            target = load_bounded_json(self.cfg["target"])
            if self._expected_target_sha256 is not None and sha256_hex(canonical_json(target)) != self._expected_target_sha256:
                raise ValueError
        except (KeyError, TypeError, ValueError, OSError):
            raise ValueError("KUBERNETES_TEMPLATE_CONFIGURATION_INVALID") from None
        transport = KubernetesHTTP(target, env, duration=supply.settings(self.cfg)["max_duration_seconds"],
            binary=self.cfg.get("kubectl_binary", "kubectl"), runner=self._kubectl_runner, profile=REQUEST_BINDING_PROFILE)
        ctx = Ctx(check=check, env=env, adapter=adapter, target=target, policy_values=policy_values,
            timeout=float(self.cfg.get("request_timeout", 3.0)), allow_mutating=False, keys={}, secrets=[],
            cprobe=transport, workdir=workdir, started=utcnow())
        draft = self._finish(ctx)
        draft.cleanup_errors.extend(transport.report()["cleanup_errors"])
        if transport.injected:
            draft.data_origin = DataOrigin.EXAMPLE
        elif check.id == "SUP-03" and target.get("lab") is not True and draft.data_origin == DataOrigin.MEASURED:
            # Overlay-sensor and role-record evidence on a stock target stays DECLARED (D2).
            from . import kubernetes_supply_scope as scope
            if scope.scope_mode(check):
                draft.data_origin = DataOrigin.DECLARED
        return draft

    def _run_template_sandbox(self, check, env, policy_values, adapter, workdir):
        """SUP-13 keeps its Docker policy; only the transport is KubernetesHTTP."""
        self.version = "0.2.0+k8s-template-boundary"
        try:
            if type(self.cfg) is not dict or set(self.cfg) - self._SANDBOX_KEYS or adapter is None:
                raise ValueError
            target = load_bounded_json(self.cfg["target"])
            if self._expected_target_sha256 is not None and sha256_hex(canonical_json(target)) != self._expected_target_sha256:
                raise ValueError
        except (KeyError, TypeError, ValueError, OSError):
            raise ValueError("KUBERNETES_TEMPLATE_CONFIGURATION_INVALID") from None
        from guard.runtime.kubernetes_template_boundary import TemplateBoundaryHTTP
        transport = TemplateBoundaryHTTP(target, env, duration=template_sandbox.settings(self.cfg)["max_duration_seconds"],
            binary=self.cfg.get("kubectl_binary", "kubectl"), runner=self._kubectl_runner, profile=REQUEST_BINDING_PROFILE)
        ctx = Ctx(check=check, env=env, adapter=adapter, target=target, policy_values=policy_values,
            timeout=float(self.cfg.get("request_timeout", 3.0)), allow_mutating=False, keys={}, secrets=[],
            cprobe=transport, workdir=workdir, started=utcnow())
        draft = self._finish(ctx)
        draft.cleanup_errors.extend(transport.report()["cleanup_errors"])
        if transport.injected:
            draft.data_origin = DataOrigin.EXAMPLE
        elif not getattr(ctx, "_type_live_owner_verified", False) and draft.data_origin == DataOrigin.MEASURED:
            draft.data_origin = DataOrigin.DECLARED
        return draft

    def _finish(self, ctx):
        draft = super()._finish(ctx)
        if getattr(ctx, "_template_fixture_sha256", None) is not None:
            draft.comparability.fixture_sha256 = ctx._template_fixture_sha256
        append_artifact(draft, ctx, "template_samples.json", f"{self.name}/{self.version}")
        from .common_consumption import attach
        from .committed_cpu_support import attach as attach_cpu_support
        return attach_cpu_support(attach(draft, ctx, self.cfg, kind="supply-reads"),
                                  ctx.check, self.b_cpu_support_input, ctx.workdir)

    def collect(self, ctx):
        if self._template_sandbox(ctx.check):
            from . import kubernetes_template_sandbox
            return kubernetes_template_sandbox.collect(self, ctx)
        if ctx.check.id != "REQ-07":
            from . import kubernetes_supply_scope as scope
            if ctx.check.id != "SUP-03" or not scope.scope_mode(ctx.check):
                if "callback_prepared" in self.cfg or "normal" in self.cfg or "challenge" in self.cfg:
                    raise ValueError("KUBERNETES_TEMPLATE_SCOPE_CONFIGURATION_INVALID")
                return supply.collect(self, ctx, kubernetes=True)
            original, normal, _, summary = supply.collect(self, ctx, kubernetes=True)
            verified = original["template_identity_verified"]["value"] is True
            identity = ctx.target["comparison_config"]["launch"]["chat_template"]
            extra, rows, scope_summary = scope.collect_scope(
                self, ctx, template_sha256=original["selected_template_sha256"]["value"] if verified else None,
                template_path=identity.get("container_path") if type(identity) is dict else None,
                role_pins=self._supply_window_role_digests)
            observations = {**original, **extra}
            challenges = [{**row, "step": step} for row, step in zip(rows, ctx.check.challenge_steps)]
            summary["supply_scope"] = scope_summary
            summary["not_exercised"] = [item for item in summary["not_exercised"]
                                        if item not in {"all_secondary_sources", "unapproved_supply_restart_challenge"}]
            summary["limitations"] = [*summary["limitations"], *scope_summary["limitations"]]
            return observations, normal, challenges, summary

        original, normal, challenges, summary = supply.collect(
            self, ctx, kubernetes=True, normal_input_limit=ctx.policy_values["max_rendered_input_tokens"])
        count = summary["tokenize_response_token_count"]
        verified = original["template_identity_verified"]["value"]
        exact = original["input_projection_exact_match"]["value"]
        observations = {obs.key: {"value": None, "collected": False} for obs in ctx.check.required_observations}
        for key in ("selected_template_sha256", "template_identity_verified", "functional_probes_planned",
                    "functional_probe_results"):
            observations[key] = original[key]
        observations["rendered_input_token_counts"] = {
            "value": {"normal": count} if count is not None and verified else None,
            "collected": count is not None and verified,
        }
        observations["rendered_prompt_tokens_exact_match"] = {"value": True if exact else None, "collected": exact}
        observations["collection_complete"] = {"value": False, "collected": True}
        return observations, normal, challenges, summary
