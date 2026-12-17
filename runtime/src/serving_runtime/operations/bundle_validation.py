"""Validate target identity, bundle contents and live safety."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tarfile

from serving_runtime.operations import bundle_tools
from serving_runtime.common.kube_context import gateway_port, sensor_container, sensor_daemonset, sensor_selector
from ..enforcement.intent import load_intent, TETRAGON_RULE_MODES
from ..enforcement.tetragon import comparable_spec
from serving_runtime.policy.policy_bundle import verify_policy_bundle
from serving_runtime.observation.tetragon_state import read_tetragon_state
from .safety import evaluate, is_mode_switch_target, recent

from .operation_errors import ID, REQUIRED_ROLES, Rejected, reject

try:
    from .lab_profile import ALLOW_SELF_APPROVAL
except ModuleNotFoundError as error:
    if error.name != f"{__package__}.lab_profile":
        raise
    ALLOW_SELF_APPROVAL = False


def owned_sensor(metadata, daemon_name, daemon_uid):
    return bool(daemon_uid) and any(
        owner.get("controller") is True and owner.get("kind") == "DaemonSet"
        and owner.get("name") == daemon_name and owner.get("uid") == daemon_uid
        for owner in metadata.get("ownerReferences", [])
    )


def release_binding(status):
    """Bind the agent's verified final read to this gateway and engine generation."""
    try:
        values = [status["policy_bundle"]["bundle_id"], status["policy_bundle"]["sha256"],
                  status["policy"]["sha256"], status["policy"]["target_id"],
                  status["observation_session_id"], status["target"]["instance"]["current"]["instance_id"]]
    except (KeyError, TypeError):
        return None
    if not all(isinstance(value, str) and value.strip() for value in values):
        return None
    return hashlib.sha256(json.dumps(["guarded-release/v1", *values], separators=(",", ":")).encode()).hexdigest()


class BundleValidation:
    def current(self):
        cfg = self.config
        root = Path(cfg.bundle_root)
        current = root / "current"
        try:
            if not current.is_symlink() or not ID.fullmatch(os.readlink(current)):
                reject("VALIDATION_FAILED", reason_code="CURRENT_LINK_INVALID")
            destination = root / os.readlink(current)
            if destination.is_symlink() or not destination.is_dir():
                reject("VALIDATION_FAILED", reason_code="CURRENT_LINK_INVALID")
        except OSError:
            reject("VALIDATION_FAILED", reason_code="CURRENT_LINK_INVALID")
        bundle = self.verified_bundle(destination)
        self.check_target(bundle)
        paths = bundle.role_paths()
        try:
            intent = load_intent(paths["enforcement_intent"])
        except (OSError, ValueError):
            reject("VALIDATION_FAILED", reason_code="BUNDLE_INVALID")
        token = bundle_tools._token(cfg.token_env_file)
        try:
            state = bundle_tools._gateway_status(
                cfg.context, cfg.namespace, cfg.kubeconfig, gateway_port(), token, status_url=cfg.status_url
            )
        except bundle_tools.StatusUnavailable:
            reject("VALIDATION_FAILED", reason_code="STATUS_UNREACHABLE")
        policy = state.get("policy")
        active_bundle = state.get("policy_bundle")
        if (
            not isinstance(policy, dict)
            or not isinstance(active_bundle, dict)
            or not isinstance(policy.get("approval"), dict)
        ):
            reject("VALIDATION_FAILED", reason_code="STATUS_MISMATCH")
        if (
            active_bundle.get("bundle_id") != bundle.bundle_id
            or active_bundle.get("sha256") != bundle.sha256
            or policy["approval"].get("state") != "verified"
            or policy.get("gateway_active") is not True
        ):
            reject("STATE_CHANGED", reason_code="STATUS_MISMATCH")
        self.target_ref = bundle.target_ref
        self._release_binding = release_binding(state)
        return {
            "bundle_id": bundle.bundle_id,
            "approval": "verified",
            "policy_id": None,
            "mode": None,
            "spec_sha256": None,
        }, intent

    def verified_bundle(self, directory):
        try:
            path = Path(directory)
            if path.is_symlink() or not path.is_dir():
                reject("VALIDATION_FAILED", reason_code="BUNDLE_INVALID")
            bundle = verify_policy_bundle(path)
            bundle.require_product_gateway_profile()
            if bundle.bundle_id != path.name:
                reject("VALIDATION_FAILED", reason_code="BUNDLE_INVALID")
        except Rejected:
            raise
        except (OSError, ValueError):
            reject("VALIDATION_FAILED", reason_code="BUNDLE_INVALID")
        if REQUIRED_ROLES - bundle.role_paths().keys():
            reject("VALIDATION_FAILED", reason_code="BUNDLE_ROLES_MISSING")
        return bundle

    def check_target(self, bundle):
        if REQUIRED_ROLES - bundle.role_paths().keys():
            reject("VALIDATION_FAILED", reason_code="BUNDLE_ROLES_MISSING")
        try:
            target = json.loads(Path(bundle.role_paths()["target"]).read_text())
            kube = target.get("kubernetes")
            if not isinstance(kube, dict):
                reject("VALIDATION_FAILED", reason_code="BUNDLE_INVALID")
        except (OSError, ValueError):
            reject("VALIDATION_FAILED", reason_code="BUNDLE_INVALID")
        if (
            kube.get("context") != self.config.context
            or kube.get("namespace") != self.config.namespace
            or (self.target_ref is not None and bundle.target_ref != self.target_ref)
        ):
            reject("TARGET_MISMATCH")

    def snapshot(self):
        if not self.config.state_file:
            return {}
        path = Path(self.config.state_file)
        try:
            info = path.stat()
            if (
                path.is_symlink()
                or not stat.S_ISREG(info.st_mode)
                or info.st_mode & 0o022
                or info.st_uid not in {0, os.getuid()}
            ):
                return {}
        except OSError:
            return {}
        return read_tetragon_state(path, context=self.config.context)

    def review(self):
        try:
            if not self.config.review_file:
                return {}
            path = Path(self.config.review_file)
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as source:
                info = os.fstat(source.fileno())
                if (
                    not stat.S_ISREG(info.st_mode)
                    or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_uid not in {0, os.getuid()}
                    or info.st_size > 2 * 1024 * 1024
                ):
                    return {}
                raw = source.read(2 * 1024 * 1024 + 1)
                if len(raw) > 2 * 1024 * 1024:
                    return {}
            value = json.loads(raw)
            value["file_sha256"] = hashlib.sha256(raw).hexdigest()
            return value
        except (OSError, ValueError, TypeError):
            return {}

    def readiness(self, current, intent):
        snapshot = self.snapshot()
        rows = []
        review = self.review()
        for name in sorted(
            {p["name"] for p in snapshot.get("policies", []) if p.get("namespace") == self.config.namespace}
        ):
            policies = [
                p
                for p in snapshot.get("policies", [])
                if p.get("name") == name and p.get("namespace") == self.config.namespace
            ]
            if not all(is_mode_switch_target(p) for p in policies):
                continue
            ready = evaluate(snapshot, name, intent, review, self.monitor_seconds)
            if ready["expected"] and all(ready["expected"].values()):
                if len({p.get("node") for p in snapshot.get("policies", []) if p.get("name") == name}) != 1:
                    ready["checks"]["policy"] = False
                ready["expected"] = {**current, **ready["expected"]}
                rows.append(ready)
        return rows

    def mode_state(self, name, current):
        tool = self.tool("tetragon_mode")
        policy = tool._read_policy(self.run, self.config.context, self.config.sensor_namespace, name, self.config.namespace)
        if not policy:
            reject("STATE_CHANGED")
        result = self.run(
            [
                "kubectl",
                "--context",
                self.config.context,
                "-n",
                self.config.namespace,
                "get",
                "tracingpolicynamespaced",
                name,
                "-o",
                "json",
            ]
        )
        if result.returncode:
            reject("STATE_CHANGED")
        spec = comparable_spec(json.loads(result.stdout)["spec"])
        spec_hash = hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        return {**current, "policy_id": policy["id"], "mode": policy["mode"], "spec_sha256": spec_hash}

    def live_safety(self, name):
        snapshot = self.snapshot()
        sensor, container, selector = sensor_daemonset(), sensor_container(), sensor_selector()
        controller = self.run([
            "kubectl", "--context", self.config.context, "-n", self.config.sensor_namespace,
            "get", "daemonset", sensor, "-o", "json",
        ])
        document = json.loads(controller.stdout) if not controller.returncode else {}
        status = document.get("status", {})
        if status.get("desiredNumberScheduled") != 1 or status.get("numberReady") != 1:
            reject("SAFETY_REJECTED")
        # The existing set-mode helper executes on one Tetragon daemon. Until
        # per-node set-mode exists, require exactly one node and one ready pod.
        result = self.run(
            [
                "kubectl",
                "--context",
                self.config.context,
                "-n",
                self.config.sensor_namespace,
                "get",
                "pods",
                "-l",
                selector,
                "-o",
                "json",
            ]
        )
        pods = json.loads(result.stdout).get("items", []) if not result.returncode else []
        if len(pods) != 1:
            reject("SAFETY_REJECTED")
        pod = pods[0]
        node = pod.get("spec", {}).get("nodeName")
        meta = pod.get("metadata", {})
        controller_uid = document.get("metadata", {}).get("uid")
        if not node or meta.get("deletionTimestamp") or not owned_sensor(meta, sensor, controller_uid):
            reject("SAFETY_REJECTED")
        if not any(
            s.get("name") == container and s.get("ready") is True
            for s in pod.get("status", {}).get("containerStatuses", [])
        ):
            reject("SAFETY_REJECTED")

        def read(*args):
            value = self.run(
                [
                    "kubectl",
                    "--context",
                    self.config.context,
                    "-n",
                    self.config.sensor_namespace,
                    "exec",
                    pod["metadata"]["name"],
                    "-c",
                    container,
                    "--",
                    *args,
                ]
            )
            return value.stdout if value.returncode == 0 else None

        kernel = (read("uname", "-r") or "").strip()
        classifier = self.tool("tetragon_capability")
        cap = classifier.classify_capabilities(
            kernel=kernel,
            config=read("cat", f"/boot/config-{kernel}") or read("zcat", "/proc/config.gz"),
            lsm=read("cat", "/sys/kernel/security/lsm"),
            injection_list=read("cat", "/sys/kernel/debug/error_injection/list"),
            probe=read("tetra", "probe"),
        )
        cap["node"] = node
        snapshot["capabilities"] = [cap]
        if any(p.get("node") != node for p in snapshot.get("policies", []) if p.get("name") == name):
            reject("SAFETY_REJECTED")
        return snapshot

    def validate(self, op, before, intent):
        if op.get("server") != self.config.server:
            reject("TARGET_MISMATCH")
        kind, payload = op.get("kind"), op.get("payload", {})
        if kind not in {"bundle.apply", "bundle.switch", "tetragon.mode", "enforcement.apply"}:
            reject("VALIDATION_FAILED")
        if op.get("state") != "claimed" or not recent(op.get("created_at"), 86400):
            reject("VALIDATION_FAILED")
        try:
            lease_until = datetime.fromisoformat(op["lease_until"])
            expired = lease_until <= datetime.now(timezone.utc)
        except (KeyError, ValueError, TypeError):
            reject("VALIDATION_FAILED")
        if expired:
            reject("LEASE_EXPIRED")
        if kind == "tetragon.mode" and payload.get("mode") == "enforce":
            reject("SAFETY_REJECTED", reason_code="TETRAGON_OBSERVATION_ONLY")
        needs = kind in {"bundle.apply", "enforcement.apply"}
        if op.get("approval_required") is not needs:
            reject("APPROVAL_REQUIRED")
        if needs:
            approvals = op.get("approvals", [])
            approved = any(
                (a.get("role") == "approver" and a.get("token_id") != op.get("requested_by"))
                or (
                    kind != "enforcement.apply"
                    and ALLOW_SELF_APPROVAL
                    and self.config.lab_self_approval
                    and op.get("lab_self_approval") is True
                    and a.get("self_approval") is True
                    and a.get("token_id") == op.get("requested_by")
                    and a.get("role") in {"runtime_operator", "approver"}
                )
                for a in approvals
            )
            if not approved:
                reject("APPROVAL_REQUIRED")
        if op.get("requested_role") != "runtime_operator":
            reject("APPROVAL_REQUIRED")
        if kind == "enforcement.apply":
            if (
                payload.get("components") not in [["tetragon"], ["tetragon", "cilium"]]
                or type(payload.get("cilium_apply", False)) is not bool
                or (payload.get("cilium_apply") and "cilium" not in payload["components"])
            ):
                reject("VALIDATION_FAILED")
            bundle = self.verified_bundle(Path(self.config.bundle_root) / before["bundle_id"])
            self.check_target(bundle)
            if payload.get("bundle_id") != before["bundle_id"] or payload.get("bundle_sha256") != bundle.sha256:
                reject("STATE_CHANGED")
        if kind == "tetragon.mode":
            name, mode = payload.get("policy_name"), payload.get("mode")
            if not isinstance(name, str) or not ID.fullmatch(name) or mode != "monitor":
                reject("VALIDATION_FAILED")
            # Safety-direction monitor remains available for a known allowed rule.
            rule = name.removeprefix("runtime-").upper()
            if (
                rule not in TETRAGON_RULE_MODES
                or mode not in intent.allowed_modes(rule)
                or name != "runtime-" + rule.lower()
            ):
                reject("SAFETY_REJECTED")
            before = self.mode_state(name, before)
        expected = {k: v for k, v in op.get("expected", {}).items() if v is not None}
        if not expected or any(before.get(k) != v for k, v in expected.items()):
            reject("STATE_CHANGED", before)
        return before

    def unpack(self, raw, payload, directory):
        if hashlib.sha256(raw).hexdigest() != payload.get("archive_sha256"):
            reject("HASH_MISMATCH")
        bundle_id = payload.get("bundle_id", "")
        if not ID.fullmatch(bundle_id):
            reject("VALIDATION_FAILED")
        destination = Path(directory) / bundle_id
        destination.mkdir()
        allowed = {"bundle.json", "runtime-policy.json", "policy-approvals.json", "intent.json", "target.json"}
        seen = set()
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
            for item in archive.getmembers():
                name = Path(item.name).name
                if (
                    not item.isfile()
                    or item.name != f"{bundle_id}/{name}"
                    or name not in allowed
                    or name in seen
                    or item.size > 2 * 1024 * 1024
                ):
                    reject("VALIDATION_FAILED")
                seen.add(name)
                (destination / name).write_bytes(archive.extractfile(item).read())
        if seen != allowed:
            reject("VALIDATION_FAILED")
        bundle = self.verified_bundle(destination)
        if bundle.sha256 != payload.get("bundle_sha256") or bundle.bundle_id != bundle_id:
            reject("HASH_MISMATCH")
        self.check_target(bundle)
        return destination
