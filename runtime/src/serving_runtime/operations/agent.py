"""Pull one operation at a time. No remote command strings and no secret output."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
import fcntl
import hmac
import importlib.util
import json
import os
from pathlib import Path
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode, urlparse
from urllib.request import Request, build_opener, HTTPSHandler

from serving_runtime.common.observation_cli import add_once_mode
from serving_runtime.common.kube_context import gateway_port, gateway_resource, sensor_container, sensor_daemonset, sensor_namespace, sensor_selector
from serving_runtime.operations import bundle_tools
from serving_runtime.operations.bundle_tools import NoRedirect
from ..enforcement.intent import load_intent as load_intent, TETRAGON_RULE_MODES as TETRAGON_RULE_MODES
from ..enforcement.tetragon import comparable_spec as comparable_spec
from serving_runtime.policy.policy_bundle import verify_policy_bundle as verify_policy_bundle
from serving_runtime.observation.tetragon_state import read_tetragon_state as read_tetragon_state
from .safety import evaluate as evaluate, is_mode_switch_target as is_mode_switch_target, recent as recent

from .operation_errors import ID, REQUIRED_ROLES as REQUIRED_ROLES, Rejected, RestoreReported, reject, now
from .bundle_validation import ALLOW_SELF_APPROVAL, BundleValidation, owned_sensor


class PlatformClient:
    def __init__(self, url: str, token_file: str, ca_file: str | None = None):
        parsed = urlparse(url)
        if (
            parsed.scheme not in {"https", "http"}
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or parsed.path not in {"", "/"}
            or (parsed.scheme == "http" and parsed.hostname not in {"127.0.0.1", "localhost", "::1"})
        ):
            raise ValueError("platform URL requires HTTPS (HTTP only for loopback)")
        path = Path(token_file)
        info = path.stat()
        if (
            path.is_symlink()
            or not stat.S_ISREG(info.st_mode)
            or info.st_mode & 0o077
            or info.st_uid not in {0, os.getuid()}
        ):
            raise ValueError("agent token file requires private permissions and trusted ownership")
        self._token = path.read_text().strip()
        if not self._token or "\n" in self._token or "\r" in self._token:
            raise ValueError("invalid agent token file")
        self.base = url.rstrip("/") + "/api/runtime/operations"
        # cafile replaces the default trust store; never disable verification.
        if ca_file is not None and not ca_file:
            raise ValueError("CA file must not be empty")
        context = ssl.create_default_context(cafile=ca_file)
        self.opener = build_opener(NoRedirect(), HTTPSHandler(context=context))

    def derive_key(self, domain: bytes) -> bytes:
        return hmac.digest(self._token.encode("ascii"), domain, "sha256")

    def request(self, path="", body=None, *, binary=False, timeout=30):
        req = Request(
            self.base + path,
            data=None if body is None else json.dumps(body).encode(),
            headers={"Authorization": "Bearer " + self._token, "Content-Type": "application/json"},
        )
        with self.opener.open(req, timeout=timeout) as response:
            raw = response.read(16 * 1024 * 1024 + 1)
        if len(raw) > 16 * 1024 * 1024:
            reject("VALIDATION_FAILED")
        return raw if binary else json.loads(raw)


@dataclass(frozen=True)
class Config:
    server: str
    bundle_root: str
    context: str
    namespace: str
    status_url: str | None = None
    kubeconfig: str | None = None
    token_env_file: str | None = None
    state_file: str | None = None
    review_file: str | None = None
    history_file: str | None = None
    tools_dir: str = str(Path(__file__).resolve().parents[3] / "tools")
    monitor_seconds: int = 86400
    execute: bool = False
    sudo_bundle_apply: bool = False
    lab_self_approval: bool = False
    deployment_guard: str | None = None
    deployment_token_env_file: str | None = None
    sensor_namespace: str = field(default_factory=sensor_namespace)


@contextmanager
def locked(path):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(target, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


class Agent(BundleValidation):
    def __init__(self, client, config: Config):
        if config.lab_self_approval and not ALLOW_SELF_APPROVAL:
            raise ValueError("LAB self-approval is unavailable in customer builds")
        self.client, self.config = client, config
        sensor_namespace(config.sensor_namespace)
        self.monitor_seconds = config.monitor_seconds
        self.target_ref = None
        if not ID.fullmatch(config.server) or config.monitor_seconds < 0:
            raise ValueError("invalid agent configuration")
        if config.status_url is not None:
            parsed = urlparse(config.status_url)
            if (
                parsed.scheme != "http"
                or parsed.hostname not in {"127.0.0.1", "localhost"}
                or not parsed.port
                or parsed.path not in {"", "/"}
                or parsed.query
                or parsed.fragment
                or parsed.username
                or parsed.password
            ):
                raise ValueError("Gateway status URL must be local")

    def tool(self, name):
        path = Path(self.config.tools_dir) / (name + ".py")
        # Tools are installed/trusted local code; never supplied in an operation.
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        previous_module = sys.modules.get(spec.name)
        sys.modules[spec.name] = module
        sys.path.insert(0, self.config.tools_dir)
        try:
            spec.loader.exec_module(module)
        finally:
            sys.path.pop(0)
            if previous_module is None:
                sys.modules.pop(spec.name, None)
            else:
                sys.modules[spec.name] = previous_module
        return module

    def run(self, command, *, timeout=70):
        if command and command[0] == "kubectl" and self.config.kubeconfig:
            command = [command[0], "--kubeconfig", self.config.kubeconfig, *command[1:]]
        return subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)

    def execute_bundle(self, source, existing, expected_current, *, dry_run=False):
        cfg = self.config
        deployment_tokens = cfg.deployment_token_env_file or cfg.token_env_file
        if not cfg.deployment_guard or not deployment_tokens:
            reject("VALIDATION_FAILED")
        if cfg.sudo_bundle_apply:
            command = [
                "sudo",
                "-n",
                sys.executable,
                "-B",
                "-m",
                "serving_runtime",
                "bundle",
                "deploy",
                "--bundle-root",
                cfg.bundle_root,
                "--context",
                cfg.context,
                "--namespace",
                cfg.namespace,
                "--status-url",
                cfg.status_url or f"http://127.0.0.1:{gateway_port()}",
            ]
            if "BYUL_GATEWAY_DEPLOYMENT" in os.environ:
                command += ["--gateway-deployment", gateway_resource().removeprefix("deployment/")]
            command += ["--existing", existing] if existing else ["--bundle-dir", str(source)]
            if cfg.kubeconfig:
                command += ["--kubeconfig", cfg.kubeconfig]
            command += [
                "--token-env-file", deployment_tokens,
                "--deployment-guard", cfg.deployment_guard,
                "--expected-current", expected_current,
                "--operation-result",
            ]
            if dry_run:
                command.append("--dry-run")
            result = subprocess.run(command, capture_output=True, text=True, timeout=540, check=False)
            # The privileged CLI exposes only typed machine status to this caller.
            try:
                outcome = json.loads(result.stdout)
            except (ValueError, TypeError):
                reject("STATUS_UNKNOWN")
            if result.returncode:
                if outcome == {"state": "rolled_back", "code": "ROLLED_BACK"}:
                    raise RestoreReported()
                if outcome == {"state": "unknown", "code": "STATE_CHANGED"}:
                    raise bundle_tools.BundleStateChanged()
                reject("VALIDATION_FAILED" if dry_run else "STATUS_UNKNOWN")
            if outcome != {"state": "succeeded", "code": "OK"}:
                reject("STATUS_UNKNOWN")
            return
        bundle_tools.deploy_bundle(
            str(source) if source else None,
            cfg.bundle_root,
            cfg.context,
            cfg.namespace,
            cfg.status_url or f"http://127.0.0.1:{gateway_port()}",
            deployment_tokens,
            kubeconfig=cfg.kubeconfig,
            existing=existing,
            deployment_guard_path=cfg.deployment_guard,
            expected_current=expected_current,
            dry_run=dry_run,
        )

    def sync_mode(self, name):
        """Read every scheduled daemon; partial or mixed observations fail closed."""
        return self.sync_modes((name,))[name][0]

    def sync_modes(self, names, deadline=None):
        """Read each daemon once per round, including pending or unavailable daemons."""
        base = ["kubectl", "--context", self.config.context, "-n", self.config.sensor_namespace]

        def query(args):
            try:
                if deadline is None:
                    result = self.run([*base, *args])
                else:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return None
                    result = self.run([*base, *args], timeout=min(5, remaining))
                return result.stdout if result.returncode == 0 else None
            except subprocess.TimeoutExpired:
                return None

        sensor, container = sensor_daemonset(), sensor_container()
        selector = sensor_selector()
        daemonset = query(["get", "daemonset", sensor, "-o", "json"])
        pods = query(["get", "pods", "-l", selector, "-o", "json"])
        if daemonset is None or pods is None:
            return {name: (None, []) for name in names}
        controller = json.loads(daemonset)
        status = controller.get("status", {})
        uid = controller.get("metadata", {}).get("uid")
        items = json.loads(pods).get("items", [])
        desired = status.get("desiredNumberScheduled", 0)
        complete = bool(desired and len(items) == desired and status.get("numberReady") == desired)
        nodes = set()
        observations = {name: [] for name in names}
        tool = self.tool("tetragon_mode")
        for pod in items:
            meta = pod["metadata"]
            node = pod.get("spec", {}).get("nodeName")
            ready = (
                node and node not in nodes and not meta.get("deletionTimestamp")
                and owned_sensor(meta, sensor, uid)
                and any(c.get("name") == container and c.get("ready") is True
                        for c in pod.get("status", {}).get("containerStatuses", []))
            )
            nodes.add(node)
            complete = complete and bool(ready)
            output = query(["exec", meta["name"], "-c", container, "--", "tetra", "tracingpolicy", "list"]) if ready else None
            observed_at = datetime.now(timezone.utc).isoformat()
            for name in names:
                row = tool.parse_policy_row(output, name, self.config.namespace) if output is not None else None
                mode = row.get("mode") if row and row.get("state") == "enabled" else None
                observations[name].append({
                    "pod": meta["name"],
                    "pod_uid": meta.get("uid"),
                    "daemon_created_at": meta.get("creationTimestamp"),
                    "observed_at": observed_at,
                    "state": ("enabled" if mode else "pending") if output is not None else "unavailable",
                    "mode": mode if mode in {"monitor", "monitor_only", "enforce"} else None,
                })
        checks = {}
        for name, rows in observations.items():
            modes = {row["mode"] for row in rows}
            checks[name] = (modes.pop() if complete and len(modes) == 1 else None, rows)
        return checks

    def sync_gateway(self, inference=False):
        self.current()
        if not inference:
            return
        # One bounded inference request; credentials and response text never escape.
        from contextlib import nullcontext

        cfg = self.config
        bundle = self.verified_bundle(Path(cfg.bundle_root) / os.readlink(Path(cfg.bundle_root) / "current"))
        policy = json.loads(Path(bundle.role_paths()["gateway_policy"]).read_text())
        models = policy.get("allowed_models", [])
        if not models:
            reject("VALIDATION_FAILED")
        token = None
        if cfg.token_env_file:
            try:
                token = bundle_tools._token(cfg.token_env_file, "RUNTIME_INFERENCE_TOKEN")
            except (OSError, ValueError):
                reject("VALIDATION_FAILED")
            if token is None:
                reject("VALIDATION_FAILED")
        connection = (
            nullcontext(cfg.status_url)
            if cfg.status_url
            else bundle_tools._port_forward(cfg.context, cfg.namespace, cfg.kubeconfig, gateway_port())
        )
        with connection as url:
            headers = {"Content-Type": "application/json"}
            if token:
                headers["Authorization"] = "Bearer " + token
            request = Request(
                url + "/v1/completions",
                headers=headers,
                data=json.dumps({"model": models[0], "prompt": "ping", "max_tokens": 1, "stream": False}).encode(),
            )
            with build_opener(NoRedirect()).open(request, timeout=15) as response:
                body = response.read(1024 * 1024 + 1)
            value = json.loads(body)
            if len(body) > 1024 * 1024 or not isinstance(value.get("choices"), list) or not value["choices"]:
                reject("VALIDATION_FAILED")

    def process_sync(self, op):
        from ..enforcement.sync import SyncFailure, sync

        report = {
            "lease_id": op["lease_id"],
            "started_at": now(),
            "before": None,
            "after": None,
            "state": "failed",
            "code": "VALIDATION_FAILED",
            "steps": [],
            "evidence_sha256": [],
            "dry_run": not self.config.execute,
        }
        running = False
        try:
            before, intent = self.current()
            report["before"] = self.validate(op, before, intent)
            payload = op["payload"]

            def guard():
                nonlocal running
                if not running:
                    self.client.request(f"/{op['id']}/result", {**report, "state": "running", "code": "OK"})
                    running = True
                try:
                    current, current_intent = self.current()
                    self.validate(op, current, current_intent)
                except Rejected as error:
                    raise SyncFailure(str(error)) from None

            def verify(inference):
                self.sync_gateway(inference)
                observed, observed_intent = self.current()
                bundle = self.verified_bundle(Path(self.config.bundle_root) / observed["bundle_id"])
                if observed["bundle_id"] != payload["bundle_id"] or bundle.sha256 != payload["bundle_sha256"]:
                    raise SyncFailure("STATE_CHANGED")

            result = sync(
                intent,
                context=self.config.context,
                namespace=self.config.namespace,
                run=self.run,
                read_mode=self.sync_mode,
                read_daemons=self.sync_modes,
                verify_gateway=verify,
                components=payload["components"],
                cilium_apply=payload.get("cilium_apply", False),
                execute=self.config.execute,
                before_apply=guard,
            )
            report.update(result)
            report["evidence_sha256"] = [payload["bundle_sha256"]]
            try:
                report["after"], _ = self.current()
            except Exception:
                if report["state"] in {"succeeded", "rolled_back"}:
                    report.update(state="unknown", code="STATUS_UNKNOWN")
        except Rejected as error:
            report["code"] = str(error)
            if error.reason_code:
                report["reason_code"] = error.reason_code
        except bundle_tools.StatusUnavailable:
            report.update(state="unknown", code="STATUS_UNKNOWN", reason_code="STATUS_UNREACHABLE")
        except Exception:
            report.update(
                state="unknown" if running else "failed",
                code="STATUS_UNKNOWN" if running else "EXECUTION_FAILED",
            )
        if running and not report["steps"]:
            report["steps"] = [
                {"stage": stage, "state": "passed"} for stage in ("validation", "render", "dry-run")
            ] + [{"stage": stage, "state": "unknown"} for stage in ("apply", "verify")]
        if not report["steps"]:
            report["steps"] = [{"stage": "validation", "state": "failed"}] + [
                {"stage": stage, "state": "skipped"} for stage in ("render", "dry-run", "apply", "verify")
            ]
        report["finished_at"] = now()
        self.client.request(f"/{op['id']}/result", report)
        return report

    def process(self, op):
        if op.get("kind") == "enforcement.apply":
            return self.process_sync(op)
        started = now()
        report = {
            "lease_id": op["lease_id"],
            "state": "failed",
            "code": "VALIDATION_FAILED",
            "started_at": started,
            "dry_run": not self.config.execute,
            "before": None,
            "after": None,
            "steps": [],
            "evidence_sha256": [],
        }
        executing = False
        try:
            before, intent = self.current()
            report["before"] = before
            payload = op["payload"]
            with tempfile.TemporaryDirectory(prefix="runtime-agent-") as temporary:
                source, existing = None, None
                if op["kind"] == "bundle.apply":
                    raw = self.client.request(f"/{op['id']}/bundle", binary=True)
                    source = self.unpack(raw, payload, temporary)
                    report["evidence_sha256"].extend([payload["archive_sha256"], payload["bundle_sha256"]])
                elif op["kind"] == "bundle.switch":
                    existing = payload.get("bundle_id", "")
                    if not ID.fullmatch(existing):
                        reject("VALIDATION_FAILED")
                    bundle = self.verified_bundle(Path(self.config.bundle_root) / existing)
                    self.check_target(bundle)
                    report["evidence_sha256"].append(bundle.sha256)
                # Download/verification may take time: reload current immediately before validation.
                before, intent = self.current()
                before = self.validate(op, before, intent)
                if op["kind"] in {"bundle.apply", "bundle.switch"}:
                    self.execute_bundle(source, existing, before["bundle_id"], dry_run=True)
                report["before"] = before
                report["steps"].append({"stage": "validation", "state": "passed"})
                if not self.config.execute:
                    report.update(state="checked", code="DRY_RUN", after=before)
                else:
                    self.client.request(f"/{op['id']}/result", {**report, "state": "running", "code": "OK"})
                    # Renew neither lease nor request. A delayed/ambiguous operation is never rerun.
                    before2, intent2 = self.current()
                    self.validate(op, before2, intent2)
                    executing = True
                    if op["kind"] == "tetragon.mode":
                        result = self.tool("tetragon_mode").switch_mode(
                            self.config.context,
                            self.config.namespace,
                            payload["policy_name"],
                            "monitor",
                            run=self.run,
                            observation_only=True,
                            tetragon_namespace=self.config.sensor_namespace,
                            history_path=self.config.history_file,
                        )
                        report["steps"].append({"stage": "set-mode", "state": "passed" if result["ok"] else "failed"})
                        if result["ok"]:
                            report.update(state="succeeded", code="OK")
                        elif result.get("rollback_ok"):
                            report.update(state="rolled_back", code="ROLLED_BACK")
                            report["steps"].append({"stage": "rollback", "state": "passed"})
                        else:
                            report.update(state="unknown", code="STATUS_UNKNOWN")
                        report["after"] = self.mode_state(payload["policy_name"], before)
                    else:
                        self.execute_bundle(source, existing, before2["bundle_id"])
                        report["after"], _ = self.current()
                        wanted = existing or payload["bundle_id"]
                        if report["after"]["bundle_id"] != wanted:
                            raise bundle_tools.BundleStateChanged()
                        report.update(state="succeeded", code="OK")
                        report["steps"].extend(
                            {"stage": stage, "state": "passed"} for stage in ("link", "restart", "status")
                        )
        except Rejected as error:
            if error.observed is not None:
                report["before"] = error.observed
            report.update(
                state="unknown" if executing else "failed", code="STATUS_UNKNOWN" if executing else str(error)
            )
            if error.reason_code:
                report["reason_code"] = error.reason_code
        except bundle_tools.BundleStateChanged:
            report.update(state="unknown" if executing else "failed", code="STATE_CHANGED")
        except bundle_tools.StatusUnavailable:
            report.update(state="unknown", code="STATUS_UNKNOWN")
            report["reason_code"] = "STATUS_UNREACHABLE"
        except RuntimeError as error:
            # apply_bundle explicitly distinguishes rollback and unverified restoration.
            restored = isinstance(error, RestoreReported) or (
                isinstance(error, bundle_tools.BundleApplyError) and error.outcome.get("state") == "rolled_back"
            )
            if restored:
                try:
                    after, _ = self.current()
                    restored = after["bundle_id"] == report["before"]["bundle_id"]
                    report["after"] = after
                except Exception:
                    restored = False
            report.update(
                state="rolled_back" if restored else "unknown", code="ROLLED_BACK" if restored else "STATUS_UNKNOWN"
            )
            report["steps"].append({"stage": "rollback", "state": "passed" if restored else "unknown"})
        except Exception:
            report.update(
                state="unknown" if executing else "failed", code="STATUS_UNKNOWN" if executing else "VALIDATION_FAILED"
            )
        if not any(s["stage"] == "validation" for s in report["steps"]):
            report["steps"].append({"stage": "validation", "state": "failed"})
        stages = ("set-mode",) if op.get("kind") == "tetragon.mode" else ("link", "restart", "status")
        for stage in stages:
            if not any(s["stage"] == stage for s in report["steps"]):
                report["steps"].append({"stage": stage, "state": "unknown" if executing else "skipped"})
        report["finished_at"] = now()
        # No subprocess stdout, exception text, addresses, kubeconfig, tokens or names.
        self.client.request(f"/{op['id']}/result", report)
        return report

    def available_bundles(self):
        """Advertise verified same-target IDs and hashes only; never local paths."""
        bundles = []
        try:
            paths = sorted(Path(self.config.bundle_root).iterdir())
        except OSError:
            return bundles
        for path in paths:
            if not ID.fullmatch(path.name) or path.is_symlink() or not path.is_dir():
                continue
            try:
                bundle = self.verified_bundle(path)
                self.check_target(bundle)
                bundles.append({"bundle_id": bundle.bundle_id, "sha256": bundle.sha256})
            except (OSError, ValueError, KeyError, TypeError):
                continue
            if len(bundles) >= 256:
                break
        return bundles

    def once(self):
        listing = self.client.request("?" + urlencode({"server": self.config.server}))
        self.monitor_seconds = max(self.config.monitor_seconds, listing.get("monitor_seconds", 86400))
        current, policies = None, []
        try:
            current, intent = self.current()
            policies = self.readiness(current, intent)
        except Exception:
            pass
        self.client.request(
            "/agent-state",
            {
                "server": self.config.server,
                "current": current,
                "policies": policies,
                "bundles": self.available_bundles() if current else [],
            },
        )
        for candidate in listing["items"]:
            if candidate["state"] == "approved":
                op = self.client.request(f"/{candidate['id']}/claim", {})
                return self.process(op)
        return None


def add_arguments(parser):
    for flag in ("platform-url", "agent-token-file", "server", "bundle-root", "context", "namespace", "lock-file"):
        parser.add_argument("--" + flag, required=True)
    for flag in ("kubeconfig", "token-env-file", "state-file", "review-file", "history-file", "ca-file"):
        parser.add_argument("--" + flag)
    parser.add_argument("--sensor-namespace", default=os.environ.get("BYUL_SENSOR_NAMESPACE", "kube-system"))
    parser.add_argument("--tools-dir", default=Config.tools_dir)
    parser.add_argument("--deployment-guard", help="묶음 적용·전환용 현재 외부 승인·필수 UPDATE 근거 설정")
    parser.add_argument("--deployment-token-env-file", help="묶음 검증 배포용 조회·추론 토큰 파일")
    parser.add_argument(
        "--status-url",
        default=Config.status_url,
        help="로컬 Gateway 직접 조회(명시할 때만); 기본은 deployment 새 port-forward",
    )
    parser.add_argument("--monitor-seconds", type=int, default=86400)
    parser.add_argument("--interval", type=float, default=10)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--dry-run", action="store_true", help="기본값: 실행 없이 검증 결과 보고")
    group.add_argument("--execute", action="store_true", help="검증 후 실제 서버 변경")
    parser.add_argument("--sudo-bundle-apply", action="store_true")
    if ALLOW_SELF_APPROVAL:
        parser.add_argument("--lab-self-approval", action="store_true")
    else:
        parser.set_defaults(lab_self_approval=False)
    add_once_mode(parser)


def main(args):
    config = Config(**{k: getattr(args, k) for k in Config.__dataclass_fields__})
    try:
        client = PlatformClient(args.platform_url, args.agent_token_file, args.ca_file)
        agent = Agent(client, config)
        with locked(args.lock_file):
            while True:
                try:
                    result = agent.once()
                    if result:
                        print(json.dumps({k: result[k] for k in ("state", "code", "dry_run")}))
                except Exception:
                    print("agent: polling/report unavailable; no automatic replay", file=sys.stderr)
                    if args.once:
                        return 1
                if args.once:
                    return 0
                time.sleep(max(1, args.interval))
    except (OSError, ValueError):
        print("agent: configuration or lock unavailable", file=sys.stderr)
        return 1
