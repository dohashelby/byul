"""Owned port-forward for environment S's loopback-only strict Gateway."""

from contextlib import contextmanager
from copy import deepcopy
from queue import Empty, Queue
import re
import subprocess
import sys
from threading import Thread
from urllib.parse import urlsplit

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import capture_pipes, strict_json
from guard.runtime.kubernetes_binding import validate_container_binding, verify_owned_pod
from guard.runtime.kubernetes_http import KubernetesBindingError, KubernetesHTTP, REQUEST_BINDING_PROFILE

from .req08_timing import REQUEST_WINDOW_S


_PORT_LINE = re.compile(rb"Forwarding from 127\.0\.0\.1:([0-9]{1,5}) -> 8080\r?\n")


def _ready_port(child):
    answer = Queue(maxsize=1)

    def read():
        try:
            line = child.stdout.readline(256)
        except OSError:
            line = b""
        answer.put_nowait(line)
        # Keep the pipe drained while forwarding, without retaining request logs.
        try:
            while child.stdout.read(256):
                pass
        except OSError:
            pass

    worker = Thread(target=read, daemon=True)
    worker.start()
    try:
        line = answer.get(timeout=8)
    except Empty:
        raise KubernetesBindingError() from None
    match = _PORT_LINE.fullmatch(line)
    if match is None or child.poll() is not None or not 1 <= int(match[1]) <= 65535:
        raise KubernetesBindingError()
    return int(match[1])


def _stop(child):
    if child.poll() is None:
        child.terminate()
    try:
        child.wait(timeout=3)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait(timeout=3)
    finally:
        child.stdout.close()


class Req08EnvironmentSGateway:
    """Verify the real Gateway Pod around a loopback request and engine readiness."""

    def __init__(self, target, env, *, runner=None):
        self.base = KubernetesHTTP(target, env, duration=REQUEST_WINDOW_S, profile=REQUEST_BINDING_PROFILE, runner=runner)
        self.engine = self.base.endpoint
        self.api_model = self.base.api_model
        self.target_sha256 = self.base.target_sha256
        self.binding = deepcopy(self.base.binding)
        launcher = target.get("req08_gateway")
        if type(launcher) is not dict or set(launcher) != {"binding", "run_label"}:
            raise KubernetesBindingError()
        expected = deepcopy(launcher["binding"])
        validate_container_binding(expected)
        self.run_label = launcher["run_label"]
        if (self.run_label not in (None, self.binding["run_id"])
                or expected["container"] != "gateway"
                or expected["namespace"] != self.binding["engine"]["namespace"]
                or expected["namespace_uid"] != self.binding["engine"]["namespace_uid"]
                or expected["pod_uid"] in {self.binding[role]["pod_uid"] for role in ("engine", "probe")}):
            raise KubernetesBindingError()
        self.binding["gateway"] = expected
        self._child = None

    def _verify(self, *, require_ready=True):
        self.base._verify(require_ready=require_ready)
        gateway = self.binding["gateway"]
        namespace = self.base._call(["get", "namespace", gateway["namespace"], "-o", "json"])
        pod = self.base._call(["--namespace=" + gateway["namespace"], "get", "pod", gateway["pod"], "-o", "json"])
        if (namespace.get("kind") != "Namespace" or namespace["metadata"].get("name") != gateway["namespace"]
                or pod.get("kind") != "Pod" or pod["spec"].get("serviceAccountName") != "gateway"
                or pod["spec"].get("automountServiceAccountToken") is not False):
            raise KubernetesBindingError()
        verify_owned_pod(pod, namespace["metadata"], gateway, self.run_label, require_ready=require_ready)

    @contextmanager
    def open(self):
        if self._child is not None:
            raise KubernetesBindingError()
        self._verify()
        gateway = self.binding["gateway"]
        argv = [self.base.binary, "--context=" + self.binding["context"], "--namespace=" + gateway["namespace"],
                "port-forward", "--address=127.0.0.1", "pod/" + gateway["pod"], ":8080"]
        self._child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                       stderr=subprocess.DEVNULL, bufsize=0)
        try:
            self.gateway = urlsplit(f"http://127.0.0.1:{_ready_port(self._child)}")
            self._verify()
            yield self
        finally:
            try:
                _stop(self._child)
            finally:
                self._child = None

    def gateway_call(self, source, payload, remaining, max_capture):
        if self._child is None or self._child.poll() is not None:
            raise KubernetesBindingError()
        completed = capture_pipes([sys.executable, "-I", "-S", "-c", source, str(remaining)],
            timeout=remaining, env_extra={}, max_stdout_bytes=max_capture, max_stderr_bytes=4096,
            input_bytes=payload)
        if (completed["returncode"] != 0 or completed["capture"]["complete"] is not True
                or self._child.poll() is not None):
            raise KubernetesBindingError()
        return strict_json(completed["stdout_bytes"], limit=max_capture)

    def qualify_ready(self, raw, expected):
        """Bind the existing /api/status ready record to the current approved policy and engine."""
        status = strict_json(raw, limit=128 * 1024)
        try:
            policy, target, auth, backend = (status[key] for key in ("policy", "target", "auth", "backend"))
            viewer_roles = auth["route_roles"]["GET /api/*"]
            inference_roles = auth["route_roles"]["POST /v1/chat/completions"]
            actual = target["instance"]["current"]
            engine = self.binding["engine"]
            if (status["status"] != "ok" or status["backend_kind"] != "sglang" or status["environment"] != expected["environment"]
                    or status["run_id"] != expected["run_id"] or status["observation_session_id"] != expected["observation_session_id"]
                    or policy["profile"] != "default" or policy["valid"] is not True or policy["gateway_active"] is not True
                    or policy["test_only"] is not False or type(policy["passthrough_count"]) is not int or policy["passthrough_count"] != 0
                    or policy["approval"]["state"] != "verified" or policy["sha256"] != expected["runtime_policy_sha256"]
                    or status["gateway"] != {"host": "127.0.0.1", "port": 8080}
                    or backend["healthy"] is not True or backend["health_path"] != "/ready"
                    or auth["state"] != "ok" or auth["method"] != "bearer_sha256"
                    or type(viewer_roles) is not list or "viewer" not in viewer_roles
                    or type(inference_roles) is not list or "inference" not in inference_roles
                    or target["registration"] != "ok" or target["target_id"] != expected["target_id"]
                    or target["gateway_hold"] is not None or target["verification"]["state"] != "ok"
                    or target["instance"]["state"] != "ok"
                    or any(actual[key] != engine[key] for key in ("pod_uid", "container_id", "restart_count", "node"))):
                raise ValueError
        except (TypeError, KeyError, ValueError):
            raise KubernetesBindingError() from None
        return sha256_hex(canonical_json({"status_sha256": sha256_hex(raw), "target_sha256": self.target_sha256}))
