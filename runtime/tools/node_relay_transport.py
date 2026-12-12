"""Kubernetes transport for the control-node observation relay."""

from __future__ import annotations

import json
import re
import subprocess
from typing import Any, Callable

from tools import node_agent_reader as reader


AGENT_LABEL = "app=byul-node-agent"
READER_PATH = "/opt/byul/runtime/tools/node_agent_reader.py"
ASSETS_PATH = "/opt/byul/runtime/tools/node_agent_assets.py"
_POD_NAME = re.compile(r"[a-z0-9](?:[-.a-z0-9]{0,251}[a-z0-9])?")


class PullFailure(Exception):
    """The agent could not be reached or answered badly; `code` is a short class name."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class KubectlFetch:
    """Run one reader command in the agent Pod of one engine node and parse its JSON line."""

    def __init__(self, *, context: str, namespace: str, node: str, kubectl: str = "kubectl",
                 timeout_s: float = 20.0, asset_timeout_s: float = 900.0, runner: Callable[..., Any] = subprocess.run):
        self.context, self.namespace, self.node = context, namespace, node
        self.kubectl, self.timeout_s, self.asset_timeout_s, self.runner = kubectl, timeout_s, asset_timeout_s, runner
        self._pod: str | None = None

    def _base(self) -> list[str]:
        return [self.kubectl, "--context", self.context, "-n", self.namespace]

    def _run(self, command: list[str], *, timeout_s: float | None = None, stdin: str | None = None) -> subprocess.CompletedProcess:
        extra = {} if stdin is None else {"input": stdin}
        try:
            return self.runner(command, capture_output=True, text=True, timeout=timeout_s or self.timeout_s, check=False, **extra)
        except subprocess.TimeoutExpired as error:
            raise PullFailure("TIMEOUT") from error
        except FileNotFoundError as error:
            raise PullFailure("KUBECTL_MISSING") from error
        except OSError as error:
            raise PullFailure("EXEC_FAILED") from error

    def _ready_on_node(self, pod: dict) -> bool:
        status = pod["status"]
        return (pod["spec"].get("nodeName") == self.node and status.get("phase") == "Running"
                and any(c.get("type") == "Ready" and c.get("status") == "True" for c in status.get("conditions", [])))

    def _find_pod(self) -> str:
        done = self._run([*self._base(), "get", "pods", "-l", AGENT_LABEL,
                          "--field-selector", f"spec.nodeName={self.node}", "-o", "json"])
        if done.returncode != 0:
            raise PullFailure("AGENT_LOOKUP_FAILED")
        try:
            items = json.loads(done.stdout)["items"]
            for item in items:
                if self._ready_on_node(item):
                    return item["metadata"]["name"]
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            raise PullFailure("AGENT_LOOKUP_FAILED") from error
        raise PullFailure("AGENT_NOT_FOUND")

    def __call__(self, args: list[str], stdin: bytes | None = None) -> dict:
        """Run `args` in the agent Pod; the `assets` command takes the manifest on stdin and gets a long timeout."""
        assets = bool(args) and args[0] == "assets"
        try:
            if self._pod is None:
                self._pod = self._find_pod()
            try:
                text = None if stdin is None else stdin.decode("utf-8")
            except UnicodeDecodeError as error:
                raise PullFailure("BAD_RESPONSE") from error
            done = self._run(
                [*self._base(), "exec", *(["-i"] if text is not None else []), self._pod, "--",
                 "python", "-I", "-B", ASSETS_PATH if assets else READER_PATH, *args],
                timeout_s=self.asset_timeout_s if assets else None, stdin=text,
            )
            try:
                answer = json.loads(done.stdout)
            except ValueError as error:
                raise PullFailure("BAD_RESPONSE") from error
            if not isinstance(answer, dict) or answer.get("schema") != reader.SCHEMA or type(answer.get("ok")) is not bool:
                raise PullFailure("BAD_RESPONSE")
            return answer
        except PullFailure:
            self._pod = None  # look the Pod up again next time (it may have been replaced)
            raise


class NamedKubectlFetch(KubectlFetch):
    """Use a Role scoped to one node-agent Pod name."""

    def __init__(self, agent_pod: str, **kwargs: Any):
        if not _POD_NAME.fullmatch(agent_pod):
            raise ValueError("invalid node-agent Pod name")
        super().__init__(**kwargs)
        self.agent_pod = agent_pod

    def _find_pod(self) -> str:
        name = self.agent_pod
        done = self._run([*self._base(), "get", "pod", name, "-o", "json"])
        if done.returncode != 0:
            raise PullFailure("AGENT_LOOKUP_FAILED")
        try:
            pod = json.loads(done.stdout)
            metadata = pod["metadata"]
            if (metadata.get("name") == name and metadata.get("labels", {}).get("app") == "byul-node-agent"
                    and not metadata.get("deletionTimestamp") and self._ready_on_node(pod)):
                return name
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            raise PullFailure("AGENT_LOOKUP_FAILED") from error
        raise PullFailure("AGENT_NOT_FOUND")
