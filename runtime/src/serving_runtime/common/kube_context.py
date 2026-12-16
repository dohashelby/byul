"""Shared validation for explicitly selected Kubernetes contexts."""

from __future__ import annotations

import os
import re
from argparse import ArgumentParser


_KUBE_CONTEXT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@/+-]{0,252}")


def gateway_resource(name: str | None = None) -> str:
    if name is None:
        name = os.environ.get("BYUL_GATEWAY_DEPLOYMENT", "serving-gateway")
    if len(name) > 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", label) for label in name.split(".")
    ):
        raise ValueError("invalid Gateway deployment name")
    return "deployment/" + name


def gateway_port() -> int:
    value = os.environ.get("BYUL_GATEWAY_PORT", "8080")
    if not re.fullmatch("[0-9]{1,5}", value) or not 1 <= int(value) <= 65535:
        raise ValueError("invalid Gateway port")
    return int(value)


def sensor_container() -> str:
    name = os.environ.get("BYUL_TETRAGON_CONTAINER", "tetragon")
    if not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", name):
        raise ValueError("invalid Tetragon container name")
    return name


def sensor_selector() -> str:
    value = os.environ.get("BYUL_TETRAGON_SELECTOR", "app.kubernetes.io/name=tetragon")
    if not re.fullmatch(r"[a-zA-Z0-9_.=/,-]{1,253}", value):
        raise ValueError("invalid Tetragon selector")
    return value


def _daemonset(component: str) -> str:
    name = os.environ.get(f"BYUL_{component.upper()}_DAEMONSET", component.lower())
    if len(name) > 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", label) for label in name.split(".")
    ):
        raise ValueError(f"invalid {component} DaemonSet name")
    return name


def sensor_daemonset() -> str:
    return _daemonset("Tetragon")


def cilium_daemonset() -> str:
    return _daemonset("Cilium")


def sensor_namespace(namespace: str | None = None) -> str:
    name = os.environ.get("BYUL_SENSOR_NAMESPACE", "kube-system") if namespace is None else namespace
    if not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", name):
        raise ValueError("invalid sensor namespace")
    return name


def sensor_exec(context: str, namespace: str | None, *args: str) -> list[str]:
    return [
        "kubectl", "--context", validate_kube_context(context), "-n", sensor_namespace(namespace),
        "exec", "daemonset/" + sensor_daemonset(), "-c", sensor_container(), "--", "tetra", *args,
    ]


def validate_kube_context(value: str) -> str:
    """Return a safe argv value for ``--context`` or raise ``ValueError``."""

    if value is None or value == "":
        raise ValueError("Kubernetes context is required; set --kube-context / --context or target kubernetes.context")
    if not isinstance(value, str) or _KUBE_CONTEXT.fullmatch(value) is None:
        raise ValueError(
            "kube context must be 1-253 characters using letters, digits, ._:@/+- and must not start with '-'"
        )
    return value


def add_cli_context(parser: ArgumentParser, *, namespace: bool = False) -> None:
    """Select the explicit kubectl context and, when applicable, the workload namespace."""
    parser.add_argument("--context", required=True)
    if namespace:
        parser.add_argument("--namespace", required=True)
