"""Shared validation for explicitly selected Kubernetes contexts."""

from __future__ import annotations

import re
from argparse import ArgumentParser


_KUBE_CONTEXT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@/+-]{0,252}")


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
