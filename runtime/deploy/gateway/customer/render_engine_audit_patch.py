#!/usr/bin/env python3
"""Render the reviewed vLLM audit overlay with customer image and host path."""

import argparse
from pathlib import Path
import re


TEMPLATE = Path(__file__).with_name("engine-audit.patch.yaml")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--gateway-image", required=True)
    p.add_argument("--product-wheel-sha256", required=True)
    p.add_argument("--engine-audit-host-path", required=True)
    p.add_argument("--runtime-uid", type=int, default=10000)
    a = p.parse_args()
    if not 0 < a.runtime_uid < 2**31:
        p.error("a non-root runtime UID is required")
    if not re.fullmatch(r"[^\s@]+@sha256:[0-9a-f]{64}", a.gateway_image):
        p.error("Gateway image must be digest-pinned")
    if not re.fullmatch(r"[0-9a-f]{64}", a.product_wheel_sha256):
        p.error("product wheel SHA-256 is required")
    path = Path(a.engine_audit_host_path)
    if not path.is_absolute() or ".." in path.parts or not re.fullmatch(r"/[A-Za-z0-9_./-]+", str(path)):
        p.error("engine audit path must be absolute and canonical")
    text = TEMPLATE.read_text()
    for field in ("runAsUser", "runAsGroup"):
        text = text.replace(f"{field}: 10000", f"{field}: {a.runtime_uid}")
    text = text.replace("serving-gateway:REPLACE_GATEWAY_TAG", a.gateway_image)
    text = text.replace("REPLACE_PLUGIN_SHA256", a.product_wheel_sha256)
    text = text.replace("/srv/serving/observation/engine-audit", str(path))
    if "REPLACE_" in text:
        p.error("unfilled engine audit patch placeholder")
    print(text, end="")


if __name__ == "__main__":
    main()
