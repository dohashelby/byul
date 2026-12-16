#!/usr/bin/env python3
"""Render the reviewed vLLM audit overlay with customer image and host path."""

import argparse
import json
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
    if not re.fullmatch(r"[^\s@]+@sha256:[0-9a-f]{64}", a.gateway_image) or a.gateway_image.endswith("0" * 64):
        p.error("Gateway image must have a nonzero SHA-256 digest")
    if not re.fullmatch(r"[0-9a-f]{64}", a.product_wheel_sha256):
        p.error("product wheel SHA-256 is required")
    path = Path(a.engine_audit_host_path)
    if str(path) != a.engine_audit_host_path or path == Path("/") or not path.is_absolute() or ".." in path.parts or not re.fullmatch(r"/[A-Za-z0-9_./-]+", str(path)):
        p.error("engine audit path must be absolute and canonical")
    text = TEMPLATE.read_text()
    # Only explicitly named scalar slots can change. Host paths never rewrite Pod paths.
    values = {
        "REPLACE_RUNTIME_UID": a.runtime_uid,
        "REPLACE_GATEWAY_IMAGE": a.gateway_image,
        "REPLACE_PLUGIN_SHA256": a.product_wheel_sha256,
        "REPLACE_AUDIT_HOST_PATH": str(path),
    }
    if set(re.findall(r"REPLACE_[A-Z0-9_]+", text)) != values.keys():
        p.error("unexpected engine audit patch template")
    text = re.sub(r"REPLACE_[A-Z0-9_]+", lambda m: json.dumps(values[m[0]]), text)
    print(text, end="")


if __name__ == "__main__":
    main()
