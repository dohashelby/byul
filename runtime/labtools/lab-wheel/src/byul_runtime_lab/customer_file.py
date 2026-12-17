"""Fixed synthetic customer file fixture, available only in the separate LAB wheel."""
import hashlib
from pathlib import Path
import re

from .injection import _payload_contains_marker, is_lab_inject_enabled, LAB_INJECT_MARKER

MARKER = "[BYUL_LAB_CUSTOMER_09]"
FILE_PATH = Path("/run/byul-lab/customer-demo.json")
FILE_SHA256 = "54e062f45beb1ae178c54a45ead770de3f99f3c1b8243deee0840e3337edb956"


def maybe_read_customer_file(payload, *, environ=None):
    if not is_lab_inject_enabled(environ) or not _payload_contains_marker(payload, MARKER):
        return None
    if _payload_contains_marker(payload, LAB_INJECT_MARKER):
        raise ValueError("use one LAB scenario per request")
    from serving_runtime.audit_plugin.context import current_request_id
    from serving_runtime.audit_plugin.sys_audit import audited_read_bytes

    rid = current_request_id()
    if not isinstance(rid, str) or not re.fullmatch(r"(?:chatcmpl|cmpl)-(?:byul-cb-)?[0-9a-f]{32}", rid):
        raise RuntimeError("LAB customer read requires a Gateway request context")
    data = audited_read_bytes(FILE_PATH, expected_sha256=FILE_SHA256)
    return {"lab_injected": True, "scenario": "09-customer-file", "read_completed": True,
            "bytes_read": len(data), "target_sha256": hashlib.sha256(str(FILE_PATH).encode()).hexdigest()}
