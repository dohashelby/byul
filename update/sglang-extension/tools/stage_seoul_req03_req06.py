"""Worker entry point for the approved REQ-03 and REQ-06 node staging bridge."""
import base64
import json
import sys

from guard.runtime.bounded import strict_json
from guard_sglang.req03_seoul_owner import stage_req03_held_node
from guard_sglang.stored_seoul_owner import verify_stored_worker_assets


def main():
    value = strict_json(sys.stdin.buffer.read(1024 * 1024 + 1), limit=1024 * 1024)
    check = value.pop("check")
    if check == "REQ-03" and set(value) == {"role", "deployment", "mount", "raw_b64"}:
        value["raw"] = base64.b64decode(value.pop("raw_b64"), validate=True)
        reply = stage_req03_held_node(**value)
    elif check == "REQ-06" and set(value) == {"side", "deployment", "source", "node"}:
        reply = verify_stored_worker_assets(**value)
    else:
        raise ValueError("SGLANG_SEOUL_WORKER_REQUEST_INVALID")
    print(json.dumps(reply, separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError):
        print("SGLANG_SEOUL_WORKER_STAGING_FAILED", file=sys.stderr)
        sys.exit(1)
