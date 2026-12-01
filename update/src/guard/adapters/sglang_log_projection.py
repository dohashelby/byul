"""Recognize the reviewed request logger's timestamp wrapper, without trusting IDs.

The JSON object stays unchanged so field inventories and forbidden-field checks
describe the actual record. In particular, rid is not renamed to request_id.
"""
import re

_FRAME = re.compile(r"^(\d{4}-\d{2}-\d{2}T[^\s]+) (?:\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\] )?(\{.*)$")


def project_line(line):
    if type(line) is not str or len(line) > 262144 or line.splitlines() != [line]:
        return None
    match = _FRAME.fullmatch(line)
    return match.group(1) + " " + match.group(2) if match else None


def contract():
    return {"project_line": project_line, "correlation_fields": ("rid",),
            "profile": "sglang-request-json-stdout/1"}
