"""Engine-node asset check for the node agent Pod.

The control-node relay pipes the approved asset manifest in on standard input; this
tool hashes the files under the one model directory the agent mounts read-only and
prints the check result as one JSON line, in the same envelope as
tools/node_agent_reader.py. The manifest decides what is compared, but not where:
a manifest whose root is not the mounted model directory is refused unchecked.
The Gateway keeps the approved manifest and judges the result; nothing here is
trusted by it beyond being an observation.

The agent runs it as `python -I -B tools/node_agent_assets.py assets`; isolated mode
ignores PYTHONPATH, so the repository roots are added to the path below.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
import time
from typing import BinaryIO, TextIO

_ROOT = Path(__file__).resolve().parents[1]
for _path in (str(_ROOT), str(_ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from serving_runtime.target.assets import check, parse_manifest  # noqa: E402
from tools.node_agent_reader import SCHEMA  # noqa: E402

MODEL_ROOT = "/models"
MAX_MANIFEST_BYTES = 4 * 1024 * 1024


class Refused(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _run(argv: list[str], stdin: BinaryIO, model_root: str) -> dict:
    if argv != ["assets"]:
        raise Refused("BAD_ARGUMENT")
    raw = stdin.read(MAX_MANIFEST_BYTES + 1)
    if not raw or len(raw) > MAX_MANIFEST_BYTES:
        raise Refused("BAD_ARGUMENT")
    try:
        manifest = parse_manifest(raw)
    except ValueError as error:
        raise Refused("MANIFEST_INVALID") from error
    if manifest["root"] != model_root:
        raise Refused("ROOT_NOT_ALLOWED")
    return {"report": check(manifest)}


def main(argv: list[str] | None = None, *, stdin: BinaryIO | None = None, stdout: TextIO | None = None,
         model_root: str = MODEL_ROOT) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    try:
        answer = {"schema": SCHEMA, "ok": True, **_run(arguments, stdin or sys.stdin.buffer, model_root)}
        code = 0
    except Refused as refusal:
        answer = {"schema": SCHEMA, "ok": False, "code": refusal.code}
        code = 1
    answer["node_time_ns"] = time.time_ns()
    print(json.dumps(answer, separators=(",", ":"), sort_keys=True), file=stdout or sys.stdout)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
