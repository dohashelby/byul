"""Per-check engine support for chosen releases (no ENV, POL, EVD, RES or RPT objects).

For every active check in the update scope (`tools.campaign_config` exclusions applied)
and every requested release, report whether the selected Kubernetes executor resolves,
which catalog profile opens its feature and, when closed, the recorded release cause
(`executor_gaps`). This is support data, not a measurement or a verdict.

    uv run python -m tools.release_support_matrix --version 0.31.0 --version 0.32.0 --version 0.33.0
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from guard.adapters.engine_profiles import executor_feature, resolve
from guard.adapters.engine_provider import get_provider
from guard.executors.registry import _PORTABLE_KUBERNETES, resolve_executor
from guard.models import load_pack
from tools.campaign_config import UPDATE_SCOPE_EXCLUDED

ROOT = Path(__file__).resolve().parents[1]


def matrix(versions, engine="vllm"):
    pack = load_pack(ROOT / "packs/PACK-BASELINE")
    provider = get_provider(engine)
    rows = []
    for check in sorted(pack.active_checks(), key=lambda c: c.id):
        if check.id in UPDATE_SCOPE_EXCLUDED:
            continue
        row = {"check_id": check.id, "executor": check.executor, "releases": {}}
        for version in versions:
            portable = check.executor in _PORTABLE_KUBERNETES
            feature = None if portable else executor_feature(check.executor)
            support = None if portable else resolve(engine, version, feature)
            opened = resolve_executor(check.executor, "kubernetes", engine=engine, version=version) is not None
            gap = None if opened else provider.executor_gap(version, check.executor)
            row["releases"][version] = {
                "open": opened, "feature": feature,
                "profile": None if support is None else support.profile,
                "gap": None if gap is None else gap.get("cause")}
        rows.append(row)
    return {"schema": "guard-release-support-matrix/1", "engine": engine, "versions": list(versions), "rows": rows}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--version", action="append", required=True)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    result = matrix(args.version)
    text = json.dumps(result, ensure_ascii=False, indent=1) + "\n"
    if args.out:
        args.out.write_text(text, encoding="utf-8")
    for row in result["rows"]:
        cells = " | ".join(
            ("open " + (cell["profile"] or "portable")) if cell["open"] else ("closed " + str(cell["gap"]))
            for cell in row["releases"].values())
        print(f"{row['check_id']:7} {row['executor']:24} {cells}")
    closed = {v: sum(not r["releases"][v]["open"] for r in result["rows"]) for v in args.version}
    print("closed:", json.dumps(closed), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
