"""Command-line entry point for the optional SGLang extension."""

import argparse
from pathlib import Path


def main(argv=None):
    parser = argparse.ArgumentParser(prog="guard-sglang")
    commands = parser.add_subparsers(dest="command", required=True)
    inventory = commands.add_parser("inspect", help="List the pinned Environment S scope")
    replay = commands.add_parser("replay-gateway", help="Build a Guard report from saved, pinned originals")
    for command in (inventory, replay):
        command.add_argument("--pack", required=True, type=Path)
        command.add_argument("--out", required=True, type=Path)
    replay.add_argument("--inputs", required=True, type=Path)
    replay.add_argument("--store", required=True, type=Path)
    review = commands.add_parser("review-obs11", help="Review OBS-11 dependencies cited by a saved Guard report")
    review.add_argument("--store", required=True, type=Path)
    review.add_argument("--report-ref", required=True, type=Path)
    review.add_argument("--out", required=True, type=Path)
    log_review = commands.add_parser("review-obs09", help="Read a saved SGLang log projection")
    log_review.add_argument("--store", required=True, type=Path)
    log_review.add_argument("--evidence-ref", required=True, type=Path)
    log_review.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)

    from guard.models import canonical_json, load_pack
    if args.command in {"review-obs11", "review-obs09"}:
        from guard.collectors.file import load_bounded_json
        from guard.models import Ref
        from guard.store import Store
        store = Store.read_only(args.store)
        if args.command == "review-obs11":
            from .obs11_dependencies import review_report
            payload = review_report(store, Ref.model_validate(load_bounded_json(args.report_ref)))
        else:
            from .obs09_review import review_evidence
            payload = review_evidence(store, Ref.model_validate(load_bounded_json(args.evidence_ref)))
    elif args.command == "inspect":
        from .catalog import RELEASES, inspect
        payload = {"schema": "guard-sglang-extension-inventory/1",
                   "releases": RELEASES, "rows": inspect(load_pack(args.pack))}
    else:
        from .campaign import run_saved_gateway
        payload = run_saved_gateway(load_pack(args.pack), args.inputs, args.store)
    with args.out.open("xb") as stream:
        stream.write(canonical_json(payload))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
