"""Command-line entry point for the optional SGLang extension."""

import argparse
from pathlib import Path


def main(argv=None):
    from .field_preparation import CHECK_INPUTS

    parser = argparse.ArgumentParser(prog="guard-sglang")
    commands = parser.add_subparsers(dest="command", required=True)
    inventory = commands.add_parser("inspect", help="List the pinned Environment S scope")
    replay = commands.add_parser("replay-gateway", help="Build a Guard report from saved, pinned originals")
    for command in (inventory, replay):
        command.add_argument("--pack", required=True, type=Path)
        command.add_argument("--out", required=True, type=Path)
    replay.add_argument("--inputs", required=True, type=Path)
    replay.add_argument("--store", required=True, type=Path)
    observers = commands.add_parser("replay-observers", help="Archive pinned SGLang observer metadata in a Guard report")
    observers.add_argument("--pack", required=True, type=Path)
    observers.add_argument("--inputs", required=True, type=Path)
    observers.add_argument("--store", required=True, type=Path)
    observers.add_argument("--out", required=True, type=Path)
    review = commands.add_parser("review-obs11", help="Review OBS-11 dependencies cited by a saved Guard report")
    review.add_argument("--store", required=True, type=Path)
    review.add_argument("--report-ref", required=True, type=Path)
    review.add_argument("--out", required=True, type=Path)
    log_review = commands.add_parser("review-obs09", help="Read a saved SGLang log projection")
    log_review.add_argument("--store", required=True, type=Path)
    log_review.add_argument("--evidence-ref", required=True, type=Path)
    log_review.add_argument("--out", required=True, type=Path)
    log_chain = commands.add_parser("review-obs09-chain", help="Compare the saved OBS-09 metadata stages")
    log_chain.add_argument("--manifest", required=True, type=Path)
    log_chain.add_argument("--manifest-sha256", required=True)
    log_chain.add_argument("--out", required=True, type=Path)
    notices = commands.add_parser("review-obs11-notices", help="Collect saved notice and acknowledgement metadata")
    notices.add_argument("--inputs", required=True, type=Path)
    notices.add_argument("--directory", required=True, type=Path)
    notices.add_argument("--out", required=True, type=Path)
    readiness = commands.add_parser("review-lif07", help="Verify a saved ordinary readiness transition")
    readiness.add_argument("--receipt", required=True, type=Path)
    readiness.add_argument("--receipt-sha256", required=True)
    readiness.add_argument("--lines", required=True, type=Path)
    readiness.add_argument("--lines-sha256", required=True)
    readiness.add_argument("--out", required=True, type=Path)
    cohort = commands.add_parser("review-cohort-budget", help="Review a saved LIF-03 cohort capture")
    cohort.add_argument("--store", required=True, type=Path)
    cohort.add_argument("--inputs", required=True, type=Path)
    cohort.add_argument("--directory", required=True, type=Path)
    cohort.add_argument("--out", required=True, type=Path)
    stored = commands.add_parser("review-stored-responses", help="Reassess the saved REQ-06 response-store scope")
    stored.add_argument("--store", required=True, type=Path)
    stored.add_argument("--plan-ref", required=True, type=Path)
    stored.add_argument("--side", choices=("baseline", "candidate"), required=True)
    stored.add_argument("--inputs", required=True, type=Path)
    stored.add_argument("--out", required=True, type=Path)
    delivery = commands.add_parser("review-protected-delivery", help="Compare protected PLT-09 saved delivery originals")
    delivery.add_argument("--store", required=True, type=Path)
    delivery.add_argument("--plan-ref", required=True, type=Path)
    delivery.add_argument("--side", choices=("baseline", "candidate"), required=True)
    delivery.add_argument("--inputs", required=True, type=Path)
    delivery.add_argument("--out", required=True, type=Path)
    supply = commands.add_parser("prepare-supply", help="Prepare pinned SGLang observer assets, without engine execution")
    supply.add_argument("--version", required=True)
    supply.add_argument("--slot", required=True, choices=("sup07", "sup12", "supconsumption"))
    supply.add_argument("--directory", required=True, type=Path)
    supply.add_argument("--out", required=True, type=Path)
    supply_review = commands.add_parser("review-supply", help="Review an exact source-bound saved supply recording")
    supply_review.add_argument("--receipt", required=True, type=Path)
    supply_review.add_argument("--recording", required=True, type=Path)
    supply_review.add_argument("--recording-sha256", required=True)
    supply_review.add_argument("--out", required=True, type=Path)
    startup = commands.add_parser("prepare-startup", help="Write pinned SGLang startup observer assets")
    startup.add_argument("--version", required=True)
    startup.add_argument("--directory", required=True, type=Path)
    startup.add_argument("--out", required=True, type=Path)
    observer = commands.add_parser("prepare-native-observer", help="Stage pinned graph or profiler assets")
    observer.add_argument("--observer", choices=("graph", "profiler"), required=True)
    observer.add_argument("--version", required=True)
    observer.add_argument("--directory", required=True, type=Path)
    observer.add_argument("--out", required=True, type=Path)
    startup_review = commands.add_parser("review-startup", help="Review a pinned saved SGLang startup recording")
    startup_review.add_argument("--receipt", required=True, type=Path)
    startup_review.add_argument("--recording", required=True, type=Path)
    startup_review.add_argument("--recording-sha256", required=True)
    startup_review.add_argument("--out", required=True, type=Path)
    field = commands.add_parser("prepare-field-observers", help="Stage pinned assets for selected field checks")
    field.add_argument("--store", required=True, type=Path)
    field.add_argument("--plan-ref", required=True, type=Path)
    field.add_argument("--side", choices=("baseline", "candidate"), required=True)
    field.add_argument("--check", action="append", required=True, choices=tuple(CHECK_INPUTS))
    field.add_argument("--directory", required=True, type=Path)
    field.add_argument("--out", required=True, type=Path)
    code = commands.add_parser("code-readiness", help="Count versioned offline readiness from development evidence")
    code.add_argument("--inputs", required=True, type=Path)
    code.add_argument("--evidence-root", required=True, type=Path)
    code.add_argument("--out", required=True, type=Path)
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
    elif args.command == "review-obs09-chain":
        from .obs09_chain import review_chain
        payload = review_chain(args.manifest, args.manifest_sha256)
    elif args.command == "review-obs11-notices":
        from guard.collectors.file import load_bounded_json
        from .obs11_notices import collect_existing_notices
        document = load_bounded_json(args.inputs)
        expected = {"scope", "selections", "record_bindings", "notice_refs",
                    "reference_clocks", "base_error_ms", "owner_uid"}
        if type(document) is not dict or set(document) != expected:
            raise ValueError("SGLANG_OBS11_NOTICE_COMMAND_INVALID")
        payload, _ = collect_existing_notices(**document, output=args.directory)
    elif args.command == "review-lif07":
        from .readiness_review import review_readiness
        payload = review_readiness(args.receipt, args.receipt_sha256, args.lines, args.lines_sha256)
    elif args.command == "review-cohort-budget":
        from guard.collectors.file import load_bounded_json
        from guard.store import Store
        from .cohort_budget_review import review_cohort_budget
        payload = review_cohort_budget(Store.read_only(args.store), load_bounded_json(args.inputs), args.directory)
    elif args.command == "review-stored-responses":
        from guard.collectors.file import load_bounded_json
        from guard.models import Ref
        from guard.store import Store
        from .stored_response_review import review_stored_responses
        payload = review_stored_responses(Store.read_only(args.store),
                                          Ref.model_validate(load_bounded_json(args.plan_ref)),
                                          args.side, load_bounded_json(args.inputs))
    elif args.command == "review-protected-delivery":
        from guard.collectors.file import load_bounded_json
        from guard.models import Ref
        from guard.store import Store
        from .delivery_review import review_delivery

        plan_ref = Ref.model_validate(load_bounded_json(args.plan_ref))
        payload = review_delivery(Store.read_only(args.store), plan_ref, args.side, load_bounded_json(args.inputs))
    elif args.command == "prepare-supply":
        from .native_b.supply import write_supply_bundle
        payload = write_supply_bundle(args.version, args.slot, args.directory)
    elif args.command == "review-supply":
        from guard.collectors.file import load_bounded_json
        from .native_b.review import review_supply_recording
        payload = review_supply_recording(load_bounded_json(args.receipt), args.recording, args.recording_sha256)
    elif args.command == "prepare-startup":
        from .native_b.initialization import write_initialization_bundle
        payload = write_initialization_bundle(args.version, args.directory)
    elif args.command == "review-startup":
        from guard.collectors.file import load_bounded_json
        from .native_b.review import review_initialization_recording
        payload = review_initialization_recording(load_bounded_json(args.receipt), args.recording, args.recording_sha256)
    elif args.command == "prepare-native-observer":
        from .native_b.graph import write_graph_bundle
        from .native_b.profiler import write_profiler_bundle

        writer = write_graph_bundle if args.observer == "graph" else write_profiler_bundle
        payload = writer(args.version, args.directory)
    elif args.command == "prepare-field-observers":
        from guard.collectors.file import load_bounded_json
        from guard.models import Ref
        from guard.store import Store
        from .field_preparation import prepare_field_observers

        plan_ref = Ref.model_validate(load_bounded_json(args.plan_ref))
        payload = prepare_field_observers(Store.read_only(args.store), plan_ref, args.side, args.check, args.directory)
    elif args.command == "code-readiness":
        from .readiness import read_readiness

        payload = read_readiness(args.inputs, args.evidence_root)
    elif args.command == "replay-observers":
        from .observer_replay import replay_observers

        payload = replay_observers(load_pack(args.pack), args.inputs, args.store)
    else:
        from .campaign import run_saved_gateway
        payload = run_saved_gateway(load_pack(args.pack), args.inputs, args.store)
    with args.out.open("xb") as stream:
        stream.write(canonical_json(payload))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
