"""Command-line entry point for the optional SGLang extension."""

import argparse
from pathlib import Path


def main(argv=None):
    from .field_preparation import CHECK_INPUTS

    parser = argparse.ArgumentParser(prog="guard-sglang")
    commands = parser.add_subparsers(dest="command", required=True)
    inventory = commands.add_parser("inspect", help="List the pinned Environment S scope")
    supply_pack = commands.add_parser("prepare-sup04-pack", help="Stage the SGLang-only SUP-04 draft verdict rules")
    supply_pack.add_argument("--baseline-pack", required=True, type=Path)
    supply_pack.add_argument("--directory", required=True, type=Path)
    supply_pack.add_argument("--out", required=True, type=Path)
    supply_study = commands.add_parser("prepare-sup04-study", help="Bind an approved two-release SUP-04 test plan")
    supply_study.add_argument("--baseline-pack", required=True, type=Path)
    supply_study.add_argument("--inputs", required=True, type=Path)
    supply_study.add_argument("--directory", required=True, type=Path)
    supply_study.add_argument("--store", required=True, type=Path)
    supply_study.add_argument("--out", required=True, type=Path)
    req08_run = commands.add_parser("prepare-req08-run", help="Seal the existing REQ-08 selection for the two-release SGLang field path")
    req08_run.add_argument("--store", required=True, type=Path)
    req08_run.add_argument("--plan-ref", required=True, type=Path)
    req08_run.add_argument("--out", required=True, type=Path)
    req08_deployment = commands.add_parser("prepare-req08-deployment", help="Stage the selected Environment S observer deployment")
    req08_deployment.add_argument("--store", required=True, type=Path)
    req08_deployment.add_argument("--plan-ref", required=True, type=Path)
    req08_deployment.add_argument("--side", choices=("baseline", "candidate"), required=True)
    req08_deployment.add_argument("--deployment", required=True, type=Path)
    req08_deployment.add_argument("--workloads", required=True, type=Path)
    req08_deployment.add_argument("--directory", required=True, type=Path)
    req08_deployment.add_argument("--out", required=True, type=Path)
    supply_run = commands.add_parser("prepare-sup04-run", help="Seal both SUP-04 execution settings without running")
    supply_run.add_argument("--study", required=True, type=Path)
    supply_run.add_argument("--inputs", required=True, type=Path)
    supply_run.add_argument("--store", required=True, type=Path)
    supply_run.add_argument("--out", required=True, type=Path)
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
    request_boundary = commands.add_parser("review-request-boundary", help="Review a sealed SGLang request observer packet")
    request_boundary.add_argument("--store", required=True, type=Path)
    request_boundary.add_argument("--plan-ref", required=True, type=Path)
    request_boundary.add_argument("--side", choices=("baseline", "candidate"), required=True)
    request_boundary.add_argument("--check", choices=("LIF-04", "LIF-10", "LIF-12", "REQ-11", "REQ-12"), required=True)
    request_boundary.add_argument("--inputs", required=True, type=Path)
    request_boundary.add_argument("--out", required=True, type=Path)
    review = commands.add_parser("review-obs11", help="Review OBS-11 dependencies cited by a saved Guard report")
    review.add_argument("--store", required=True, type=Path)
    review.add_argument("--report-ref", required=True, type=Path)
    review.add_argument("--out", required=True, type=Path)
    log_review = commands.add_parser("review-obs09", help="Read a saved SGLang log projection")
    log_review.add_argument("--store", required=True, type=Path)
    log_review.add_argument("--evidence-ref", required=True, type=Path)
    log_review.add_argument("--out", required=True, type=Path)
    saved_log = commands.add_parser("review-saved-log", help="Verify a saved OBS-03 projection against its Guard report")
    field_originals = commands.add_parser("review-field-originals", help="Verify saved OBS-03 or REQ-13 originals against a Guard report")
    for command in (saved_log, field_originals):
        command.add_argument("--store", required=True, type=Path)
        command.add_argument("--report-ref", required=True, type=Path)
        command.add_argument("--out", required=True, type=Path)
    saved_log.add_argument("--evidence-ref", required=True, type=Path)
    saved_log.add_argument("--artifact", default="log_samples.json")
    field_originals.add_argument("--inputs", required=True, type=Path)
    log_chain = commands.add_parser("review-obs09-chain", help="Compare the saved OBS-09 metadata stages")
    log_chain.add_argument("--manifest", required=True, type=Path)
    log_chain.add_argument("--manifest-sha256", required=True)
    log_chain.add_argument("--store", type=Path)
    log_chain.add_argument("--plan-ref", type=Path)
    log_chain.add_argument("--side", choices=("baseline", "candidate"))
    log_chain.add_argument("--attempt-id")
    log_chain.add_argument("--target-sha256")
    log_chain.add_argument("--out", required=True, type=Path)
    log_publish = commands.add_parser("publish-obs09-archive", help="Publish a pair of saved OBS-09 archive reviews")
    log_publish.add_argument("--store", required=True, type=Path)
    log_publish.add_argument("--plan-ref", required=True, type=Path)
    log_publish.add_argument("--attempt-id", required=True)
    log_publish.add_argument("--inputs", required=True, type=Path)
    log_publish.add_argument("--out", required=True, type=Path)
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
    transport = commands.add_parser("review-transport-segments",
                                    help="Join saved PLT-08 topology, policy and normal transport results")
    transport.add_argument("--store", required=True, type=Path)
    transport.add_argument("--plan-ref", required=True, type=Path)
    transport.add_argument("--side", choices=("baseline", "candidate"), required=True)
    transport.add_argument("--inputs", required=True, type=Path)
    transport.add_argument("--out", required=True, type=Path)
    usage_source = commands.add_parser("inspect-usage-sender", help="Check pinned SGLang usage interfaces without importing the engine")
    usage_source.add_argument("--version", choices=("0.5.22", "0.5.23"), required=True)
    usage_source.add_argument("--source-root", required=True, type=Path)
    usage_source.add_argument("--out", required=True, type=Path)
    usage_settings = commands.add_parser("prepare-usage-settings", help="Stage the separate pre-engine usage settings observer")
    usage_settings.add_argument("--store", required=True, type=Path)
    usage_settings.add_argument("--plan-ref", required=True, type=Path)
    usage_settings.add_argument("--side", choices=("baseline", "candidate"), required=True)
    usage_settings.add_argument("--check", choices=("OBS-04", "OBS-05"), required=True)
    usage_settings.add_argument("--session", required=True)
    usage_settings.add_argument("--exporter-selection", action="store_true")
    usage_settings.add_argument("--directory", required=True, type=Path)
    usage_settings.add_argument("--out", required=True, type=Path)
    arrivals = commands.add_parser("review-usage-arrivals", help="Review the protected journal of the official receiver")
    arrivals.add_argument("--store", required=True, type=Path)
    arrivals.add_argument("--plan-ref", required=True, type=Path)
    arrivals.add_argument("--side", choices=("baseline", "candidate"), required=True)
    arrivals.add_argument("--sink-id", required=True)
    arrivals.add_argument("--journal", required=True, type=Path)
    arrivals.add_argument("--journal-sha256", required=True)
    arrivals.add_argument("--target-sha256", required=True)
    arrivals.add_argument("--session", required=True)
    arrivals.add_argument("--attempt", required=True, type=int)
    arrivals.add_argument("--out", required=True, type=Path)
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
    observer.add_argument("--profiler-session-identity", action="store_true")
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
    elif args.command in {"review-saved-log", "review-field-originals"}:
        from guard.collectors.file import load_bounded_json
        from guard.models import Ref
        from guard.store import Store
        from .provider import SGLangProvider

        provider = SGLangProvider()
        store = Store.read_only(args.store)
        report_ref = Ref.model_validate(load_bounded_json(args.report_ref))
        if args.command == "review-saved-log":
            evidence_ref = Ref.model_validate(load_bounded_json(args.evidence_ref))
            payload = provider.evidence_contract("sglang_owned_saved_log_report_review", store, report_ref,
                                                 evidence_ref, original_name=args.artifact)
        else:
            payload = provider.evidence_contract("sglang_owned_field_source_report_review", store, report_ref,
                                                 load_bounded_json(args.inputs))
    elif args.command == "prepare-sup04-pack":
        from .supply_pack import stage_supply_pack

        payload = stage_supply_pack(args.baseline_pack, args.directory)
    elif args.command == "prepare-sup04-study":
        from .supply_study import prepare_supply_study

        payload = prepare_supply_study(args.baseline_pack, args.inputs, args.directory, args.store)
    elif args.command == "prepare-req08-run":
        from guard.collectors.file import load_bounded_json
        from guard.models import Ref
        from .req08_run import prepare_req08_run

        payload = prepare_req08_run(args.store, Ref.model_validate(load_bounded_json(args.plan_ref)))
    elif args.command == "prepare-req08-deployment":
        from guard.collectors.file import load_bounded_json
        from guard.models import Ref
        from guard.store import Store
        from .req08_env_s_startup import prepare_req08_env_s_deployment, write_req08_env_s_bundle

        workloads = load_bounded_json(args.workloads)
        if workloads.get("schema") != "guard-sglang-env-s-workloads/1":
            parser.error("expected the existing Environment S workload receipt")
        with args.deployment.open("rb") as stream:
            rendered = stream.read(65537)
        prepared = prepare_req08_env_s_deployment(
            Store.read_only(args.store), Ref.model_validate(load_bounded_json(args.plan_ref)), args.side,
            rendered_deployment=rendered, workload_entry=workloads["sides"][args.side],
        )
        payload = write_req08_env_s_bundle(args.directory, *prepared)
    elif args.command == "prepare-sup04-run":
        from .supply_run import prepare_supply_run

        payload = prepare_supply_run(args.store, args.study, args.inputs)
    elif args.command == "inspect":
        from .catalog import RELEASES, inspect
        payload = {"schema": "guard-sglang-extension-inventory/1",
                   "releases": RELEASES, "rows": inspect(load_pack(args.pack))}
    elif args.command == "review-obs09-chain":
        from .obs09_chain import review_chain, review_selected_chain

        selection = (args.store, args.plan_ref, args.side, args.attempt_id, args.target_sha256)
        if any(value is not None for value in selection):
            if not all(value is not None for value in selection):
                parser.error("OBS-09 selection requires --store, --plan-ref, --side, --attempt-id and --target-sha256")
            from guard.collectors.file import load_bounded_json
            from guard.models import Ref
            from guard.store import Store

            payload = review_selected_chain(
                Store.read_only(args.store), Ref.model_validate(load_bounded_json(args.plan_ref)),
                args.side, args.attempt_id, args.target_sha256, args.manifest, args.manifest_sha256,
            )
        else:
            payload = review_chain(args.manifest, args.manifest_sha256)
    elif args.command == "publish-obs09-archive":
        from guard.collectors.file import load_bounded_json
        from guard.models import Ref
        from guard.store import Store
        from .obs09_archive import publish_archive

        payload = publish_archive(Store(args.store), Ref.model_validate(load_bounded_json(args.plan_ref)),
                                  args.attempt_id, load_bounded_json(args.inputs), root=args.inputs.parent)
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
    elif args.command == "review-transport-segments":
        from guard.collectors.file import load_bounded_json
        from guard.models import Ref
        from guard.store import Store
        from .transport_segment_review import review_saved_transport_segments

        plan_ref = Ref.model_validate(load_bounded_json(args.plan_ref))
        payload = review_saved_transport_segments(
            Store.read_only(args.store), plan_ref, args.side, load_bounded_json(args.inputs))
    elif args.command == "inspect-usage-sender":
        from .native_c.usage_support import probe_usage_interfaces

        payload = probe_usage_interfaces(args.version, args.source_root)
    elif args.command == "prepare-usage-settings":
        from guard.collectors.file import load_bounded_json
        from guard.models import Ref
        from guard.store import Store
        from .field_preparation import stage_usage_settings

        plan_ref = Ref.model_validate(load_bounded_json(args.plan_ref))
        payload = stage_usage_settings(
            Store.read_only(args.store), plan_ref, args.side, args.check, args.session, args.directory,
            exporter_selection=args.exporter_selection,
        )
    elif args.command == "review-usage-arrivals":
        from guard.collectors.file import load_bounded_json
        from guard.models import Ref
        from guard.store import Store
        from .bound_usage_sink import review_usage_journal

        plan_ref = Ref.model_validate(load_bounded_json(args.plan_ref))
        payload = review_usage_journal(
            Store.read_only(args.store), plan_ref, args.side, args.sink_id,
            journal=args.journal, journal_sha256=args.journal_sha256, target_sha256=args.target_sha256,
            session=args.session, attempt=args.attempt,
        )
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

        if args.observer == "graph":
            if args.profiler_session_identity:
                parser.error("--profiler-session-identity requires --observer profiler")
            payload = write_graph_bundle(args.version, args.directory)
        else:
            payload = write_profiler_bundle(args.version, args.directory, session_identity=args.profiler_session_identity)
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
    elif args.command == "review-request-boundary":
        from guard.collectors.file import load_bounded_json
        from guard.models import Ref
        from guard.store import Store
        from .request_boundary_review import review_request_boundary

        plan_ref = Ref.model_validate(load_bounded_json(args.plan_ref))
        payload = review_request_boundary(
            Store.read_only(args.store), plan_ref, args.side, args.check, load_bounded_json(args.inputs)
        )
    else:
        from .campaign import run_saved_gateway
        payload = run_saved_gateway(load_pack(args.pack), args.inputs, args.store)
    with args.out.open("xb") as stream:
        stream.write(canonical_json(payload))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
