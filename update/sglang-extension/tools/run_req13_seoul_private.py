"""Run the sealed REQ-13 selection on the existing Seoul controller."""

import argparse
from functools import partial
import os
from pathlib import Path
import re
import signal

from guard.models import canonical_json, Ref, sha256_hex
from guard_sglang.req13_run import FIRST_NORMAL_PAIR_SCOPE, FIRST_NORMAL_RUN_SCOPES
from guard_sglang.req13_seoul import ORDER

from prepare_req13_private_trial import issue_credential, read_pinned
from req13_private_owner import run_private_trial
from req13_worker_bridge import WorkerReceipts


CONTEXT = "byul-aws-lab"
NAMESPACE_UID = "9e541703-6e03-431d-addd-619697d40de9"


def run(site, prepared_sha, *, open_gateway=None):
    prepared = site / "prepared"
    public = read_pinned(prepared / "manifest.json", prepared_sha)
    sealed = site / "sealed"
    sealed_sha = public["inputs_sha256"]
    manifest = read_pinned(sealed / "manifest.json", sealed_sha)
    scope = manifest.get("request_scope")
    if scope not in (None, *FIRST_NORMAL_RUN_SCOPES) or scope != public.get("request_scope"):
        raise ValueError("REQ13_SEALED_REQUEST_SCOPE_CHANGED")
    workloads = site / "workloads"
    archived = read_pinned(workloads / "workloads.json", manifest["workloads_sha256"])
    documents, credentials, seeds = {}, {}, {}
    trial_token = None
    for side in ORDER:
        private_pin = public["sides"][side]
        pin = manifest["sides"][side]
        documents[side] = read_pinned(prepared / (side + ".json"), private_pin["documents_sha256"])
        credentials[side] = issue_credential(private_pin["credential_reference"], trial_token=trial_token)
        trial_token = credentials[side].token
        seeds[side] = {
            "schema": "guard-kubernetes-request-binding-target/1", "environment_ref": pin["environment"],
            "observed_version": pin["version"], "lab": True, "topology": "kubernetes-owned-direct", "engine_kind": "sglang",
            "origins": {"trusted": {"network": "kubernetes-probe"}},
            "model_mapping": pin["model_mapping"],
            "engine": {"image_digest": pin["image"]}, "comparison_config":{"launch":{}},
            "kubernetes": {"context":CONTEXT, "run_id":archived["sides"][side]["run_id"]},
        }
    if public["release_order"] != list(ORDER):
        raise ValueError("REQ13_SEALED_PRIVATE_SELECTION_CHANGED")
    bridge = WorkerReceipts(site / "exchange", manifest["attempt_id"])
    evidence = site / "evidence"
    evidence.mkdir(mode=0o700)

    def preserve(*, side, kind, raw):
        if side not in ORDER or re.fullmatch(r"[a-z][a-z0-9-]{0,90}", kind) is None:
            raise ValueError("REQ13_EVIDENCE_SCOPE_UNVERIFIED")
        with (evidence / f"{side}-{kind}.json").open("xb") as stream:
            stream.write(raw)

    selected_observer = [public["sides"][side].get("field_observer_source_sha256") for side in ORDER]
    if any(pins is not None for pins in selected_observer):
        from req13_private_gateway_observer import observer_sources, open_private_gateway_observer

        expected = {name: sha256_hex(raw) for name, raw in observer_sources().items()}
        if (any(pins != expected for pins in selected_observer) or open_gateway is not None
                or any(any(documents[side]["boundary_configmap"]["data"].get(name) is None
                           or sha256_hex(documents[side]["boundary_configmap"]["data"][name].encode()) != pin
                           for name, pin in expected.items()) for side in ORDER)):
            raise ValueError("REQ13_SEALED_GATEWAY_OBSERVER_SELECTION_CHANGED")
        open_gateway = partial(open_private_gateway_observer, preserve=preserve)

    report = run_private_trial(
        sealed / "store", Ref.model_validate(manifest["plan"]), attempt_id=manifest["attempt_id"],
        workloads_root=workloads, observations_root=site / "observations", approved_manifest_sha256=sealed_sha,
        prepared_root=prepared, prepared_sha256=prepared_sha, documents=documents, credentials=credentials,
        context=CONTEXT, namespace_uid=NAMESPACE_UID, seeds=seeds, stage_node=bridge.stage_node,
        start_feed=bridge.start_feed, preserve=preserve, open_gateway=open_gateway,
        first_normal_only=scope in FIRST_NORMAL_RUN_SCOPES, first_normal_both=scope == FIRST_NORMAL_PAIR_SCOPE,
    )
    raw = canonical_json(report)
    with (evidence / "guard-result.json").open("xb") as stream:
        stream.write(raw)
    return sha256_hex(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("site", type=Path)
    parser.add_argument("prepared_sha256")
    args = parser.parse_args()
    if (os.geteuid() != 0 or not args.site.is_absolute() or args.site.is_symlink()
            or os.stat(args.site).st_mode & 0o777 != 0o700):
        raise ValueError("REQ13_CONTROLLER_ROOT_UNVERIFIED")
    os.umask(0o077)

    def terminate(*_):
        raise SystemExit(143)

    signal.signal(signal.SIGTERM, terminate)
    signal.signal(signal.SIGINT, terminate)
    print(run(args.site, args.prepared_sha256))


if __name__ == "__main__":
    main()
