"""Prepare exact public REQ-13 input artifacts without contacting the testbed."""

import argparse
from pathlib import Path

from guard.core.select import select
from guard.models import DataOrigin, Environment, Mode, Policy, Ref, canonical_json, load_pack, new_id, sha256_hex, utcnow
from guard.store import Store
from guard.store.packs import put_pack
from guard_sglang.catalog import RELEASES, validate_pack_scope
from guard_sglang.req13_run import prepare_req13_run
from guard_sglang.req13_seoul import _pinned, prepare_req13_seoul

POLICY_PIN = "3f37fe270828108377594b39a4a687e006a3407a9444a26ec8dc1bbf0b584b0f"
ENV_PINS = {
    "baseline": "f4f43ad05dd4bebd46eb4aae207ff6dd8adaa873b4d6598b2f7198f30ae81e5c",
    "candidate": "31ef766d4088ec495d70335e8cae141b078f0f45423bd3270d1a771830ea9f13",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("pack", "example-policy-root", "workloads-root", "observations-root", "output"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--attempt-id", required=True)
    args = parser.parse_args()
    pack = load_pack(args.pack)
    validate_pack_scope(pack)
    source_policy = Policy.model_validate_json(_pinned(args.example_policy_root, "policy.json", POLICY_PIN))
    envs = [Environment.model_validate_json(
        _pinned(args.example_policy_root, f"{side}.example.env.json", ENV_PINS[side])
    ) for side in RELEASES]
    if (source_policy.pack != pack.ref() or not source_policy.hash_ok()
            or source_policy.data_origin != DataOrigin.EXAMPLE
            or any(env.data_origin != DataOrigin.EXAMPLE or not env.hash_ok() for env in envs)):
        raise ValueError("SGLANG_REQ13_SEOUL_POLICY_SOURCE_INVALID")
    policy = Policy.model_validate({
        **source_policy.to_dict(), "id": new_id("POL"), "revision": 1, "created_at": utcnow(),
        "scope": {"include": ["REQ-13"]}, "values": {"REQ-13": source_policy.values["REQ-13"]},
        "exceptions": [item.model_dump(mode="json") for item in source_policy.exceptions if item.check_id == "REQ-13"],
        "source_document_sha256": POLICY_PIN,
    }).seal()
    plan = select(pack, envs, policy, mode=Mode.update)
    out = args.output
    out.mkdir(mode=0o700)
    store = Store(out / "store")
    put_pack(store, pack.path, expected_ref=pack.ref())
    store.put_many([*envs, policy, plan])
    prepared = prepare_req13_run(store.root, plan.ref(), require_native=True, require_startup=True)
    manifest, _, contents = prepare_req13_seoul(
        Store.read_only(store.root), Ref.model_validate(prepared["plan"]), attempt_id=args.attempt_id,
        workloads_root=args.workloads_root, observations_root=args.observations_root,
    )
    for side, (deployment, assets) in contents.items():
        root = out / side
        root.mkdir(mode=0o700)
        (root / "deployment.json").write_bytes(canonical_json(deployment))
        for name, raw in assets.items():
            path = root / "assets" / name
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with path.open("xb") as output:
                output.write(raw)
    raw = canonical_json(manifest)
    (out / "manifest.json").write_bytes(raw)
    print(sha256_hex(raw))


if __name__ == "__main__":
    main()
