"""Build a DRAFT REQ-22 successor from a pinned, reviewed PACK-BASELINE."""

import argparse
import json
from pathlib import Path

import yaml

from guard.models import load_pack, sha256_hex
from guard.models.checkdef import build_pack

REVIEWED_SEED_DIGESTS = {
    39: "f0b5e643361e6a0ba21fa09ecdd0f385c9b430a342882e480d4b69c1a23e97dd",
    41: "e10944da59b70c5b2e92e7484597633ce40b0f394e02454f63c1f97ec54cc68e",
}
DEFINITION = Path(__file__).resolve().parents[1] / "pack-extensions" / "REQ-22.yaml"


def derive(seed: Path, output: Path) -> dict:
    seed, output = seed.resolve(), output.resolve()
    if output.exists() or output.is_relative_to(seed):
        raise ValueError("NEW_PACK_DIRECTORY_REQUIRED")
    original = load_pack(seed)
    seed_ref = original.ref()
    if (not original.reviewed or seed_ref.id != "PACK-BASELINE"
            or REVIEWED_SEED_DIGESTS.get(seed_ref.revision) != seed_ref.sha256
            or "REQ-22" in original.checks):
        raise ValueError("EXACT_REVIEWED_GATEWAY_BODY_SEED_REQUIRED")
    files = {item.path: (seed / item.path).read_bytes() for item in original.manifest.files_sha256}
    files["checks/REQ-22.yaml"] = DEFINITION.read_bytes()
    manifest = original.manifest.model_dump(mode="json")
    manifest.update(revision=seed_ref.revision + 1, checks=[*manifest["checks"], "REQ-22"],
                    review={"status": "DRAFT", "reviewer": None, "reviewed_at": None},
                    files_sha256=[{"path": key, "sha256": sha256_hex(raw)} for key, raw in sorted(files.items())])
    successor = build_pack(manifest, files)
    if set(successor.checks) != {*original.checks, "REQ-22"}:
        raise ValueError("PACK_BASELINE_SCOPE_CHANGED")
    output.mkdir(mode=0o700, parents=True)
    for name, raw in files.items():
        path = output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    (output / "pack.yaml").write_text(yaml.safe_dump(manifest, allow_unicode=True, sort_keys=False), encoding="utf-8")
    if load_pack(output).ref() != successor.ref():
        raise ValueError("GATEWAY_BODY_SUCCESSOR_INTEGRITY")
    return {"seed": seed_ref.model_dump(mode="json"), "pack": successor.ref().model_dump(mode="json"),
            "added": "REQ-22", "approval_status": "DRAFT"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(derive(args.seed, args.output), sort_keys=True))


if __name__ == "__main__":
    main()
