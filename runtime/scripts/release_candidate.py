#!/usr/bin/env python3
"""Build and verify one customer release candidate, or publish nothing."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
from uuid import uuid4
from zoneinfo import ZoneInfo
from zipfile import ZipFile


REPO = Path(__file__).resolve().parents[2]
RUNTIME = REPO / "runtime"
sys.path.insert(0, str(RUNTIME / "src"))
sys.path.insert(0, str(RUNTIME / "deploy/gateway/customer"))
sys.path.insert(0, str(RUNTIME / "deploy/gateway"))

from product_source import stage  # noqa: E402
from build_wheel import build_wheel  # noqa: E402
from package import DISALLOWED_COMPONENT, _check_image, assemble, archive_customer, require_customer_paths  # noqa: E402
from serving_runtime.operations.bundle_tools import _canonical, _sha, build_bundle  # noqa: E402
from serving_runtime.policy.policy_bundle import verify_policy_bundle  # noqa: E402


KINDS = ("a-product", "a-lab", "m-vllm", "m-sglang")
OLD_EXPIRY = datetime(2026, 12, 19, 23, 59, tzinfo=ZoneInfo("Asia/Seoul"))


def run(*argv: str, cwd: Path = REPO, env: dict[str, str] | None = None) -> str:
    completed = subprocess.run(argv, cwd=cwd, env=env, text=True, capture_output=True)
    if completed.returncode:
        raise RuntimeError(f"{argv[0]} failed (exit {completed.returncode}): "
                           + (completed.stderr or completed.stdout)[-4000:])
    return completed.stdout.strip()


def digest(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n")


def verify_customer_archive(path: Path) -> tuple[int, int]:
    with tarfile.open(path, "r:gz") as archive:
        members = archive.getmembers()
        names = [member.name for member in members]
        if not names or len(names) != len(set(names)) or any(not member.isfile() for member in members):
            raise ValueError("customer archive has duplicate or non-file entries")
        root = names[0].split("/", 1)[0] + "/"
        if any(not name.startswith(root) or ".." in Path(name).parts for name in names):
            raise ValueError("customer archive has an invalid path")
        relative = [name.removeprefix(root) for name in names]
        require_customer_paths(relative)
        raw = {name.removeprefix(root): archive.extractfile(member).read() for name, member in zip(names, members)}
        allow = raw["ALLOWLIST.txt"].decode().splitlines()
        if sorted(allow) != sorted(relative) or len(allow) != len(set(allow)):
            raise ValueError("customer allowlist does not match archive entries")
        sums = {}
        for line in raw["SHA256SUMS"].decode().splitlines():
            expected, name = line.split("  ", 1)
            if name in sums:
                raise ValueError("duplicate checksum")
            sums[name] = expected
        if set(sums) != set(relative) - {"SHA256SUMS"}:
            raise ValueError("customer checksum list is incomplete")
        for name, expected in sums.items():
            if hashlib.sha256(raw[name]).hexdigest() != expected:
                raise ValueError("customer archive checksum mismatch: " + name)
        return len(relative), len(sums)


def verify_image(path: Path, wheel: Path) -> tuple[str, int]:
    architecture = _check_image(path, wheel)
    count = 0
    with tarfile.open(path, "r:*") as image:
        manifest = json.load(image.extractfile("manifest.json"))
        for layer_name in {name for item in manifest for name in item["Layers"]}:
            with tarfile.open(fileobj=image.extractfile(layer_name), mode="r|*") as layer:
                for member in layer:
                    parts = Path(member.name).parts
                    if parts[:2] != ("opt", "serving-runtime"):
                        continue
                    if any(DISALLOWED_COMPONENT.search(part) for part in parts[2:]):
                        raise ValueError("forbidden customer image layer path: " + member.name)
                    count += 1
    if architecture != "amd64":
        raise ValueError("release image is not linux/amd64")
    return architecture, count


def oci_digests(path: Path) -> dict[str, object]:
    with tarfile.open(path, "r:*") as image:
        all_names = image.getnames()
        names = set(all_names)
        blobs = [name for name in all_names if name.startswith("blobs/sha256/")
                 and image.getmember(name).isfile()]
        if not blobs or len(blobs) != len(set(blobs)):
            raise ValueError("OCI blobs missing or duplicated")
        for name in blobs:
            member = image.getmember(name)
            if not member.isfile() or hashlib.sha256(image.extractfile(member).read()).hexdigest() != name.rsplit("/", 1)[-1]:
                raise ValueError("OCI blob digest mismatch: " + name)
        outer_bytes = image.extractfile("index.json").read()
        outer = json.loads(outer_bytes)
        if len(outer.get("manifests", [])) != 1:
            raise ValueError("OCI archive must contain one tagged image")

        def read_descriptor(descriptor, *, parse_json=True):
            name = "blobs/" + descriptor["digest"].replace(":", "/")
            if name not in names:
                raise ValueError("OCI descriptor blob missing: " + name)
            raw = image.extractfile(name).read()
            if len(raw) != descriptor["size"]:
                raise ValueError("OCI descriptor size mismatch: " + name)
            return json.loads(raw) if parse_json else raw

        tagged_descriptor = outer["manifests"][0]
        tagged = read_descriptor(tagged_descriptor)
        if "manifests" in tagged:
            amd64 = [
                item for item in tagged["manifests"]
                if item.get("platform", {}).get("os") == "linux"
                and item.get("platform", {}).get("architecture") == "amd64"
            ]
            if len(amd64) != 1:
                raise ValueError("OCI archive must have exactly one linux/amd64 manifest")
            manifest_descriptor = amd64[0]
            manifest = read_descriptor(manifest_descriptor)
            index_digest = tagged_descriptor["digest"]
        else:
            # Docker can put a single image manifest directly in index.json.
            manifest_descriptor = tagged_descriptor
            manifest = tagged
            index_digest = "sha256:" + hashlib.sha256(outer_bytes).hexdigest()
        if not isinstance(manifest.get("config"), dict) or not manifest.get("layers"):
            raise ValueError("OCI image manifest has no config or layers")
        config = read_descriptor(manifest["config"])
        if config.get("os") != "linux" or config.get("architecture") != "amd64":
            raise ValueError("OCI image config architecture mismatch")
        for layer in manifest["layers"]:
            read_descriptor(layer, parse_json=False)
        return {
            "oci_index_digest": index_digest,
            "amd64_manifest_digest": manifest_descriptor["digest"],
            "config_digest": manifest["config"]["digest"],
            "oci_blobs_verified": len(blobs),
            "amd64_layers_verified": len(manifest["layers"]),
        }


def pack_bundle(directory: Path, destination: Path) -> None:
    with destination.open("wb") as output:
        with gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w") as archive:
                for path in sorted(directory.iterdir()):
                    if not path.is_file():
                        raise ValueError("bundle contains non-file entry")
                    info = archive.gettarinfo(str(path), f"{directory.name}/{path.name}")
                    info.uid = info.gid = info.mtime = 0
                    info.uname = info.gname = ""
                    with path.open("rb") as source:
                        archive.addfile(info, source)
    with tarfile.open(destination, "r:gz") as archive:
        names = [member.name for member in archive]
        expected = [f"{directory.name}/{path.name}" for path in sorted(directory.iterdir())]
        if names != expected:
            raise ValueError("packed bundle member list differs")
        for name in names:
            if archive.extractfile(name).read() != (directory / Path(name).name).read_bytes():
                raise ValueError("packed bundle bytes differ: " + name)


def issue_bundles(source: Path, pins: dict, destination: Path, wheel_sha: str, expiry: datetime,
                  approved_by: str, approval_ref: str, revision: str) -> list[tuple[str, str, str]]:
    issued = datetime.now(timezone.utc)
    now = issued.isoformat()
    issue_id = issued.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid4().hex[:8]
    result = []
    destination.mkdir()
    if set(pins) != set(KINDS):
        raise ValueError("source pin ledger must contain exactly four bundles")
    for kind in KINDS:
        old = source / kind
        bundle_dirs = [path for path in old.iterdir() if path.is_dir()]
        bundle_archives = list(old.glob("*.tar.gz"))
        if len(bundle_dirs) != 1 or len(bundle_archives) != 1:
            raise ValueError("approved source has ambiguous bundle files: " + kind)
        old_bundle, old_archive = bundle_dirs[0], bundle_archives[0]
        if (digest(old_bundle / "bundle.json") != pins[kind]["manifest_sha256"]
                or digest(old_archive) != pins[kind]["archive_sha256"]):
            raise ValueError("approved source pins differ: " + kind)
        old_manifest = json.loads((old_bundle / "bundle.json").read_text())
        verified_old = verify_policy_bundle(
            old_bundle, now=datetime.fromisoformat(old_manifest["created_at"])
        )
        policy = json.loads((old / "confirmed-policy.json").read_text())
        server = json.loads((old / "server-values.json").read_text())
        intent = old / "intent-source.json"
        if policy["status"] != "CONFIRMED" or not intent.is_file():
            raise ValueError("approved source bundle is incomplete: " + kind)
        if (verified_old.bundle_id != old_manifest["bundle_id"]
                or _sha(_canonical(policy)) != old_manifest["policy_ref"]["sha256"]
                or policy["approval"] != old_manifest["approval"]
                or policy["validity"] != old_manifest["validity"]
                or server["target"] != json.loads((old_bundle / "target.json").read_text())
                or json.loads(intent.read_text()) != json.loads((old_bundle / "intent.json").read_text())):
            raise ValueError("approved source inputs differ from verified bundle: " + kind)
        policy["policy_version"] += "-r" + revision[:8] + "-" + issue_id
        policy["created_at"] = now
        policy["validity"] = {"valid_from": now, "valid_until": expiry.isoformat()}
        policy["approval"] = {
            "approved_by": approved_by, "approved_at": now,
            "approval_ref": approval_ref + "-" + kind.upper(),
        }
        launch = server["target"]["launch_settings"]
        if not isinstance(launch.get("byul_audit_plugin_sha256"), str):
            raise ValueError("missing engine audit wheel binding: " + kind)
        launch["byul_audit_plugin_sha256"] = wheel_sha
        parent = destination / kind
        parent.mkdir()
        policy_path, server_path = parent / "confirmed-policy.json", parent / "server-values.json"
        write_json(policy_path, policy)
        write_json(server_path, server)
        bundle_id = f"byul-{kind}-{revision[:8]}-{issue_id}"
        built = build_bundle(str(policy_path), _sha(_canonical(policy)), str(server_path),
                             str(intent), str(parent), bundle_id)
        verified = verify_policy_bundle(parent / bundle_id)
        if verified.bundle_id != bundle_id or built.bundle_id != bundle_id:
            raise ValueError("bundle verification mismatch: " + kind)
        target = json.loads((parent / bundle_id / "target.json").read_text())
        if target["launch_settings"]["byul_audit_plugin_sha256"] != wheel_sha:
            raise ValueError("new wheel is not bound: " + kind)
        packed = parent / (bundle_id + ".tar.gz")
        pack_bundle(parent / bundle_id, packed)
        result.append((kind, digest(parent / bundle_id / "bundle.json"), digest(packed)))
    return result


def validate_expiry(expiry: datetime, mode: str, now: datetime) -> None:
    if expiry.tzinfo is None or expiry <= now:
        raise ValueError("bundle expiry must be timezone-aware and in the future")
    if mode == "reissue-four" and expiry <= OLD_EXPIRY:
        raise ValueError("reissue expiry must be after 2026-12-19 23:59 KST")


def customer_bundle(source: Path, manifest_sha: str, expiry: datetime, approved_by: str,
                    approval_ref: str, wheel_sha: str | None = None):
    """Check the already-approved bundle without minting a new approval or report."""
    verified = verify_policy_bundle(source)
    if verified.sha256 != manifest_sha:
        raise ValueError("customer manifest pin mismatch")
    verified.require_product_gateway_profile()
    names = {"bundle.json", "runtime-policy.json", "policy-approvals.json", "intent.json", "target.json"}
    if (source.is_symlink() or {p.name for p in source.iterdir()} != names
            or any(p.is_symlink() or not p.is_file() for p in source.iterdir())
            or {entry.relative_path for entry in verified.files} != names - {"bundle.json"}):
        raise ValueError("customer bundle must contain only the approved regular files")
    manifest = (source / "bundle.json").read_bytes()
    if hashlib.sha256(manifest).hexdigest() != manifest_sha:
        raise ValueError("customer manifest changed")
    approval = json.loads(manifest)["approval"]
    if (approval["approved_by"] != approved_by or approval["approval_ref"] != approval_ref
            or verified.valid_until != expiry):
        raise ValueError("customer approval or expiry mismatch")
    files = {entry.relative_path: entry.content for entry in verified.files}
    target = json.loads(files["target.json"])
    settings = target.get("launch_settings") or {}
    if settings.get("byul_audit_lab_inject") or settings.get("byul_audit_lab_wheel_sha256"):
        raise ValueError("LAB audit settings cannot be released")
    expected = settings.get("byul_audit_plugin_sha256")
    if not expected or (wheel_sha is not None and expected != wheel_sha):
        raise ValueError("customer audit wheel binding mismatch")
    return verified.bundle_id, {"bundle.json": manifest, **files}


def package_customer_bundle(source: Path, manifest_sha: str, destination: Path, wheel_sha: str,
                            expiry: datetime, approved_by: str, approval_ref: str):
    validate_expiry(expiry, "customer-single", datetime.now(timezone.utc))
    bundle_id, files = customer_bundle(source, manifest_sha, expiry, approved_by, approval_ref, wheel_sha)
    directory = destination / "customer" / bundle_id
    directory.mkdir(parents=True)
    for name, content in files.items():
        (directory / name).write_bytes(content)
    packed = directory.parent / (bundle_id + ".tar.gz")
    pack_bundle(directory, packed)
    return [("customer", manifest_sha, digest(packed))]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("reissue-four", "customer-single"), default="reissue-four",
                        help="customer-single preserves one approved directory and its exact validity")
    pins_arg = parser.add_mutually_exclusive_group(required=True)
    pins_arg.add_argument("--source-pins", help="four-bundle reissue pin ledger")
    pins_arg.add_argument("--manifest-sha256", help="independent approved bundle.json SHA-256 for customer-single")
    parser.add_argument("--template", help="prior archive for integrity checks, required for reissue-four")
    for name in ("approved-source", "output", "valid-until", "approved-by",
                 "approval-ref"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    single = args.mode == "customer-single"
    if single != (args.manifest_sha256 is not None):
        parser.error("customer-single requires --manifest-sha256, reissue-four requires --source-pins")
    if not single and not args.template:
        parser.error("reissue-four requires --template")
    template = Path(args.template).resolve() if args.template else None
    approved = Path(args.approved_source).absolute() if single else Path(args.approved_source).resolve()
    pins = None if single else json.loads(Path(args.source_pins).read_text())
    output, web_dist = Path(args.output).resolve(), REPO / "platform/web/dist"
    expiry = datetime.fromisoformat(args.valid_until)
    validate_expiry(expiry, args.mode, datetime.now(timezone.utc))
    if not args.approved_by.strip() or not args.approval_ref.strip():
        raise ValueError("independent approval provenance is required")
    if single:
        customer_bundle(approved, args.manifest_sha256, expiry, args.approved_by, args.approval_ref)
    if output.exists():
        raise FileExistsError("candidate output already exists: " + str(output))
    output.parent.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(output.parent).free < 10 * 1024**3:
        raise RuntimeError("less than 10 GiB free before image build")
    if run("git", "status", "--porcelain"):
        raise RuntimeError("release source must be a clean committed tree")
    revision = run("git", "rev-parse", "HEAD")
    run("docker", "info")
    with tempfile.TemporaryDirectory(prefix="byul-npm-cache-") as cache:
        npm_env = {**os.environ, "npm_config_cache": cache}
        print("Building platform web assets", flush=True)
        run("npm", "ci", cwd=REPO / "platform/web", env=npm_env)
        run("npm", "run", "build", cwd=REPO / "platform/web", env=npm_env)
    if not web_dist.is_dir():
        raise FileNotFoundError("npm build did not produce platform/web/dist")
    with tempfile.TemporaryDirectory(prefix=".candidate-", dir=output.parent) as scratch:
        root = Path(scratch)
        print("Building customer wheel", flush=True)
        staged = root / "serving_runtime"
        stage(RUNTIME / "src/serving_runtime", staged)
        wheel, wheel_sha = build_wheel(RUNTIME / "pyproject.toml", staged, root / "wheels")
        if single:
            customer_bundle(approved, args.manifest_sha256, expiry, args.approved_by, args.approval_ref, wheel_sha)
        image_tag = "byul-gateway:customer-" + revision[:12]
        print("Building linux/amd64 Gateway image", flush=True)
        run("docker", "build", "--platform", "linux/amd64", "--pull",
            "--file", str(RUNTIME / "deploy/gateway/Dockerfile"), "--tag", image_tag, str(RUNTIME))
        image = root / "gateway-linux-amd64.tar"
        run("docker", "save", "--output", str(image), image_tag)
        print("Checking image layers and customer archive", flush=True)
        architecture, layer_paths = verify_image(image, wheel)
        oci = oci_digests(image)
        customer = root / "customer-release"
        archive = root / ("byul-customer-" + revision[:8] + "-linux-amd64.tar.gz")
        assemble(REPO, template, customer, wheel, image, web_dist)
        archive_customer(customer, archive)
        archive_entries, checksums = verify_customer_archive(archive)
        if single:
            bundles = package_customer_bundle(approved, args.manifest_sha256, root / "approved-bundles",
                                              wheel_sha, expiry, args.approved_by, args.approval_ref)
        else:
            print("Reissuing and verifying four policy bundles", flush=True)
            bundles = issue_bundles(approved, pins, root / "approved-bundles", wheel_sha, expiry,
                                    args.approved_by, args.approval_ref, revision)
        report = {
            "revision": revision, "architecture": architecture, "mode": args.mode,
            "customer_layer_paths_checked": layer_paths,
            "customer_archive_entries": archive_entries, "customer_checksums": checksums,
            "forbidden_paths": 0, "image_tar_sha256": digest(image), "wheel_sha256": wheel_sha,
            "archive_sha256": digest(archive), "bundles": [
                {"kind": kind, "manifest_sha256": manifest, "archive_sha256": packed}
                for kind, manifest, packed in bundles
            ],
            **oci,
        }
        write_json(root / "result.json", report)
        lines = ["# BYUL customer candidate " + revision[:8], "", "| Artifact | SHA-256 |", "| --- | --- |",
                 f"| OCI index | `{oci['oci_index_digest']}` |",
                 f"| linux/amd64 manifest | `{oci['amd64_manifest_digest']}` |",
                 f"| Image config | `{oci['config_digest']}` |",
                 f"| Gateway linux/amd64 image tar | `{report['image_tar_sha256']}` |",
                 f"| Customer wheel | `{wheel_sha}` |",
                 f"| Customer archive | `{report['archive_sha256']}` |"]
        lines += [f"| {kind} bundle manifest / archive | `{manifest}` / `{packed}` |"
                  for kind, manifest, packed in bundles]
        lines += ["", f"Bundle expiry: `{expiry.isoformat()}`. Approval reference: "
                  f"`{args.approval_ref}`.",
                  ("Approved customer bundle preserved byte for byte. Deployment checks remain separate."
                   if single else "The approval metadata is a local reissue assertion from command inputs; "
                   "bundle verification checks structure and binding. Deployment still requires the six "
                   "recorded pre-run approvals."), "",
                  f"Allowlist {archive_entries} entries; {checksums} checksums; "
                  f"customer image layer paths {layer_paths}; OCI blobs {oci['oci_blobs_verified']}; "
                  f"layers {oci['amd64_layers_verified']}; prohibited paths 0.", ""]
        (root / "고정값.md").write_text("\n".join(lines))
        shutil.move(str(root), output)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
