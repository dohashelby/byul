#!/usr/bin/env python3
"""Build and verify one customer release candidate, or publish nothing."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import gzip
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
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


def run(*argv: str) -> str:
    completed = subprocess.run(argv, cwd=REPO, text=True, capture_output=True)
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


def issue_bundles(source: Path, destination: Path, wheel_sha: str, expiry: datetime,
                  approved_by: str, approval_ref: str, revision: str) -> list[tuple[str, str, str]]:
    now = datetime.now(timezone.utc).isoformat()
    result = []
    destination.mkdir()
    for kind in KINDS:
        old = source / kind
        policy = json.loads((old / "confirmed-policy.json").read_text())
        server = json.loads((old / "server-values.json").read_text())
        intent = old / "intent-source.json"
        if policy["status"] != "CONFIRMED" or not intent.is_file():
            raise ValueError("approved source bundle is incomplete: " + kind)
        policy["policy_version"] += "-r" + revision[:8]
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
        bundle_id = f"byul-{kind}-{revision[:8]}-20261211b"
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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("template", "approved-source", "output", "valid-until", "approved-by", "approval-ref"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--web-dist", type=Path, default=REPO / "platform/web/dist")
    args = parser.parse_args()
    template, approved = Path(args.template).resolve(), Path(args.approved_source).resolve()
    output, web_dist = Path(args.output).resolve(), args.web_dist.resolve()
    expiry = datetime.fromisoformat(args.valid_until)
    if expiry.tzinfo is None or expiry <= OLD_EXPIRY or expiry <= datetime.now(timezone.utc):
        raise ValueError("bundle expiry must be timezone-aware and after 2026-12-19 23:59 KST")
    if not args.approved_by.strip() or not args.approval_ref.strip():
        raise ValueError("independent approval provenance is required")
    if output.exists():
        raise FileExistsError("candidate output already exists: " + str(output))
    if not web_dist.is_dir():
        raise FileNotFoundError("built platform/web/dist is required")
    output.parent.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(output.parent).free < 10 * 1024**3:
        raise RuntimeError("less than 10 GiB free before image build")
    if run("git", "status", "--porcelain"):
        raise RuntimeError("release source must be a clean committed tree")
    revision = run("git", "rev-parse", "HEAD")
    run("docker", "info")
    with tempfile.TemporaryDirectory(prefix=".candidate-", dir=output.parent) as scratch:
        root = Path(scratch)
        print("Building customer wheel", flush=True)
        staged = root / "serving_runtime"
        stage(RUNTIME / "src/serving_runtime", staged)
        wheel, wheel_sha = build_wheel(RUNTIME / "pyproject.toml", staged, root / "wheels")
        image_tag = "byul-gateway:customer-" + revision[:12]
        print("Building linux/amd64 Gateway image", flush=True)
        run("docker", "build", "--platform", "linux/amd64", "--pull",
            "--file", str(RUNTIME / "deploy/gateway/Dockerfile"), "--tag", image_tag, str(RUNTIME))
        image = root / "gateway-linux-amd64.tar"
        run("docker", "save", "--output", str(image), image_tag)
        print("Checking image layers and customer archive", flush=True)
        architecture, layer_paths = verify_image(image, wheel)
        customer = root / "customer-release"
        archive = root / ("byul-customer-" + revision[:8] + "-linux-amd64.tar.gz")
        assemble(REPO, template, customer, wheel, image, web_dist)
        archive_customer(customer, archive)
        archive_entries, checksums = verify_customer_archive(archive)
        print("Reissuing and verifying four policy bundles", flush=True)
        bundles = issue_bundles(approved, root / "approved-bundles", wheel_sha, expiry,
                                args.approved_by, args.approval_ref, revision)
        report = {
            "revision": revision, "architecture": architecture,
            "customer_layer_paths_checked": layer_paths,
            "customer_archive_entries": archive_entries, "customer_checksums": checksums,
            "forbidden_paths": 0, "image_tar_sha256": digest(image), "wheel_sha256": wheel_sha,
            "archive_sha256": digest(archive), "bundles": [
                {"kind": kind, "manifest_sha256": manifest, "archive_sha256": packed}
                for kind, manifest, packed in bundles
            ],
        }
        write_json(root / "result.json", report)
        lines = ["# BYUL customer candidate " + revision[:8], "", "| Artifact | SHA-256 |", "| --- | --- |",
                 f"| Gateway linux/amd64 image tar | `{report['image_tar_sha256']}` |",
                 f"| Customer wheel | `{wheel_sha}` |",
                 f"| Customer archive | `{report['archive_sha256']}` |"]
        lines += [f"| {kind} bundle manifest / archive | `{manifest}` / `{packed}` |"
                  for kind, manifest, packed in bundles]
        lines += ["", f"Bundle expiry: `{expiry.isoformat()}`. Approval reference: "
                  f"`{args.approval_ref}`.", "",
                  f"Allowlist {archive_entries} entries; {checksums} checksums; "
                  f"customer image layer paths {layer_paths}; prohibited paths 0.", ""]
        (root / "고정값.md").write_text("\n".join(lines))
        shutil.move(str(root), output)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
