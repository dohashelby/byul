#!/usr/bin/env python3
"""Assemble a candidate customer package from a verified release template."""

import argparse
import gzip
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import tarfile
from zipfile import ZipFile
from tempfile import NamedTemporaryFile, TemporaryDirectory

from product_source import stage


TOOLS = Path("runtime/deploy/gateway/customer")
# The Platform API validates the read-only LAB response even when the source is unconfigured.
REPORT_SCHEMA = Path("contracts/schemas/runtime-lab-report.schema.json")
EXTRA = (
    Path("contracts/examples/verification-result.json"),
    REPORT_SCHEMA,
    Path("platform/api/src/byul_platform/bundle_inputs.py"),
    Path("runtime/src/serving_runtime/observation/audit_time_index.py"),
    Path("runtime/tools/engine_receipts.py"),
    Path("runtime/tools/gpu_status.py"),
    Path("runtime/tools/feed_outputs.py"),
    Path("runtime/tools/tetragon_observation_io.py"),
    Path("runtime/tools/tetragon_status.py"),
    Path("runtime/tools/tetragon_capability.py"),
    Path("runtime/tools/tetragon_node_scope.py"),
    Path("runtime/tools/tetragon_public.py"),
)
DISALLOWED_COMPONENT = re.compile(r"(?:^|[._-])(?:lab(?:tools)?|inject[a-z]*|devtools|raw)(?:$|[._-])", re.I)
NONCUSTOMER_TOOLS = {
    "runtime/tools/tetragon_exec_demo.py",
    "runtime/tools/tetragon_exec_trial.py",
    "runtime/tools/tetragon_trial.py",
    "runtime/tools/trial_cli.py",
    "platform/api/src/byul_platform/demo.py",
}
ROOT_SOURCES = (
    "INSTALL.md", "render_engine_audit_patch.py", "byul-customer-tetragon-status.service.in",
    "byul-customer-gpu-status.service",
    "verify_platform_runtime.py",
    "check_install.py", "collector.example.json", "collector_rbac.py", "collector_token_mirror.py", "customer_split_full.py", "install_collectors.py", "install_relay.py",
)


def _digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _relative(name):
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or str(path) != name or not path.parts:
        raise ValueError("invalid package entry")
    return path


def _copy(source, target):
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)


def verify_template(template):
    hashes = dict((name, digest) for digest, name in (
        line.split("  ", 1) for line in (template / "SHA256SUMS").read_text().splitlines()
    ))
    if set(hashes) | {"SHA256SUMS"} != set((template / "ALLOWLIST.txt").read_text().splitlines()):
        raise ValueError("template checksums and allowlist differ")
    for name, expected in hashes.items():
        path = template / _relative(name)
        if path.resolve() != path.absolute() or _digest(path) != expected:
            raise ValueError("customer template hash or path mismatch")
    return sorted(hashes)


def overlay_sources(source, output):
    for path in (path.relative_to(output) for path in output.rglob("*") if path.is_file()):
        if path.parts[0] in ("runtime", "platform", "contracts") and (source / path).is_file():
            _copy(source / path, output / path)
    for path in EXTRA:
        _copy(source / path, output / path)
    _copy(source / "runtime/deploy/gpu-lab-split/engine-audit.patch.yaml", output / "engine-audit.patch.yaml")
    for name in ROOT_SOURCES:
        _copy(source / TOOLS / name, output / name)


def _excluded(name):
    if name == REPORT_SCHEMA.as_posix():
        return False
    return name in NONCUSTOMER_TOOLS or any(
        DISALLOWED_COMPONENT.search(part) for part in PurePosixPath(name).parts
    )


def require_customer_paths(names):
    for name in names:
        if _excluded(name):
            raise ValueError("noncustomer component in customer package: " + name)


def _check_image(image, wheel):
    expected = _digest(wheel)
    installed = False
    with tarfile.open(image, "r:*") as archive:
        manifest = json.load(archive.extractfile("manifest.json"))
        platforms = {
            (config["os"], config["architecture"])
            for entry in manifest if (config := json.load(archive.extractfile(entry["Config"])))
        }
        if len(platforms) != 1:
            raise ValueError("customer Gateway archive must target one platform")
        operating_system, architecture = next(iter(platforms))
        if operating_system != "linux" or architecture not in {"amd64", "arm64"}:
            raise ValueError("unsupported customer Gateway architecture")
        layers = {name for entry in manifest for name in entry["Layers"]}
        for name in layers:
            with tarfile.open(fileobj=archive.extractfile(name), mode="r|*") as layer:
                for item in layer:
                    parts = PurePosixPath(item.name).parts
                    if parts[:2] != ("opt", "serving-runtime"):
                        continue
                    require_customer_paths(["/".join(parts[2:])])
                    if item.name == "opt/serving-runtime/dist/" + wheel.name:
                        if hashlib.file_digest(layer.extractfile(item), "sha256").hexdigest() != expected:
                            raise ValueError("Gateway archive wheel differs from the supplied product wheel")
                        installed = True
    if not installed:
        raise ValueError("Gateway archive has no matching product wheel")
    return architecture


def assemble(source, template, output, wheel, image, web_dist):
    names = verify_template(template)
    with ZipFile(wheel) as archive:
        members = archive.namelist()
        require_customer_paths(members)
        if not any(name.endswith(".dist-info/WHEEL") for name in members):
            raise ValueError("invalid product wheel")
    architecture = _check_image(image, wheel)
    output.mkdir()
    for name in names:
        if name not in {"ALLOWLIST.txt", "RELEASE_INFO.md", "images/gateway-linux-amd64.tar"} and not _excluded(name):
            _copy(template / name, output / name)
    overlay_sources(source, output)
    runtime = Path("runtime/src/serving_runtime")
    with TemporaryDirectory() as directory:
        product_source = Path(directory) / "serving_runtime"
        stage(source / runtime, product_source)
        shutil.rmtree(output / runtime)
        shutil.copytree(product_source, output / runtime)
    for path in (output / "wheels").iterdir():
        path.unlink()
    _copy(wheel, output / "wheels" / wheel.name)
    (output / "wheels/serving_runtime.whl.sha256").write_text(f"{_digest(wheel)}  {wheel.name}\n")
    _copy(image, output / "images" / f"gateway-linux-{architecture}.tar")
    guide = output / "INSTALL.md"
    guide.write_text(guide.read_text().replace("gateway-linux-amd64.tar", f"gateway-linux-{architecture}.tar"))
    shutil.rmtree(output / "platform/web/dist")
    shutil.copytree(web_dist, output / "platform/web/dist")
    (output / "RELEASE_INFO.md").write_text("# BYUL customer candidate\n\nLocal package prepared for review.\n")
    paths = sorted(path.relative_to(output).as_posix() for path in output.rglob("*") if path.is_file())
    require_customer_paths(paths)
    (output / "ALLOWLIST.txt").write_text("\n".join(sorted([*paths, "ALLOWLIST.txt", "SHA256SUMS"])) + "\n")
    paths = sorted([*paths, "ALLOWLIST.txt"])
    (output / "SHA256SUMS").write_text("".join(f"{_digest(output / name)}  {name}\n" for name in paths))


def archive_customer(folder, destination):
    names = (folder / "ALLOWLIST.txt").read_text().splitlines()
    require_customer_paths(names)
    with NamedTemporaryFile(dir=destination.parent, delete=False) as output:
        temporary = Path(output.name)
        try:
            with gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=0) as compressed:
                with tarfile.open(fileobj=compressed, mode="w") as archive:
                    for name in names:
                        path = folder / _relative(name)
                        info = archive.gettarinfo(str(path), f"{folder.name}/{name}")
                        if not info.isfile() or path.resolve() != path.absolute():
                            raise ValueError("customer archive entries must be regular files")
                        info.mode = 0o644
                        info.uid = info.gid = info.mtime = 0
                        info.uname = info.gname = ""
                        with path.open("rb") as stream:
                            archive.addfile(info, stream)
            output.flush()
            temporary.replace(destination)
        finally:
            temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "template", "output", "wheel", "image", "web-dist"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--archive", type=Path)
    args = parser.parse_args()
    assemble(args.source, args.template.resolve(), args.output, args.wheel, args.image, args.web_dist)
    if args.archive is not None:
        archive_customer(args.output.resolve(), args.archive)


if __name__ == "__main__":
    main()
