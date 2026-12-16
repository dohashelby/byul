#!/usr/bin/env python3
"""Assemble a candidate customer package from an explicit source inventory."""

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
DISALLOWED_COMPONENT = re.compile(r"(?:^|[._-])(?:lab(?:tools)?|inject[a-z]*|devtools|raw)(?:$|[._-])", re.I)
INTERNAL_COMPONENT = re.compile(
    r"(?:^|[._-])handoff(?:$|[._-])|^(?:agents[.]md|claude[.]md|node_modules|[.]git)$"
    r"|^[.]env(?:[.]|$)|[.]map$", re.I,
)
NONCUSTOMER_TOOLS = {
    "runtime/tools/tetragon_exec_demo.py",
    "runtime/tools/tetragon_exec_trial.py",
    "runtime/tools/tetragon_trial.py",
    "runtime/tools/trial_cli.py",
    "platform/api/src/byul_platform/demo.py",
    "platform/api/src/byul_platform/demo_checks.json",
}
ROOT_SOURCES = (
    "engine-audit.patch.yaml", "engine-management-observer.yaml",
    "customer-bundle-template/server-values.example.json",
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
    if source.resolve() != source.absolute() or not source.is_file():
        raise ValueError(f"expected a regular package input: {source.name}")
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


def _inputs(source):
    names = (source / TOOLS / "customer-inputs.txt").read_text().splitlines()
    if not names or len(names) != len(set(names)):
        raise ValueError("empty or duplicate source inventory")
    require_customer_paths(names)
    return [_relative(name) for name in names]


def overlay_sources(source, output):
    for path in _inputs(source):
        if path.parts[:2] != ("runtime", "src"):
            _copy(source / path, output / path)
    for name in ROOT_SOURCES:
        _copy(source / TOOLS / name, output / name)


def stage_inputs(source, output):
    """Stage only named modules. The development tree is never a release template."""
    overlay_sources(source, output)
    runtime = Path("runtime/src/serving_runtime")
    with TemporaryDirectory() as directory:
        clean = Path(directory) / "serving_runtime"
        for path in _inputs(source):
            if path.is_relative_to(runtime):
                _copy(source / path, clean / path.relative_to(runtime))
        stage(clean, output / runtime)


def verify_wheel_sources(wheel, runtime):
    expected = {"serving_runtime/" + p.relative_to(runtime).as_posix(): p
                for p in runtime.rglob("*") if p.is_file()}
    with ZipFile(wheel) as archive:
        members = archive.namelist()
        require_customer_paths(members)
        if len(members) != len(set(members)) or not any(n.endswith(".dist-info/WHEEL") for n in members):
            raise ValueError("invalid product wheel")
        files = {name for name in members if not _relative(name).parts[0].endswith(".dist-info")}
        if files != expected.keys() or any(archive.read(n) != p.read_bytes() for n, p in expected.items()):
            raise ValueError("product wheel differs from staged runtime sources")


def _excluded(name):
    if name == REPORT_SCHEMA.as_posix():
        return False
    if name.lower().startswith(("update/out/", "update/docs/")):
        return True
    return name in NONCUSTOMER_TOOLS or any(
        DISALLOWED_COMPONENT.search(part) or INTERNAL_COMPONENT.search(part) for part in PurePosixPath(name).parts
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
    # Prior releases can be audited but never provide executable inputs.
    if template is not None:
        verify_template(template)
    architecture = _check_image(image, wheel)
    output.mkdir()
    stage_inputs(source, output)
    verify_wheel_sources(wheel, output / "runtime/src/serving_runtime")
    _copy(wheel, output / "wheels" / wheel.name)
    (output / "wheels/serving_runtime.whl.sha256").write_text(f"{_digest(wheel)}  {wheel.name}\n")
    _copy(image, output / "images" / f"gateway-linux-{architecture}.tar")
    guide = output / "INSTALL.md"
    guide.write_text(guide.read_text().replace("gateway-linux-amd64.tar", f"gateway-linux-{architecture}.tar"))
    if not (web_dist / "index.html").is_file():
        raise ValueError("web build has no index.html")
    for member in web_dist.rglob("*"):
        if member.is_symlink():
            raise ValueError("web build contains a link")
        if member.is_file():
            rel = member.relative_to(web_dist)
            if rel.as_posix() != "index.html" and rel.parts[0] not in {"assets", "licenses"}:
                raise ValueError("unexpected web build input")
            _copy(member, output / "platform/web/dist" / rel)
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
    parser.add_argument("--template", type=Path, help="optional prior release for integrity checking only")
    for name in ("source", "output", "wheel", "image", "web-dist"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--archive", type=Path)
    args = parser.parse_args()
    assemble(args.source.resolve(), args.template.resolve() if args.template else None, args.output, args.wheel, args.image, args.web_dist)
    if args.archive is not None:
        archive_customer(args.output.resolve(), args.archive)


if __name__ == "__main__":
    main()
