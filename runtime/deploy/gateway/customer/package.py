#!/usr/bin/env python3
"""Assemble a candidate customer package from a verified release template."""

import argparse
import hashlib
from pathlib import Path, PurePosixPath
import shutil
from zipfile import ZipFile
from tempfile import TemporaryDirectory

from product_source import stage


TOOLS = Path("runtime/deploy/gateway/customer")
EXTRA = (
    Path("contracts/examples/verification-result.json"),
    Path("runtime/src/serving_runtime/observation/audit_time_index.py"),
    Path("runtime/tools/engine_receipts.py"),
)
ROOT_SOURCES = (
    "INSTALL.md",
    "check_install.py", "collector.example.json", "collector_rbac.py", "customer_split_full.py", "install_collectors.py", "install_relay.py",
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
    for name in ROOT_SOURCES:
        _copy(source / TOOLS / name, output / name)


def assemble(source, template, output, wheel, image, web_dist):
    names = verify_template(template)
    output.mkdir()
    for name in names:
        if name not in {"ALLOWLIST.txt", "RELEASE_INFO.md"}:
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
    with ZipFile(wheel) as archive:
        if not any(name.endswith(".dist-info/WHEEL") for name in archive.namelist()):
            raise ValueError("invalid product wheel")
    _copy(wheel, output / "wheels" / wheel.name)
    (output / "wheels/serving_runtime.whl.sha256").write_text(f"{_digest(wheel)}  {wheel.name}\n")
    _copy(image, output / "images/gateway-linux-amd64.tar")
    shutil.rmtree(output / "platform/web/dist")
    shutil.copytree(web_dist, output / "platform/web/dist")
    (output / "RELEASE_INFO.md").write_text("# BYUL customer candidate\n\nLocal package prepared for review.\n")
    paths = sorted(path.relative_to(output).as_posix() for path in output.rglob("*") if path.is_file())
    (output / "ALLOWLIST.txt").write_text("\n".join(sorted([*paths, "ALLOWLIST.txt", "SHA256SUMS"])) + "\n")
    paths = sorted([*paths, "ALLOWLIST.txt"])
    (output / "SHA256SUMS").write_text("".join(f"{_digest(output / name)}  {name}\n" for name in paths))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "template", "output", "wheel", "image", "web-dist"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    assemble(args.source, args.template.resolve(), args.output, args.wheel, args.image, args.web_dist)


if __name__ == "__main__":
    main()
