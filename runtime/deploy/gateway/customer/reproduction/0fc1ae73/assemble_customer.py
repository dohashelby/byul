"""Assemble the 0fc1ae73 customer candidate with its installed API dependencies."""
import argparse
import importlib
import json
import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

REVISION = "0fc1ae73373f47300bfbd5849e24094693f71a6e"
REPORT_SCHEMA = "contracts/schemas/runtime-lab-report.schema.json"
API = "platform/api/src/byul_platform/"
DEMO_GENERATOR = API + "demo.py"
REQUIRED = (
    API + "measurement_models.py",
    API + "routes/measurement.py",
    API + "sources/measurement.py",
    REPORT_SCHEMA,
)


def set_inventory(folder, package):
    files = sorted(p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file()
                   and p.name not in ("ALLOWLIST.txt", "SHA256SUMS"))
    allowlist = folder / "ALLOWLIST.txt"
    allowlist.write_text("\n".join(sorted([*files, "ALLOWLIST.txt", "SHA256SUMS"])) + "\n")
    (folder / "SHA256SUMS").write_text("".join(
        f"{package._digest(folder / name)}  {name}\n" for name in sorted([*files, "ALLOWLIST.txt"])
    ))


def verify_inputs(args, lock, package):
    inputs = {
        "template_sha256sums": args.template / "SHA256SUMS",
        "gateway_image_sha256": args.image,
        "runtime_wheel_sha256": args.wheel,
    }
    for key, path in inputs.items():
        if package._digest(path) != lock[key]:
            raise ValueError(f"Locked input differs: {key}")
    web_files = {}
    for path in args.web_dist.rglob("*"):
        if path.is_symlink():
            raise ValueError("Web distribution contains a symbolic link")
        if path.is_file():
            web_files[path.relative_to(args.web_dist).as_posix()] = package._digest(path)
    if web_files != lock["web_dist_sha256"]:
        raise ValueError("Web distribution differs from the locked file inventory")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "template", "image", "wheel", "web-dist", "output", "archive"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--lock", default=Path(__file__).with_name("build-inputs.json"), type=Path)
    args = parser.parse_args()
    lock = json.loads(args.lock.read_text())
    source = args.source.resolve()
    head = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
    if head != REVISION or head != lock["source_commit"] or subprocess.check_output(
        ["git", "-C", str(source), "status", "--porcelain", "--untracked-files=no"], text=True
    ).strip():
        raise ValueError("Use the clean integration revision")
    if args.output.exists() or args.archive.exists():
        raise FileExistsError("Use new output paths")
    if args.output.name != lock["archive"]["directory"]:
        raise ValueError("Use the locked output directory name as the archive prefix")
    sys.path.insert(0, str(source / "runtime/deploy/gateway/customer"))
    package = importlib.import_module("package")
    verify_inputs(args, lock, package)
    template = args.template.resolve()
    names = package.verify_template(template)
    original_excluded = package._excluded
    # The schema validates optional read-only results. Lab executables and data remain excluded.
    # Platform demo.py is a standalone synthetic-data generator, outside the customer runtime.
    package._excluded = lambda name: name == DEMO_GENERATOR or (
        name != REPORT_SCHEMA and original_excluded(name)
    )
    os.umask(0o022)
    with TemporaryDirectory(prefix="byul-customer-template-") as temporary:
        staging = Path(temporary).resolve() / "template"
        for name in names:
            package._copy(template / name, staging / name)
        for name in REQUIRED:
            package._copy(source / name, staging / name)
        set_inventory(staging, package)
        package.assemble(source, staging, args.output, args.wheel, args.image, args.web_dist)
    (args.output / "RELEASE_INFO.md").write_text(
        f"# BYUL 고객 패키지 후보\n\n소스 커밋 `{REVISION}`.\n"
        "고객 환경별 승인 입력과 설치 후 인수 결과는 별도 운영 기록에 보존한다.\n"
    )
    set_inventory(args.output, package)
    package.verify_template(args.output.resolve())
    for path in args.output.rglob("*"):
        if path.is_file():
            path.chmod(0o644)
    with TemporaryDirectory(prefix="byul-customer-archive-", dir=args.archive.parent) as temporary:
        archive = Path(temporary) / args.archive.name
        package.archive_customer(args.output.resolve(), archive)
        if package._digest(archive) != lock["archive"]["sha256"]:
            raise ValueError("Rebuilt archive differs from the approved archive checksum")
        archive.replace(args.archive)


if __name__ == "__main__":
    main()
