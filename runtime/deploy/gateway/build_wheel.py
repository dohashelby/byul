"""Build a deterministic pure-Python wheel for serving_runtime using stdlib only (no network)."""

from __future__ import annotations

import argparse
import base64
import hashlib
from pathlib import Path
import tomllib
import zipfile


_FIXED_ZIP_TIME = (1980, 1, 1, 0, 0, 0)


def _record_hash(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    return "sha256=" + base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _format_entry_points(project: dict) -> str:
    sections: list[str] = []
    scripts = project.get("scripts") or {}
    if scripts:
        lines = ["[console_scripts]"] + [f"{k} = {v}" for k, v in sorted(scripts.items())]
        sections.append("\n".join(lines))
    entry_points = project.get("entry-points") or {}
    for group in sorted(entry_points):
        items = entry_points[group] or {}
        if items:
            lines = [f"[{group}]"] + [f"{k} = {v}" for k, v in sorted(items.items())]
            sections.append("\n".join(lines))
    return ("\n\n".join(sections) + "\n") if sections else ""


def build_wheel(
    pyproject_path: Path,
    src_pkg_dir: Path,
    dist_dir: Path,
    dist_info_dir: Path | None = None,
) -> tuple[Path, str]:
    config = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    meta = config["project"]
    name = str(meta["name"])
    norm_name = name.replace("-", "_")
    include = config.get("tool", {}).get("setuptools", {}).get("packages", {}).get("find", {}).get("include", [])
    roots = {pattern.removesuffix("*").split(".")[0] for pattern in include} or {norm_name}
    if src_pkg_dir.name not in roots or not (src_pkg_dir / "__init__.py").is_file():
        raise ValueError(f"--src must point to a declared package directory: {sorted(roots)}")
    version = str(meta["version"])
    dist_info_name = f"{norm_name}-{version}.dist-info"

    metadata_text = f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
    wheel_text = (
        "Wheel-Version: 1.0\n"
        "Generator: byul-stdlib-wheel\n"
        "Root-Is-Purelib: true\n"
        "Tag: py3-none-any\n"
    )
    entry_points_text = _format_entry_points(meta)

    if dist_info_dir is not None:
        target_info = dist_info_dir / dist_info_name
        target_info.mkdir(parents=True, exist_ok=True)
        (target_info / "METADATA").write_text(metadata_text, encoding="utf-8")
        if entry_points_text:
            (target_info / "entry_points.txt").write_text(entry_points_text, encoding="utf-8")

    dist_dir.mkdir(parents=True, exist_ok=True)
    wheel_path = dist_dir / f"{norm_name}-{version}-py3-none-any.whl"
    records: list[str] = []

    def _add_bytes(zf: zipfile.ZipFile, arcname: str, data: bytes) -> None:
        info = zipfile.ZipInfo(arcname, date_time=_FIXED_ZIP_TIME)
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = 0o644 << 16
        zf.writestr(info, data)
        records.append(f"{arcname},{_record_hash(data)},{len(data)}")

    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        pkg_root_name = src_pkg_dir.name
        for file_path in sorted(p for p in src_pkg_dir.rglob("*") if p.is_file()):
            if "__pycache__" in file_path.parts or file_path.suffix in (".pyc", ".pyo"):
                continue
            rel = file_path.relative_to(src_pkg_dir).as_posix()
            _add_bytes(zf, f"{pkg_root_name}/{rel}", file_path.read_bytes())

        _add_bytes(zf, f"{dist_info_name}/METADATA", metadata_text.encode("utf-8"))
        _add_bytes(zf, f"{dist_info_name}/WHEEL", wheel_text.encode("utf-8"))
        if entry_points_text:
            _add_bytes(zf, f"{dist_info_name}/entry_points.txt", entry_points_text.encode("utf-8"))

        record_arcname = f"{dist_info_name}/RECORD"
        records.append(f"{record_arcname},,")
        record_info = zipfile.ZipInfo(record_arcname, date_time=_FIXED_ZIP_TIME)
        record_info.compress_type = zipfile.ZIP_DEFLATED
        record_info.external_attr = 0o644 << 16
        zf.writestr(record_info, ("\n".join(records) + "\n").encode("utf-8"))

    sha256 = hashlib.sha256(wheel_path.read_bytes()).hexdigest()
    (dist_dir / f"{norm_name}.whl.sha256").write_text(sha256 + "\n", encoding="utf-8")
    return wheel_path, sha256


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build offline pure-Python wheel for serving_runtime")
    parser.add_argument("--pyproject", type=Path, required=True)
    parser.add_argument("--src", type=Path, required=True)
    parser.add_argument("--dist-dir", type=Path, required=True)
    parser.add_argument("--dist-info-dir", type=Path, default=None)
    args = parser.parse_args(argv)
    wheel_path, sha256 = build_wheel(args.pyproject, args.src, args.dist_dir, args.dist_info_dir)
    print(f"{wheel_path.name} {sha256}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
