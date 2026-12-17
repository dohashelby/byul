"""Export a local evaluation kit from tracked sources. Never export the repository history."""
import argparse
import hashlib
import io
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "runtime/deploy/gateway/customer"))
from product_source import _remove_fixture_hook

TREES = (
    "runtime/src/serving_runtime", "update/src/guard", "update/packs/PACK-BASELINE",
    "platform/api/src/byul_platform", "platform/web/src", "platform/web/public/licenses",
    "contracts/schemas", "contracts/examples",
)
FILES = (
    "runtime/pyproject.toml", "runtime/examples/mvp/policy.json",
    "update/pyproject.toml", "update/uv.lock", "update/guard.toml",
    "update/examples/env.yaml", "update/examples/policy.yaml",
    "platform/api/pyproject.toml", "platform/api/uv.lock",
    "platform/web/index.html", "platform/web/package.json", "platform/web/package-lock.json",
    "runtime/docs/ISMS-P_감사_대조표.md",
    "platform/web/vite.config.ts", "platform/web/tsconfig.json",
)
DOCS = ("README.md", "update/README.md", "platform/README.md",
        "docs/security/README.md", "docs/validation/README.md")
OMIT = {
    "runtime/src/serving_runtime/operations/lab_profile.py",
    "runtime/src/serving_runtime/audit_plugin/lab_adapter.py",
    "platform/api/src/byul_platform/lab_profile.py",
    "platform/api/src/byul_platform/demo.py",
    "platform/api/src/byul_platform/demo_checks.json",
}
MARKERS = re.compile(
    rb"/Users/[\w.-]+/|(?<!/cache)/home/(?!guard/)[\w.-]+/|[A-Za-z]:\\Users\\|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
    rb"|(?:AKIA|ASIA)[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}"
)


def validate(name, data):
    parts = name.split("/")
    if (any(not part or part in (".", "..") or part.casefold() in
            {".git", "node_modules", "handoff", "__pycache__", ".venv"} for part in parts)
            or "\\" in name or ":" in name or any(ord(c) < 32 for c in name)
            or parts[-1].lower().startswith(".env")
            or parts[-1].lower().endswith((".map", ".pem", ".key", ".log", ".pyc", ".p12"))
            or parts[-1].lower() in {"agents.md", "claude.md", "lab_profile.py", "lab_adapter.py"}
            or "handoff" in parts[-1].lower()
            or not (name in FILES + DOCS + ("runtime/README.md",)
                    or any(name.startswith(t + "/") for t in TREES))):
        raise ValueError("unexpected export path: " + name)
    if MARKERS.search(data):
        raise ValueError("review local path or credential marker in " + name)


def section(text, start, end):
    a = text.index(start)
    return text[a:text.index(end, a)].strip() + "\n"


def documents(files, revision):
    def read(name):
        return files[name].decode()

    runtime = section(read("README.md"), "## 첫 요청 보내기", "## 다음 단계")
    update = section(read("update/README.md"), "## 처음 실행하기", "## 실제 업데이트 준비")
    platform = section(read("platform/README.md"), "## 실행", "### BYUL Runtime과 함께 실행")
    files["runtime/README.md"] = ("# BYUL Runtime\n\n" + runtime).encode()
    files["update/README.md"] = ("# BYUL Update\n\n" + update.replace("저장소 루트", "압축 해제한 byul 폴더")).encode()
    files["platform/README.md"] = ("# BYUL Platform\n\n" + platform).encode()
    files["README.md"] = (f"""# BYUL 로컬 평가판

기준 커밋 {revision}

모의 엔진으로 요청 정책을 확인하고 UPDATE 예제 보고서를 생성할 수 있습니다.
압축을 푼 byul 폴더가 각 절의 시작 위치입니다. Python 3.12와 uv가 필요합니다.
처음 설치할 때는 패키지 저장소에 연결합니다. SHA256SUMS는 이 폴더에서 shasum -a 256 -c SHA256SUMS로 확인합니다.

1. [첫 요청과 수신증 비교](runtime/README.md)
2. [UPDATE 예제 보고서와 저장 무결성 검사](update/README.md)
3. [Platform 웹과 API 기동](platform/README.md)
4. [37개 점검](docs/security/README.md) · [기능별 시험 기록](docs/validation/README.md)

## 범위

로컬 평가 전용입니다. 모의 엔진과 예시 정책이 포함됩니다. 개발용 자체 승인과 LAB 사건 주입은 제외했습니다.
실제 엔진 검증, 배포 승인, 운영 이미지와 원증거는 별도로 관리합니다.
고정된 프레임워크 원본과 Git 이력이 필요한 검증은 원본 저장소에서 실행하세요.
시험 설명 중 생략한 파일은 기준 커밋에서 경로로 찾을 수 있습니다.
""").encode()
    for path in DOCS[-2:]:
        # Preserve reference locations without dangling checkout-only links.
        text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r"\1 (\2)", read(path))
        files[path] = text.encode()


def export(destination):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=ROOT)

    revision = git("rev-parse", "HEAD").decode().strip()
    if git("status", "--porcelain", "--", "runtime/deploy/gateway/customer/product_source.py",
           "runtime/scripts/export_preview.py"):
        raise ValueError("commit export tools before building")
    files = {}
    raw = git("archive", "--format=tar", revision, "--", *TREES, *FILES, *DOCS)
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        for item in archive:
            if item.isdir() or item.name in OMIT:
                continue
            if not item.isfile() or item.name in files:
                raise ValueError("invalid source member: " + item.name)
            files[item.name] = archive.extractfile(item).read()
    if set(FILES + DOCS) - files.keys():
        raise ValueError("missing source inputs")
    with tempfile.TemporaryDirectory() as tmp:
        name = "runtime/src/serving_runtime/audit_plugin/plugin.py"
        plugin = Path(tmp) / "plugin.py"
        plugin.write_bytes(files[name])
        _remove_fixture_hook(plugin)
        files[name] = plugin.read_bytes()
    documents(files, revision)
    for name, data in files.items():
        validate(name, data)
    files["SHA256SUMS"] = "".join(
        f"{hashlib.sha256(files[name]).hexdigest()}  {name}\n" for name in sorted(files)
    ).encode()
    with zipfile.ZipFile(destination, "x") as z:
        for name, data in sorted(files.items()):
            z.writestr(zipfile.ZipInfo("byul/" + name), data, compress_type=zipfile.ZIP_DEFLATED)
    print(revision, len(files), hashlib.sha256(destination.read_bytes()).hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    export(parser.parse_args().destination)
