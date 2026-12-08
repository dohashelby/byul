"""엔진 이미지의 설치 패키지 파일만 레지스트리에서 스트림으로 꺼낸다 (판본 고정값 대조 입력).

이미지를 pull하거나 컨테이너·엔진을 실행하지 않는다. 단일 플랫폼 manifest digest로 고정한 이미지의
레이어를 순서대로 받아 압축 blob SHA-256을 확인하고, 설치 경로(`.../{dist,site}-packages/<package>/`)의
일반 파일만 꺼낸다. 레이어 순서·whiteout(`.wh.<name>`)·opaque 디렉터리(`.wh..wh..opq`)를 반영하므로
결과는 실행 중 컨테이너가 보는 설치 파일과 같다. 링크·특수 파일·경로 이탈은 꺼내지 않고 `gaps`에 남긴다.

결과 `OUT/tree/<package>/...`는 `tools.engine_pin_compare`의 `--side name=OUT/tree:image` 입력이다.

예:
  uv run python -m tools.image_engine_tree \
      --image docker.io/vllm/vllm-openai@sha256:<amd64 manifest> --out /tmp/v0310
"""
from __future__ import annotations

import argparse
import hashlib
import json
import posixpath
import re
import shutil
import sys
import tarfile
import urllib.parse
import urllib.request
from pathlib import Path, PurePosixPath

SCHEMA = "guard-image-engine-tree/1"
IMAGE = re.compile(r"(?:docker\.io/)?([a-z0-9]+(?:[._-][a-z0-9]+)*/[a-z0-9]+(?:[._-][a-z0-9]+)*)@sha256:([0-9a-f]{64})")
MANIFEST_TYPES = ("application/vnd.oci.image.manifest.v1+json",
                  "application/vnd.docker.distribution.manifest.v2+json")
GZIP_LAYERS = ("application/vnd.oci.image.layer.v1.tar+gzip",
               "application/vnd.docker.image.rootfs.diff.tar.gzip")
CHUNK = 1 << 20
EXTRA_LIMIT = 16 << 20


def install_root(name, package):
    """`usr/.../pythonX.Y/{dist,site}-packages/<package>/rest` → (packages 경로, rest). 아니면 None."""
    parts = PurePosixPath(name).parts
    for i in range(len(parts) - 1):
        if parts[i] in ("dist-packages", "site-packages") and parts[i + 1] == package \
                and i >= 1 and re.fullmatch(r"python3\.\d+", parts[i - 1]):
            return "/".join(parts[:i + 1]), "/".join(parts[i + 2:])
    return None


def safe_name(name):
    name = name.removeprefix("./")
    path = PurePosixPath(name)
    if not name or path.is_absolute() or ".." in path.parts:
        return None
    return posixpath.normpath(name)


class Overlay:
    """선택 경로의 레이어 합성. 파일 내용은 out 아래, 상태는 메모리에 둔다."""

    def __init__(self, out, package, extras=()):
        self.out, self.package = Path(out), package
        self.files = {}   # 이미지 경로 → {sha256, size, layer}
        self.gaps = {}
        # 패키지 밖의 작은 확인용 파일(예: dpkg 상태, Python 판본). 경로 정규식 전체 일치만 받는다.
        self.extra_patterns = tuple(re.compile(p) for p in extras)
        self.extras = {}  # 이미지 경로 → (bytes, layer)

    def _target(self, path):
        return self.out / "layers" / path

    def remove(self, path):
        """path 자체와 그 아래를 지운다(whiteout)."""
        for key in [k for k in self.files if k == path or k.startswith(path + "/")]:
            self.files.pop(key)
            self._target(key).unlink(missing_ok=True)
        self.gaps = {k: v for k, v in self.gaps.items() if not (k == path or k.startswith(path + "/"))}
        for key in [k for k in self.extras if k == path or k.startswith(path + "/")]:
            self.extras.pop(key)

    def apply_layer(self, members, index):
        """한 레이어의 tar 멤버를 스트림 순서로 적용한다. whiteout·opaque는 아래 레이어 파일만 가린다."""
        for member, read in members:
            name = safe_name(member.name)
            if name is None:
                if install_root(member.name, self.package):
                    self.gaps[member.name] = "PATH_REJECTED"
                continue
            base = posixpath.basename(name)
            parent = posixpath.dirname(name)
            if base == ".wh..wh..opq":
                for key in [k for k in self.files if k.startswith(parent + "/") and self.files[k]["layer"] < index]:
                    self.remove(key)
                for key in [k for k in self.extras if k.startswith(parent + "/") and self.extras[k][1] < index]:
                    self.extras.pop(key)
                continue
            if base.startswith(".wh."):
                self.remove(posixpath.join(parent, base[4:]))
                continue
            if any(p.fullmatch(name) for p in self.extra_patterns):
                self.extras.pop(name, None)
                if member.isreg() and member.size <= EXTRA_LIMIT:
                    self.extras[name] = (read(EXTRA_LIMIT + 1), index)
                elif member.issym() or member.islnk():
                    self.extras[name] = (("link:" + member.linkname).encode(), index)
                elif not member.isdir():
                    self.gaps[name] = "EXTRA_NOT_REGULAR_OR_TOO_LARGE"
                continue
            found = install_root(name, self.package)
            if found is None:
                continue
            if member.isdir():
                continue
            self.remove(name)
            if not member.isreg():
                self.gaps[name] = "NOT_REGULAR_FILE"
                continue
            target = self._target(name)
            target.parent.mkdir(parents=True, exist_ok=True)
            digest, size = hashlib.sha256(), 0
            with target.open("wb") as handle:
                for chunk in iter(lambda: read(CHUNK), b""):
                    digest.update(chunk)
                    size += len(chunk)
                    handle.write(chunk)
            self.files[name] = {"sha256": digest.hexdigest(), "size": size, "layer": index}

    def finish(self):
        roots = sorted({install_root(k, self.package)[0] for k in self.files})
        if not self.files:
            raise ValueError("IMAGE_TREE_PACKAGE_ABSENT")
        if len(roots) != 1:
            raise ValueError(f"IMAGE_TREE_INSTALL_ROOT_AMBIGUOUS: {roots}")
        prefix = roots[0] + "/"
        dest = self.out / "tree"
        if dest.exists():
            shutil.rmtree(dest)
        for key in sorted(self.files):
            target = dest / key.removeprefix(prefix)
            target.parent.mkdir(parents=True, exist_ok=True)
            self._target(key).replace(target)
        shutil.rmtree(self.out / "layers", ignore_errors=True)
        for key, (raw, _) in sorted(self.extras.items()):
            target = self.out / "extra" / key
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
        return roots[0], {k.removeprefix(prefix): {"sha256": v["sha256"], "size": v["size"]}
                          for k, v in sorted(self.files.items())}


def _members(stream):
    with tarfile.open(fileobj=stream, mode="r|gz") as archive:
        for member in archive:
            def read(n, member=member):
                return b""
            if member.isreg():
                handle = archive.extractfile(member)
                read = handle.read
            yield member, read


class _Hashing:
    """압축 blob을 읽으며 SHA-256과 크기를 잰다."""

    def __init__(self, raw):
        self.raw, self.hash, self.size = raw, hashlib.sha256(), 0

    def read(self, n=-1):
        data = self.raw.read(n)
        self.hash.update(data)
        self.size += len(data)
        return data

    def drain(self):
        while self.read(CHUNK):
            pass


def _token(repo):
    url = f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repo}:pull"
    with urllib.request.urlopen(url, timeout=60) as response:
        return json.load(response)["token"]


class _NoCrossHostAuth(urllib.request.HTTPRedirectHandler):
    """레지스트리 토큰을 다른 호스트(blob CDN 서명 URL)로 넘기지 않는다. 넘기면 CDN이 400을 낸다."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and urllib.parse.urlsplit(newurl).hostname != urllib.parse.urlsplit(req.full_url).hostname:
            new.remove_header("Authorization")
        return new


_OPENER = urllib.request.build_opener(_NoCrossHostAuth)


def _get(repo, path, token, accept=None):
    request = urllib.request.Request(f"https://registry-1.docker.io/v2/{repo}/{path}",
                                     headers={"Authorization": f"Bearer {token}", **({"Accept": accept} if accept else {})})
    return _OPENER.open(request, timeout=300)


def extract(image, out, package="vllm", extras=()):
    match = IMAGE.fullmatch(image)
    if match is None:
        raise ValueError("IMAGE_TREE_REFERENCE_INVALID: docker.io/<repo>@sha256:<manifest>")
    repo, manifest_sha = match.groups()
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    token = _token(repo)
    with _get(repo, f"manifests/sha256:{manifest_sha}", token, ",".join(MANIFEST_TYPES)) as response:
        raw = response.read()
    if hashlib.sha256(raw).hexdigest() != manifest_sha:
        raise ValueError("IMAGE_TREE_MANIFEST_DIGEST_MISMATCH")
    manifest = json.loads(raw)
    if manifest.get("mediaType") not in MANIFEST_TYPES:
        raise ValueError(f"IMAGE_TREE_NOT_SINGLE_PLATFORM_MANIFEST: {manifest.get('mediaType')}")
    overlay = Overlay(out, package, extras)
    layers = []
    for index, layer in enumerate(manifest["layers"]):
        if layer["mediaType"] not in GZIP_LAYERS:
            raise ValueError(f"IMAGE_TREE_LAYER_TYPE_UNSUPPORTED: {layer['mediaType']}")
        algo, _, want = layer["digest"].partition(":")
        if algo != "sha256":
            raise ValueError("IMAGE_TREE_LAYER_DIGEST_UNSUPPORTED")
        with _get(repo, f"blobs/{layer['digest']}", token) as response:
            stream = _Hashing(response)
            overlay.apply_layer(_members(stream), index)
            stream.drain()
        if stream.hash.hexdigest() != want or stream.size != layer["size"]:
            raise ValueError(f"IMAGE_TREE_LAYER_DIGEST_MISMATCH: {layer['digest']}")
        layers.append({"digest": layer["digest"], "size": layer["size"]})
        print(f"layer {index + 1}/{len(manifest['layers'])} {layer['digest'][:19]} ok", file=sys.stderr, flush=True)
    root, files = overlay.finish()
    record = {"schema": SCHEMA, "image": f"docker.io/{repo}@sha256:{manifest_sha}",
              "manifest_sha256": manifest_sha, "config_digest": manifest["config"]["digest"],
              "layers": layers, "package": package, "install_root": root,
              "file_count": len(files), "files": files, "gaps": dict(sorted(overlay.gaps.items())),
              "extras": {k: {"sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw)}
                         for k, (raw, _) in sorted(overlay.extras.items())},
              "engine_executed": False}
    (out / "image-tree.json").write_text(json.dumps(record, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    return record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--image", required=True, help="docker.io/<repo>@sha256:<단일 플랫폼 manifest>")
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--package", default="vllm")
    parser.add_argument("--extra", action="append", default=[], help="패키지 밖 확인용 파일 경로 정규식(전체 일치)")
    args = parser.parse_args(argv)
    record = extract(args.image, args.out, args.package, tuple(args.extra))
    print(json.dumps({k: record[k] for k in ("image", "install_root", "file_count", "gaps")}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
