"""이미지 설치 파일 추출의 레이어 합성 직접 시험. 합성 tar만 쓰고 네트워크를 쓰지 않는다."""
from __future__ import annotations

import hashlib
import io
import tarfile

import pytest

from tools import image_engine_tree as tool

ROOT = "usr/local/lib/python3.12/dist-packages"


def _layer(entries):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:gz") as archive:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            if data is None:
                info.type = tarfile.SYMTYPE
                info.linkname = "elsewhere.py"
                archive.addfile(info)
            else:
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
    raw.seek(0)
    return raw


def _apply(tmp_path, layers):
    overlay = tool.Overlay(tmp_path / "out", "vllm")
    for index, entries in enumerate(layers):
        overlay.apply_layer(tool._members(_layer(entries)), index)
    return overlay


def test_layers_whiteout_and_opaque(tmp_path):
    overlay = _apply(tmp_path, [
        [(f"{ROOT}/vllm/__init__.py", b"v1"), (f"{ROOT}/vllm/a.py", b"a"), (f"{ROOT}/vllm/sub/b.py", b"b"),
         (f"{ROOT}/other/x.py", b"x"), ("etc/passwd", b"root")],
        [(f"{ROOT}/vllm/.wh.a.py", b""), (f"{ROOT}/vllm/__init__.py", b"v2"), (f"{ROOT}/vllm/sub/.wh..wh..opq", b""),
         (f"{ROOT}/vllm/sub/c.py", b"c"), (f"{ROOT}/vllm/link.py", None)],
    ])
    root, files = overlay.finish()
    assert root == ROOT
    assert sorted(files) == ["vllm/__init__.py", "vllm/sub/c.py"]
    assert files["vllm/__init__.py"] == {"sha256": hashlib.sha256(b"v2").hexdigest(), "size": 2}
    assert (tmp_path / "out/tree/vllm/__init__.py").read_bytes() == b"v2"
    assert not (tmp_path / "out/tree/other").exists()
    assert overlay.gaps == {f"{ROOT}/vllm/link.py": "NOT_REGULAR_FILE"}


def test_whiteout_of_package_directory(tmp_path):
    overlay = _apply(tmp_path, [
        [(f"{ROOT}/vllm/__init__.py", b"old")],
        [(f"{ROOT}/.wh.vllm", b"")],
    ])
    with pytest.raises(ValueError, match="IMAGE_TREE_PACKAGE_ABSENT"):
        overlay.finish()


def test_two_install_roots_refused(tmp_path):
    overlay = _apply(tmp_path, [[(f"{ROOT}/vllm/__init__.py", b"a"),
                                 ("usr/lib/python3.10/site-packages/vllm/__init__.py", b"b")]])
    with pytest.raises(ValueError, match="IMAGE_TREE_INSTALL_ROOT_AMBIGUOUS"):
        overlay.finish()


def test_path_escape_is_gap(tmp_path):
    overlay = _apply(tmp_path, [[(f"{ROOT}/vllm/__init__.py", b"a"), (f"../{ROOT}/vllm/evil.py", b"e")]])
    _, files = overlay.finish()
    assert list(files) == ["vllm/__init__.py"]
    assert overlay.gaps == {f"../{ROOT}/vllm/evil.py": "PATH_REJECTED"}


def test_image_reference_must_be_manifest_digest(tmp_path):
    with pytest.raises(ValueError, match="IMAGE_TREE_REFERENCE_INVALID"):
        tool.extract("docker.io/vllm/vllm-openai:v0.33.0", tmp_path)


def test_registry_token_is_not_forwarded_to_another_host():
    import urllib.request
    handler = tool._NoCrossHostAuth()
    request = urllib.request.Request("https://registry-1.docker.io/v2/r/blobs/sha256:x",
                                     headers={"Authorization": "Bearer EXAMPLE"})
    other = handler.redirect_request(request, None, 307, "redirect", {}, "https://cdn.example/blob?sig=1")
    assert not other.has_header("Authorization")
    same = handler.redirect_request(request, None, 307, "redirect", {}, "https://registry-1.docker.io/v2/r/blobs/y")
    assert same.get_header("Authorization") == "Bearer EXAMPLE"


def test_extra_files_follow_layers_and_links_are_recorded(tmp_path):
    overlay = tool.Overlay(tmp_path / "out", "vllm", extras=(r"var/lib/dpkg/status", r"usr/bin/python3\.12"))
    layers = [[(f"{ROOT}/vllm/__init__.py", b"v"), ("var/lib/dpkg/status", b"old"), ("usr/bin/python3.12", b"bin"),
               ("etc/other", b"x")],
              [("var/lib/dpkg/status", b"new"), ("usr/bin/.wh.python3.12", b"")]]
    for index, entries in enumerate(layers):
        overlay.apply_layer(tool._members(_layer(entries)), index)
    overlay.finish()
    assert {k: v[0] for k, v in overlay.extras.items()} == {"var/lib/dpkg/status": b"new"}
    assert (tmp_path / "out/extra/var/lib/dpkg/status").read_bytes() == b"new"
    assert not (tmp_path / "out/extra/etc").exists()
    linked = tool.Overlay(tmp_path / "linked", "vllm", extras=(r"usr/bin/python3",))
    linked.apply_layer(tool._members(_layer([(f"{ROOT}/vllm/__init__.py", b"v"), ("usr/bin/python3", None)])), 0)
    assert linked.extras["usr/bin/python3"][0] == b"link:elsewhere.py"
