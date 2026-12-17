"""Multiple offline indexes, bounded reads, and the files/ trust boundary."""
import copy
import json
from pathlib import Path

from byul_platform.config import DEFAULT_CONTRACTS_DIR, Settings
from byul_platform.sources.evidence import EvidenceSource
from byul_platform.state import build_state
from byul_platform.routes.evidence import _entries


def make_index(root: Path, path="run/log.txt", count=1):
    root.mkdir(parents=True, exist_ok=True)
    document = json.loads((DEFAULT_CONTRACTS_DIR / "examples/evidence-index.json").read_text())
    template = document["items"][0]
    document["items"] = [{**copy.deepcopy(template), "path": path, "evidence_id": f"ev-{i}"} for i in range(count)]
    index = root / "evidence-index.json"
    index.write_text(json.dumps(document))
    return index


def test_multiple_indexes_and_many_rows_are_validated_once(tmp_path):
    indexes = [make_index(tmp_path / str(i), count=1500) for i in range(2)]
    for index in indexes:
        target = index.parent / "files/run/log.txt"
        target.parent.mkdir(parents=True)
        target.write_text("metadata listing must not read this")
    state = build_state(Settings(evidence_index_paths=tuple(indexes + [indexes[0]])))
    try:
        count = 0
        original = state.contracts.errors

        def errors(schema, doc):
            nonlocal count
            count += 1
            return original(schema, doc)

        state.contracts.errors = errors
        entries, invalid = _entries(state)
        assert len(entries) == 3000 and invalid == []
        assert count == 3000
        assert state.source("evidence")["mode"] == "file"
        assert state.example_mode is True  # the other example sources stay visible
    finally:
        state.close()


def test_invalid_paths_links_missing_and_special_files(tmp_path):
    index = make_index(tmp_path / "index")
    source = EvidenceSource([index], "file")
    files = index.parent / "files"
    files.mkdir()
    outside = tmp_path / "outside"
    outside.write_text("private")
    (files / "link").symlink_to(outside)
    (files / "inside").write_text("safe")
    (files / "internal-link").symlink_to(files / "inside")
    (files / "dir").mkdir()
    for path in ("../outside", "/absolute", "files/../../outside", "a//b", "./inside", "a\\b", "link", "internal-link", "dir", "missing"):
        assert source.path_error(str(index), path), path
    assert source.path_error(str(index), "inside") is None
    assert source.path_error(str(index), "files/inside") == "EVIDENCE_UNAVAILABLE"
    files.rename(index.parent / "actual")
    files.symlink_to(index.parent / "actual", target_is_directory=True)
    assert source.path_error(str(index), "inside") == "EVIDENCE_SYMLINK"


def test_path_error_is_reported_and_other_rows_preserved(tmp_path):
    index = make_index(tmp_path / "index", count=2)
    document = json.loads(index.read_text())
    document["items"][1]["path"] = "missing"
    index.write_text(json.dumps(document))
    target = index.parent / "files/run/log.txt"
    target.parent.mkdir(parents=True)
    target.write_text("safe")
    state = build_state(Settings(evidence_index_paths=(index,)))
    try:
        entries, invalid = _entries(state)
        assert len(entries) == len(invalid) == 1
        assert invalid[0]["errors"] == ["EVIDENCE_UNAVAILABLE"]
    finally:
        state.close()


def test_bounded_index_read_and_malformed_index(tmp_path):
    index = make_index(tmp_path / "index")
    source = EvidenceSource([index, tmp_path / "missing"], "file")
    source.MAX_INDEX_BYTES = 10
    results = list(source.indexes())
    assert results[0].document == {"_error": "INDEX_SIZE_LIMIT"}
    assert results[1].document == {"_error": "FileNotFoundError"}
    index.write_bytes(b"not JSON")
    assert list(source.indexes())[0].document == {"_error": "JSONDecodeError"}
    # Python 3.12's C JSON decoder uses a separate recursion budget.
    depth = 10000
    source.MAX_INDEX_BYTES = depth * 2
    index.write_bytes(b"[" * depth + b"]" * depth)
    assert list(source.indexes())[0].document == {"_error": "RecursionError"}


def test_example_missing_payload_does_not_hide_example_rows():
    index = DEFAULT_CONTRACTS_DIR / "examples/evidence-index.json"
    assert EvidenceSource([index], "example").path_error(str(index), "example.log") is None


def test_evidence_verification_uses_registered_snapshot_and_exporter(tmp_path):
    import hashlib
    from fastapi.testclient import TestClient
    from byul_platform.accounts import AccountStore
    from byul_platform.main import create_app

    index = make_index(tmp_path / "index")
    target = index.parent / "files/run/log.txt"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"record")
    doc = json.loads(index.read_text())
    doc["items"][0].update(bytes=6, sha256=hashlib.sha256(b"record").hexdigest())
    index.write_text(json.dumps(doc))
    settings = Settings(platform_data_dir=tmp_path / "data", login_enabled=True, evidence_index_paths=(index,))
    verify = "/api/evidence/verify"
    with TestClient(create_app(settings)) as client:
        accounts = AccountStore(tmp_path / "data/accounts/accounts.json")

        def login(username, role):
            password = accounts.create(username, role)
            response = client.post("/api/auth/login", json={"username": username, "password": password})
            assert response.status_code == 200
            return {"X-CSRF-Token": response.json()["csrf_token"]}

        headers = login("test-exporter", "evidence_exporter")
        entry = client.get("/api/evidence").json()["items"][0]
        body = {"verification_ref": entry["verification_ref"]}
        assert client.post(verify, json=body).status_code == 403
        assert client.post(verify, json={**body, "path": str(target)}, headers=headers).status_code == 422

        def check(expected):
            response = client.post(verify, json=body, headers=headers)
            assert response.status_code == 200, response.text
            assert response.json()["status"] == expected
            assert "record" not in response.text and str(target) not in response.text

        check("match")
        target.write_bytes(b"recoRd")
        check("mismatch")
        target.write_bytes(b"record!")
        check("mismatch")
        target.unlink()
        check("unavailable")
        target.symlink_to(index)
        check("unavailable")
        target.unlink()
        target.write_bytes(b"record")
        doc["items"][0]["sha256"] = "0" * 64
        index.write_text(json.dumps(doc))
        check("unavailable")
        client.post("/api/auth/logout", headers=headers)
        viewer = login("test-viewer", "viewer")
        assert client.post(verify, json=body, headers=viewer).status_code == 403


def test_payload_verification_rejects_alias_and_replacement(tmp_path, monkeypatch):
    import hashlib
    import os
    from contextlib import contextmanager

    index = make_index(tmp_path / "index")
    source = EvidenceSource([index], "file")
    target = index.parent / "files/run/log.txt"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"abc")
    item = {"path": "run/log.txt", "bytes": 3, "sha256": hashlib.sha256(b"abc").hexdigest()}
    assert source.verify_payload(str(index), item) == "match"
    alias = target.with_name("alias")
    os.link(target, alias)
    assert source.verify_payload(str(index), item) == "unavailable"
    alias.unlink()
    assert source.verify_payload(str(index), {**item, "bytes": source.MAX_VERIFY_BYTES + 1}) == "too_large"
    original = source._open_payload
    calls = 0

    @contextmanager
    def replace_after_read(path, relative):
        nonlocal calls
        calls += 1
        if calls == 2:
            alias.write_bytes(b"abc")
            alias.replace(target)
        with original(path, relative) as stream:
            yield stream

    monkeypatch.setattr(source, "_open_payload", replace_after_read)
    assert source.verify_payload(str(index), item) == "unavailable"
    assert calls == 2
