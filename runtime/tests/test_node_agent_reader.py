"""Engine-node agent reader (tools/node_agent_reader.py): allow-list and range reads.

The reader runs inside the engine-node agent Pod and is called with `kubectl
exec` from the control node. It must hand out only the few observation files the
design lists, as byte ranges, and nothing else, whatever arguments it is given.
"""

import base64
import hashlib
import io
import json
import os
from contextlib import redirect_stdout

import pytest

from tools import node_agent_reader as reader


@pytest.fixture()
def roots(tmp_path):
    mapping = {}
    for group in reader.GROUPS:
        directory = tmp_path / group
        directory.mkdir()
        mapping[group] = str(directory)
    return mapping


def run(argv, roots):
    out = io.StringIO()
    with redirect_stdout(out):
        code = reader.main(argv, roots=roots)
    return code, json.loads(out.getvalue())


def test_group_roots_are_the_engine_node_paths():
    assert reader.GROUPS["management_access"].root == "/srv/serving/runtime/management-access"
    assert reader.GROUPS["gpu_status"].root == "/srv/serving/observation/gpu-status"
    assert reader.GROUPS["engine_audit"].root == "/srv/serving/observation/engine-audit"
    assert set(reader.GROUPS) == {"management_access", "gpu_status", "engine_audit"}


def test_reads_a_byte_range_with_size_inode_and_head_hash(roots):
    data = b"line-1\nline-2\nline-3\n"
    path = os.path.join(roots["management_access"], "access.jsonl")
    with open(path, "wb") as handle:
        handle.write(data)
    code, result = run(["read", "management_access", "access.jsonl", "7", "7"], roots)
    assert code == 0 and result["ok"] is True
    assert base64.b64decode(result["data_b64"]) == b"line-2\n"
    assert result["offset"] == 7 and result["length"] == 7 and result["size"] == len(data)
    assert result["inode"] == os.stat(path).st_ino
    assert result["head_sha256"] == hashlib.sha256(data).hexdigest()
    assert result["head_length"] == len(data)
    assert result["eof"] is False
    assert isinstance(result["node_time_ns"], int)
    assert result["schema"] == reader.SCHEMA


def test_head_hash_covers_only_the_first_bytes(roots):
    data = b"x" * (reader.HEAD_BYTES + 500)
    with open(os.path.join(roots["engine_audit"], "spans.jsonl"), "wb") as handle:
        handle.write(data)
    _, result = run(["read", "engine_audit", "spans.jsonl", "0", "10"], roots)
    assert result["head_length"] == reader.HEAD_BYTES
    assert result["head_sha256"] == hashlib.sha256(data[: reader.HEAD_BYTES]).hexdigest()


def test_prefix_hash_covers_exactly_the_requested_leading_bytes(roots):
    data = b"0123456789" * 20
    with open(os.path.join(roots["engine_audit"], "spans.jsonl"), "wb") as handle:
        handle.write(data)
    _, result = run(["read", "engine_audit", "spans.jsonl", "50", "10", "30"], roots)
    assert result["prefix_length"] == 30
    assert result["prefix_sha256"] == hashlib.sha256(data[:30]).hexdigest()
    _, short = run(["read", "engine_audit", "spans.jsonl", "0", "10", "5000"], roots)
    assert short["ok"] is False and short["code"] == "BAD_ARGUMENT"
    _, shrunk = run(["read", "engine_audit", "spans.jsonl", "0", "10", str(reader.HEAD_BYTES)], roots)
    assert shrunk["prefix_length"] == len(data) and shrunk["prefix_sha256"] == hashlib.sha256(data).hexdigest()


def test_prefix_is_reported_only_when_asked_and_zero_is_the_empty_hash(roots):
    with open(os.path.join(roots["gpu_status"], "gpu-state.json"), "wb") as handle:
        handle.write(b"{}")
    _, plain = run(["read", "gpu_status", "gpu-state.json", "0", "10"], roots)
    assert "prefix_sha256" not in plain
    _, zero = run(["read", "gpu_status", "gpu-state.json", "0", "10", "0"], roots)
    assert zero["prefix_length"] == 0 and zero["prefix_sha256"] == hashlib.sha256(b"").hexdigest()


def test_reading_to_the_end_marks_eof(roots):
    with open(os.path.join(roots["gpu_status"], "gpu-state.json"), "wb") as handle:
        handle.write(b"{}")
    _, result = run(["read", "gpu_status", "gpu-state.json", "0", "100"], roots)
    assert result["eof"] is True and result["length"] == 2


def test_offset_beyond_the_end_reports_the_size_instead_of_failing(roots):
    with open(os.path.join(roots["gpu_status"], "gpu-state.json"), "wb") as handle:
        handle.write(b"abc")
    code, result = run(["read", "gpu_status", "gpu-state.json", "50", "10"], roots)
    assert code == 0 and result["ok"] is True
    assert result["size"] == 3 and result["length"] == 0 and result["eof"] is True


def test_missing_file_and_missing_directory_are_absent(roots, tmp_path):
    code, result = run(["read", "gpu_status", "gpu-state.json", "0", "10"], roots)
    assert code == 1 and result == {**result, "ok": False, "code": "ABSENT"}
    gone = dict(roots, engine_audit=str(tmp_path / "no-such-dir"))
    code, result = run(["list", "engine_audit"], gone)
    assert code == 1 and result["code"] == "ABSENT"


@pytest.mark.parametrize("name", ["../secret", "a/b", "/etc/passwd", "", ".hidden", "x" * 200, "a b", "a\nb", "..", "."])
def test_names_outside_the_pattern_are_refused(roots, name):
    code, result = run(["read", "engine_audit", name, "0", "10"], roots)
    assert code == 1 and result["code"] == "NOT_ALLOWED"


def test_fixed_groups_only_serve_their_listed_files(roots):
    for group, other in (("management_access", "other.json"), ("gpu_status", "access.jsonl")):
        with open(os.path.join(roots[group], other), "wb") as handle:
            handle.write(b"secret")
        code, result = run(["read", group, other, "0", "10"], roots)
        assert code == 1 and result["code"] == "NOT_ALLOWED"


def test_unknown_group_is_refused(roots):
    code, result = run(["read", "models", "x", "0", "1"], roots)
    assert code == 1 and result["code"] == "NOT_ALLOWED"
    code, result = run(["list", "bundles"], roots)
    assert code == 1 and result["code"] == "NOT_ALLOWED"


def test_symlinks_are_not_followed(roots, tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"not for the control node")
    os.symlink(outside, os.path.join(roots["engine_audit"], "link.jsonl"))
    code, result = run(["read", "engine_audit", "link.jsonl", "0", "100"], roots)
    assert code == 1 and result["code"] == "NOT_REGULAR"
    _, listing = run(["list", "engine_audit"], roots)
    assert [entry["name"] for entry in listing["entries"]] == []


def test_directories_and_fifos_are_not_regular_files(roots):
    os.mkdir(os.path.join(roots["engine_audit"], "subdir"))
    os.mkfifo(os.path.join(roots["engine_audit"], "pipe.jsonl"))
    for name in ("subdir", "pipe.jsonl"):
        code, result = run(["read", "engine_audit", name, "0", "10"], roots)
        assert code == 1 and result["code"] == "NOT_REGULAR"


def test_a_symlinked_root_directory_is_refused(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    (real / "gpu-state.json").write_bytes(b"{}")
    link = tmp_path / "link"
    os.symlink(real, link)
    mapping = {group: str(tmp_path) for group in reader.GROUPS}
    mapping["gpu_status"] = str(link)
    code, result = run(["read", "gpu_status", "gpu-state.json", "0", "10"], mapping)
    assert code == 1 and result["code"] in {"NOT_REGULAR", "READ_ERROR"}


def make_audit(roots, names, *, newest_last=True):
    """Files with strictly increasing modification times in the order given."""
    base = 1_700_000_000
    for index, name in enumerate(names):
        path = os.path.join(roots["engine_audit"], name)
        with open(path, "wb") as handle:
            handle.write(b"x")
        os.utime(path, ns=((base + index) * 10**9, (base + index) * 10**9))


def test_list_shows_rotated_audit_records_newest_first_with_identity(roots):
    make_audit(roots, ["audit.jsonl.2", "audit.jsonl.1", "audit.jsonl"])
    with open(os.path.join(roots["engine_audit"], ".tmp"), "wb") as handle:
        handle.write(b"?")
    code, result = run(["list", "engine_audit"], roots)
    assert code == 0
    assert [e["name"] for e in result["entries"]] == ["audit.jsonl", "audit.jsonl.1", "audit.jsonl.2"]
    assert all(isinstance(e["inode"], int) and isinstance(e["mtime_ns"], int) and e["size"] == 1 for e in result["entries"])
    assert (result["truncated"], result["total"], result["limit"]) == (False, 3, reader.MAX_ENTRIES)


def test_equal_modification_times_are_listed_by_name(roots):
    for name in ("b.jsonl", "a.jsonl", "c.jsonl"):
        path = os.path.join(roots["engine_audit"], name)
        with open(path, "wb") as handle:
            handle.write(b"x")
        os.utime(path, ns=(10**18, 10**18))
    _, result = run(["list", "engine_audit"], roots)
    assert [e["name"] for e in result["entries"]] == ["a.jsonl", "b.jsonl", "c.jsonl"]


def test_a_directory_over_the_limit_is_cut_to_the_newest_files_and_says_so(roots):
    names = [f"f{index:03d}.jsonl" for index in range(reader.MAX_ENTRIES + 6)]
    make_audit(roots, names)
    code, result = run(["list", "engine_audit"], roots)
    assert code == 0 and result["truncated"] is True
    assert result["total"] == reader.MAX_ENTRIES + 6 and result["limit"] == reader.MAX_ENTRIES
    assert [e["name"] for e in result["entries"]] == list(reversed(names))[: reader.MAX_ENTRIES]


def test_the_newest_files_win_even_when_their_names_sort_last(roots):
    make_audit(roots, ["z-old.jsonl", "a-new.jsonl"])
    os.environ[reader.LIMIT_ENV] = "1"
    try:
        _, result = run(["list", "engine_audit"], roots)
    finally:
        del os.environ[reader.LIMIT_ENV]
    assert [e["name"] for e in result["entries"]] == ["a-new.jsonl"] and result["truncated"] is True


def test_exactly_the_limit_is_not_truncated(roots, monkeypatch):
    monkeypatch.setenv(reader.LIMIT_ENV, "4")
    make_audit(roots, [f"f{index}.jsonl" for index in range(4)])
    _, result = run(["list", "engine_audit"], roots)
    assert len(result["entries"]) == 4 and result["truncated"] is False and result["limit"] == 4


def test_the_limit_is_configurable_within_bounds(roots, monkeypatch):
    make_audit(roots, [f"f{index}.jsonl" for index in range(5)])
    monkeypatch.setenv(reader.LIMIT_ENV, "2")
    _, result = run(["list", "engine_audit"], roots)
    assert (len(result["entries"]), result["truncated"], result["total"], result["limit"]) == (2, True, 5, 2)
    monkeypatch.setenv(reader.LIMIT_ENV, str(reader.MAX_ENTRIES_CEILING))
    _, result = run(["list", "engine_audit"], roots)
    assert (len(result["entries"]), result["truncated"], result["limit"]) == (5, False, reader.MAX_ENTRIES_CEILING)


@pytest.mark.parametrize("value", ["0", "-1", "abc", "", "1.5", str(reader.MAX_ENTRIES_CEILING + 1), "99999999999999999999"])
def test_a_bad_limit_setting_is_refused_not_silently_replaced(roots, monkeypatch, value):
    monkeypatch.setenv(reader.LIMIT_ENV, value)
    code, result = run(["list", "engine_audit"], roots)
    assert code == 1 and result["code"] == "BAD_CONFIG"


def test_only_files_the_group_allows_count_toward_the_limit(roots, monkeypatch):
    monkeypatch.setenv(reader.LIMIT_ENV, "2")
    for name in ("stray1", "stray2", "stray3"):
        with open(os.path.join(roots["management_access"], name), "wb") as handle:
            handle.write(b"x")
    for name in ("access.jsonl", "heartbeat.json"):
        with open(os.path.join(roots["management_access"], name), "wb") as handle:
            handle.write(b"{}")
    _, result = run(["list", "management_access"], roots)
    assert len(result["entries"]) == 2 and result["truncated"] is False and result["total"] == 2


def test_list_of_a_fixed_group_shows_only_present_listed_files(roots):
    with open(os.path.join(roots["management_access"], "heartbeat.json"), "wb") as handle:
        handle.write(b"{}")
    with open(os.path.join(roots["management_access"], "stray.json"), "wb") as handle:
        handle.write(b"{}")
    _, result = run(["list", "management_access"], roots)
    assert [e["name"] for e in result["entries"]] == ["heartbeat.json"]


def test_one_read_is_capped(roots):
    code, result = run(["read", "gpu_status", "gpu-state.json", "0", str(reader.MAX_READ + 1)], roots)
    assert code == 1 and result["code"] == "BAD_ARGUMENT"


@pytest.mark.parametrize("argv", [
    [], ["read"], ["read", "gpu_status"], ["read", "gpu_status", "gpu-state.json", "0"],
    ["read", "gpu_status", "gpu-state.json", "-1", "10"], ["read", "gpu_status", "gpu-state.json", "x", "10"],
    ["read", "gpu_status", "gpu-state.json", "0", "0"], ["read", "gpu_status", "gpu-state.json", "0", "10", "extra"],
    ["list"], ["list", "gpu_status", "extra"], ["delete", "gpu_status"],
])
def test_bad_usage_returns_a_json_error(roots, argv):
    code, result = run(argv, roots)
    assert code == 1 and result["ok"] is False and result["code"] in {"BAD_ARGUMENT", "NOT_ALLOWED"}


def test_check_reports_the_schema_and_clock_without_touching_files(roots):
    code, result = run(["check"], roots)
    assert code == 0 and result["ok"] is True and result["schema"] == reader.SCHEMA
    assert isinstance(result["node_time_ns"], int)


def test_the_reader_has_no_third_party_or_repo_imports():
    import ast
    import inspect

    tree = ast.parse(inspect.getsource(reader))
    imported = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    imported |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
    assert imported <= {"__future__", "base64", "dataclasses", "errno", "hashlib", "json", "os", "re", "stat", "sys", "time"}
