"""Local tests for read-only B5 timing diagnostics."""

import importlib.util
import json
from pathlib import Path

import pytest


TOOLS = Path(__file__).resolve().parents[1] / "labtools" / "b5_independent"


def load_tool(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_missing_cgroup_channel_is_unavailable(tmp_path):
    sampler = load_tool("sample_cgroup")
    (tmp_path / "cpu.stat").write_text("usage_usec 0\nnr_throttled 3\n")
    disk = tmp_path / "diskstats"
    disk.write_text("259 1 volume 7 0 0\n259 2 another 0 0 0\n")
    result = sampler.snapshot(tmp_path, disk, "259:1")
    assert result["files"]["cpu.stat"] == "usage_usec 0\nnr_throttled 3"
    assert result["files"]["block_device"] == ["259", "1", "volume", "7", "0", "0"]
    assert result["unavailable"]["io.pressure"] == "FileNotFoundError"


def test_sample_output_requires_a_new_private_destination(tmp_path):
    probe = load_tool("sample_gateway")
    dest = tmp_path / "samples.jsonl"
    tmp_path.chmod(0o755)
    with pytest.raises(ValueError, match="private"):
        probe.output_file(dest)
    tmp_path.chmod(0o700)
    with probe.output_file(dest) as output:
        output.write("existing")
    with pytest.raises(FileExistsError):
        probe.output_file(dest)
    assert dest.read_text() == "existing"


def test_only_generated_text_and_done_are_sse_markers():
    probe = load_tool("sample_gateway").Probe
    event = b'data: {"choices":[{"delta":{"content":"text"}}]}\n\n'
    assert probe.sse_mark(b': heartbeat\n\n', {}) is None
    assert probe.sse_mark(b'data: {"choices":[{"delta":{"role":"assistant"}}]}\n\n', {}) is None
    assert probe.sse_mark(event, {}) == "first_text"
    assert probe.sse_mark(event, {"first_text_write_end": 1}) is None
    assert probe.sse_mark(b'data: [DONE]\n\n', {"first_text_write_end": 1}) == "done"


def test_instrumentation_does_not_swallow_journal_io_failure():
    probe = load_tool("sample_gateway").Probe(one_in=1, limit=5, seed=12)
    probe.local.sample = {"phase": "started", "spans": {}}

    def write_failure():
        raise OSError("fixture fsync error")

    with pytest.raises(OSError, match="fixture fsync error"):
        probe.call("fsync", write_failure, journal=True)
    assert probe.current["spans"]["started.fsync"]["n"] == 1
