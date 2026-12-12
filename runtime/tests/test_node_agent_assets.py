"""Engine-node asset check (tools/node_agent_assets.py).

The control node pipes the approved manifest in; the tool hashes the files under
the one model directory the agent can see and prints the result. It must refuse
any manifest whose root is not that directory, and it must run the way the agent
Pod runs it (`python -I -B <file>`), where nothing is importable by default.
"""

import io
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from serving_runtime.target import assets
from tools import node_agent_assets as tool
from tools import node_agent_reader as reader

REPO = Path(__file__).resolve().parents[1]


@pytest.fixture()
def model(tmp_path):
    root = tmp_path / "models"
    (root / "sub").mkdir(parents=True)
    (root / "config.json").write_text('{"a": 1}')
    (root / "sub" / "weights.bin").write_bytes(b"\x00\x01" * 400)
    return root


def manifest_bytes(root):
    return json.dumps(assets.snapshot(root)).encode()


def run(argv, stdin, model_root):
    out = io.StringIO()
    code = tool.main(argv, stdin=io.BytesIO(stdin), stdout=out, model_root=str(model_root))
    return code, json.loads(out.getvalue())


def test_the_model_root_is_the_agent_mount_path():
    assert tool.MODEL_ROOT == "/models"


def test_a_clean_model_is_reported_intact_with_the_reader_envelope(model):
    code, answer = run(["assets"], manifest_bytes(model), model)
    assert code == 0 and answer["ok"] is True and answer["schema"] == reader.SCHEMA
    report = answer["report"]
    assert report["intact"] is True and report["counts"]["match"] == 2 and report["root"] == str(model)
    assert report["manifest_sha256"] == __import__("hashlib").sha256(manifest_bytes(model)).hexdigest()
    assert isinstance(answer["node_time_ns"], int)


def test_a_changed_file_is_reported_not_hidden(model):
    raw = manifest_bytes(model)
    (model / "config.json").write_text("tampered")
    code, answer = run(["assets"], raw, model)
    assert code == 0 and answer["report"]["intact"] is False and answer["report"]["counts"]["changed"] == 1


def test_a_manifest_for_another_root_is_refused_without_checking(model, tmp_path):
    other = tmp_path / "other"
    other.mkdir()
    (other / "x.bin").write_bytes(b"x")
    code, answer = run(["assets"], manifest_bytes(other), model)
    assert code == 1 and answer["ok"] is False and answer["code"] == "ROOT_NOT_ALLOWED" and "report" not in answer


@pytest.mark.parametrize("raw, code_name", [(b"", "BAD_ARGUMENT"), (b"x" * (tool.MAX_MANIFEST_BYTES + 1), "BAD_ARGUMENT"),
                                            (b"[]", "MANIFEST_INVALID"), (b"\xff\xfe", "MANIFEST_INVALID")])
def test_bad_input_is_refused(model, raw, code_name):
    code, answer = run(["assets"], raw, model)
    assert code == 1 and answer["code"] == code_name


@pytest.mark.parametrize("argv", [[], ["assets", "extra"], ["read"], ["list"]])
def test_bad_usage_is_refused(model, argv):
    code, answer = run(argv, manifest_bytes(model), model)
    assert code == 1 and answer["code"] == "BAD_ARGUMENT"


def test_the_agent_command_line_works_in_isolated_mode_without_a_pythonpath(model, tmp_path):
    """`python -I -B <file>` ignores PYTHONPATH and the current directory, as in the agent Pod."""
    env = {"PATH": os.environ.get("PATH", "")}
    done = subprocess.run(
        [sys.executable, "-I", "-B", str(REPO / "tools/node_agent_assets.py"), "assets"],
        input=manifest_bytes(model), capture_output=True, cwd=tmp_path, env=env, timeout=60,
    )
    answer = json.loads(done.stdout)
    assert done.returncode == 1 and answer["code"] == "ROOT_NOT_ALLOWED"  # a real /models does not exist here, so imports worked and the root rule ran
