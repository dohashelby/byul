"""Run the customer issuance instructions against an isolated command recorder."""

import hashlib
import json
import os
from pathlib import Path
import subprocess

import pytest

INSTALL = Path(__file__).resolve().parents[1] / "deploy/gateway/customer/INSTALL.md"


@pytest.mark.parametrize("approval", ["missing", "mismatch", "matching"])
def test_customer_issuance_requires_the_independent_digest_before_build(tmp_path, approval):
    section = INSTALL.read_text().split("## 3. 고객 정책 묶음 발급·검증", 1)[1]
    block = section.split("```sh\n", 1)[1].split("```", 1)[0].replace("/secure/", f"{tmp_path}/")
    policy = {"status": "CONFIRMED", "policy_id": "fixture"}
    (tmp_path / "approved-policy.json").write_text(json.dumps(policy))
    (tmp_path / "approved-server-values.json").write_text("{}")
    approved = hashlib.sha256(json.dumps(policy, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    trace = tmp_path / "build-arguments"
    commands = tmp_path / "commands"
    commands.mkdir()
    fake_venv = commands / "python3.12"
    fake_venv.write_text(
        "#!/bin/sh\n"
        'mkdir -p "$3/bin"\n'
        'ln -s "$COMMANDS/pip" "$3/bin/pip"\n'
        'ln -s "$COMMANDS/record-build" "$3/bin/python"\n'
    )
    pip = commands / "pip"
    pip.write_text("#!/bin/sh\nexit 0\n")
    recorded = commands / "record-build"
    recorded.write_text(
        "#!/bin/sh\n"
        'if [ "$4" = build ]; then\n'
        '  printf "%s\\n" "$@" > "$TRACE"\n'
        '  mkdir -p "$ISSUED/customer-approved-revision"\n'
        '  printf \'{"cache_isolation":"per_principal"}\\n\' > "$ISSUED/customer-approved-revision/runtime-policy.json"\n'
        'fi\n'
    )
    for executable in (fake_venv, pip, recorded):
        executable.chmod(0o700)
    env = {
        **os.environ,
        "PATH": f"{commands}:{os.environ['PATH']}",
        "COMMANDS": str(commands),
        "TRACE": str(trace),
        "ISSUED": str(tmp_path / "byul-issued"),
        "RELEASE": str(tmp_path / "release"),
    }
    env.pop("POLICY_SHA256", None)
    if approval != "missing":
        env["POLICY_SHA256"] = approved if approval == "matching" else "a" * 64

    result = subprocess.run(["sh", "-c", block], env=env, capture_output=True, text=True, timeout=10)
    if approval == "matching":
        assert result.returncode == 0, result.stderr
        args = trace.read_text().splitlines()
        assert args[args.index("--policy-sha256") + 1] == env["POLICY_SHA256"]
    else:
        assert result.returncode != 0
        assert not trace.exists()
        assert not (tmp_path / "byul-venv").exists()
