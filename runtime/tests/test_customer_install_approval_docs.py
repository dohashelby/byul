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
    env.pop("BUNDLE_ID", None)
    if approval == "matching":
        block += '\ntest -d "$ISSUED/${BUNDLE_ID:?bundle ID lost after issuance}"\n'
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


@pytest.mark.parametrize("manifest", ["missing", "mismatch", "matching"])
def test_package_checksums_gate_the_documented_cluster_reads(tmp_path, manifest):
    section = INSTALL.read_text().split("## 1. 값 고정과 패키지 검증", 1)[1]
    block = section.split("```sh\n", 1)[1].split("```", 1)[0]
    block = block.replace("/secure/byul-release", str(tmp_path))
    payload = tmp_path / "payload"
    payload.write_bytes(b"approved")
    if manifest != "missing":
        digest = hashlib.sha256(payload.read_bytes()).hexdigest() if manifest == "matching" else "a" * 64
        (tmp_path / "SHA256SUMS").write_text(f"{digest}  payload\n")
    marker = tmp_path / "cluster-read"
    kubectl = tmp_path / "kubectl"
    kubectl.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$MARKER"\nprintf "tetragon\\n"\n')
    kubectl.chmod(0o700)
    env = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}", "MARKER": str(marker)}

    result = subprocess.run(["sh", "-c", block], env=env, capture_output=True, text=True, timeout=10)
    if manifest == "matching":
        assert result.returncode == 0, result.stderr
        assert len(marker.read_text().splitlines()) == 3
    else:
        assert not marker.exists(), "cluster reads ran after checksum verification failed"
        assert result.returncode != 0


@pytest.fixture
def platform_wheel_fixture(tmp_path):
    import sys
    from zipfile import ZipFile

    venv = tmp_path / "platform-venv"
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(venv)], check=True)
    python = venv / "bin/python"
    site = Path(subprocess.check_output(
        [str(python), "-c", 'import sysconfig; print(sysconfig.get_path("purelib"))'], text=True,
    ).strip())
    source = tmp_path / "source/serving_runtime"
    source.mkdir(parents=True)
    (source / "__init__.py").write_text('REVISION = "approved"\n')
    builder = INSTALL.parents[1] / "build_wheel.py"
    wheels = tmp_path / "wheels"
    subprocess.run([sys.executable, str(builder), "--pyproject", str(INSTALL.parents[3] / "pyproject.toml"),
                    "--src", str(source), "--dist-dir", str(wheels)], check=True, capture_output=True)
    wheel = next(wheels.glob("*.whl"))
    with ZipFile(wheel) as archive:
        archive.extractall(site)
    return python, wheel, site


@pytest.mark.parametrize("case", ["approved", "missing", "wrong_digest", "shadow_source", "stale_install"])
def test_operator_verifies_the_platform_runtime_import_origin(platform_wheel_fixture, tmp_path, case):
    python, wheel, site = platform_wheel_fixture
    verifier = INSTALL.with_name("verify_platform_runtime.py")
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    env = {**os.environ, "PYTHONSAFEPATH": "1"}
    env.pop("PYTHONPATH", None)
    env.pop("PYTHONHOME", None)
    origin = site / "serving_runtime/__init__.py"
    expected_error = None
    if case == "missing":
        origin.unlink()
        expected_error = "resolves outside"
    elif case == "wrong_digest":
        digest = "a" * 64
        expected_error = "does not match the approval record"
    elif case == "shadow_source":
        shadow = tmp_path / "shadow/serving_runtime"
        shadow.mkdir(parents=True)
        module = shadow / "__init__.py"
        module.write_text('REVISION = "wrong-source"\n')
        env["PYTHONPATH"] = str(shadow.parent)
        observed = subprocess.check_output(
            [str(python), "-c", "import serving_runtime; print(serving_runtime.__file__)"], env=env, text=True,
        ).strip()
        assert Path(observed) == module
        expected_error = "resolves outside"
    elif case == "stale_install":
        origin.write_text('REVISION = "stale-wheel"\n')
        expected_error = "differ from the approved wheel"

    result = subprocess.run(
        [str(python), "-B", str(verifier), str(python), str(wheel), "b" * 40, digest],
        env=env, text=True, capture_output=True, timeout=10,
    )
    if expected_error:
        assert result.returncode != 0
        assert expected_error in result.stderr
    else:
        assert result.returncode == 0, result.stderr
        evidence = json.loads(result.stdout)
        assert evidence == {
            "approved_release_revision": "b" * 40,
            "wheel_sha256": digest,
            "runtime_python": str(python),
            "runtime_module": str(origin),
        }


@pytest.mark.parametrize("fail_at", ["", "upload", "install"])
def test_private_transfer_cleans_up_and_stops_on_failure(tmp_path, fail_at):
    doc = INSTALL.read_text()
    for name in ("asset-manifest.json", "revocations.json", "collector.kubeconfig", "customer-collector.json"):
        assert f"/tmp/byul-{name}" not in doc
    helper = doc[doc.index("byul_install_private() ("):].split("\n)\n", 1)[0] + "\n)\n"
    assert doc.count("\nbyul_install_private ") == 4
    # Substitute only the transport and privilege boundary. Run mktemp, copy and cleanup locally.
    sudo = tmp_path / "sudo"
    sudo.write_text("""#!/bin/sh
test "$FAIL_AT" != install || exit 1
test "$1" = install && test "$7" = 0600 && cp "$8" "$9"
""")
    sudo.chmod(0o700)
    script = """
    ssh() { sh -c "$2"; }
    scp() { cp "$1" "${2#*:}" && test "$FAIL_AT" != upload; }
    """ + helper.replace("/tmp/", "./") + """
    byul_install_private "$ROOT/input" owner 100 0600 "$ROOT/output"
    """
    (tmp_path / "input").write_text("example")
    result = subprocess.run(["sh", "-c", script], timeout=10, cwd=tmp_path,
                            env={"PATH": f"{tmp_path}:{os.defpath}", "ROOT": str(tmp_path),
                                 "FAIL_AT": fail_at, "GW_NODE_SSH": "local"})
    assert (result.returncode == 0) == (not fail_at)
    assert not list(tmp_path.glob("byul-private.*"))
    if fail_at:
        assert not (tmp_path / "output").exists()
    else:
        assert (tmp_path / "output").read_text() == "example"
