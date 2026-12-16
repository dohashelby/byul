import hashlib
from contextlib import nullcontext, redirect_stdout
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError, URLError

from serving_runtime.operations.bundle_tools import (
    build_bundle,
    apply_bundle,
    _canonical,
    _checked_status,
    _check_deployed_permissions,
    _status,
    _token,
    StatusMismatch,
    StatusUnavailable,
)
from serving_runtime.cli import main
from serving_runtime.enforcement.intent import load_intent
from serving_runtime.enforcement.tetragon import comparable_spec, render_monitor_manifests
from serving_runtime.gateway.app import GatewayApp
from serving_runtime.config.config import MVPConfig
from serving_runtime.policy.policy import load_policy
from serving_runtime.policy.policy_bundle import verify_policy_bundle

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "lab/gpu-lab"


def _a4_root_lstat(root):
    original = Path.lstat

    def metadata(path, *args, **kwargs):
        info = original(path, *args, **kwargs)
        if path == root:
            values = list(info)
            values[4:6] = [0, 10000]
            return os.stat_result(values)
        return info

    return metadata


class BundleToolsTest(unittest.TestCase):
    def test_token_env_file_requires_a_private_regular_file(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "token.env"
            path.write_text("RUNTIME_VIEWER_TOKEN=fixture-viewer\n", encoding="utf-8")
            path.chmod(0o600)
            self.assertEqual(_token(str(path)), "fixture-viewer")
            link = path.with_name("token-link.env")
            link.symlink_to(path.name)
            with self.assertRaises(OSError):
                _token(str(link))
            path.chmod(0o644)
            with self.assertRaises(PermissionError):
                _token(str(path))

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        summary = json.loads((LAB / "platform-approval.aws-lab.json").read_text())
        self.summary = summary
        self.policy = {
            "schema_version": "byul-policy/0.1",
            "policy_id": summary["policy_id"],
            "policy_version": summary["policy_version"],
            "created_at": "2026-11-03T05:18:02Z",
            "data_origin": "EXAMPLE",
            "status": "CONFIRMED",
            "target_ref": summary["target_ref"],
            "environment_ref": summary["environment_ref"],
            "validity": summary["validity"],
            "approval": summary["approval"],
            "verification": {
                "pack": {"id": "PACK-TEST", "revision": 1},
                "values": {},
                "scope": {"include": [], "exclude": []},
                "exceptions": [],
            },
            "runtime": summary["runtime"],
        }
        self.policy_path = self.root / "policy.json"
        self.policy_path.write_text(json.dumps(self.policy))
        self.digest = hashlib.sha256(_canonical(self.policy)).hexdigest()
        self.server_path = self.root / "server.json"
        self.out = self.root / "out"

    def _build(self, engine):
        lab = ROOT / ("lab/gpu-lab-sglang" if engine == "sglang" else "lab/gpu-lab")
        self.server_path.write_bytes((ROOT / "tests/fixtures" / f"bundle-server-{engine}.json").read_bytes())
        intent_path = self.root / f"{engine}-intent.json"
        intent_path.write_text(
            (lab / "intent.aws-lab.json")
            .read_text()
            .replace("REPLACE_IMAGE_DIGEST_HEX", "a" * 64)
            .replace("REPLACE_PROFILE", "test")
        )
        output = io.StringIO()
        with redirect_stdout(output):
            code = main(
                [
                    "bundle",
                    "build",
                    "--policy",
                    str(self.policy_path),
                    "--policy-sha256",
                    self.digest,
                    "--server-values",
                    str(self.server_path),
                    "--intent",
                    str(intent_path),
                    "--output-parent",
                    str(self.out),
                    "--bundle-id",
                    engine,
                ]
            )
        self.assertEqual(code, 0)
        self.assertIn("자기 신고", output.getvalue())
        bundle = verify_policy_bundle(self.out / engine)
        return bundle, lab

    def test_built_bundle_binds_external_enforcement_to_gateway_file_hash(self):
        bundle, _ = self._build("vllm")
        feeds = (("tetragon", str(self.root / "feed.jsonl")),)
        options, bundle_status = bundle.mvp_options(feeds)
        policy_state = load_policy(options["policy_path"])
        self.assertTrue(policy_state.ok)
        self.assertNotEqual(bundle_status["policy_ref"]["sha256"], policy_state.sha256)
        gateway_file = next(f for f in bundle_status["files"] if f["role"] == "gateway_policy")
        self.assertEqual(gateway_file["sha256"], policy_state.sha256)
        public = self.root / "tetragon-state.json"
        config = MVPConfig(
            **options,
            data_dir=str(self.root / "data"),
            policy_bundle=bundle_status,
            tetragon_state_path=str(public),
            observation_feeds=feeds,
        )
        app = GatewayApp(config, policy_state, ("127.0.0.1", 1))
        context = json.loads(Path(options["target_path"]).read_text())["kubernetes"]["context"]
        sample = {
            "schema_version": "runtime-tetragon-state/1.0",
            "context": context,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "state": "ok",
            "agents": [{"node": "test-node"}],
            "policies": [],
            "capabilities": [],
            "transitions": [],
            "verifications": [],
        }
        for manifest in render_monitor_manifests(load_intent(options["observation_intent_path"])).values():
            digest = hashlib.sha256(
                json.dumps(comparable_spec(manifest["spec"]), sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest()
            sample["policies"].append(
                {
                    "node": "test-node",
                    "namespace": manifest["metadata"]["namespace"],
                    "name": manifest["metadata"]["name"],
                    "id": "1",
                    "state": "enabled",
                    "mode": "monitor",
                    "spec_sha256": digest,
                }
            )
        public.write_text(json.dumps(sample))
        self.assertEqual(app.policy_status()["external_enforcement"], "monitor")
        sample["policies"][0]["mode"] = "enforce"
        public.write_text(json.dumps(sample))
        self.assertEqual(app.policy_status()["external_enforcement"], "mixed")

        # Even the same ID/version cannot bind a different Gateway policy file.
        gateway_file["sha256"] = "0" * 64
        mismatched_app = GatewayApp(config, policy_state, ("127.0.0.1", 1))
        self.assertEqual(mismatched_app.policy_status()["external_enforcement"], "unknown")

    def test_build_bundle_with_enforced_secret_intent(self):
        self._build("vllm")
        intent_path = self.root / "vllm-intent.json"
        intent = json.loads(intent_path.read_text())
        intent["protected_paths"]["secret_paths"] = ["/var/run/secrets/serving/probe-secret.txt"]
        intent["tetragon_rule_modes"] = {"TG-SECRET-01": "enforce"}
        intent_path.write_text(json.dumps(intent))
        bundle = build_bundle(
            str(self.policy_path), self.digest, str(self.server_path), str(intent_path), str(self.out), "enforce-secret"
        )
        self.assertEqual(bundle.bundle_id, "enforce-secret")
        self.assertEqual(verify_policy_bundle(self.out / "enforce-secret").bundle_id, "enforce-secret")

    def test_golden_both_engines_and_rejects_draft_or_hash(self):
        for engine in ("vllm", "sglang"):
            bundle, lab = self._build(engine)
            self.assertEqual(verify_policy_bundle(self.out / engine).bundle_id, engine)
            self.assertEqual(
                (self.out / engine / "runtime-policy.json").read_bytes(), (lab / "policy.aws-lab.json").read_bytes()
            )
            self.assertEqual(bundle.policy_ref["sha256"], self.digest)
            self.assertNotEqual(self.digest, self.summary["source"]["document_sha256"])
        with self.assertRaisesRegex(ValueError, "필수/허용"):
            build_bundle(
                str(LAB / "platform-approval.aws-lab.json"),
                self.summary["source"]["document_sha256"],
                str(self.server_path),
                str(LAB / "intent.aws-lab.json"),
                str(self.out),
                "summary",
            )
        self.server_path.write_bytes((ROOT / "tests/fixtures/bundle-server-vllm.json").read_bytes())
        with self.assertRaises(FileExistsError):
            build_bundle(
                str(self.policy_path),
                self.digest,
                str(self.server_path),
                str(self.root / "vllm-intent.json"),
                str(self.out),
                "vllm",
            )
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            build_bundle(
                str(self.policy_path),
                "0" * 64,
                str(self.server_path),
                str(LAB / "intent.aws-lab.json"),
                str(self.out),
                "bad",
            )
        self.policy["status"] = "DRAFT"
        self.policy_path.write_text(json.dumps(self.policy))
        with self.assertRaisesRegex(ValueError, "CONFIRMED"):
            build_bundle(
                str(self.policy_path),
                hashlib.sha256(_canonical(self.policy)).hexdigest(),
                str(self.server_path),
                str(LAB / "intent.aws-lab.json"),
                str(self.out),
                "draft",
            )

    def test_apply_dry_run_and_rollback_on_status_failure(self):
        self._build("vllm")
        root = self.root / "server"
        root.mkdir()
        owner = patch("serving_runtime.operations.bundle_tools.Path.lstat", _a4_root_lstat(root))
        owner.start()
        self.addCleanup(owner.stop)
        old = root / "previous"
        old.mkdir()
        for item in (self.out / "vllm").iterdir():
            (old / item.name).write_bytes(item.read_bytes())
        manifest = json.loads((old / "bundle.json").read_text())
        manifest["bundle_id"] = "previous"
        (old / "bundle.json").write_text(json.dumps(manifest))
        (root / "current").symlink_to("previous")
        token_file = self.root / "secret.env"
        token_file.write_text("RUNTIME_INFERENCE_TOKEN=inference-secret\nRUNTIME_VIEWER_TOKEN=secret-token\n")
        token_file.chmod(0o600)
        args = (str(self.out / "vllm"), str(root), "test-context", "test-ns", "http://127.0.0.1:9999", str(token_file))
        result = apply_bundle(*args, dry_run=True)
        self.assertTrue(result["dry_run"])
        self.assertFalse((root / "vllm").exists())
        calls = []

        def fake_run(command):
            calls.append(command)

        with (
            patch("serving_runtime.operations.bundle_tools.os.chown"),
            patch("serving_runtime.operations.bundle_tools._run", side_effect=fake_run),
            patch(
                "serving_runtime.operations.bundle_tools._checked_status", side_effect=StatusMismatch("bundle_id=wrong")
            ),
        ):
            with self.assertRaisesRegex(RuntimeError, "이전 링크 복원"):
                apply_bundle(*args)
        self.assertEqual(os.readlink(root / "current"), "previous")
        self.assertEqual(sum("restart" in call for call in calls), 2)
        self.assertTrue(all(call[1:5] == ["--context", "test-context", "-n", "test-ns"] for call in calls))
        self.assertEqual(verify_policy_bundle(root / "vllm").bundle_id, "vllm")
        for item in (root / "vllm").iterdir():
            item.unlink()
        (root / "vllm").rmdir()
        with patch("serving_runtime.operations.bundle_tools.os.chown", side_effect=PermissionError("denied")):
            with self.assertRaisesRegex(PermissionError, "sudo"):
                apply_bundle(*args)
        self.assertEqual(os.readlink(root / "current"), "previous")
        kubectl = self.root / "kubectl"
        kubectl.write_text(
            '#!/bin/sh\nprintf "%s\\n" "$*" >> "$FAKE_KUBECTL_LOG"\n'
            'case "$*" in *port-forward*) printf "Forwarding from 127.0.0.1:9999 -> 9999\\n"; exec sleep 60;; esac\n'
        )
        kubectl.chmod(0o755)
        log = self.root / "kubectl.log"
        kubeconfig = self.root / "config"
        kubeconfig.write_text("fake config")

        def fake_http(request, timeout):
            self.assertEqual(request.full_url, "http://127.0.0.1:9999/api/status")
            if request.get_header("Authorization") is None:
                raise HTTPError(request.full_url, 401, "Unauthorized", {}, None)
            self.assertEqual(request.get_header("Authorization"), "Bearer secret-token")
            return io.BytesIO(
                json.dumps(
                    {"policy_bundle": {"bundle_id": "vllm"}, "policy": {"approval": {"state": "verified"}}}
                ).encode()
            )

        with (
            patch("serving_runtime.operations.bundle_tools.os.chown"),
            patch("serving_runtime.operations.bundle_tools.urlopen", side_effect=fake_http),
            patch.dict(
                os.environ, {"PATH": str(self.root) + os.pathsep + os.environ["PATH"], "FAKE_KUBECTL_LOG": str(log)}
            ),
        ):
            result = apply_bundle(*args, kubeconfig=str(kubeconfig))
        self.assertFalse(result["dry_run"])
        self.assertEqual(os.readlink(root / "current"), "vllm")
        self.assertEqual(stat.S_IMODE((root / "vllm").stat().st_mode), 0o750)
        self.assertEqual(stat.S_IMODE((root / "vllm" / "bundle.json").stat().st_mode), 0o640)
        self.assertEqual(len(log.read_text().splitlines()), 3)
        self.assertIn("port-forward deployment/serving-gateway :9999", log.read_text())
        self.assertTrue(all(f"--kubeconfig {kubeconfig}" in line for line in log.read_text().splitlines()))
        self.assertNotIn("secret-token", log.read_text())

    def test_status_unavailable_keeps_new_link(self):
        self._build("vllm")
        root = self.root / "server"
        root.mkdir()
        owner = patch("serving_runtime.operations.bundle_tools.Path.lstat", _a4_root_lstat(root))
        owner.start()
        self.addCleanup(owner.stop)
        old = root / "previous"
        old.mkdir()
        for item in (self.out / "vllm").iterdir():
            (old / item.name).write_bytes(item.read_bytes())
        manifest = json.loads((old / "bundle.json").read_text())
        manifest["bundle_id"] = "previous"
        (old / "bundle.json").write_text(json.dumps(manifest))
        (root / "current").symlink_to("previous")
        with (
            patch("serving_runtime.operations.bundle_tools.os.chown"),
            patch("serving_runtime.operations.bundle_tools._run") as kubectl,
            patch(
                "serving_runtime.operations.bundle_tools._checked_status", side_effect=StatusUnavailable("연결 실패")
            ),
        ):
            with self.assertRaisesRegex(StatusUnavailable, "연결 실패"):
                apply_bundle(str(self.out / "vllm"), str(root), "ctx", "ns", "http://127.0.0.1:8080", None)
        self.assertEqual(os.readlink(root / "current"), "vllm")
        self.assertEqual(kubectl.call_count, 2)

    def test_apply_subprocess_keeps_kubectl_output_off_result_stdout(self):
        self._build("vllm")
        kubectl = self.root / "kubectl"
        kubectl.write_text(
            "#!/bin/sh\n"
            'case "$*" in\n'
            '  *restart*) printf "deployment.apps/serving-gateway restarted\\n";;\n'
            '  *status*) printf "Waiting for deployment serving-gateway...\\n"\n'
            '            printf "deployment serving-gateway successfully rolled out\\n";;\n'
            "  *) exit 2;;\n"
            "esac\n"
            'printf "kubectl diagnostic\\n" >&2\n'
        )
        kubectl.chmod(0o755)
        # Run the real CLI/apply/_run in a child so inherited file descriptors are
        # captured too; redirect_stdout alone cannot detect this regression.
        script = textwrap.dedent("""\
            import sys
            from pathlib import Path
            from test_bundle_tools import _a4_root_lstat
            from unittest.mock import patch
            from serving_runtime.operations.bundle_tools import StatusMismatch, StatusUnavailable
            from serving_runtime.cli import main

            root = Path(sys.argv[sys.argv.index("--bundle-root") + 1])
            error = {"rollback": StatusMismatch("wrong bundle"),
                     "unknown": StatusUnavailable("status unavailable")}.get(sys.argv[1])
            with patch("serving_runtime.operations.bundle_tools.Path.lstat", _a4_root_lstat(root)), \\
                 patch("serving_runtime.operations.bundle_tools.os.chown"), \\
                 patch("serving_runtime.operations.bundle_tools._checked_status", side_effect=error):
                sys.exit(main(sys.argv[2:]))
            """)
        cases = [
            ("success", True, 0, {"state": "succeeded", "code": "OK"}, 1),
            ("rollback", True, 1, {"state": "rolled_back", "code": "ROLLED_BACK"}, 2),
            ("unknown", True, 1, {"state": "unknown", "code": "STATUS_UNKNOWN"}, 1),
            ("success", False, 0, None, 1),
        ]
        for index, (scenario, machine, returncode, outcome, rollouts) in enumerate(cases):
            with self.subTest(scenario=scenario, operation_result=machine):
                root = self.root / f"server-{index}"
                old = root / "previous"
                shutil.copytree(self.out / "vllm", old)
                manifest = json.loads((old / "bundle.json").read_text())
                manifest["bundle_id"] = "previous"
                (old / "bundle.json").write_text(json.dumps(manifest))
                (root / "current").symlink_to("previous")
                command = [
                    sys.executable,
                    "-B",
                    "-c",
                    script,
                    scenario,
                    "bundle",
                    "apply",
                    "--bundle-dir",
                    str(self.out / "vllm"),
                    "--bundle-root",
                    str(root),
                    "--context",
                    "test",
                    "--namespace",
                    "test",
                    "--status-url",
                    "http://127.0.0.1:9999",
                ]
                if machine:
                    command.append("--operation-result")
                result = subprocess.run(
                    command,
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                    env={**os.environ, "PATH": str(self.root) + os.pathsep + os.environ["PATH"]},
                )
                self.assertEqual(result.returncode, returncode, result.stderr)
                if machine:
                    self.assertEqual(json.loads(result.stdout), outcome)
                    self.assertEqual(len(result.stdout.splitlines()), 1)
                else:
                    self.assertEqual(result.stdout, "묶음 적용·상태 확인 성공: previous -> vllm\n")
                for message in (
                    "deployment.apps/serving-gateway restarted",
                    "Waiting for deployment serving-gateway...",
                    "deployment serving-gateway successfully rolled out",
                ):
                    self.assertEqual(result.stderr.count(message), rollouts)
                self.assertEqual(result.stderr.count("kubectl diagnostic"), rollouts * 2)
                self.assertEqual(os.readlink(root / "current"), "previous" if scenario == "rollback" else "vllm")

    def test_status_retry_and_unprotected_lookup(self):
        status = {"policy_bundle": {"bundle_id": "new"}, "policy": {"approval": {"state": "verified"}}}
        with (
            patch(
                "serving_runtime.operations.bundle_tools._port_forward",
                return_value=nullcontext("http://127.0.0.1:9090"),
            ),
            patch(
                "serving_runtime.operations.bundle_tools._status", side_effect=[URLError("old Pod"), status]
            ) as lookup,
            patch("serving_runtime.operations.bundle_tools.time.sleep"),
        ):
            _checked_status("ctx", "ns", None, 8080, None, "new", timeout=1)
        self.assertEqual(lookup.call_count, 2)

        def no_auth_http(request, timeout):
            self.assertIsNone(request.get_header("Authorization"))
            return io.BytesIO(json.dumps(status).encode())

        with patch("serving_runtime.operations.bundle_tools.urlopen", side_effect=no_auth_http):
            self.assertEqual(_status("http://127.0.0.1:9090", None), status)
        with patch(
            "serving_runtime.operations.bundle_tools.urlopen",
            side_effect=HTTPError("http://127.0.0.1:9090/api/status", 401, "Unauthorized", {}, None),
        ):
            with self.assertRaisesRegex(StatusUnavailable, "RUNTIME_VIEWER_TOKEN 없음"):
                _status("http://127.0.0.1:9090", None)
        with (
            patch(
                "serving_runtime.operations.bundle_tools._port_forward",
                return_value=nullcontext("http://127.0.0.1:9090"),
            ),
            patch("serving_runtime.operations.bundle_tools._status", side_effect=URLError("disconnected")),
        ):
            with self.assertRaisesRegex(StatusUnavailable, "조회 불가.*URLError"):
                _checked_status("ctx", "ns", None, 8080, None, "new", timeout=0)

    def test_status_reopens_failed_fake_kubectl_port_forward(self):
        kubectl = self.root / "kubectl"
        kubectl.write_text(
            '#!/bin/sh\nprintf "%s\\n" "$*" >> "$FAKE_KUBECTL_LOG"\n'
            'if [ "$(wc -l < "$FAKE_KUBECTL_LOG")" -eq 1 ]; then\n'
            '  printf "old Pod gone\\n"\n  exit 1\nfi\n'
            'printf "Forwarding from 127.0.0.1:9090 -> 8080\\n"\n'
            "exec sleep 60\n"
        )
        kubectl.chmod(0o755)
        log = self.root / "kubectl.log"
        status = {"policy_bundle": {"bundle_id": "new"}, "policy": {"approval": {"state": "verified"}}}
        with (
            patch.dict(
                os.environ, {"PATH": str(self.root) + os.pathsep + os.environ["PATH"], "FAKE_KUBECTL_LOG": str(log)}
            ),
            patch("serving_runtime.operations.bundle_tools._status", return_value=status) as lookup,
            patch("serving_runtime.operations.bundle_tools.time.sleep"),
        ):
            _checked_status("ctx", "ns", None, 8080, None, "new", timeout=5)
        self.assertEqual(len(log.read_text().splitlines()), 2)
        lookup.assert_called_once()
        self.assertTrue(all("port-forward deployment/serving-gateway" in line for line in log.read_text().splitlines()))

    def test_existing_switch_dry_run_permissions_and_rollback(self):
        self._build("vllm")
        root = self.root / "server"
        root.mkdir()
        owner = patch("serving_runtime.operations.bundle_tools.Path.lstat", _a4_root_lstat(root))
        owner.start()
        self.addCleanup(owner.stop)
        for name in ("previous", "vllm"):
            target = root / name
            target.mkdir()
            for item in (self.out / "vllm").iterdir():
                (target / item.name).write_bytes(item.read_bytes())
            if name == "previous":
                manifest = json.loads((target / "bundle.json").read_text())
                manifest["bundle_id"] = name
                (target / "bundle.json").write_text(json.dumps(manifest))
        (root / "current").symlink_to("previous")
        args = (None, str(root), "ctx", "ns", "http://127.0.0.1:8080", None)
        with self.assertRaisesRegex(ValueError, "소유권·권한"):
            apply_bundle(*args, existing="vllm", dry_run=True)
        with patch("serving_runtime.operations.bundle_tools._check_deployed_permissions") as permissions:
            result = apply_bundle(*args, existing="vllm", dry_run=True)
            self.assertEqual(result["bundle_id"], "vllm")
            with redirect_stdout(io.StringIO()):
                code = main(
                    [
                        "bundle",
                        "apply",
                        "--existing",
                        "vllm",
                        "--bundle-root",
                        str(root),
                        "--context",
                        "ctx",
                        "--namespace",
                        "ns",
                        "--status-url",
                        "http://127.0.0.1:8080",
                        "--dry-run",
                    ]
                )
            self.assertEqual(code, 0)
            with self.assertRaises(FileExistsError):
                apply_bundle(str(self.out / "vllm"), *args[1:], dry_run=True)
            with (
                patch(
                    "serving_runtime.operations.bundle_tools.tempfile.TemporaryDirectory",
                    side_effect=AssertionError("복사 경로에 들어감"),
                ),
                patch("serving_runtime.operations.bundle_tools._run") as rollout,
                patch("serving_runtime.operations.bundle_tools._checked_status", side_effect=StatusMismatch("wrong")),
            ):
                with self.assertRaisesRegex(RuntimeError, "이전 링크 복원"):
                    apply_bundle(*args, existing="vllm")
            self.assertEqual(os.readlink(root / "current"), "previous")
            self.assertEqual(rollout.call_count, 4)
            with (
                patch("serving_runtime.operations.bundle_tools._run") as rollout,
                patch("serving_runtime.operations.bundle_tools._checked_status") as checked,
            ):
                result = apply_bundle(*args, existing="vllm")
            self.assertEqual(os.readlink(root / "current"), "vllm")
            self.assertEqual(rollout.call_count, 2)
            checked.assert_called_once()
            self.assertFalse(result["dry_run"])
        self.assertGreaterEqual(permissions.call_count, 3)

    def test_dry_run_root_permission_error_mentions_sudo(self):
        self._build("vllm")
        root = self.root / "server"
        root.mkdir()
        root.chmod(0o000)
        try:
            with self.assertRaisesRegex(PermissionError, "--dry-run도 sudo"):
                apply_bundle(
                    str(self.out / "vllm"), str(root), "ctx", "ns", "http://127.0.0.1:8080", None, dry_run=True
                )
        finally:
            root.chmod(0o700)

    def test_existing_permissions_require_exact_owner_and_modes(self):
        directory = self.root / "deployed"
        directory.mkdir(mode=0o750)
        file = directory / "bundle.json"
        file.write_text("{}")
        file.chmod(0o640)
        original_lstat = Path.lstat

        def root_owned(path):
            values = list(original_lstat(path))
            values[4:6] = [0, 10000]
            return os.stat_result(values)

        with patch("serving_runtime.operations.bundle_tools.Path.lstat", root_owned):
            _check_deployed_permissions(directory)
            file.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "소유권·권한"):
                _check_deployed_permissions(directory)

    def test_gateway_12_defaults_to_per_principal_and_preserves_explicit_off(self):
        self._build("vllm")
        self.policy["runtime"]["gateway"]["profile"] = "default"
        self.policy_path.write_text(json.dumps(self.policy))
        digest = hashlib.sha256(_canonical(self.policy)).hexdigest()
        server = json.loads(self.server_path.read_text())
        server["gateway_schema_version"] = "runtime-mvp/1.2"
        self.server_path.write_text(json.dumps(server))
        intent_path = self.root / "vllm-intent.json"
        build_bundle(str(self.policy_path), digest, str(self.server_path), str(intent_path), str(self.out), "v12-default")
        default = json.loads((self.out / "v12-default/runtime-policy.json").read_text())
        self.assertEqual(default["cache_isolation"], "per_principal")
        server["gateway_cache_isolation"] = "off"
        self.server_path.write_text(json.dumps(server))
        bundle = build_bundle(
            str(self.policy_path), digest, str(self.server_path), str(intent_path), str(self.out), "v12"
        )
        self.assertEqual(bundle.files[0].schema_version, "runtime-mvp/1.2")
        explicit_off = json.loads((self.out / "v12/runtime-policy.json").read_text())
        self.assertEqual(explicit_off["cache_isolation"], "off")

    def test_multimodal_policy_13_builds_and_starts_through_product_serve(self):
        self._build("vllm")
        gateway = self.policy["runtime"]["gateway"]
        gateway["field_opening"] = {"multimodal": {"enabled": True, "max_images": 2}}
        self.policy_path.write_text(json.dumps(self.policy))
        digest = hashlib.sha256(_canonical(self.policy)).hexdigest()
        server = json.loads(self.server_path.read_text())
        intent_path = self.root / "vllm-intent.json"
        build_args = (str(self.policy_path), digest, str(self.server_path), str(intent_path), str(self.out))
        server.update(gateway_schema_version="runtime-mvp/1.2", gateway_cache_isolation="off")
        self.server_path.write_text(json.dumps(server))
        with self.assertRaisesRegex(ValueError, "field_opening.*1.3"):
            build_bundle(*build_args, "bad-schema")
        server["gateway_schema_version"] = "runtime-mvp/1.3"
        self.server_path.write_text(json.dumps(server))
        bundle = build_bundle(*build_args, "image")

        def start(app):
            snapshot = Path(app.config.policy_path)
            self.assertNotEqual(snapshot, self.out / "image/runtime-policy.json")
            self.assertEqual(snapshot.read_bytes(), (self.out / "image/runtime-policy.json").read_bytes())
            self.assertTrue(app.policy_state.policy.feature_switches.multimodal.enabled)
            self.assertEqual(app.policy_state.policy.feature_switches.multimodal.max_images, 2)
            self.assertEqual(app.policy_status()["approval"]["state"], "verified")
            self.assertTrue(app.policy_status()["gateway_active"])
            app._server = MagicMock(server_address=("127.0.0.1", 18080))
            stop = signal.getsignal(signal.SIGTERM)
            self.assertTrue(callable(stop))
            stop(signal.SIGTERM, None)
            return app

        backend = self.root / "backend.json"
        backend.write_text(json.dumps({
            "schema_version": "runtime-backend/1.0", "kind": "vllm",
            "base_url": "http://127.0.0.1:1", "model_map": {gateway["allowed_models"][0]: "vision-model"},
        }))
        with (
            patch.object(GatewayApp, "start", autospec=True, side_effect=start) as startup,
            redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(main([
                "serve", "--backend", "vllm", "--backend-config", str(backend),
                "--policy-bundle", str(self.out / bundle.bundle_id), "--data-dir", str(self.root / "image-data"),
            ]), 0)
        startup.assert_called_once()


if __name__ == "__main__":
    unittest.main()


# A-4 fixtures model the root-owned bundle directory prepared by the installer.
import pytest


@pytest.fixture
def a4_bundle_fixture(monkeypatch):
    def publish(source, destination):
        assert not destination.exists()
        source.rename(destination)

    monkeypatch.setattr("serving_runtime.operations.bundle_tools._rename_new", publish)
    case = BundleToolsTest()
    case.setUp()
    case._build("vllm")
    original_lstat = Path.lstat

    def prepare(gid, *, uid=0, existing=False):
        root = case.root / "installed-bundles"
        root.mkdir(mode=0o2750)
        for name in (["previous", "vllm"] if existing else ["previous"]):
            target = root / name
            shutil.copytree(case.out / "vllm", target)
            manifest = json.loads((target / "bundle.json").read_text())
            manifest["bundle_id"] = name
            (target / "bundle.json").write_text(json.dumps(manifest))
            target.chmod(0o750)
            for item in target.rglob("*"):
                item.chmod(0o750 if item.is_dir() else 0o640)
        (root / "current").symlink_to("previous")

        def installed_owner(path, *args, **kwargs):
            info = original_lstat(path, *args, **kwargs)
            if path == root or root in path.parents:
                values = list(info)
                values[4:6] = [uid, gid]
                return os.stat_result(values)
            return info

        monkeypatch.setattr(Path, "lstat", installed_owner)
        chown = unittest.mock.Mock()
        monkeypatch.setattr("serving_runtime.operations.bundle_tools.os.chown", chown)
        monkeypatch.setattr("serving_runtime.operations.bundle_tools._run", lambda *a, **kw: None)
        monkeypatch.setattr("serving_runtime.operations.bundle_tools._checked_status", lambda *a, **kw: None)
        monkeypatch.setattr("serving_runtime.operations.bundle_tools._token", lambda *a, **kw: "synthetic-a4")
        args = (None if existing else str(case.out / "vllm"), str(root), "ctx", "ns", "http://127.0.0.1:8080", None)
        return args, root, chown

    yield prepare
    case.doCleanups()


@pytest.mark.parametrize("existing", [False, True], ids=["new", "existing"])
@pytest.mark.parametrize("gid", [10000, 12000])
def test_a4_installed_bundle_group_is_used_for_publish_and_reuse(a4_bundle_fixture, gid, existing):
    args, root, chown = a4_bundle_fixture(gid, existing=existing)
    result = apply_bundle(*args, existing="vllm" if existing else None)
    assert result["bundle_id"] == "vllm" and os.readlink(root / "current") == "vllm"
    if existing:
        chown.assert_not_called()
    else:
        assert chown.call_count > 0
        assert all(call.args[1:] == (0, gid) for call in chown.call_args_list)


@pytest.mark.parametrize("uid,gid", [(0, 0), (123, 12000)], ids=["root-group", "non-root-owner"])
def test_a4_untrusted_bundle_root_is_rejected_before_any_publish(a4_bundle_fixture, uid, gid):
    args, root, chown = a4_bundle_fixture(gid, uid=uid)
    with pytest.raises(ValueError, match="묶음 루트"):
        apply_bundle(*args, dry_run=True)
    assert os.readlink(root / "current") == "previous" and not (root / "vllm").exists()
    chown.assert_not_called()


def test_a4_installer_selected_group_reaches_bundle_apply(a4_bundle_fixture):
    from contextlib import ExitStack
    from types import SimpleNamespace
    from test_install_runtime_node import InstallRuntimeNodeTests, installer

    case = InstallRuntimeNodeTests()
    case.setUp()
    try:
        case.write_config(case.text.replace(str(case.root), str(case.root.resolve())))
        config = installer.load_config(case.config.resolve())
        config["GATEWAY_DATA_GID"] = "12000"
        with ExitStack() as stack:
            mocks = case.install_mocks(stack)
            installer.install(config, SimpleNamespace(capture_baseline=False), installer.render(config), b"managed grub")
        calls = [call for call in mocks["directory"].call_args_list if call.args[0] == Path("/srv/serving/bundles")]
        assert len(calls) == 1 and calls[0].args[1:] == (0, 12000, 0o2750)
        args, root, chown = a4_bundle_fixture(calls[0].args[2])
        apply_bundle(*args)
        assert all(call.args[2] == calls[0].args[2] for call in chown.call_args_list) and chown.call_count
        assert os.readlink(root / "current") == "vllm"
        artifacts = installer.render(config)
        assert any(b"SupplementaryGroups=12000 " in value for value in artifacts.values())
    finally:
        case.doCleanups()


@pytest.mark.parametrize("kind", ["missing", "file", "parent-file"])
def test_d3_missing_or_non_directory_bundle_root_has_korean_error(tmp_path, kind):
    root = tmp_path / "bundles"
    if kind != "missing":
        root.write_text("not a directory")
        if kind == "parent-file":
            root = root / "child"
    with pytest.raises(ValueError, match="묶음 루트를 찾을 수 없습니다"):
        apply_bundle(str(tmp_path / "bundle"), str(root), "ctx", "ns", "http://127.0.0.1:8080", None, dry_run=True)


def test_d3_permission_error_precedes_bundle_root_metadata_check(tmp_path):
    root = tmp_path / "bundles"
    root.mkdir()
    with (
        patch("serving_runtime.operations.bundle_tools.os.access", return_value=False),
        patch("serving_runtime.operations.bundle_tools._bundle_read_gid", side_effect=AssertionError("checked too early")),
        pytest.raises(PermissionError, match="--dry-run도 sudo"),
    ):
        apply_bundle(str(tmp_path / "bundle"), str(root), "ctx", "ns", "http://127.0.0.1:8080", None, dry_run=True)


class GatewayEndpointTests(unittest.TestCase):
    def test_forward_target_and_port_use_operator_settings(self):
        from serving_runtime.common.kube_context import gateway_port
        from serving_runtime.operations.bundle_tools import _port_forward
        with patch.dict(os.environ, BYUL_GATEWAY_DEPLOYMENT="new-api.v2", BYUL_GATEWAY_PORT="12345"):
            with patch("subprocess.Popen", side_effect=OSError("stop before kubectl")) as run:
                with self.assertRaisesRegex(OSError, "stop before kubectl"):
                    with _port_forward("local", "other", None, gateway_port()):
                        self.fail()
                argv = run.call_args.args[0]
                self.assertIn("deployment/new-api.v2", argv)
                self.assertIn(":12345", argv)
                self.assertIn("other", argv)

    def test_invalid_target_or_port_fails_closed(self):
        from serving_runtime.common.kube_context import gateway_port, gateway_resource
        for name, port in [("", ""), ("../bad", "0"), ("--help", "65536"), ("pod/x", "12:34")]:
            with patch.dict(os.environ, BYUL_GATEWAY_DEPLOYMENT=name, BYUL_GATEWAY_PORT=port):
                with self.assertRaises(ValueError):
                    gateway_resource()
                with self.assertRaises(ValueError):
                    gateway_port()
