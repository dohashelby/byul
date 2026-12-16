"""Installer boundaries with temporary files and fake host state; no host mutation."""

from contextlib import ExitStack, nullcontext, redirect_stderr, redirect_stdout
import errno
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deploy/install/install-runtime-node.sh"
spec = importlib.util.spec_from_file_location("install_runtime_node", SCRIPT.with_name("install_runtime_node.py"))
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


class InstallRuntimeNodeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.sudoers = self.root / "sudoers.d"
        self.sudoers.mkdir()
        sudoers_patch = patch.object(installer, "SUDOERS_DIR", self.sudoers)
        sudoers_patch.start()
        self.addCleanup(sudoers_patch.stop)
        self.inputs = {}
        for name in ("token", "viewer", "kubeconfig"):
            path = self.root / name
            path.write_text("private-value-never-print\n")
            path.chmod(0o600)
            self.inputs[name] = path
        self.config = self.root / "install.env"
        self.text = (
            "CONTEXT=cluster.test\nNAMESPACE=serving-test\nSERVER_ID=node-test\n"
            "OBSERVATION_USER=node-observer\n"
            "PLATFORM_URL=https://private-platform.invalid\n"
            f"AGENT_TOKEN_FILE={self.inputs['token']}\n"
            f"VIEWER_ENV_FILE={self.inputs['viewer']}\n"
            f"KUBECONFIG_FILE={self.inputs['kubeconfig']}\n"
        )
        self.write_config(self.text)

    def test_token_input_agrees_with_platform_client_before_install(self):
        from serving_runtime.common.platform_client import PlatformClient

        path = self.inputs["token"]
        for raw in (b"key", b"key\n", b"key\r\n"):
            with self.subTest(raw=raw):
                path.write_bytes(raw)
                installer.load_config(self.config)
                PlatformClient("https://platform.invalid", path)
        for raw in (b"space key", b"key\n\n", b"\x00key", b"key\xff", b"\n"):
            with self.subTest(raw=raw):
                path.write_bytes(raw)
                with self.assertRaises(installer.InstallError):
                    installer.load_config(self.config)
                with self.assertRaises(ValueError):
                    PlatformClient("https://platform.invalid", path)

    def test_sensor_settings_reach_status_and_agent(self):
        settings = {"TETRAGON_CONTAINER": "custom-agent", "TETRAGON_DAEMONSET": "custom.ds",
                    "TETRAGON_SELECTOR": "role=agent,tenant=blue"}
        self.write_config(self.text + "".join(f"{key}={value}\n" for key, value in settings.items()))
        units = installer.render(installer.load_config(self.config))
        for name in ("serving-runtime-tetragon-status.service", "serving-runtime-agent.service"):
            for key, value in settings.items():
                self.assertIn(f"Environment=BYUL_{key}={value}\n", units[name].decode())
        for key in settings:
            self.write_config(self.text + f"{key}=bad argument\n")
            with self.assertRaises(installer.InstallError):
                installer.load_config(self.config)

    def test_monitor_scope_reaches_baseline_and_both_services(self):
        self.write_config(self.text + "ENGINE_SELECTOR=app=other,tier=blue\nMONITOR_POLICIES=auth.read,exec-safe\n")
        cfg = installer.load_config(self.config)
        units = installer.render(cfg)
        status = units["serving-runtime-tetragon-status.service"].decode()
        monitor = units["serving-runtime-monitor-window.service"].decode()
        self.assertIn("--engine-selector app=other,tier=blue --require-policy auth.read --require-policy exec-safe", status)
        self.assertIn("--policy auth.read --policy exec-safe", monitor)
        self.assertNotIn("runtime-tg-secret-01", monitor)
        with patch.object(installer.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=os.getuid())):
            with self.assertRaises(installer.InstallError):
                installer.validate_baseline(self.baseline(), cfg)
        for value in ("MONITOR_POLICIES=x,x", "MONITOR_POLICIES=*",
                      "MONITOR_POLICIES=a --watch", "ENGINE_SELECTOR=--watch", "ENGINE_SELECTOR=app=a,"):
            self.write_config(self.text + value + "\n")
            with self.assertRaises(installer.InstallError):
                installer.load_config(self.config)

    def test_installer_separates_engine_and_sensor_namespace(self):
        self.write_config(self.text + "SENSOR_NAMESPACE=custom-sensors\n")
        cfg = installer.load_config(self.config)
        units = installer.render(cfg)
        status = units["serving-runtime-tetragon-status.service"].decode()
        self.assertIn("Environment=BYUL_ENGINE_NAMESPACE=serving-test", status)
        self.assertIn("Environment=BYUL_SENSOR_NAMESPACE=custom-sensors", status)
        self.assertIn("--sensor-namespace custom-sensors", units["serving-runtime-agent.service"].decode())
        self.assertNotIn("serving-lab", status)

    def test_cache_observer_is_opt_in_and_uses_installed_root_paths(self):
        config = installer.load_config(self.config)
        self.assertNotIn("byul-cache-observer.service", installer.selected_units(config))
        config.update(
            CACHE_SETTINGS_FILE="/approved/settings.json",
            CACHE_SETTINGS_SHA256="a" * 64,
            CACHE_KUBECONFIG_FILE="/approved/readonly-kubeconfig",
        )
        artifacts = installer.render(config)
        unit = artifacts["byul-cache-observer.service"].decode()
        self.assertIn("/opt/byul/runtime/.venv/bin/python", unit)
        self.assertIn("EnvironmentFile=/etc/serving-runtime/cache-observer.env", unit)
        self.assertIn("CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_CHOWN", unit)
        self.assertIn("ProtectSystem=strict", unit)
        self.assertNotIn("/etc/byul", unit)
        self.assertIn(
            "CACHE_KUBECONFIG=/etc/serving-runtime/cache-kubeconfig", artifacts["cache-observer.env"].decode()
        )
        self.assertIn("byul-cache-observer.service", installer.selected_units(config))

    def test_partial_cache_configuration_is_rejected(self):
        self.write_config(self.text + "CACHE_SETTINGS_FILE=/approved/settings.json\n")
        with self.assertRaises(installer.InstallError):
            installer.load_config(self.config)

    def write_config(self, text):
        self.config.write_text(text)
        self.config.chmod(0o600)

    def invoke(self, *args):
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            code = installer.main(["--config", str(self.config), *args])
        for value in ("private-value-never-print", "private-platform.invalid", "cluster.test", "node-test"):
            self.assertNotIn(value, output.getvalue())
        return code, output.getvalue()

    @unittest.skipUnless(
        sys.platform == "linux" and os.geteuid() == 0, "fresh installer ownership/venv path requires Linux root"
    )
    def test_fresh_install_code_has_distribution_metadata_and_working_agent_cli(self):
        # Use the actual installer writes, root ownership checks and fresh venv.
        # A wheel in the runner must not mask missing metadata in the install.
        # Production install lives below root-owned /opt, not world-writable /tmp.
        temporary = tempfile.TemporaryDirectory(prefix="byul-installer-test-", dir="/opt")
        self.addCleanup(temporary.cleanup)
        destination = Path(temporary.name) / "fresh-runtime"
        self.assertFalse(destination.exists())
        with patch.object(installer, "DEST", destination):
            installer.install_code()
        python = destination / ".venv/bin/python"
        self.assertFalse((destination / "labtools").exists())
        self.assertFalse((destination / "src/serving_runtime/operations/lab_profile.py").exists())
        for rel in ("src/serving_runtime/devtools", "src/serving_runtime/cli/demo.py",
                    "src/serving_runtime/gateway/development.py", "src/serving_runtime/audit_plugin/lab_adapter.py",
                    "tools/tetragon_trial.py", "tools/tetragon_exec_demo.py", "deploy/gateway/customer/reproduction"):
            self.assertFalse((destination / rel).exists(), rel)
        self.assertNotIn("lab_adapter", (destination / "src/serving_runtime/audit_plugin/plugin.py").read_text())
        command = [str(python), "-I", "-B", "-m", "serving_runtime", "agent", "--help"]
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=30, env={"PATH": installer.PATH, "LANG": "C.UTF-8"}
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--platform-url", result.stdout)
        self.assertNotIn("--lab-self-approval", result.stdout)
        metadata = list(destination.glob(".venv/lib/python*/site-packages/serving_runtime-*.dist-info/METADATA"))
        self.assertEqual(len(metadata), 1)
        self.assertIn("Name: serving-runtime\n", metadata[0].read_text())
        for path in (metadata[0].parent, metadata[0], metadata[0].parent.parent / "byul-runtime.pth"):
            self.assertEqual(path.stat().st_uid, 0)
            self.assertEqual(path.stat().st_mode & 0o022, 0)
        # A previous installation copied development modules. Preserve them off the import path.
        legacy = destination / "src/serving_runtime/devtools"
        legacy.mkdir()
        (legacy / "demo.py").write_text("old-version")
        with patch.object(installer, "DEST", destination):
            installer.install_code()
            installer.install_code()
        self.assertFalse(legacy.exists())
        backup, = destination.parent.glob("byul-development-*")
        self.assertEqual(backup.stat().st_mode & 0o777, 0o700)
        self.assertEqual((backup / legacy.relative_to(destination) / "demo.py").read_text(), "old-version")

    def test_wrapper_dry_run_rejects_shell_config_without_executing_it(self):
        marker = self.root / "executed"
        self.write_config(self.text.replace("cluster.test", f"$(touch {marker})"))
        result = subprocess.run(
            ["bash", str(SCRIPT), "--config", str(self.config), "--dry-run"], capture_output=True, text=True
        )
        self.assertEqual(result.returncode, 1)
        self.assertFalse(marker.exists())
        self.assertNotIn(str(marker), result.stdout + result.stderr)
        self.assertNotIn("private-value", result.stdout + result.stderr)

    def test_config_rejects_duplicate_unknown_injection_and_remote_http(self):
        for text in (
            self.text + "SERVER_ID=duplicate\n",
            self.text + "UNEXPECTED=bad\n",
            self.text.replace("cluster.test", "x;id"),
            self.text.replace("https://", "http://"),
            self.text.replace("cluster.test", "%h"),
        ):
            with self.subTest(text=text):
                self.write_config(text)
                self.assertEqual(self.invoke("--dry-run")[0], 1)

    def test_private_permissions_and_symlink_input_rejected(self):
        self.inputs["token"].chmod(0o640)
        self.assertEqual(self.invoke("--dry-run")[0], 1)
        self.inputs["token"].chmod(0o600)
        link = self.root / "linked"
        link.symlink_to(self.inputs["token"])
        self.write_config(self.text.replace(str(self.inputs["token"]), str(link)))
        self.assertEqual(self.invoke("--dry-run")[0], 1)

    def test_sudo_accepts_operator_owned_inputs_but_not_another_owner(self):
        operator = os.getuid()
        with (
            patch.object(installer.os, "getuid", return_value=0),
            patch.object(installer.os, "geteuid", return_value=0),
            patch.dict(installer.os.environ, {"SUDO_UID": str(operator)}),
        ):
            self.assertEqual(installer.load_config(self.config)["SERVER_ID"], "node-test")
            if operator != 0:  # root-owned inputs are always trusted
                with patch.dict(installer.os.environ, {"SUDO_UID": str(operator + 1)}):
                    with self.assertRaises(installer.InstallError):
                        installer.load_config(self.config)

    def test_host_installer_keeps_acceptance_tools_out_of_the_product(self):
        self.assertNotIn("labtools", installer.COPY)
        self.assertFalse(installer.installable_source(ROOT / "src/serving_runtime/operations/lab_profile.py"))
        self.assertTrue(installer.installable_source(ROOT / "src/serving_runtime/operations/agent.py"))

    def test_node_install_excludes_development_material(self):
        for rel in ("tools/tetragon_exec_trial.py", "tools/trial_cli.py", "tools/tetragon_exec_demo.py",
                    "tools/prepare_tetragon_deployment.py", "tools/tetragon_exec_probe.py",
                    "deploy/gateway/customer/reproduction/0fc1ae73/assemble_customer.py"):
            with self.subTest(path=rel):
                self.assertFalse(installer.installable_source(ROOT / rel))
        self.assertTrue(installer.installable_source(ROOT / "tools/tetragon_status.py"))

    def test_gateway_uid_controls_monitor_and_owned_paths_independently_of_group(self):
        self.write_config(self.text + "GATEWAY_UID=24000\nGATEWAY_DATA_GID=24001\n")
        cfg = installer.load_config(self.config)
        monitor = installer.render(cfg)["serving-runtime-monitor-window.service"].decode()
        self.assertIn("--trusted-owner-uid 24000", monitor)
        with (patch.object(installer, "directory") as directory,
              patch.object(installer, "run"),
              patch.object(installer.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=1234))):
            account = SimpleNamespace(pw_uid=999, pw_gid=999)
            installer.prepare_engine_folders(cfg, account)
            installer.prepare_shared_folders(cfg, account)
        directory.assert_any_call(installer.DATA, 24000, 24001, 0o750)
        directory.assert_any_call(installer.OBSERVATION / "engine-audit", 24000, 10010, 0o2750)
        self.write_config(self.text + "GATEWAY_UID=0\n")
        with self.assertRaises(installer.InstallError):
            installer.load_config(self.config)

    def test_gateway_target_is_bound_to_sudo_and_agent(self):
        self.write_config(self.text + "GATEWAY_DEPLOYMENT=edge.one\nGATEWAY_PORT=9001\n")
        files = installer.render(installer.load_config(self.config))
        self.assertIn(b"BYUL_GATEWAY_DEPLOYMENT=edge.one\n", files["agent.env"])
        self.assertIn(b"BYUL_GATEWAY_PORT=9001\n", files["agent.env"])
        self.assertIn(rb"\:9001 --gateway-deployment edge\.one (", files["sudoers"])
        self.assertNotIn(b"8080", files["sudoers"])

    def test_render_rejects_missing_or_ambiguous_unit_arguments(self):
        config = installer.load_config(self.config)
        source = self.root / "source"
        shutil.copytree(ROOT / "deploy/agent", source / "deploy/agent")
        with patch.object(installer, "SOURCE", source):
            for name, previous, changed in [
                (installer.AGENT_UNIT, "--dry-run", "--execute"),
                (installer.AGENT_UNIT, "--context lab-context", "--context lab-context --context other"),
                (installer.AGENT_UNIT, "--server server-01", ""),
                (installer.AGENT_UNIT, "SupplementaryGroups=", "#SupplementaryGroups="),
                ("serving-runtime-monitor-window.service", "--trusted-owner-uid 10000", ""),
                ("sudoers.example", "--namespace serving ", "--namespace serving-other "),
            ]:
                path = source / "deploy/agent" / name
                original = path.read_text()
                with self.subTest(name=name, marker=previous):
                    self.assertIn(previous, original)
                    path.write_text(original.replace(previous, changed))
                    try:
                        with self.assertRaises(installer.InstallError):
                            installer.render(config)
                    finally:
                        path.write_text(original)

    def test_render_preserves_sudo_scope_and_safe_agent_defaults(self):
        config = installer.load_config(self.config)
        config.update(GATEWAY_DATA_GID="12000", OBSERVE_GID="12010")
        result = installer.render(config)
        for name in installer.UNITS:
            unit = result[name].decode()
            self.assertIn("SupplementaryGroups=12000 12010", unit)
            if name != "serving-runtime-gpu-status.service":  # nvidia-smi only; no Kubernetes access
                self.assertIn("--context cluster.test", unit)
            self.assertNotIn("lab-context", unit)
            self.assertNotIn("--namespace serving ", unit)
        agent = result["serving-runtime-agent.service"].decode()
        self.assertIn("--server node-test", agent)
        self.assertIn("--namespace serving-test", agent)
        self.assertIn("--dry-run", agent)
        self.assertNotIn("--execute", agent)
        command = next(line for line in agent.splitlines() if line.startswith("ExecStart="))
        self.assertNotIn("--ca-file /etc", command)
        self.assertNotIn("--lab-self-approval", agent)
        sudoers = result["sudoers"].decode()
        self.assertIn(r"--context cluster\.test --namespace serving-test", sudoers)
        self.assertIn("--operation-result( --dry-run)?$", sudoers)
        self.assertIn("--trusted-owner-uid 10000", result["serving-runtime-monitor-window.service"].decode())
        status = result["serving-runtime-tetragon-status.service"].decode()
        self.assertIn("--public-output /srv/serving/observation/tetragon-status/tetragon-state.json", status)
        self.assertIn("ReadWritePaths=/var/lib/serving-runtime /srv/serving/observation/tetragon-status", status)
        config["PLATFORM_CA_FILE"] = "/private/ca.pem"
        execute = installer.render(config, execute=True)["serving-runtime-agent.service"].decode()
        self.assertIn("--execute", execute)
        self.assertNotIn(" --dry-run", execute)
        self.assertIn("--ca-file /etc/serving-runtime/platform-ca.pem", execute)

    def test_sudoers_regex_matches_actual_arguments_without_widening_scope(self):
        config = installer.load_config(self.config)
        template = (ROOT / "deploy/agent/sudoers.example").read_text()
        for context in ("byul-aws-lab", "cluster.test", "lab_test-1.prod"):
            with self.subTest(context=context):
                config["CONTEXT"] = context
                rendered = installer.render(config)["sudoers"].decode()
                self.assertEqual(
                    rendered,
                    template.replace("--context lab-context", "--context " + context.replace(".", r"\.")).replace(
                        "--namespace serving", "--namespace serving-test"
                    ).replace("8080 ", "8080 --gateway-deployment serving-gateway "),
                )
                line = next(line for line in rendered.splitlines() if line.startswith("Cmnd_Alias"))
                # This template uses the common Python re / POSIX ERE subset.
                regex = line[line.index(" ^") + 1 :]
                for bundle in ("--existing bundle-1", "--bundle-dir /tmp/runtime-agent-abc/bundle-1"):
                    command = (
                        "-B -m serving_runtime bundle deploy --bundle-root /srv/serving/bundles "
                        f"--context {context} --namespace serving-test "
                        "--status-url http://127.0.0.1:8080 --gateway-deployment serving-gateway "
                        + bundle
                        + " --kubeconfig /etc/serving-runtime/kubeconfig "
                        "--token-env-file /etc/serving-runtime/deployment-tokens.env "
                        "--deployment-guard /etc/serving-runtime/deployment-guard.json "
                        "--expected-current current-bundle --operation-result"
                    )
                    self.assertIsNotNone(re.fullmatch(regex, command))
                    self.assertIsNotNone(re.fullmatch(regex, command + " --dry-run"))
                    for wrong in (
                        command.replace("serving-gateway", "another-gateway"),
                        command.replace(":8080", ":9090"),
                        command.replace("bundle deploy", "bundle apply"),
                        command.replace("deployment-guard.json", "other-guard.json"),
                        command.replace("--expected-current current-bundle ", ""),
                        command + " --execute",
                        command.replace(context, context + "-other"),
                        command.replace("serving-test", "other-namespace"),
                        command.replace("127.0.0.1", "127x0x0x1"),
                    ):
                        self.assertIsNone(re.fullmatch(regex, wrong))
                    if "." in context:
                        self.assertIsNone(re.fullmatch(regex, command.replace(context, context.replace(".", "x"))))

    def test_sudoers_conflicts_stop_before_install_and_report_only_names(self):
        for content, reason in (
            ("Cmnd_Alias OTHER = /bin/true : BYUL_BUNDLE_APPLY = /private-input\n", "SUDOERS_ALIAS_CONFLICT"),
            ("runtime-agent ALL=(root) NOPASSWD: /private-input\n", "SUDOERS_RULE_CONFLICT"),
            ("User_Alias OLD_AGENT = runtime-agent\n", "SUDOERS_RULE_CONFLICT"),
        ):
            with self.subTest(reason=reason):
                conflict = self.sudoers / "old-agent"
                conflict.write_text(content)
                with (
                    patch.object(installer, "install") as install,
                    patch.object(installer.subprocess, "run") as external,
                ):
                    code, output = self.invoke()
                self.assertEqual(code, 1)
                self.assertIn("단계 4/9; 점검 SUDOERS_CONFLICTS", output)
                self.assertIn(reason, output)
                self.assertIn('"old-agent"', output)
                self.assertNotIn(str(conflict), output)
                self.assertNotIn("/private-input", output)
                self.assertEqual(conflict.read_text(), content)
                install.assert_not_called()
                external.assert_not_called()

    def test_sudoers_scan_keeps_managed_file_and_ignores_comments_and_other_users(self):
        (self.sudoers / installer.SUDOERS_NAME).write_text("BYUL_BUNDLE_APPLY runtime-agent\n")
        (self.sudoers / "unrelated").write_text(
            "# BYUL_BUNDLE_APPLY runtime-agent\nruntime-agent-other ALL=(root) /bin/true\n"
        )
        installer.check_sudoers_conflicts()

    def test_sudoers_scan_reports_all_conflict_filenames_including_backups(self):
        for name in ("old-agent.bak", "other-agent"):
            (self.sudoers / name).write_text("runtime-agent ALL=(root) /bin/true\n")
        code, output = self.invoke("--dry-run")
        self.assertEqual(code, 1)
        for name in ("old-agent.bak", "other-agent"):
            self.assertIn('"' + name + '"', output)

    def test_dry_run_permission_error_has_safe_path_and_check_without_traceback(self):
        for path, expected in (
            ("/var/lib/serving-runtime/baseline.json", "PERMISSION_DENIED:/var/lib/serving-runtime"),
            (str(self.inputs["token"]), "PERMISSION_DENIED"),
        ):
            with self.subTest(path=path):
                with (
                    patch.object(
                        installer,
                        "preflight",
                        side_effect=PermissionError(errno.EACCES, "private-value-never-print", path),
                    ),
                    patch.object(installer, "install") as install,
                ):
                    code, output = self.invoke("--dry-run")
                self.assertEqual(code, 1)
                self.assertIn("단계 0/9; 점검 PREFLIGHT; 이유 " + expected + ";", output)
                self.assertNotIn(str(self.root), output)
                self.assertNotIn("Traceback", output)
                install.assert_not_called()

    @unittest.skipUnless(
        shutil.which("visudo", path=installer.PATH) and shutil.which("systemd-analyze", path=installer.PATH),
        "local validators unavailable",
    )
    def test_rendered_sudoers_and_units_pass_local_syntax_validation(self):
        config = installer.load_config(self.config)
        config["PLATFORM_CA_FILE"] = "/private/ca.pem"
        artifacts = installer.render(config, execute=True)
        sudoers = self.root / "sudoers"
        sudoers.write_bytes(artifacts["sudoers"])
        result = subprocess.run(["visudo", "-cf", str(sudoers)], capture_output=True, env={"PATH": installer.PATH})
        self.assertEqual(result.returncode, 0, "rendered sudoers validation failed")
        for name in installer.UNITS:
            (self.root / name).write_bytes(
                artifacts[name].replace(b"ExecStart=/opt/byul/runtime/.venv/bin/python", b"ExecStart=/usr/bin/python3")
            )
        result = subprocess.run(
            ["systemd-analyze", "verify", *[str(self.root / n) for n in installer.UNITS]],
            capture_output=True,
            env={"PATH": installer.PATH},
        )
        self.assertEqual(result.returncode, 0, "rendered unit validation failed")

    def test_dry_run_never_calls_install_or_external_commands(self):
        before = {p.relative_to(self.root): p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        with (
            patch.object(installer, "preflight", return_value=None) as preflight,
            patch.object(installer, "install") as install,
            patch.object(installer.subprocess, "run") as external,
        ):
            code, output = self.invoke("--dry-run", "--execute", "--capture-baseline")
        self.assertEqual(code, 0)
        self.assertIn("무변경", output)
        self.assertIn("agent 모드: execute", output)
        preflight.assert_called_once()
        install.assert_not_called()
        external.assert_not_called()
        self.assertEqual(
            before, {p.relative_to(self.root): p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        )

    def test_missing_crictl_stops_before_mutation(self):
        with (
            patch.object(
                installer.shutil, "which", side_effect=lambda name, **kw: None if name == "crictl" else "/tool"
            ),
            patch.object(installer, "install") as install,
        ):
            code, output = self.invoke("--dry-run")
        self.assertEqual(code, 1)
        self.assertIn("crictl", output)
        self.assertIn("수동 설치", output)
        install.assert_not_called()

    def test_preflight_rejects_symlink_parent_of_state(self):
        alias = self.root / "state-parent"
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(installer.InstallError, "심볼릭 링크"):
            installer.plain_path(alias / "serving-runtime")

    def test_complete_dry_run_preflight_has_no_commands_or_writes(self):
        # Exercise the real preflight while supplying a hypothetical prepared host.
        account = SimpleNamespace(pw_uid=999, pw_gid=999)
        with (
            patch.object(installer.shutil, "which", return_value="/tool"),
            patch.object(installer, "group_check"),
            patch.object(installer.pwd, "getpwnam", return_value=account),
            patch.object(installer.grp, "getgrgid", return_value=SimpleNamespace(gr_name="runtime-agent")),
            patch.object(installer, "secure_target"),
            # Use a real directory on the prepared test host. macOS /var is a symlink.
            patch.object(installer, "STATE", self.root / "state"),
            patch.object(installer, "BASELINE", self.root / "missing-baseline"),
            patch.object(installer, "bpf_plan", return_value=None),
            patch.object(installer.subprocess, "run") as external,
            patch.object(installer, "write_file") as write,
        ):
            self.assertEqual(self.invoke("--dry-run", "--capture-baseline")[0], 0)
        external.assert_not_called()
        write.assert_not_called()

    def test_real_preflight_reports_baseline_permission_error(self):
        exists = Path.exists

        def denied_baseline(path):
            if path == installer.BASELINE:
                raise PermissionError(errno.EACCES, "private-value-never-print", str(path))
            return exists(path)

        account = SimpleNamespace(pw_uid=999, pw_gid=999)
        with (
            patch.object(installer.shutil, "which", return_value="/tool"),
            patch.object(installer, "group_check"),
            patch.object(installer.pwd, "getpwnam", return_value=account),
            patch.object(installer.grp, "getgrgid", return_value=SimpleNamespace(gr_name="runtime-agent")),
            patch.object(installer, "secure_target"),
            # Use a real directory on the prepared test host. macOS /var is a symlink.
            patch.object(installer, "STATE", self.root / "state"),
            patch.object(installer, "bpf_plan", return_value=None),
            patch.object(Path, "exists", new=denied_baseline),
            patch.object(installer, "install") as install,
            patch.object(installer.subprocess, "run") as external,
        ):
            code, output = self.invoke("--dry-run")
        self.assertEqual(code, 1)
        self.assertIn("단계 9/9; 점검 BASELINE_PREFLIGHT; 이유 PERMISSION_DENIED:/var/lib/serving-runtime", output)
        self.assertNotIn("Traceback", output)
        install.assert_not_called()
        external.assert_not_called()

    def bpf_files(self, lsms="lockdown,apparmor"):
        lsm = self.root / "lsm"
        lsm.write_text(lsms)
        kernel = self.root / "kernel"
        kernel.write_text("CONFIG_BPF_LSM=y\n")
        grub = self.root / "grub.d/99-byul-bpf-lsm.cfg"
        grub.parent.mkdir()
        defaults = self.root / "grub"
        defaults.write_text('GRUB_CMDLINE_LINUX=""\n')
        for key, value in (("LSM_FILE", lsm), ("KERNEL_CONFIG", kernel), ("GRUB", grub), ("GRUB_DEFAULT", defaults)):
            patcher = patch.object(installer, key, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        return grub, defaults

    def test_bpf_requires_explicit_opt_in_and_preserves_order(self):
        grub, defaults = self.bpf_files()
        with self.assertRaises(installer.InstallError):
            installer.bpf_plan(False)
        with patch.object(installer.shutil, "which", return_value="/tool"):
            content = installer.bpf_plan(True)
            self.assertIn(b"lsm=lockdown,apparmor,bpf", content)
            self.assertFalse(grub.exists())
            grub.write_bytes(content)
            self.assertEqual(installer.bpf_plan(True), content)
            defaults.write_text('GRUB_CMDLINE_LINUX="lsm=apparmor"\n')
            with self.assertRaises(installer.InstallError):
                installer.bpf_plan(True)

    def test_already_active_bpf_does_not_rewrite_grub(self):
        grub, _ = self.bpf_files("lockdown,bpf,apparmor")
        self.assertIsNone(installer.bpf_plan(False))
        self.assertFalse(grub.exists())

    def test_group_collision_rejected(self):
        with patch.object(installer.grp, "getgrgid", return_value=SimpleNamespace(gr_name="other")):
            with self.assertRaises(installer.InstallError):
                installer.group_check("serving-observe", 10010)

    def baseline(self, mode="monitor"):
        path = self.root / "baseline.json"
        path.write_text(
            json.dumps(
                {
                    "schema_version": "runtime-tetragon-baseline/1.0",
                    "context": "cluster.test",
                    "policies": [
                        {
                            "node": "test-node",
                            "namespace": "serving-test",
                            "name": "test-policy",
                            "mode": mode,
                            "spec_sha256": "a" * 64,
                        }
                    ],
                }
            )
        )
        path.chmod(0o644)
        return path

    def test_existing_baseline_preserved_and_wrong_mode_rejected(self):
        path = self.baseline()
        config = installer.load_config(self.config)
        with (
            patch.object(installer, "BASELINE", path),
            patch.object(installer.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=os.getuid())),
            patch.object(installer, "run") as run,
            redirect_stdout(io.StringIO()),
        ):
            before = path.stat().st_mtime_ns
            installer.capture_baseline(config, True)
            self.assertEqual(path.stat().st_mtime_ns, before)
            self.assertEqual(run.call_count, 1)  # only account readability check
            self.baseline("enforce")
            with self.assertRaises(installer.InstallError):
                installer.capture_baseline(config, True)

    def test_capture_uses_agent_umask_and_accepts_only_verified_candidate(self):
        self.write_config(self.text + "ENGINE_SELECTOR=app=custom\nMONITOR_POLICIES=test-policy\n")
        config = installer.load_config(self.config)
        baseline = self.root / "new-baseline.json"
        calls = []

        def run(command):
            calls.append(command)
            if "--capture-baseline" in command:
                candidate = command[-1]
                candidate.write_bytes(self.baseline("monitor_only").read_bytes())
                candidate.chmod(0o644)

        with (
            patch.object(installer, "STATE", self.root),
            patch.object(installer, "BASELINE", baseline),
            patch.object(installer.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=os.getuid())),
            patch.object(installer, "run", side_effect=run),
        ):
            installer.capture_baseline(config, True)
        self.assertTrue(baseline.exists())
        self.assertIn("runtime-agent", calls[0])
        self.assertEqual(calls[0][calls[0].index("--engine-selector") + 1], "app=custom")
        self.assertEqual(calls[0][calls[0].index("--require-policy") + 1], "test-policy")
        self.assertTrue(any("umask 022" in str(v) for v in calls[0]))
        self.assertEqual(
            calls[0][calls[0].index("--public-output") + 1],
            installer.OBSERVATION / "tetragon-status/tetragon-state.json",
        )
        self.assertFalse((self.root / "baseline.capture.json").exists())

    def test_failed_capture_never_installs_a_baseline(self):
        config = installer.load_config(self.config)
        baseline = self.root / "new-baseline.json"

        def run(command):
            command[-1].write_bytes(self.baseline("enforce").read_bytes())

        with (
            patch.object(installer, "STATE", self.root),
            patch.object(installer, "BASELINE", baseline),
            patch.object(installer.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=os.getuid())),
            patch.object(installer, "run", side_effect=run),
        ):
            with self.assertRaises(installer.InstallError):
                installer.capture_baseline(config, True)
        self.assertFalse(baseline.exists())

    def test_command_failure_suppresses_output_and_stops(self):
        with patch.object(installer.subprocess, "run", return_value=SimpleNamespace(returncode=1)) as external:
            with self.assertRaisesRegex(installer.InstallError, "출력 생략"):
                installer.run(["visudo", "-cf", "/private-input"])
        self.assertEqual(external.call_args.kwargs["stderr"], subprocess.DEVNULL)
        self.assertEqual(external.call_args.kwargs["stdout"], subprocess.DEVNULL)

    def test_command_start_and_timeout_failures_have_safe_reason_codes(self):
        for error in (
            FileNotFoundError("private-value-never-print"),
            subprocess.TimeoutExpired(["systemctl", "private-value-never-print"], 120),
        ):
            with self.subTest(error=type(error).__name__):
                with patch.object(installer.subprocess, "run", side_effect=error):
                    with self.assertRaises(installer.InstallError) as raised:
                        installer.run(["systemctl", "private-value-never-print"])
                self.assertEqual(raised.exception.code, "COMMAND_FAILED:systemctl")
                self.assertNotIn("private-value", str(raised.exception))

    def test_full_visudo_failure_or_warning_stops_before_units_and_services(self):
        for returncode in (0, 1):
            with self.subTest(returncode=returncode):
                results = [
                    SimpleNamespace(returncode=0, stderr=b""),
                    SimpleNamespace(returncode=returncode, stderr=b"private-value-never-print"),
                ]
                with (
                    patch.object(installer, "preflight", return_value=None),
                    patch.object(installer.os, "geteuid", return_value=0),
                    patch.object(installer.os, "umask"),
                    patch.object(installer, "install_lock", return_value=nullcontext()),
                    patch.object(installer, "active", return_value=False),
                    patch.object(installer, "install_accounts", return_value=SimpleNamespace(pw_uid=999, pw_gid=999)),
                    patch.object(installer, "install_code"),
                    patch.object(installer, "directory"),
                    patch.object(installer, "write_file") as write,
                    patch.object(installer, "capture_baseline") as baseline,
                    patch.object(installer.subprocess, "run", side_effect=results) as external,
                ):
                    code, output = self.invoke()
                self.assertEqual(code, 1)
                self.assertIn("단계 4/9; 점검 SUDOERS_VALIDATE; 이유 VISUDO_FAILED", output)
                commands = [call.args[0] for call in external.call_args_list]
                self.assertEqual(commands[0][0:2], ["visudo", "-cf"])
                self.assertEqual(commands[1], ["visudo", "-c"])
                self.assertTrue(all(call.kwargs["stderr"] == subprocess.PIPE for call in external.call_args_list))
                targets = [call.args[0] for call in write.call_args_list]
                self.assertIn(self.sudoers / installer.SUDOERS_NAME, targets)
                self.assertFalse(any(p.parent == Path("/etc/systemd/system") for p in targets))
                baseline.assert_not_called()

    def test_clean_full_visudo_precedes_systemd_install(self):
        events = []

        def write(path, *args, **kwargs):
            events.append(path)

        def run(command, **kwargs):
            events.append(command)

        config = installer.load_config(self.config)
        with (
            patch.object(installer, "directory"),
            patch.object(installer, "write_file", side_effect=write),
            patch.object(installer, "run", side_effect=run),
        ):
            installer.install_files(config, SimpleNamespace(pw_uid=999, pw_gid=999), installer.render(config))
        full_check = events.index(["visudo", "-c"])
        self.assertLess(events.index(self.sudoers / installer.SUDOERS_NAME), full_check)
        self.assertTrue(all(events.index(Path("/etc/systemd/system") / name) > full_check for name in installer.UNITS))

    def test_install_failure_reports_actual_stage_and_check(self):
        with (
            patch.object(installer, "preflight", return_value=None),
            patch.object(installer.os, "geteuid", return_value=0),
            patch.object(installer.os, "umask"),
            patch.object(installer, "install_lock", return_value=nullcontext()),
            patch.object(installer, "active", return_value=False),
            patch.object(installer, "install_accounts"),
            patch.object(
                installer,
                "install_code",
                side_effect=PermissionError(errno.EACCES, "private-value-never-print", "/opt/byul/runtime/src"),
            ),
            patch.object(installer, "install_files") as files,
        ):
            code, output = self.invoke()
        self.assertEqual(code, 1)
        self.assertIn("단계 2/9; 점검 CODE_VENV; 이유 PERMISSION_DENIED:/opt/byul/runtime", output)
        files.assert_not_called()

    def test_atomic_writes_are_idempotent_and_reject_links(self):
        path = self.root / "installed"
        kwargs = dict(uid=os.getuid(), gid=os.getgid(), mode=0o640)
        installer.write_file(path, b"protected", **kwargs)
        before = path.stat().st_mtime_ns
        path.chmod(0o664)
        installer.write_file(path, b"protected", **kwargs)
        self.assertEqual(path.stat().st_mode & 0o777, 0o640)
        self.assertEqual(path.stat().st_mtime_ns, before)
        link = self.root / "output-link"
        link.symlink_to(path)
        with self.assertRaises(installer.InstallError):
            installer.write_file(link, b"changed", **kwargs)
        self.assertEqual(path.read_bytes(), b"protected")

    def test_visudo_failure_does_not_install_sudoers_or_units(self):
        config = installer.load_config(self.config)
        account = SimpleNamespace(pw_uid=999, pw_gid=999)
        with (
            patch.object(installer, "directory"),
            patch.object(installer, "write_file") as write,
            patch.object(installer, "run", side_effect=installer.InstallError("검증 실패")) as run,
        ):
            with self.assertRaises(installer.InstallError):
                installer.install_files(config, account, installer.render(config))
        self.assertEqual(run.call_args.args[0][0:2], ["visudo", "-cf"])
        targets = [call.args[0] for call in write.call_args_list]
        self.assertNotIn(self.sudoers / installer.SUDOERS_NAME, targets)
        self.assertFalse(any(p.parent == Path("/etc/systemd/system") for p in targets))

    def install_mocks(self, stack):
        mocks = {}
        for name in (
            "install_accounts",
            "install_code",
            "install_files",
            "directory",
            "run",
            "write_file",
            "capture_baseline",
            "summary",
        ):
            mocks[name] = stack.enter_context(patch.object(installer, name))
        mocks["install_accounts"].return_value = SimpleNamespace(pw_uid=999, pw_gid=999)
        stack.enter_context(patch.object(installer, "install_lock", return_value=nullcontext()))
        stack.enter_context(patch.object(installer, "active", return_value=False))
        stack.enter_context(patch.object(installer.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=1000)))
        stack.enter_context(redirect_stdout(io.StringIO()))
        return mocks

    def test_observation_group_membership_is_added_once_without_gateway_data_group(self):
        config = installer.load_config(self.config)
        observer_name = config["OBSERVATION_USER"]
        accounts = {
            "runtime-agent": SimpleNamespace(pw_uid=999, pw_gid=999),
            observer_name: SimpleNamespace(pw_uid=1000, pw_gid=1000),
        }
        groups = {"runtime-agent": {999, 10000, 10010}, observer_name: {1000}}

        def run(command):
            self.assertEqual(command[:3], ["usermod", "--append", "--groups"])
            groups[command[-1]].update(map(int, command[3].split(",")))

        with (
            patch.object(installer.grp, "getgrgid"),
            patch.object(installer.grp, "getgrnam"),
            patch.object(installer, "group_check"),
            patch.object(installer.pwd, "getpwnam", side_effect=accounts.__getitem__),
            patch.object(installer.os, "getgrouplist", side_effect=lambda name, gid: list(groups[name])),
            patch.object(installer, "run", side_effect=run) as runner,
        ):
            installer.install_accounts(config)
            installer.install_accounts(config)
        runner.assert_called_once_with(["usermod", "--append", "--groups", "10010", observer_name])
        self.assertNotIn(10000, groups[observer_name])

    def test_pending_bpf_reboot_never_captures_or_enables_services(self):
        config = installer.load_config(self.config)
        args = SimpleNamespace(capture_baseline=True)
        with ExitStack() as stack:
            mocks = self.install_mocks(stack)
            result = installer.install(config, args, installer.render(config), b"managed grub")
        self.assertEqual(result, 2)
        mocks["capture_baseline"].assert_not_called()
        mocks["summary"].assert_not_called()
        commands = [call.args[0] for call in mocks["run"].call_args_list]
        self.assertIn(["update-grub"], commands)
        self.assertFalse(any(c[0] == "systemctl" and c[1] in {"enable", "start", "reboot"} for c in commands))

    def test_existing_agent_is_disabled_before_failed_or_reboot_pending_install(self):
        config = installer.load_config(self.config)
        unit_file = self.root / installer.AGENT_UNIT
        unit_file.write_text("[Unit]\n")
        for fails in (True, False):
            with self.subTest(fails=fails), ExitStack() as stack:
                mocks = self.install_mocks(stack)
                stack.enter_context(patch.object(installer, "AGENT_UNIT_FILE", unit_file))
                events = []
                mocks["run"].side_effect = lambda command: events.append(command)

                def install_code():
                    events.append("code")
                    if fails:
                        raise installer.InstallError("test install failure")

                mocks["install_code"].side_effect = install_code
                if fails:
                    with self.assertRaises(installer.InstallError):
                        installer.install(
                            config, SimpleNamespace(capture_baseline=True), installer.render(config), None
                        )
                else:
                    result = installer.install(
                        config, SimpleNamespace(capture_baseline=True), installer.render(config), b"grub"
                    )
                    self.assertEqual(result, 2)
                self.assertLess(events.index(["systemctl", "disable", installer.AGENT_UNIT]), events.index("code"))
                self.assertFalse(
                    any(
                        isinstance(c, list) and c[:2] in (["systemctl", "enable"], ["systemctl", "start"])
                        for c in events
                    )
                )

    def test_existing_cache_writer_must_stop_before_replacing_same_unit(self):
        config = installer.load_config(self.config)
        config.update(
            CACHE_SETTINGS_FILE="/approved/settings.json",
            CACHE_SETTINGS_SHA256="a" * 64,
            CACHE_KUBECONFIG_FILE="/approved/kubeconfig",
        )
        with ExitStack() as stack:
            mocks = self.install_mocks(stack)
            stack.enter_context(
                patch.object(installer, "active", side_effect=lambda name: name == "byul-cache-observer.service")
            )
            with self.assertRaises(installer.InstallError):
                installer.install(config, SimpleNamespace(capture_baseline=False), installer.render(config), None)
        mocks["run"].assert_called_once_with(["systemctl", "stop", "byul-cache-observer.service"])
        mocks["install_code"].assert_not_called()
        mocks["install_files"].assert_not_called()
        mocks["capture_baseline"].assert_not_called()

    def test_duplicate_status_writer_is_stopped_before_code_change(self):
        config = installer.load_config(self.config)
        events = []
        legacy_states = iter([True, False])
        with ExitStack() as stack:
            mocks = self.install_mocks(stack)
            stack.enter_context(
                patch.object(
                    installer,
                    "active",
                    side_effect=lambda name: next(legacy_states) if name == "byul-tetragon-status.service" else False,
                )
            )
            mocks["run"].side_effect = lambda command: events.append(command)

            def fail_code():
                events.append("code")
                raise installer.InstallError("test failure")

            mocks["install_code"].side_effect = fail_code
            with self.assertRaises(installer.InstallError):
                installer.install(config, SimpleNamespace(capture_baseline=False), installer.render(config), None)
        self.assertLess(
            events.index(["systemctl", "disable", "--now", "byul-tetragon-status.service"]), events.index("code")
        )
        mocks["capture_baseline"].assert_not_called()
        mocks["install_files"].assert_not_called()

    def test_failed_code_install_stops_all_following_stages(self):
        config = installer.load_config(self.config)
        with ExitStack() as stack:
            mocks = self.install_mocks(stack)
            mocks["install_code"].side_effect = installer.InstallError("파일 검증 실패")
            with self.assertRaises(installer.InstallError):
                installer.install(config, SimpleNamespace(capture_baseline=True), installer.render(config), None)
        mocks["install_files"].assert_not_called()
        mocks["capture_baseline"].assert_not_called()
        mocks["run"].assert_not_called()

    def test_running_agent_after_install_fails(self):
        config = installer.load_config(self.config)
        with ExitStack() as stack:
            mocks = self.install_mocks(stack)
            stack.enter_context(patch.object(installer.time, "sleep"))
            stack.enter_context(
                patch.object(
                    installer,
                    "active",
                    side_effect=[False] * (1 + 2 * len(installer.UNITS)) + [True] * len(installer.AUTO_UNITS) + [True],
                )
            )
            with self.assertRaises(installer.InstallError):
                installer.install(config, SimpleNamespace(capture_baseline=False), installer.render(config), None)
        mocks["summary"].assert_not_called()

    def test_baseline_validation_precedes_ordered_service_start(self):
        config = installer.load_config(self.config)
        events = []
        with ExitStack() as stack:
            mocks = self.install_mocks(stack)
            stack.enter_context(patch.object(installer.time, "sleep"))
            stack.enter_context(
                patch.object(
                    installer,
                    "active",
                    side_effect=[False] * (1 + 2 * len(installer.UNITS)) + [True] * len(installer.AUTO_UNITS) + [False],
                )
            )
            mocks["capture_baseline"].side_effect = lambda *args: events.append("baseline-verified")
            mocks["run"].side_effect = lambda cmd: events.append(cmd)
            result = installer.install(config, SimpleNamespace(capture_baseline=True), installer.render(config), None)
        self.assertEqual(result, 0)
        expected = ["baseline-verified"]
        expected += [
            command
            for unit in installer.AUTO_UNITS
            for command in (
                ["systemctl", "enable", unit],
                ["systemctl", "is-enabled", "--quiet", unit],
                ["systemctl", "start", unit],
            )
        ]
        expected += [["systemctl", "disable", installer.AGENT_UNIT]]
        self.assertEqual(events[events.index("baseline-verified") :], expected)
        # The agent can change the server, so the installer never enables or starts it.
        self.assertNotIn(installer.AGENT_UNIT, installer.AUTO_UNITS)
        self.assertFalse(
            any(
                c[:2] in (["systemctl", "enable"], ["systemctl", "start"]) and c[-1] == installer.AGENT_UNIT
                for c in events
                if isinstance(c, list)
            )
        )
        mocks["summary"].assert_called_once()
        mocks["directory"].assert_any_call(installer.OBSERVATION / "tetragon-status", 999, 10010, 0o2750)
        mocks["directory"].assert_any_call(installer.OBSERVATION / "lab-reports", 1000, 10010, 0o2750)
        mocks["directory"].assert_any_call(installer.OBSERVATION / "gpu-status", 999, 10010, 0o2750)
        mocks["directory"].assert_any_call(installer.OBSERVATION / "engine-receipts", 999, 10010, 0o2750)
        mocks["directory"].assert_any_call(installer.VERIFICATION, 0, 10010, 0o2750)
        mocks["directory"].assert_any_call(installer.VERIFICATION / "approved", 0, 10000, 0o2750)
        mocks["directory"].assert_any_call(installer.VERIFICATION / "candidates", 1000, 10010, 0o2750)
        # Installation must never write an approval or silently seed empty revocations.
        self.assertFalse(
            any(installer.VERIFICATION in call.args[0].parents for call in mocks["write_file"].call_args_list)
        )


if __name__ == "__main__":
    unittest.main()
