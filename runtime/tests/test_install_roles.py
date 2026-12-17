"""Installer roles for the Gateway/engine split: control node, engine node, or all (unchanged default).

Same style as test_install_runtime_node.py: temporary inputs and fake host state, no host mutation.
"""

from contextlib import ExitStack, nullcontext, redirect_stderr, redirect_stdout
import importlib.util
import io
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deploy/install/install-runtime-node.sh"
spec = importlib.util.spec_from_file_location("install_runtime_node_roles", SCRIPT.with_name("install_runtime_node.py"))
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)

GPU_UNIT = "serving-runtime-gpu-status.service"


class InstallRoleTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        inputs = {}
        for name in ("token", "viewer", "kubeconfig"):
            path = self.root / name
            path.write_text("private-value-never-print\n")
            path.chmod(0o600)
            inputs[name] = path
        self.full = self.root / "install.env"
        self.full.write_text(
            "CONTEXT=cluster.test\nNAMESPACE=serving-test\nSERVER_ID=node-test\n"
            "OBSERVATION_USER=node-observer\n"
            "PLATFORM_URL=https://private-platform.invalid\n"
            f"AGENT_TOKEN_FILE={inputs['token']}\nVIEWER_ENV_FILE={inputs['viewer']}\n"
            f"KUBECONFIG_FILE={inputs['kubeconfig']}\n"
        )
        self.full.chmod(0o600)
        # An engine node reads nothing from Kubernetes and never talks to the platform.
        self.engine = self.root / "engine.env"
        self.engine.write_text("OBSERVATION_USER=node-observer\nOBSERVE_GID=10010\n")
        self.engine.chmod(0o600)

    def config(self, role="all"):
        return installer.load_config(self.engine if role == "engine" else self.full, role)

    def test_default_role_keeps_every_unit(self):
        config = self.config()
        self.assertEqual(installer.selected_units(config), installer.UNITS)
        self.assertEqual(installer.selected_units(config, "all"), installer.UNITS)

    def test_units_by_role(self):
        config = self.config()
        control = installer.selected_units(config, "control")
        self.assertNotIn(GPU_UNIT, control)
        self.assertEqual(set(control), set(installer.UNITS) - {GPU_UNIT})
        self.assertIn(installer.AGENT_UNIT, control)
        self.assertEqual(installer.selected_units(self.config("engine"), "engine"), (GPU_UNIT,))
        self.assertNotIn(installer.AGENT_UNIT, installer.auto_units("control"))
        self.assertEqual(installer.auto_units("engine"), (GPU_UNIT,))
        self.assertEqual(installer.auto_units("all"), installer.AUTO_UNITS)

    def test_render_by_role(self):
        engine = installer.render(self.config("engine"), role="engine")
        self.assertEqual(set(engine), {GPU_UNIT})
        control = installer.render(self.config(), role="control")
        self.assertNotIn(GPU_UNIT, control)
        self.assertTrue({"sudoers", "agent.env", installer.AGENT_UNIT} <= set(control))
        self.assertEqual(
            set(installer.render(self.config(), role="all")) - {"sudoers", "agent.env"}, set(installer.UNITS)
        )

    def test_engine_role_needs_no_platform_credentials_but_control_still_does(self):
        self.assertEqual(self.config("engine")["OBSERVE_GID"], "10010")
        with self.assertRaises(installer.InstallError):
            installer.load_config(self.engine, "control")
        with self.assertRaises(installer.InstallError):
            installer.load_config(self.engine)

    def test_every_role_requires_explicit_observation_owner(self):
        original = self.full.read_text()
        for role in installer.ROLES:
            for replacement in ("", "OBSERVATION_USER=\n"):
                with self.subTest(role=role, replacement=replacement):
                    self.full.write_text(original.replace("OBSERVATION_USER=node-observer\n", replacement))
                    with self.assertRaisesRegex(installer.InstallError, "OBSERVATION_USER"):
                        installer.load_config(self.full, role)
        self.engine.write_text("OBSERVATION_USER=node-observer\n")
        self.assertEqual(self.config("engine")["OBSERVATION_USER"], "node-observer")

    def test_engine_role_still_validates_what_it_uses(self):
        self.engine.write_text("OBSERVATION_USER=node-observer\nOBSERVE_GID=10000\nGATEWAY_DATA_GID=10000\n")
        with self.assertRaises(installer.InstallError):
            installer.load_config(self.engine, "engine")

    def test_unknown_role_is_rejected(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            installer.main(["--config", str(self.full), "--role", "gateway"])

    def fake_host(self, stack, role):
        # Control and default installs scan an initially empty sudoers.d.
        # Provide that directory in the simulated host, including on slim Linux.
        sudoers = self.root.resolve() / "sudoers.d"
        sudoers.mkdir()
        stack.enter_context(patch.object(installer, "SUDOERS_DIR", sudoers))
        started = set()
        calls = []
        mocks = {}
        for name in ("install_accounts", "install_code", "install_files", "directory", "write_file", "capture_baseline", "summary"):
            mocks[name] = stack.enter_context(patch.object(installer, name))
        mocks["install_accounts"].return_value = SimpleNamespace(pw_uid=999, pw_gid=999)

        def run(command, **kwargs):
            calls.append(command)
            if command[:2] == ["systemctl", "start"]:
                started.add(command[-1])
            if command[:2] == ["systemctl", "stop"]:
                started.discard(command[-1])

        stack.enter_context(patch.object(installer, "run", side_effect=run))
        stack.enter_context(patch.object(installer, "install_lock", return_value=nullcontext()))
        stack.enter_context(patch.object(installer, "active", side_effect=lambda name: name in started))
        stack.enter_context(patch.object(installer.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=1000)))
        stack.enter_context(patch.object(installer.time, "sleep"))
        stack.enter_context(redirect_stdout(io.StringIO()))
        return mocks, calls

    def install(self, role):
        config = self.config(role)
        with ExitStack() as stack:
            mocks, calls = self.fake_host(stack, role)
            result = installer.install(
                config,
                SimpleNamespace(capture_baseline=True, role=role),
                installer.render(config, role=role),
                None,
            )
        self.assertEqual(result, 0)
        started = [c[-1] for c in calls if c[:2] == ["systemctl", "start"]]
        directories = [call.args[0] for call in mocks["directory"].call_args_list]
        return mocks, calls, started, directories

    def test_engine_install_is_only_the_gpu_status_collector(self):
        mocks, calls, started, directories = self.install("engine")
        self.assertEqual(started, [GPU_UNIT])
        mocks["capture_baseline"].assert_not_called()
        self.assertIn(installer.OBSERVATION / "gpu-status", directories)
        for forbidden in (
            installer.DATA,
            Path("/srv/serving/bundles"),
            installer.VERIFICATION,
            installer.OBSERVATION / "lab-reports",
            installer.OBSERVATION / "tetragon-status",
            installer.STATE,
        ):
            self.assertNotIn(forbidden, directories)
        self.assertFalse(any(c[:1] == ["visudo"] for c in calls))
        # No agent unit exists on an engine node, so nothing about it is touched.
        self.assertFalse(any(installer.AGENT_UNIT in c for c in calls))
        mocks["install_files"].assert_called_once()
        self.assertEqual(mocks["install_files"].call_args.kwargs.get("role"), "engine")

    def test_control_install_has_records_bundles_and_no_gpu_service(self):
        mocks, calls, started, directories = self.install("control")
        self.assertEqual(
            started, [u for u in installer.selected_units(self.config(), "control") if u != installer.AGENT_UNIT]
        )
        self.assertNotIn(GPU_UNIT, started)
        mocks["capture_baseline"].assert_called_once()
        for needed in (installer.DATA, Path("/srv/serving/bundles"), installer.VERIFICATION / "approved"):
            self.assertIn(needed, directories)
        # The relayed GPU state is written here by the collector, so the folder exists on the control node.
        self.assertIn(installer.OBSERVATION / "gpu-status", directories)
        self.assertIn(["systemctl", "disable", installer.AGENT_UNIT], calls)

    def test_all_role_install_is_the_unchanged_default(self):
        mocks, _calls, started, directories = self.install("all")
        self.assertEqual(started, list(installer.AUTO_UNITS))
        self.assertIn(GPU_UNIT, started)
        self.assertIn(installer.DATA, directories)

    def test_engine_dry_run_does_not_require_control_node_tools(self):
        needed_on_engine = {"systemctl", "systemd-analyze", "groupadd", "useradd", "usermod"}
        account = SimpleNamespace(pw_uid=999, pw_gid=999)
        output = io.StringIO()
        with (
            patch.object(installer.shutil, "which", side_effect=lambda n, **kw: "/tool" if n in needed_on_engine else None),
            patch.object(installer, "group_check"),
            patch.object(installer.pwd, "getpwnam", return_value=account),
            patch.object(installer.grp, "getgrgid", return_value=SimpleNamespace(gr_name="runtime-agent")),
            patch.object(installer, "secure_target"),
            patch.object(installer, "check_sudoers_conflicts") as sudoers,
            patch.object(installer, "bpf_plan") as bpf,
            patch.object(installer.subprocess, "run") as external,
            patch.object(installer, "write_file") as write,
            redirect_stdout(output),
            redirect_stderr(output),
        ):
            code = installer.main(["--config", str(self.engine), "--role", "engine", "--dry-run"])
        self.assertEqual(code, 0, output.getvalue())
        sudoers.assert_not_called()
        bpf.assert_not_called()
        external.assert_not_called()
        write.assert_not_called()

    def test_control_dry_run_still_requires_kubectl_and_crictl(self):
        with patch.object(
            installer.shutil, "which", side_effect=lambda n, **kw: None if n in {"kubectl", "crictl"} else "/tool"
        ):
            output = io.StringIO()
            with redirect_stdout(output), redirect_stderr(output):
                code = installer.main(["--config", str(self.full), "--role", "control", "--dry-run"])
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
