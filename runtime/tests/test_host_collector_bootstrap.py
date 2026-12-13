"""The field credential cannot grow into a general Kubernetes operator."""

import importlib.util
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import stat
from pathlib import Path
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "deploy/gpu-lab-split-full/host/collector_install.py"
spec = importlib.util.spec_from_file_location("collector_install", SCRIPT)
assert spec and spec.loader
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)


class CollectorBootstrapTests(unittest.TestCase):
    def test_host_rotators_keep_credentials_separate_and_projected(self):
        image = 'customer/gateway@sha256:' + 'a' * 64
        manifest = collector.host_rotator_manifest('control.example', image, 10011, 10010, 10012, 10010)
        deployments = [item for item in manifest['items'] if item['kind'] == 'Deployment']
        self.assertEqual(len(deployments), 2)
        paths = set()
        for deployment in deployments:
            pod = deployment['spec']['template']['spec']
            self.assertEqual(pod['serviceAccountName'], collector.SA)
            self.assertFalse(pod['automountServiceAccountToken'])
            paths.add(next(volume['hostPath']['path'] for volume in pod['volumes'] if 'hostPath' in volume))
        self.assertEqual(paths, {'/etc/byul/observation-credential', '/etc/byul/status-credential'})

    def test_rotator_apply_rejects_wrong_cluster_before_writing(self):
        with tempfile.TemporaryDirectory() as folder:
            operator = Path(folder) / 'scoped.kubeconfig'
            operator.write_text('{}')
            operator.chmod(0o600)
            writes = []
            def view(*args, input_text=None):
                if input_text is not None:
                    writes.append(input_text)
                endpoint = 'https://operator.invalid' if str(operator) in args else 'https://collector.invalid'
                return json.dumps({'clusters': [{'cluster': {'server': endpoint,
                                                              'certificate-authority-data': 'fixture'}}]})
            with patch.object(Path, 'lstat', return_value=SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0)), \
                 patch.object(collector, 'no_admin'), patch.object(collector, 'run', side_effect=view):
                with self.assertRaisesRegex(ValueError, 'different clusters'):
                    collector.apply_rotators(operator, Path(folder) / 'collector.kubeconfig', {'items': []})
            self.assertEqual(writes, [])

    def test_install_checks_evidence_token_before_collector_changes(self):
        args = SimpleNamespace(
            setup_only=False, gateway_pod="gateway", gateway_session="a" * 32,
            gateway_url="http://localhost", token_file=Path("operator.token"),
            evidence_token_file=Path("missing-exporter.token"), environment="test",
            run_id="run", started_at="2026-12-09T00:00:00Z", dry_run=False,
            source_kubeconfig=Path("collector.kubeconfig"),
            engine_process_namespace=collector.NAMESPACE,
            engine_process_label=collector.ENGINE_LABEL,
        )
        with (
            patch.object(collector.os, "geteuid", return_value=0),
            patch.object(collector, "read_checked_file", side_effect=[b"operator", FileNotFoundError("missing exporter token")]) as read,
            patch.object(collector, "validate_collector_config") as validate,
            patch.object(collector, "cleanup_legacy_units") as cleanup,
        ):
            with self.assertRaises(FileNotFoundError):
                collector.install(args)
            self.assertEqual(read.call_count, 2)
            validate.assert_not_called()
            cleanup.assert_not_called()

    def test_installed_token_lifetime_gate_uses_both_actual_expirations(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "limited.kubeconfig"
            for hours, expected in ((4, True), (2, False)):
                expiry = int((datetime.now(timezone.utc) + timedelta(hours=hours)).timestamp())
                claims = base64.urlsafe_b64encode(json.dumps({"exp": expiry}).encode()).decode().rstrip("=")
                path.write_text(json.dumps({"users": [{"user": {"token": f"header.{claims}.signature"}}]}))
                path.chmod(0o600)
                okay, detail = collector.installed_token_lifetime(path, minimum_seconds=3 * 3600)
                self.assertEqual(okay, expected)
                self.assertNotIn("header.", detail)

    def test_expired_token_has_a_specific_status_without_token_text(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "limited.kubeconfig"
            expiry = int((datetime.now(timezone.utc) - timedelta(seconds=5)).timestamp())
            claims = base64.urlsafe_b64encode(json.dumps({"exp": expiry}).encode()).decode().rstrip("=")
            path.write_text(json.dumps({"users": [{"user": {"token": f"header.{claims}.signature"}}]}))
            path.chmod(0o600)
            okay, detail = collector.installed_token_lifetime(path)
            self.assertFalse(okay)
            self.assertIn("COLLECTOR_CREDENTIAL_EXPIRED", detail)
            self.assertNotIn("header.", detail)

    def test_health_policy_discovery_ignores_another_namespace_and_rejects_ambiguity(self):
        policy = lambda name, namespace: {"metadata": {"name": name, "namespace": namespace}}
        items = [policy("runtime-tg-health-01-sentinel-v3", collector.NAMESPACE),
                 policy("runtime-tg-health-01", "another-namespace")]
        with patch.object(collector, "kubectl", return_value=json.dumps({"items": items})):
            self.assertEqual(collector.discover_health_policy(Path("limited.kubeconfig")), "runtime-tg-health-01-sentinel-v3")
        items.append(policy("runtime-tg-health-01", collector.NAMESPACE))
        with patch.object(collector, "kubectl", return_value=json.dumps({"items": items})):
            with self.assertRaisesRegex(ValueError, "COLLECTOR_HEALTH_POLICY_AMBIGUOUS"):
                collector.discover_health_policy(Path("limited.kubeconfig"))

    def test_gateway_binding_uses_current_ready_pod_and_detects_restart(self):
        from contextlib import nullcontext

        pod = lambda restart: {"metadata": {"name": "gateway-ready", "uid": "fixture-uid"},
            "status": {"phase": "Running", "containerStatuses": [
                {"name": "gateway", "ready": True, "restartCount": restart, "containerID": f"runtime://{restart}"}]}}
        before = json.dumps({"items": [pod(1)]})
        after = json.dumps({"items": [pod(2)]})
        with (
            patch.object(collector, "kubectl", side_effect=[before, before, before, after]),
            patch.object(collector, "_port_forward", return_value=nullcontext("http://localhost:10000")) as forward,
            patch.object(collector, "api", return_value={"observation_session_id": "a"*32}),
        ):
            self.assertEqual(collector.discover_gateway_binding(Path("limited"), Path("operator"), "fixture"),
                             ("gateway-ready", "a"*32))
            self.assertEqual(forward.call_args.kwargs["resource"], "pod/gateway-ready")
            self.assertEqual(forward.call_args.args[0], collector.CONTEXT)
            with self.assertRaisesRegex(ValueError, "GATEWAY_SESSION_CHANGED"):
                collector.discover_gateway_binding(Path("limited"), Path("operator"), "fixture")

        with (
            patch.object(collector, "kubectl", side_effect=[before, before]),
            patch.object(collector, "_port_forward", return_value=nullcontext("http://localhost:10000")) as forward,
            patch.object(collector, "api", return_value={"observation_session_id": "a" * 32}),
        ):
            collector.discover_gateway_binding(Path("limited"), Path("operator"), "fixture", "operator-context")
            self.assertEqual(forward.call_args.args[0], "operator-context")

    def test_admin_issuer_uses_existing_context_and_writes_limited_context(self):
        expiry = int((datetime.now(timezone.utc) + timedelta(hours=4)).timestamp())
        claims = base64.urlsafe_b64encode(json.dumps({"exp": expiry}).encode()).decode().rstrip("=")
        calls = []
        def fake_run(*args, **_kwargs):
            calls.append(args)
            if "view" in args:
                return json.dumps({"clusters": [{"cluster": {"server": "https://example.test", "certificate-authority-data": "ZmFrZQ=="}}]})
            return f"header.{claims}.signature\n"
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "collector.kubeconfig"
            args = SimpleNamespace(issuer_kubeconfig=Path(folder) / "admin.conf", allow_control_node_admin=True,
                                   output=output, minimum_lifetime_seconds=10800)
            with patch.object(collector, "run", side_effect=fake_run):
                collector.issue(args)
            self.assertTrue(all("--context" not in call for call in calls))
            self.assertEqual(json.loads(output.read_text())["current-context"], collector.CONTEXT)

    def test_permission_preflight_uses_kubectl_named_subresource_syntax(self):
        calls = []
        def fake_kubectl(_config, *args):
            calls.append(args)
            if "can-i" in args:
                return "yes\n"
            if "service" in args:
                return json.dumps({"spec": {"selector": {"k8s-app": "hubble-relay"}}})
            if "nodes" in args:
                return json.dumps({"items": [{"metadata": {"name": "node"}, "status": {"conditions": [{"type": "Ready", "status": "True"}]}}]})
            name = "tetragon-a" if "app.kubernetes.io/name=tetragon" in args else "relay-a"
            return json.dumps({"items": [{"metadata": {"name": name}, "spec": {"nodeName": "node"}}]})
        with patch.object(collector, "kubectl", side_effect=fake_kubectl):
            collector.check_permissions(Path("limited.kubeconfig"))
        self.assertFalse(any("--resource-name" in args for args in calls))
        self.assertIn(("auth", "can-i", "create", "pods/tetragon-a", "-n", "kube-system", "--subresource=exec"), calls)
        self.assertIn(("auth", "can-i", "create", "pods/relay-a", "-n", "kube-system", "--subresource=portforward"), calls)
        self.assertIn(("auth", "can-i", "get", "pods", "-n", "serving-lab", "--subresource=log"), calls)

    def test_official_cli_pins_and_idempotent_verified_install(self):
        self.assertEqual(collector.PINNED_CLIS["cilium"]["version"], "v0.20.1")
        self.assertEqual(collector.PINNED_CLIS["hubble"]["version"], "v1.20.2")
        self.assertEqual(len(collector.PINNED_CLIS["cilium"]["archive_sha256"]), 64)
        binary = b"verified-cli-binary"
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w:gz") as archive:
            member = tarfile.TarInfo("cilium")
            member.size = len(binary)
            archive.addfile(member, io.BytesIO(binary))
        payload = output.getvalue()
        pin = {
            "version": "test", "url": "https://github.com/cilium/cilium-cli/releases/download/test/cilium-linux-amd64.tar.gz",
            "archive_sha256": hashlib.sha256(payload).hexdigest(),
            "binary_sha256": hashlib.sha256(binary).hexdigest(),
        }
        with tempfile.TemporaryDirectory() as folder:
            with patch.object(collector, "CLI_DIR", Path(folder)), patch.dict(collector.PINNED_CLIS, {"cilium": pin}):
                with patch.object(collector, "urlopen", return_value=io.BytesIO(payload)) as download:
                    self.assertEqual(collector.install_cli("cilium"), "installed")
                    download.assert_called_once()
                self.assertEqual((Path(folder) / "cilium").read_bytes(), binary)
                with patch.object(collector, "urlopen", side_effect=AssertionError("downloaded again")):
                    self.assertEqual(collector.install_cli("cilium"), "already_verified")

    def test_cli_hash_mismatch_leaves_existing_binary_untouched(self):
        existing = b"old-cli"
        payload = b"not-the-approved-archive"
        pin = {
            "version": "test", "url": "https://github.com/cilium/hubble/releases/download/test/hubble-linux-amd64.tar.gz",
            "archive_sha256": "0" * 64, "binary_sha256": "1" * 64,
        }
        with tempfile.TemporaryDirectory() as folder:
            destination = Path(folder) / "hubble"
            destination.write_bytes(existing)
            with patch.object(collector, "CLI_DIR", Path(folder)), patch.dict(collector.PINNED_CLIS, {"hubble": pin}):
                with patch.object(collector, "urlopen", return_value=io.BytesIO(payload)):
                    with self.assertRaisesRegex(ValueError, "archive sha256 mismatch"):
                        collector.install_cli("hubble")
            self.assertEqual(destination.read_bytes(), existing)

    def test_cli_rejects_unapproved_member_after_archive_hash_passes(self):
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w:gz") as archive:
            member = tarfile.TarInfo("../hubble")
            member.size = 3
            archive.addfile(member, io.BytesIO(b"bad"))
        payload = output.getvalue()
        pin = {
            "version": "test", "url": "https://github.com/cilium/hubble/releases/download/test/hubble-linux-amd64.tar.gz",
            "archive_sha256": hashlib.sha256(payload).hexdigest(), "binary_sha256": "1" * 64,
        }
        with tempfile.TemporaryDirectory() as folder:
            with patch.object(collector, "CLI_DIR", Path(folder)), patch.dict(collector.PINNED_CLIS, {"hubble": pin}):
                with patch.object(collector, "urlopen", return_value=io.BytesIO(payload)):
                    with self.assertRaisesRegex(ValueError, "unexpected members"):
                        collector.install_cli("hubble")
            self.assertFalse((Path(folder) / "hubble").exists())

    def test_legacy_cleanup_stops_only_named_units_before_install(self):
        calls = []
        def fake_userctl(*args):
            calls.append(("user",) + args)
            if args[0] == "show":
                return "loaded\n"
            return ""
        def fake_run(*args, **_kwargs):
            calls.append(args)
            return "loaded\n" if args[1:3] == ("show", "serving-runtime-tetragon-status.service") else ""
        with tempfile.TemporaryDirectory() as folder:
            with patch.object(collector, "STATE", Path(folder) / "absent"), patch.object(collector, "userctl", side_effect=fake_userctl), patch.object(collector, "run", side_effect=fake_run), patch.object(collector.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=1000)), patch.object(collector.os, "geteuid", return_value=0):
                collector.cleanup_legacy_units()
        self.assertTrue(any(call[:3] == ("user", "stop", "byul-observation-feed.service") for call in calls))
        self.assertTrue(any(call[:3] == ("systemctl", "stop", "serving-runtime-tetragon-status.service") for call in calls))
        self.assertFalse(any("*" in str(call) for call in calls))

    def test_legacy_cleanup_rejects_unrecognized_writer(self):
        def fake_userctl(*args):
            return "● byul-hubble-old.service loaded failed\n" if args[0] == "list-units" else "not-found\n"
        with tempfile.TemporaryDirectory() as folder:
            with patch.object(collector, "STATE", Path(folder) / "absent"), patch.object(collector, "userctl", side_effect=fake_userctl), patch.object(collector, "run", return_value="not-found\n"), patch.object(collector.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=1000)), patch.object(collector.os, "geteuid", return_value=0):
                with self.assertRaisesRegex(ValueError, "unrecognized BYUL collector units remain"):
                    collector.cleanup_legacy_units()

    def test_setup_unit_has_no_gateway_session_binding(self):
        identity = collector.render_unit("byul-tetragon-identities.service", None, None)
        self.assertNotIn("--clock-gateway-pod", identity)
        self.assertIn("KUBECONFIG=/etc/byul/observation-credential/collector.kubeconfig", identity)

    def test_setup_gate_fails_without_heartbeats_before_gateway_access(self):
        with tempfile.TemporaryDirectory() as folder:
            with patch.object(collector, "OBS", Path(folder)), patch.object(collector, "OBS_CONFIG", Path(folder) / "observation.kubeconfig"), patch.object(collector, "STATUS_CONFIG", Path(folder) / "status.kubeconfig"), patch.object(collector, "fresh", return_value=(False, "missing")), patch.object(collector.time, "monotonic", side_effect=[0, 31, 31]), patch.object(collector.subprocess, "run", return_value=SimpleNamespace(returncode=1)), patch.object(collector, "kubectl", side_effect=RuntimeError("unavailable")), patch.object(collector.os, "geteuid", return_value=1), patch.object(collector, "api", side_effect=AssertionError("Gateway was accessed")):
                with self.assertRaisesRegex(RuntimeError, "collector setup gate failed"):
                    collector.check(SimpleNamespace(), host_only=True)

    def test_operator_gate_requires_the_same_raw_engine_id_event_and_current_identity(self):
        from copy import deepcopy
        row = {"time": "2026-12-04T00:29:09.398292938Z", "process_exec": {"process": {
            "binary": "/usr/bin/id", "pid": 101, "pod": {"uid": "engine-uid", "namespace": "serving-lab",
                                              "pod_labels": {"app": "serving-engine"}}}}}
        event = {"kind": "process_exec", "binary": "/usr/bin/id",
                 "observed_at": "2026-12-04T00:29:09.398292+00:00",
                 "identity": {"state": "confirmed", "pod_uid": "engine-uid", "node": "w1", "pid": 101},
                 "request_attribution": {"actor_state": "confirmed", "request": {
                     "clock": {"state": "bounded", "gateway_observation_session_id": "current"},
                     "clock_derivation": "bridged"}}}
        operator = {"started_at": "2026-12-04T00:29:09Z", "ended_at": "2026-12-04T00:29:10Z",
                    "pod_uid": "engine-uid", "exit_code": 0}
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "tetragon.jsonl"
            path.write_text(json.dumps(row) + "\n")
            self.assertEqual(collector.operator_exec_samples(path, operator, [event], {"w1"}, "current"), (1, 1))
            direct = deepcopy(event)
            direct["request_attribution"]["request"].pop("clock_derivation")
            self.assertEqual(collector.operator_exec_samples(path, operator, [direct], {"w1"}, "current"), (1, 1))
            intersection = deepcopy(event)
            intersection["request_attribution"]["request"]["clock_derivation"] = "intersection"
            self.assertEqual(collector.operator_exec_samples(path, operator, [intersection], {"w1"}, "current"), (1, 0))
            for changed in ({"kind": "process_exit"}, {"binary": "/bin/sleep"},
                            {"observed_at": "2026-12-04T00:29:09.699999Z"}):
                self.assertEqual(collector.operator_exec_samples(path, operator, [{**event, **changed}], {"w1"}, "current"), (1, 0))
            self.assertEqual(collector.operator_exec_samples(path, operator, [event], {"w1"}, "previous"), (1, 0))
            attached_only = {**event, "request_attribution": {}, "identity": {
                **event["identity"], "clock_sample": {"gateway_observation_session_id": "current"}}}
            self.assertEqual(collector.operator_exec_samples(path, operator, [attached_only], {"w1"}, "current"), (1, 0))
            wrong_pod = deepcopy(row)
            wrong_pod["process_exec"]["process"]["pod"]["pod_labels"]["app"] = "other"
            path.write_text(json.dumps(wrong_pod) + "\n")
            self.assertEqual(collector.operator_exec_samples(path, operator, [event], {"w1"}, "current"), (0, 0))

    def test_gateway_gate_keeps_checking_after_api_errors(self):
        from datetime import datetime, timezone

        with tempfile.TemporaryDirectory() as folder:
            token = Path(folder) / "reader"
            token.write_text("local-test-token")
            token.chmod(0o600)
            exporter = Path(folder) / "exporter"
            exporter.write_text("local-test-export-token")
            exporter.chmod(0o600)
            args = SimpleNamespace(token_file=token, evidence_token_file=exporter, gateway_url="http://local", gateway_session="current",
                                   operator_exec_evidence=None, environment="lab", run_id="test")
            with patch.object(collector, "api", side_effect=[OSError(), ValueError(), OSError(), {}]) as query:
                rows = collector.gateway_gate_rows(args, datetime.now(timezone.utc), set(), "serving-lab", "app=serving-engine")
            self.assertEqual(query.call_count, 4)
            self.assertIn("current Gateway session", {name for name, _, _ in rows})
            self.assertIn("17-4 engine process_exec", {name for name, _, _ in rows})
            self.assertFalse(any(ok for _, ok, _ in rows))

    def test_rbac_is_scoped_to_exact_read_and_sensor_subresources(self):
        items = collector.rbac(["tetra-a", "tetra-b"], ["relay-a"])["items"]
        self.assertEqual([item["kind"] for item in items], [
            "ServiceAccount", "Role", "RoleBinding", "Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding"
        ])
        all_rules = [rule for item in items if item["kind"] in {"Role", "ClusterRole"} for rule in item["rules"]]
        self.assertFalse(any("*" in rule["resources"] or "*" in rule["verbs"] for rule in all_rules))
        cluster = next(item for item in items if item["kind"] == "ClusterRole")
        self.assertEqual(cluster["rules"], [
            {"apiGroups": ["cilium.io"], "resources": ["tracingpoliciesnamespaced"], "verbs": ["list"]},
            {"apiGroups": [""], "resources": ["nodes"], "verbs": ["list"]},
        ])
        system = next(item for item in items if item["kind"] == "Role" and item["metadata"]["namespace"] == "kube-system")
        by_resource = {tuple(rule["resources"]): rule for rule in system["rules"]}
        self.assertEqual(by_resource[("pods/exec",)]["resourceNames"], ["tetra-a", "tetra-b"])
        self.assertEqual(by_resource[("pods/portforward",)]["resourceNames"], ["relay-a"])
        self.assertNotIn(("pods/log",), by_resource)
        self.assertNotIn(("daemonsets",), by_resource)
        self.assertFalse(any("gateway" in str(rule) for rule in all_rules))

    def test_units_keep_one_tetragon_writer_and_current_session_binding(self):
        session = "a" * 32
        feed = collector.render_unit("byul-observation-feed.service", "gateway-a", session)
        identity = collector.render_unit("byul-tetragon-identities.service", "gateway-a", session)
        stream = collector.render_unit("byul-tetragon-stream.service", "gateway-a", session)
        for unit in (feed, identity, stream):
            self.assertIn("KUBECONFIG=/etc/byul/observation-credential/collector.kubeconfig", unit)
        self.assertIn("--kube-context byul-runtime-e1", feed)
        self.assertIn("--context byul-runtime-e1", identity)
        self.assertIn("--context byul-runtime-e1", stream)
        self.assertIn("--hubble-only", feed)
        self.assertIn("--include-forwarded", feed)
        self.assertIn("--policy runtime-tg-health-01-sentinel-v2", stream)
        self.assertIn("--engine-process-events", stream)
        self.assertNotIn("--policy runtime-tg-health-01 --output", stream)
        self.assertIn(f"--clock-gateway-pod gateway-a --clock-gateway-session-id {session}", identity)
        self.assertNotIn("--hubble-only", stream)

    def test_stream_filter_is_rendered_and_install_restarts_the_running_stream(self):
        stream = collector.render_unit(
            "byul-tetragon-stream.service", None, None,
            engine_process_namespace="preview-lab", engine_process_label="byul.io/component=preview",
        )
        self.assertIn("--engine-process-namespace preview-lab --engine-process-label byul.io/component=preview", stream)
        self.assertIn("--namespace serving-lab --policy", stream)
        with patch.object(collector, "userctl") as userctl:
            collector.restart_user_collectors()
        self.assertTrue(any(
            call.args[0] == "restart" and "byul-tetragon-stream.service" in call.args
            for call in userctl.call_args_list
        ))

    def test_loaded_execstart_does_not_prove_running_stream_filter(self):
        with patch.object(collector, "userctl", return_value="123"), patch.object(
            Path, "read_bytes", return_value=b"python\0-m\0tools.tetragon_stream\0--policy\0rule\0",
        ) as read:
            self.assertFalse(collector.active_engine_stream("preview-lab", "app=preview"))
            read.return_value += (b"--engine-process-events\0--engine-process-namespace\0preview-lab\0"
                                  b"--engine-process-label\0app=preview\0")
            self.assertTrue(collector.active_engine_stream("preview-lab", "app=preview"))
            self.assertFalse(collector.active_engine_stream("preview-lab", "app=other"))


if __name__ == "__main__":
    unittest.main()
