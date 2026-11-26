import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from serving_runtime.observation.query import QueryService
from serving_runtime.observation.store import JsonlStore


source = Path(__file__).resolve().parents[1] / "deploy/install/gateway_journals.py"
spec = importlib.util.spec_from_file_location("gateway_journals", source)
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)


class GatewayJournalBackupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.live = root / "data"
        self.live.mkdir()
        self.backup = root / "backup"
        self.stage = root / "stage"
        self.request = self.live / "gateway_records.jsonl"
        self.event = self.live / "observations.jsonl"
        self.request.write_bytes(b'{"request_id":"synthetic-1"}\n')
        self.event.write_bytes(b'{"kind":"synthetic"}\n')
        (self.live / "private-config.json").write_text("never-export-this")

    def invoke(self, operation, source, destination):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            code = tool.main([operation, "--source", str(source), "--destination", str(destination)])
        return code, output.getvalue()

    def test_round_trip_preserves_bytes_in_private_stage_without_live_writes(self):
        self.assertEqual(self.invoke("backup", self.live, self.backup)[0], 0)
        self.assertEqual(self.invoke("restore", self.backup, self.stage)[0], 0)
        self.assertEqual(set(p.name for p in self.stage.iterdir()), {self.request.name, self.event.name})
        self.assertEqual((self.stage / self.request.name).read_bytes(), self.request.read_bytes())
        self.assertEqual(self.stage.stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.stage / self.request.name).stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.live / "private-config.json").read_text(), "never-export-this")

    def verify(self, *args):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            code = tool.main(["verify", "--source", str(self.backup), *args])
        return code, output.getvalue()

    def test_verify_checks_permissions_and_hash_without_creating_a_copy(self):
        self.assertEqual(self.invoke("backup", self.live, self.backup)[0], 0)
        returned, output = self.verify("--owner-uid", str(os.geteuid()))
        self.assertEqual(returned, 0)
        self.assertIn("2개", output)
        self.assertNotIn("synthetic", output)
        self.assertFalse(self.stage.exists())
        self.assertEqual(self.verify("--owner-uid", str(os.geteuid() + 1))[0], 1)
        for path, private_mode in (
            (self.backup, 0o700), (self.backup / tool.MANIFEST, 0o600), (self.backup / self.request.name, 0o600)
        ):
            with self.subTest(path=path.name):
                path.chmod(private_mode | 0o040)
                self.assertEqual(self.verify()[0], 1)
                path.chmod(private_mode)
        self.assertEqual(self.verify()[0], 0)
        (self.backup / self.request.name).write_bytes(self.request.read_bytes().replace(b"1", b"2"))
        self.assertEqual(self.verify()[0], 1)
        self.assertFalse(self.stage.exists())

    def test_verify_rejects_directory_and_file_links(self):
        self.assertEqual(self.invoke("backup", self.live, self.backup)[0], 0)
        original = self.backup
        self.backup = original.with_name("redirect")
        self.backup.symlink_to(original, target_is_directory=True)
        self.assertEqual(self.verify()[0], 1)
        self.backup = original
        backed_file = self.backup / self.request.name
        backed_file.unlink()
        backed_file.symlink_to(self.request)
        self.assertEqual(self.verify()[0], 1)

    def test_tampering_aborts_staging_and_preserves_live_and_backup(self):
        self.assertEqual(self.invoke("backup", self.live, self.backup)[0], 0)
        changed = self.backup / self.request.name
        changed.write_bytes(self.request.read_bytes().replace(b"1", b"2"))
        code, output = self.invoke("restore", self.backup, self.stage)
        self.assertEqual(code, 1)
        self.assertNotIn(str(self.backup), output)
        self.assertFalse(self.stage.exists())
        self.assertIn(b"synthetic-1", self.request.read_bytes())
        self.assertIn(b"synthetic-2", changed.read_bytes())

    def test_links_and_existing_destinations_are_rejected(self):
        self.event.unlink()
        self.event.symlink_to(self.request)
        self.assertEqual(self.invoke("backup", self.live, self.backup)[0], 1)
        self.assertFalse(self.backup.exists())
        self.event.unlink()
        self.assertEqual(self.invoke("backup", self.live, self.backup)[0], 0)
        self.assertEqual(self.invoke("restore", self.backup, self.live)[0], 1)
        self.assertEqual(self.invoke("restore", self.backup, self.backup / "stage")[0], 1)

    def test_manifest_cannot_choose_an_unapproved_path(self):
        self.assertEqual(self.invoke("backup", self.live, self.backup)[0], 0)
        manifest = self.backup / tool.MANIFEST
        document = json.loads(manifest.read_text())
        document["files"]["../secret"] = {"bytes": 0, "sha256": "a" * 64}
        manifest.write_text(json.dumps(document))
        self.assertEqual(self.invoke("restore", self.backup, self.stage)[0], 1)
        self.assertFalse(self.stage.exists())

    def test_change_to_previously_copied_journal_aborts_capture(self):
        original = tool.copy_journal

        def copy_and_change(descriptor, name, destination):
            info = original(descriptor, name, destination)
            if name == self.event.name:
                self.request.write_bytes(self.request.read_bytes() + b'{}\n')
            return info

        with patch.object(tool, "copy_journal", side_effect=copy_and_change):
            self.assertEqual(self.invoke("backup", self.live, self.backup)[0], 1)
        self.assertFalse(self.backup.exists())

    def test_node_loss_restores_backup_boundary_and_keeps_new_session_separate(self):
        self.request.unlink()
        original_store = JsonlStore(self.request)

        def append_request(store, request_id, session_id, recorded_at):
            store.append({
                "schema_version": "runtime-mvp-record/1.0",
                "request_id": request_id,
                "phase": "final",
                "recorded_at": recorded_at,
                "observation_session_id": session_id,
                "decision": {"result": "ALLOWED", "http_status": 200},
                "delivery": {"attempted": True},
            })

        append_request(original_store, "before-backup", "original-node", "2026-11-25T00:00:00Z")
        self.assertEqual(self.invoke("backup", self.live, self.backup)[0], 0)
        append_request(original_store, "after-backup", "original-node", "2026-11-25T00:01:00Z")
        self.assertEqual(self.invoke("restore", self.backup, self.stage)[0], 0)
        replacement_store = JsonlStore(self.stage / self.request.name)
        append_request(replacement_store, "after-recovery", "replacement-node", "2026-11-25T00:02:00Z")

        restored = QueryService(
            replacement_store, JsonlStore(self.stage / "engine_receipts.jsonl"), lambda: {}, "replacement-node"
        )
        original = QueryService(
            original_store, JsonlStore(self.live / "engine_receipts.jsonl"), lambda: {}, "original-node"
        )
        self.assertEqual(
            [(row["request_id"], row["current_session"]) for row in restored.requests()],
            [("after-recovery", True), ("before-backup", False)],
        )
        self.assertEqual({row["request_id"] for row in original.requests()}, {"before-backup", "after-backup"})
