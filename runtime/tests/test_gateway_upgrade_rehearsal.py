import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


RUNTIME = Path(__file__).resolve().parents[1]
TOOLS = RUNTIME / "deploy/install"
FIXTURE = RUNTIME.parent / "contracts/examples/bundle"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")


class GatewayUpgradeRehearsalTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.retained = self.root / "retained"
        self.candidate = self.root / "candidate"
        self.live = self.root / "live"
        self.backup = self.root / "backup"
        self.staging = self.root / "staging"
        self.revocations = self.root / "revocations.json"
        self._bundle(self.retained, "retained", "3")
        self._bundle(self.candidate, "candidate", "4")
        self.live.mkdir()
        self.record = b'{"request_id":"synthetic-original"}\n'
        (self.live / "gateway_records.jsonl").write_bytes(self.record)
        self._script("gateway_journals.py", "backup", "--source", self.live, "--destination", self.backup, check=True)
        self._revocations([])

    def _bundle(self, path, bundle_id, version):
        shutil.copytree(FIXTURE, path)
        policy_file = path / "runtime-policy.json"
        approval_file = path / "policy-approvals.json"
        manifest_file = path / "bundle.json"
        policy = json.loads(policy_file.read_text())
        policy.update(policy_version=version, valid_from="2020-01-01T00:00:00Z", valid_until="2099-01-01T00:00:00Z")
        write_json(policy_file, policy)
        approvals = json.loads(approval_file.read_text())
        approvals["entries"][0].update(
            policy_version=version, sha256=digest(policy_file),
            approved_at="2020-01-01T00:00:00Z", valid_until="2099-01-01T00:00:00Z",
        )
        write_json(approval_file, approvals)
        manifest = json.loads(manifest_file.read_text())
        manifest.update(bundle_id=bundle_id, validity={
            "valid_from": "2020-01-01T00:00:00Z", "valid_until": "2099-01-01T00:00:00Z",
        })
        manifest["policy_ref"].update(policy_version=version, sha256=digest(policy_file))
        for row in manifest["files"]:
            source = path / row["path"]
            row.update(sha256=digest(source), bytes=source.stat().st_size)
        write_json(manifest_file, manifest)

    def _revocations(self, entries):
        write_json(self.revocations, {"schema_version": "runtime-mvp-revocations/1.0", "revoked": entries})

    def _script(self, name, *args, check=False):
        return subprocess.run(
            [sys.executable, "-B", str(TOOLS / name), *map(str, args)],
            capture_output=True, text=True, timeout=10, check=check,
        )

    def _run(self, candidate=None):
        completed = self._script(
            "rehearse_gateway_release.py", "--rollback-bundle", self.retained,
            "--candidate-bundle", candidate or self.candidate, "--revocations", self.revocations,
            "--journal-backup", self.backup, "--staging", self.staging,
        )
        self.assertNotIn(str(self.root), completed.stdout)
        return completed.returncode, json.loads(completed.stdout)

    def test_real_policy_checks_and_journal_restore_leave_inputs_identical(self):
        original = {item: digest(item) for item in self.root.rglob("*") if item.is_file()}
        code, result = self._run()
        self.assertEqual(code, 0)
        self.assertEqual(result["state"], "staged")
        self.assertEqual(result["journal_count"], 1)
        self.assertEqual((self.staging / "gateway_records.jsonl").read_bytes(), self.record)
        self.assertEqual({item: digest(item) for item in original}, original)

    def test_revoked_retained_policy_prevents_staging(self):
        self._revocations([{
            "policy_id": "local-policy-001", "policy_version": "3",
            "sha256": digest(self.retained / "runtime-policy.json"),
            "revoked_at": "2025-01-01T00:00:00Z", "reason": "synthetic",
        }])
        self.assertEqual(self._run(), (1, {
            "state": "blocked", "rollback_policy": "POLICY_REVOKED", "candidate_policy": "OK",
        }))
        self.assertFalse(self.staging.exists())

    def test_corrupt_journal_or_candidate_blocks_rehearsal(self):
        (self.backup / "gateway_records.jsonl").write_text("changed")
        self.assertEqual(self._run(), (1, {"state": "blocked", "check": "journal_restore"}))
        self.assertFalse(self.staging.exists())
        (self.candidate / "policy-approvals.json").write_text("{}")
        self.assertEqual(self._run(), (1, {"state": "blocked", "check": "candidate_bundle"}))
        self.assertFalse(self.staging.exists())

    def test_image_only_upgrade_can_reuse_same_immutable_bundle(self):
        code, result = self._run(candidate=self.retained)
        self.assertEqual(code, 0)
        self.assertEqual(result["rollback_bundle_sha256"], result["candidate_bundle_sha256"])

    def test_same_bundle_id_with_different_content_is_blocked(self):
        manifest = self.candidate / "bundle.json"
        document = json.loads(manifest.read_text())
        document["bundle_id"] = "retained"
        write_json(manifest, document)
        self.assertEqual(self._run(), (1, {"state": "blocked", "check": "bundle_pair"}))
        self.assertFalse(self.staging.exists())
