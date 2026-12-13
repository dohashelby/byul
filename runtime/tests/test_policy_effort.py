import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase

from labtools.policy_effort import record_effort


class PolicyEffortTests(TestCase):
    def test_active_time_excludes_pauses_and_uses_monotonic_elapsed(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / "release.json"
            proof = root / "candidate.json"
            output = root / "run.json"
            manifest.write_text("{}")
            proof.write_text("result")
            args = SimpleNamespace(
                release_manifest=manifest, result_evidence=proof, out=output,
                operator="participant-03", scenario="first-policy", familiarity="first-time",
            )
            actions = iter(("", "pause", "resume", "finish"))
            ticks = iter((11, 20, 25, 36))
            self.assertEqual(record_effort(args, read=lambda _: next(actions), monotonic=lambda: next(ticks)), "recorded")
            doc = json.loads(output.read_text())
            self.assertEqual((doc["elapsed_s"], doc["active_s"], doc["waiting_s"]), (25, 20, 5))
            self.assertEqual(doc["waiting_offsets_s"], [[9, 14]])
            self.assertEqual(len(doc["result_evidence_sha256"]), 64)
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                record_effort(args, read=lambda _: self.fail("must not replace a report"))

    def test_finishing_without_an_evidence_file_is_reported(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            args = SimpleNamespace(
                release_manifest=root / "release.json", result_evidence=root / "missing.json", out=root / "run.json",
                operator="reviewer-01", scenario="rollback", familiarity="experienced",
            )
            args.release_manifest.write_text("{}")
            actions = iter(("", "finish"))
            self.assertEqual(record_effort(args, read=lambda _: next(actions)), "evidence-unavailable")
            self.assertIsNone(json.loads(args.out.read_text())["result_evidence_sha256"])
