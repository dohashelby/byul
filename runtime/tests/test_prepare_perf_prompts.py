import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from labtools.prepare_perf_prompts import prepare


class PreparePerfPromptsTests(TestCase):
    def test_selected_order_hash_and_first_turn_only(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "questions.jsonl"
            output = root / "prompts.json"
            raw = b'{"question_id":81,"turns":["first","follow-up"]}\n{"question_id":82,"turns":["second"]}\n'
            source.write_bytes(raw)
            digest = hashlib.sha256(raw).hexdigest()
            with self.assertRaisesRegex(ValueError, "mismatch"):
                prepare(source, "0" * 64, [82, 81], output)
            with self.assertRaisesRegex(ValueError, "missing"):
                prepare(source, digest, [83], output)
            receipt = prepare(source, digest, [82, 81], output)
            self.assertEqual(json.loads(output.read_bytes()), ["second", "first"])
            self.assertEqual(receipt["prompt_count"], 2)
            self.assertEqual(receipt["prompt_file_sha256"], hashlib.sha256(output.read_bytes()).hexdigest())
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                prepare(source, digest, [82], output)
