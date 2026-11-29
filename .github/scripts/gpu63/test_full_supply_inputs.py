from pathlib import Path
import tempfile
import unittest

from full_supply_inputs import ROLE_INPUTS_FILENAME, inventory


class SupplyInputInventoryTests(unittest.TestCase):
    def test_finds_final_and_checkpoint_role_inputs_from_the_producer(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            checkpoint = root / "before-model-boots"
            checkpoint.mkdir()
            self.assertEqual(ROLE_INPUTS_FILENAME, "role-inputs.toml")
            final = root / ROLE_INPUTS_FILENAME
            partial = checkpoint / ROLE_INPUTS_FILENAME
            legacy = root / "guard.toml"
            for path in (final, partial, legacy, root / "settings.toml"):
                path.write_bytes(b"[run_binding]\n")

            configs, receipt = inventory([root, checkpoint])

            self.assertEqual(configs, sorted([final, partial, legacy]))
            self.assertEqual(receipt["candidate_config_count"], 3)
