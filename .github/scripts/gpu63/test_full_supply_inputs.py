from pathlib import Path
import tempfile
import unittest

from full_supply_inputs import HandoffError, ROLE_INPUTS_FILENAME, inventory


class SupplyInputInventoryTests(unittest.TestCase):
    def test_finds_final_and_checkpoint_role_inputs_from_the_producer(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            checkpoint = root / "before-model-boots"
            checkpoint.mkdir()
            self.assertEqual(ROLE_INPUTS_FILENAME, "role-inputs.toml")
            final = root / ROLE_INPUTS_FILENAME
            partial = checkpoint / ROLE_INPUTS_FILENAME
            legacy = root / "guard.toml"
            for path in (final, partial, legacy, root / "settings.toml"):
                path.write_bytes(b"[run_binding]\n")
            record = checkpoint / "boot-record.json"
            record.write_bytes(b"{}")

            configs, receipt = inventory([root, checkpoint])

            self.assertEqual(configs, sorted([final, partial, legacy]))
            self.assertEqual(receipt["candidate_config_count"], 3)
            self.assertEqual(receipt["closed_record_files"], [str(record)])

    def test_inventory_rejects_linked_roots_and_ignores_linked_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            outer = Path(tmp).resolve()
            handoff, other = outer / "handoff", outer / "other"
            handoff.mkdir()
            other.mkdir()
            outside = other / ROLE_INPUTS_FILENAME
            outside.write_text("[run_binding]\n")
            (handoff / ROLE_INPUTS_FILENAME).symlink_to(outside)
            (handoff / "other").symlink_to(other, target_is_directory=True)
            alias = outer / "alias"
            alias.symlink_to(handoff, target_is_directory=True)
            configs, receipt = inventory([handoff])
            self.assertEqual(configs, [])
            self.assertFalse(receipt["closed_record_files"])
            self.assertEqual(inventory([])[1]["searched_roots"], [])
            with self.assertRaisesRegex(HandoffError, "SUPPLY_HANDOFF_ROOT_INVALID"):
                inventory([alias])
            handoff.chmod(0o777)
            with self.assertRaisesRegex(HandoffError, "SUPPLY_HANDOFF_ROOT_INVALID"):
                inventory([handoff])
            child = handoff / "owned-child"
            child.mkdir(mode=0o700)
            with self.assertRaisesRegex(HandoffError, "SUPPLY_HANDOFF_ROOT_INVALID"):
                inventory([child])
