"""The PLT-12 file reader is selected only for pinned SGLang releases."""

from guard_sglang.catalog import RELEASES
from guard_sglang.native_c.copy_action_files import selected_copy_action_file_factory
from guard_sglang.provider import contribution


def test_selected_copy_reader_provider_and_recipe():
    provider = contribution()
    for version in RELEASES.values():
        factory = provider.executor("required_event_record", "sglang-owned-copy-action-files-v1", version)
        assert factory is selected_copy_action_file_factory
        names = {path.name for path in provider.execution_recipe_files(factory)}
        assert "copy_action_files.py" in names
        assert "copy_action_originals.py" in names
        assert "copy_action_authority.py" in names
        assert "origin_authentication.py" in names
    assert provider.executor("required_event_record", "sglang-owned-copy-action-files-v1", "0.5.21") is None
    assert provider.executor("role_route", "sglang-owned-copy-action-files-v1", "0.5.23") is None
