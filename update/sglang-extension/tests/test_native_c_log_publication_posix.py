"""Selected Linux effects; run separately, never treated as Windows coverage."""
import os
import stat
import pytest
from guard_sglang.native_c.log_collection import prepare_log_outputs, publish_log_original
from guard_sglang.native_c.log_file_reader import _path


def test_posix_new_original_is_private_and_final_link_is_not_followed(tmp_path):
    assert os.name == 'posix', 'SELECTED_LINUX_TEST_REQUIRES_POSIX'
    target = prepare_log_outputs(tmp_path, ['original.json'])['original.json']
    publish_log_original(target, b'EXAMPLE-original')
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    link = tmp_path / 'link.json'; link.symlink_to(target)
    with pytest.raises(ValueError, match='OUTPUT_NOT_FRESH'): publish_log_original(link, b'EXAMPLE-replacement')
    assert target.read_bytes() == b'EXAMPLE-original'


def test_posix_parent_link_and_fifo_are_rejected_before_source_open(tmp_path):
    assert os.name == 'posix', 'SELECTED_LINUX_TEST_REQUIRES_POSIX'
    directory = tmp_path / 'owned'; directory.mkdir()
    alias = tmp_path / 'alias'; alias.symlink_to(directory, target_is_directory=True)
    with pytest.raises(ValueError, match='OUTPUT_NOT_FRESH'): prepare_log_outputs(alias, ['new.json'])
    assert list(directory.iterdir()) == []
    fifo = tmp_path / 'fifo'; os.mkfifo(fifo)
    with pytest.raises(ValueError, match='REGULAR_ORIGINAL_REQUIRED'): _path(fifo)
