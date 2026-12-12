"""Private SGLang launch-side parser observer. Imported only by a selected boot."""

from importlib import import_module
import os
from pathlib import Path
import runpy
import select
import stat
import sys


def run_selected(argv, *, config, directory, finder, finder_type, profiler, sources, require_release=False):
    """Keep the benign rejection case on the native parser path only."""
    modules = {}
    for slot in ("probe", "process", "loader"):
        name = "obs02-parser-" + slot + ".py"
        modules[slot] = profiler._private_module("_guard_sglang_obs02_parser_" + slot, name, sources[name])
    source, process, loader = (modules[k] for k in ("probe", "process", "loader"))
    case = config["case"]
    if (source._argv_hash(argv) != config["expected_arguments_sha256"]
            or case not in ("normal_start", "configuration_parse_rejection")
            or finder not in sys.meta_path or any(name in sys.modules for name in config["sources"])):
        raise RuntimeError("SGLANG_OBS02_PARSER_PHASE_UNVERIFIED")
    if require_release:
        wait_for_release(config["preparation_sha256"])
    journal = _journal(directory)
    original_argv = sys.argv
    probe = selected = None

    def record(raw):
        if journal.write(raw) != len(raw):
            raise OSError("SGLANG_OBS02_PARSER_RECORD_SHORT")

    def registration(snapshot):
        if not probe.registration_preconditions(snapshot)["selected_parser_input_supported_candidate"]:
            raise RuntimeError("SGLANG_OBS02_PARSER_REGISTRATION_UNVERIFIED")

    def unexpected_return(_metadata):
        raise RuntimeError("SGLANG_OBS02_PARSER_REJECTION_UNEXPECTED_RETURN")

    try:
        rejection = case == "configuration_parse_rejection"
        probe = source.ParserSupportProbe(
            config, code_digest=loader.code_digest,
            context_reader=lambda: process.inspect_process(os.getpid())["context"],
            source_reader=profiler.verified_bytes, on_record=record,
            on_snapshot=registration if rejection else None,
            on_prepare_return=unexpected_return if rejection else None)
        delegate = probe.shared_delegate(loader)
        selected = finder_type([delegate, *finder.bases])
        sys.meta_path[sys.meta_path.index(finder)] = selected
        sys.argv = ["sglang.launch_server", *argv]
        if rejection:
            parser = import_module(source.SERVER)
            # Never invoke the launch module in this control case. Even an
            # unobserved parser return cannot proceed to server startup.
            parser.prepare_server_args(argv)
            unexpected_return(None)
        return runpy.run_module("sglang.launch_server", run_name="__main__", alter_sys=True)
    finally:
        sys.argv = original_argv
        if selected is not None and selected in sys.meta_path:
            sys.meta_path[sys.meta_path.index(selected)] = finder
        try:
            if probe is not None:
                probe.close()
            journal.flush()
            os.fsync(journal.fileno())
        finally:
            journal.close()


def wait_for_release(preparation_sha256):
    """Accept a one-use release token on the selected child's private pipe."""
    value = os.environ.pop("GUARD_SGLANG_OBS02_RELEASE_FD", "")
    if (sys.platform != "linux" or not value.isascii() or not value.isdecimal() or len(value) > 9
            or int(value) < 3 or type(preparation_sha256) is not str or len(preparation_sha256) != 64
            or any(char not in "0123456789abcdef" for char in preparation_sha256)):
        raise RuntimeError("SGLANG_OBS02_RELEASE_PIPE_UNVERIFIED")
    fd = int(value)
    try:
        info = os.fstat(fd)
        if not stat.S_ISFIFO(info.st_mode) or info.st_uid != os.geteuid():
            raise RuntimeError("SGLANG_OBS02_RELEASE_PIPE_UNVERIFIED")
        os.set_inheritable(fd, False)
        expected = preparation_sha256.encode("ascii") + b"\n"
        poll = select.poll()
        poll.register(fd, select.POLLIN | select.POLLHUP)
        buffer = bytearray()
        from time import monotonic

        deadline = monotonic() + 10
        while True:
            remaining = int((deadline - monotonic()) * 1000)
            if remaining <= 0 or not poll.poll(remaining):
                raise RuntimeError("SGLANG_OBS02_RELEASE_TIMEOUT")
            fragment = os.read(fd, len(expected) + 1 - len(buffer))
            if not fragment:
                if buffer != expected:
                    raise RuntimeError("SGLANG_OBS02_RELEASE_TOKEN_CHANGED")
                return
            buffer.extend(fragment)
            if not expected.startswith(buffer):
                raise RuntimeError("SGLANG_OBS02_RELEASE_TOKEN_CHANGED")
    finally:
        os.close(fd)


def _journal(directory):
    path = Path(directory)
    if sys.platform != "linux" or any(item.is_symlink() for item in path.parents):
        raise ValueError("SGLANG_OBS02_PARSER_PRIVATE_OUTPUT_UNAVAILABLE")
    folder = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(folder)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("SGLANG_OBS02_PARSER_PRIVATE_OUTPUT_UNAVAILABLE")
        fd = os.open("cli-support-original.jsonl", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=folder)
        return os.fdopen(fd, "wb", buffering=0)
    finally:
        os.close(folder)
