"""Owned closed-session handling: source checks only, never reopen a sink."""
import os
import stat


def _stamp(value):
    return (value.st_dev, value.st_ino, value.st_uid, value.st_mode, value.st_size,
            value.st_mtime_ns, value.st_ctime_ns)


def _directory(value):
    return (value.st_dev, value.st_ino, value.st_uid, value.st_mode)


def validate_marker(before, after, current, uid):
    if (not stat.S_ISREG(before.st_mode) or stat.S_IMODE(before.st_mode) != 0o600
            or before.st_uid != uid or before.st_size != 0
            or len({_stamp(value) for value in (before, after, current)}) != 1):
        raise ValueError('SGLANG_SEALED_SESSION_MARKER_UNVERIFIED')


def activate_source_only(base, config, config_sha):
    """Keep the checked import loader while retaining no request/native state."""
    parent = base.Observer

    class SourceOnlyObserver(parent):
        def active(self):
            return True  # Imports still require exact source/code qualification.

        def wrap(self, module, point, original):
            return original  # Never remove another delegate's existing wrapper.

        def emit(self, event, payload):
            pass

        def close(self):
            pass

    base._OBSERVER = SourceOnlyObserver(config, config_sha)
    base.SESSION_SEALED = True
    base.sys.meta_path.insert(0, base.Finder(base._OBSERVER))


def install_if_sealed(base, path):
    """False means absent marker, not failed verification; errors stay closed."""
    if (path != base.CONFIG_PATH or base._OBSERVER is not None
            or any(name in base.sys.modules for name in base.SOURCE_SHA)):
        raise ValueError('SGLANG_SEALED_SESSION_STARTUP_UNVERIFIED')
    context = base._context()
    config, config_sha = base.load_settings(path)
    directory = base._open_directory(config['output_dir'])
    fd = None
    try:
        owner = os.fstat(directory)
        if (not stat.S_ISDIR(owner.st_mode) or owner.st_uid != context['uid']
                or stat.S_IMODE(owner.st_mode) != 0o700):
            raise ValueError('SGLANG_SEALED_SESSION_DIRECTORY_UNVERIFIED')
        try:
            fd = os.open('SEALED', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        except FileNotFoundError:
            return False
        before = os.fstat(fd)
        if os.read(fd, 1) != b'':
            raise ValueError('SGLANG_SEALED_SESSION_MARKER_UNVERIFIED')
        validate_marker(before, os.fstat(fd), os.stat('SEALED', dir_fd=directory, follow_symlinks=False), context['uid'])
        reopened = base._open_directory(config['output_dir'])
        try:
            if len({_directory(value) for value in (owner, os.fstat(directory), os.fstat(reopened))}) != 1:
                raise ValueError('SGLANG_SEALED_SESSION_DIRECTORY_CHANGED')
        finally:
            os.close(reopened)
        activate_source_only(base, config, config_sha)
        return True
    finally:
        if fd is not None:
            os.close(fd)
        os.close(directory)


def install_observer(base, path):
    if install_if_sealed(base, path):
        return True
    if base.install(path, open_sink=True):
        base.SESSION_SEALED = False
        return True
    # A legitimate seal can race the native installation's marker check.
    return install_if_sealed(base, path)
