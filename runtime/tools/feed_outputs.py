"""Detect raw writer rotation before a live subprocess silently writes an old inode."""
from __future__ import annotations

import os
from pathlib import Path
import stat


class AppendTargets:
    """Follow only handles opened by this collector, after stopping their writers."""

    def __init__(self):
        self.sizes = {}

    @staticmethod
    def streams(children):
        seen = set()
        for child in children:
            for stream in (child.output, child.error):
                if id(stream) not in seen and getattr(stream, "byul_append_path", None) is not None:
                    seen.add(id(stream))
                    yield stream

    def changed(self, stream):
        try:
            opened = os.fstat(stream.fileno())
            current = Path(stream.byul_append_path).stat(follow_symlinks=False)
            if not stat.S_ISREG(current.st_mode):
                return "OutputUnavailable"
            if (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino):
                return "OutputRotated"
            previous = self.sizes.get(id(stream), opened.st_size)
            if opened.st_size < previous:
                return "OutputTruncated"
            self.sizes[id(stream)] = opened.st_size
        except (OSError, ValueError):
            return "OutputUnavailable"
        return None

    def failures(self, children):
        result = []
        for stream in self.streams(children):
            reason = self.changed(stream)
            if reason:
                result.append({"name": "collector_output", "error": reason,
                               "file": Path(stream.byul_append_path).name})
        return result

    def refresh(self, children, opener):
        # Caller has stopped and joined every prior subprocess/pump. Swap the
        # descriptor in place so scoped Tetragon topology changes keep using the
        # same live handle and the original ExitStack still owns its cleanup.
        for stream in self.streams(children):
            if self.changed(stream):
                stream.flush()
                with opener(Path(stream.byul_append_path)) as replacement:
                    os.dup2(replacement.fileno(), stream.fileno(), inheritable=False)
                self.sizes[id(stream)] = os.fstat(stream.fileno()).st_size
