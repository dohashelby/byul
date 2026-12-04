"""Reuse the bounded CRI/attach consumer without issuing its legacy probes."""
from types import SimpleNamespace
import time

from guard.executors.kubernetes_log_integrity import KubernetesLogIntegrityExecutor
from guard.executors.log_integrity_parser import MAX_CAPTURE_BYTES


class OwnedLogWindow:
    _read = KubernetesLogIntegrityExecutor._read
    _stop_attach = KubernetesLogIntegrityExecutor._stop_attach

    def __init__(self, transport):
        self.transport, self._attach = transport, None
        self._source = {'alignment': {'aligned': False, 'reason': 'capture not reached'}}

    def start(self):
        if self._attach is not None: raise ValueError('LOG_WINDOW_ALREADY_STARTED')
        self._attach = self.transport.engine_attach(MAX_CAPTURE_BYTES)

    def finish(self, since, until, *, cri_only=False):
        try:
            return self._read(SimpleNamespace(cprobe=self.transport), since, until, time.monotonic() + 30,
                              cri_only=cri_only)
        finally:
            self.close()

    def close(self):
        return self._stop_attach()

    def report(self):
        return self._source
