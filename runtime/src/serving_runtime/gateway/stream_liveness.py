"""Opt-in downstream connection checks for streaming chat responses."""

from collections.abc import Callable
import errno
import socket
import threading
import time


_COMMENT = b": byul-liveness\n\n"


class ChatStreamLiveness:
    """Serialize quiet-period comments with the relay's complete SSE events."""

    def __init__(
        self,
        write_chunk: Callable[[bytes], None],
        downstream: socket.socket,
        upstream: socket.socket,
        interval_s: float,
        deadline_expired: Callable[[], bool],
    ) -> None:
        self._write_chunk = write_chunk
        self._downstream = downstream
        self._upstream = upstream
        self._interval_s = interval_s
        self._deadline_expired = deadline_expired
        self._stop = threading.Event()
        self._write_lock = threading.Lock()
        self._last_write = time.monotonic()
        self.error: OSError | None = None
        self._worker = threading.Thread(target=self._probe, name="chat-stream-liveness", daemon=True)

    def start(self) -> None:
        self._worker.start()

    def write(self, event: bytes, *, terminal: bool) -> None:
        with self._write_lock:
            if self.error is not None:
                raise self.error
            if terminal:
                self._stop.set()
            self._write_chunk(event)
            self._last_write = time.monotonic()

    def _probe(self) -> None:
        delay = self._interval_s
        while not self._stop.wait(min(delay, threading.TIMEOUT_MAX)):
            with self._write_lock:
                if self._stop.is_set() or self._deadline_expired():
                    return
                delay = self._interval_s - (time.monotonic() - self._last_write)
                if delay > 0:
                    continue
                try:
                    self._write_chunk(_COMMENT)
                except OSError as error:
                    # The owner can stop a blocked probe when an upstream result
                    # is already known. Its shutdown is not downstream evidence.
                    if not self._stop.is_set() and not self._deadline_expired():
                        self.error = error
                        # Wake the owning relay's blocked upstream read. It
                        # still owns and closes the upstream response objects.
                        try:
                            self._upstream.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
                    return
                self._last_write = time.monotonic()
                delay = self._interval_s

    def close(self) -> None:
        self._stop.set()
        if self._write_lock.acquire(blocking=False):
            self._write_lock.release()
        else:
            # The owner's writes run on this thread. A competing writer here
            # can only be a probe. Interrupt it before completing the request.
            try:
                self._downstream.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        self._worker.join()


class PendingChatReset:
    """Observe only a reported peer reset while waiting for upstream headers."""

    def __init__(
        self,
        downstream: socket.socket,
        upstream: socket.socket,
        interval_s: float,
        deadline_expired: Callable[[], bool],
    ) -> None:
        self._downstream = downstream
        self._upstream = upstream
        self._interval_s = min(interval_s, 0.1)
        self._deadline_expired = deadline_expired
        self._stop = threading.Event()
        self.reset = False
        self._worker = threading.Thread(target=self._watch, name="chat-pending-reset", daemon=True)

    def start(self) -> None:
        self._worker.start()

    def close(self) -> None:
        self._stop.set()
        self._worker.join()

    def _watch(self) -> None:
        try:
            while not self._stop.is_set() and not self._deadline_expired():
                # Kernel pending errors are available without reading or
                # writing the HTTP/TLS stream. EOF and FIN alone are ignored.
                error = self._downstream.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if error != 0:
                    if error == errno.ECONNRESET and not self._stop.is_set() and not self._deadline_expired():
                        self.reset = True
                        # The owner closes this request's upstream transport.
                        self._upstream.shutdown(socket.SHUT_RDWR)
                    return
                self._stop.wait(self._interval_s)
        except OSError:
            # A missing/closed descriptor provides no new peer evidence.
            pass
