"""Timeout handling for backend HTTP requests and response sockets."""

import socket
import threading
import time
from typing import Any, Callable


class DeadlineWatchdog:
    """Interrupt a backend connection at an absolute request deadline."""

    def __init__(
        self, connection: Any, deadline_at: float, *, connect_slots: threading.BoundedSemaphore | None = None
    ) -> None:
        self.connection = connection
        self._connect_slots = connect_slots
        self.deadline_at = deadline_at
        self.response: Any = None
        self._sockets: list[Any] = []
        self._lock = threading.Lock()
        self._active = True
        self._expired = False
        self._timer = threading.Timer(max(0, deadline_at - time.monotonic()), self._interrupt)
        self._timer.daemon = True

    def start(self, still_allowed: Callable[[], bool] | None = None) -> None:
        if still_allowed is not None:
            # Use the existing deadline thread even during a blocked header or body read.
            self._timer = threading.Timer(0, self._watch_access, args=(still_allowed,))
            self._timer.daemon = True
        self._timer.start()

    def _watch_access(self, still_allowed: Callable[[], bool]) -> None:
        while not self._timer.finished.wait(min(0.1, max(0, self.deadline_at - time.monotonic()))):
            if self.expired() or not still_allowed():
                self._interrupt()
                return

    def connect(self) -> None:
        """Bound DNS and TCP setup, when the connection exposes connect()."""

        connect = getattr(self.connection, "connect", None)
        if connect is None:
            return
        slots = self._connect_slots
        if slots is not None and not slots.acquire(timeout=max(0.0, self.deadline_at - time.monotonic())):
            self._interrupt()
            raise TimeoutError("backend connection capacity unavailable before request deadline")
        if self.expired():
            if slots is not None:
                slots.release()
            self._interrupt()
            raise TimeoutError("backend connection deadline exceeded")
        done = threading.Event()
        errors: list[BaseException] = []

        def establish() -> None:
            try:
                connect()
            except BaseException as error:
                errors.append(error)
            finally:
                try:
                    if self.expired():
                        try:
                            self.connection.close()
                        except OSError:
                            pass
                finally:
                    if slots is not None:
                        slots.release()
                    done.set()

        worker = threading.Thread(target=establish, daemon=True)
        try:
            worker.start()
        except BaseException:
            if slots is not None:
                slots.release()
            raise
        if not done.wait(max(0, self.deadline_at - time.monotonic())):
            self._interrupt()
            raise TimeoutError("backend connection deadline exceeded")
        if self.expired():
            raise TimeoutError("backend connection deadline exceeded")
        if errors:
            raise errors[0]

    def watch_response(self, response: Any) -> None:
        with self._lock:
            self.response = response

    def watch_socket(self, sock: Any) -> None:
        """Also interrupt a blocked downstream write at the same deadline."""
        if sock is None:
            return
        with self._lock:
            self._sockets.append(sock)

    def expired(self) -> bool:
        return self._expired or time.monotonic() >= self.deadline_at

    def cancel(self) -> None:
        with self._lock:
            self._active = False
            self._timer.cancel()

    def finish(self) -> bool:
        """Atomically cancel the watchdog and report whether the deadline passed."""

        with self._lock:
            expired = self._expired or time.monotonic() >= self.deadline_at
            self._active = False
            self._timer.cancel()
            return expired

    def _interrupt(self) -> None:
        with self._lock:
            if not self._active:
                return
            self._expired = True
            response = self.response
            connection = self.connection
            response_socket = getattr(getattr(getattr(response, "fp", None), "raw", None), "_sock", None)
            sockets = (getattr(connection, "sock", None), response_socket, *self._sockets)
            unique_sockets: list[Any] = []
            for sock in sockets:
                if sock is not None and all(sock is not prior for prior in unique_sockets):
                    unique_sockets.append(sock)
            for item in unique_sockets:
                try:
                    item.shutdown(socket.SHUT_RDWR)
                except (OSError, AttributeError):
                    pass
                try:
                    item.close()
                except (OSError, AttributeError):
                    pass
            try:
                connection.close()
            except (OSError, AttributeError):
                pass


def write_response_before(response: Any, deadline_at: float, write: Any) -> None:
    """Bound one buffered client delivery, including headers and body."""
    sock = getattr(response, "connection", None)
    remaining = deadline_at - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("response deadline exceeded")
    previous = sock.gettimeout() if sock is not None else None
    watchdog = DeadlineWatchdog(None, deadline_at)
    watchdog.watch_socket(sock)
    watchdog.start()
    try:
        set_response_timeout(sock, remaining)
        write()
        if watchdog.expired():
            raise TimeoutError("response deadline exceeded")
    finally:
        expired = watchdog.finish()
        if sock is not None and not expired:
            try:
                sock.settimeout(previous)
            except OSError:
                pass


def set_response_timeout(response_socket: Any, timeout: float) -> Any:
    """Keep the connection timeout when a detached response socket is closed."""

    if response_socket is None:
        return None
    try:
        response_socket.settimeout(max(0.001, timeout))
    except OSError:
        # HTTP/1.0 may leave a closed socket in fp.raw._sock after getresponse().
        # Buffered bytes remain readable under the connection's initial timeout.
        return None
    return response_socket
