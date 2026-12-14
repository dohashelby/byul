"""Direct HTTP dispatch for an individually validated Kubernetes Pod."""

from dataclasses import dataclass, replace
from http.client import HTTPConnection
from ipaddress import ip_address
from typing import Callable

from serving_runtime.gateway.backend import BackendConfig, URLTarget
from serving_runtime.target.pod_routes import PodRoute


def direct_backend(backend: BackendConfig, route: PodRoute, port: int) -> BackendConfig:
    origin = backend.target
    address = route.address
    authority = f"[{address}]" if ":" in address else address
    target = URLTarget(
        origin.scheme, address, port, origin.path_prefix, f"{origin.scheme}://{authority}:{port}{origin.path_prefix}"
    )
    return replace(backend, target=target)


@dataclass(frozen=True)
class PodDispatch:
    backend: BackendConfig
    pod: PodRoute
    is_current: Callable[[PodRoute], bool]
    record_request_peer: Callable[[PodRoute], None]

    def verify_peer(self, connection: HTTPConnection) -> None:
        if connection.sock is None:
            raise OSError("direct upstream socket has no peer")
        try:
            host, port, *_ = connection.sock.getpeername()
            peer = ip_address(host)
        except ValueError as error:
            raise OSError("invalid direct upstream peer address") from error
        if str(peer) != self.pod.address or port != self.backend.target.port:
            raise OSError("upstream connection did not reach the selected Pod address")
        if not self.is_current(self.pod):
            raise OSError("selected Pod is no longer an approved route")

    def note_request_sent(self) -> None:
        """Record the verified destination after the request bytes were sent."""
        self.record_request_peer(self.pod)
