"""Local engine HTTP, logging and temporary gateway lifecycle."""

from __future__ import annotations

import http.client
import json
import socket
import subprocess
import threading
import time
from typing import Any
from urllib.error import HTTPError
from urllib.request import Request, urlopen


class EngineProbe:
    def post(self, payload: bytes, port: int | None = None) -> tuple[int, str | None, bytes]:
        target_port = self.gateway_port if port is None else port
        url = f"http://{self.gateway_host}:{target_port}/v1/chat/completions"
        request = Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urlopen(request, timeout=300) as response:
                return response.status, response.headers.get("X-Request-ID"), response.read()
        except HTTPError as error:
            with error:
                return error.code, error.headers.get("X-Request-ID"), error.read()

    def get(self, path: str, port: int | None = None) -> dict[str, Any]:
        target_port = self.gateway_port if port is None else port
        with urlopen(f"http://{self.gateway_host}:{target_port}{path}", timeout=30) as response:
            return json.loads(response.read())

    def final(self, request_id: str, port: int | None = None) -> tuple[dict[str, Any], dict[str, Any] | None]:
        detail = self.get(f"/api/requests/{request_id}", port)
        finals = [item for item in detail["gateway_records"] if item.get("phase") == "final"]
        return detail, (finals[-1] if finals else None)

    def collector(self, source: str, port: int | None = None) -> dict[str, Any]:
        return next(item for item in self.get("/api/collectors", port)["collectors"] if item["source"] == source)

    def vllm_metric(self, name: str) -> float:
        request = Request(f"{self.vllm}/metrics", headers={"Authorization": f"Bearer {self.key}"})
        with urlopen(request, timeout=30) as response:
            text = response.read().decode("utf-8")
        return sum(
            float(line.rsplit(" ", 1)[1])
            for line in text.splitlines()
            if line.startswith(name + "{") or line.startswith(name + " ")
        )

    def vllm_health(self) -> bool:
        try:
            with urlopen(f"{self.vllm}/health", timeout=5) as response:
                return response.status == 200
        except OSError:
            return False

    def vllm_logs_since(self, since: str) -> str:
        """Container logs without any line that could contain the API key."""

        completed = subprocess.run(
            ["docker", "logs", "--since", since, self.args.container],
            capture_output=True,
            text=True,
            check=False,
        )
        lines = (completed.stdout + completed.stderr).splitlines()
        return "\n".join(line for line in lines if "api_key" not in line.lower() and self.key not in line)

    @staticmethod
    def _received_log_present(logs: str, request_id: str | None) -> bool:
        return bool(request_id and f"Received request chatcmpl-{request_id}" in logs)

    @staticmethod
    def _aborted_log_present(logs: str, request_id: str | None) -> bool:
        return bool(request_id and f"Request chatcmpl-{request_id} aborted." in logs)

    def stream(
        self, payload: bytes, *, stop_after_first: bool = False, hold: threading.Event | None = None
    ) -> tuple[int, str | None, bytes, float | None, float | None]:
        connection = http.client.HTTPConnection(self.gateway_host, self.gateway_port, timeout=300)
        connection.request("POST", "/v1/chat/completions", body=payload, headers={"Content-Type": "application/json"})
        response = connection.getresponse()
        request_id = response.getheader("X-Request-ID")
        if response.status != 200:
            data = response.read()
            connection.close()
            return response.status, request_id, data, None, None
        started = time.monotonic()
        first_at: float | None = None
        data = b""
        while True:
            chunk = response.read1(1024)
            if not chunk:
                break
            if first_at is None:
                first_at = time.monotonic() - started
                if hold is not None:
                    hold.wait(300)
                if stop_after_first:
                    if connection.sock is not None:
                        connection.sock.close()
                    connection.close()
                    return 200, request_id, chunk, first_at, None
            data += chunk
        connection.close()
        return 200, request_id, data, first_at, time.monotonic() - started

    def _port_available(self, port: int) -> bool:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.bind((self.gateway_host, port))
        except OSError:
            return False
        return True
