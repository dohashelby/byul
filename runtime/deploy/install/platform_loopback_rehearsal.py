"""Start the 6a platform and Gateway port-forward on the control node loopback."""

import argparse
from contextlib import contextmanager
from http.client import HTTPConnection, HTTPException
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time


def read_roles(path):
    with open(path, "rb", opener=lambda path, flags: os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)) as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError("Gateway role credential file must be private and owned")
        data = source.read(8193)
    if len(data) > 8192:
        raise ValueError("Gateway role credential file is oversized")
    roles = json.loads(data)
    viewer, exporter = (roles.get(role) for role in ("viewer", "evidence_exporter"))
    if viewer == exporter or any(not isinstance(token, str) or not token or
                                 any(not 33 <= ord(char) <= 126 for char in token)
                                 for token in (viewer, exporter)):
        raise ValueError("Gateway role credentials must be separate nonempty tokens")
    return viewer, exporter


def platform_environment(viewer, exporter, *, gateway_port, platform_port, accounts, state, web):
    return {
        **os.environ,
        "BYUL_PLATFORM_HOST": "127.0.0.1",
        "BYUL_PLATFORM_PORT": str(platform_port),
        "BYUL_LOGIN_DISABLED": "0",
        "BYUL_PROTECT_EVIDENCE_EXPORT": "1",
        "BYUL_ACCOUNTS_FILE": str(accounts),
        "PLATFORM_DATA_DIR": str(state),
        "BYUL_WEB_DIST": str(web),
        "RUNTIME_BASE_URL": f"http://127.0.0.1:{gateway_port}",
        "RUNTIME_VIEWER_TOKEN": viewer,
        "RUNTIME_EVIDENCE_EXPORT_TOKEN": exporter,
    }


@contextmanager
def child(command, **options):
    process = subprocess.Popen(command, **options)
    try:
        yield process
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def gateway_ready(process, port, token):
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline and process.poll() is None:
        connection = HTTPConnection("127.0.0.1", port, timeout=2)
        try:
            connection.request("GET", "/api/status", headers={"Authorization": "Bearer " + token})
            response = connection.getresponse()
            if response.status in (401, 403):
                raise RuntimeError("Gateway rejected viewer role credentials")
            if response.status == 200:
                status = json.loads(response.read(1024 * 1024))
                if isinstance(status.get("observation_session_id"), str):
                    return
        except (OSError, HTTPException):
            pass
        finally:
            connection.close()
        time.sleep(0.5)
    raise RuntimeError("Gateway loopback forwarding did not provide live status")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", required=True)
    parser.add_argument("--namespace", required=True)
    for flag in ("credentials", "accounts", "state", "web", "platform-python"):
        parser.add_argument("--" + flag, required=True, type=Path)
    parser.add_argument("--gateway-port", type=int, default=18080)
    parser.add_argument("--gateway-deployment", default=os.environ.get("BYUL_GATEWAY_DEPLOYMENT", "serving-gateway"))
    parser.add_argument("--gateway-remote-port", type=int, default=os.environ.get("BYUL_GATEWAY_PORT", "8080"))
    parser.add_argument("--platform-port", type=int, default=8700)
    args = parser.parse_args(argv)
    if not 1 <= args.gateway_remote_port <= 65535 or len(args.gateway_deployment) > 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", label) for label in args.gateway_deployment.split(".")
    ):
        parser.error("invalid Gateway deployment or remote port")
    if not all(1024 <= port <= 65535 for port in (args.gateway_port, args.platform_port)) or (
        args.gateway_port == args.platform_port
    ):
        parser.error("use two distinct unprivileged loopback ports")
    try:
        viewer, exporter = read_roles(args.credentials)
        if not args.accounts.is_file() or not args.state.is_dir() or not (args.web / "index.html").is_file():
            raise ValueError("6a requires provisioned accounts, state and built web assets")
        env = platform_environment(
            viewer, exporter, gateway_port=args.gateway_port, platform_port=args.platform_port,
            accounts=args.accounts, state=args.state, web=args.web,
        )
        forward = ["kubectl", "--context", args.context, "--namespace", args.namespace, "port-forward",
                   "--address", "127.0.0.1", "deployment/" + args.gateway_deployment,
                   f"{args.gateway_port}:{args.gateway_remote_port}"]
        with child(forward, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as gateway:
            gateway_ready(gateway, args.gateway_port, viewer)
            if gateway.poll() is not None:
                raise RuntimeError("Gateway port-forward exited before platform launch")
            with child([str(args.platform_python), "-B", "-m", "byul_platform.main"], env=env) as platform:
                while platform.poll() is None and gateway.poll() is None:
                    time.sleep(0.5)
                return platform.returncode if gateway.poll() is None else 1
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, TypeError, AttributeError, RuntimeError) as error:
        print(f"6a setup failed ({type(error).__name__})", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
