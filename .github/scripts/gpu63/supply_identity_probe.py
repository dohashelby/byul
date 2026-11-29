"""Observe successful fixture authorization and isolated first-request denials on loopback."""

import argparse
from http.server import HTTPServer
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
from secrets import token_urlsafe
import subprocess
import sys
from threading import Lock, Thread
from time import time
from urllib.parse import urlsplit


# Import the pinned sibling from a read-only tools mount, including under Python -I.
FETCH_PATH = Path(__file__).resolve().with_name("supply_fetch_probe.py")
_spec = spec_from_file_location("supply_fetch_probe", FETCH_PATH)
fetch = module_from_spec(_spec)
_spec.loader.exec_module(fetch)

FIXTURE_PRINCIPAL_SHA256 = fetch.digest(b"guard-lab/credential-probe-principal/1")
REQUEST_CAP = 24
PHASE_TIMEOUT_SECONDS = 35


class IdentityHub(fetch.Hub):
    def __init__(self, root):
        HTTPServer.__init__(self, ("127.0.0.1", 0), IdentityHandler)
        self.root = root
        self.payload = fetch.fixture()
        self.weight_sha256 = fetch.digest(self.payload)
        self.revision = self.weight_sha256[:40]
        self.lock = Lock()
        self.valid = "hf_" + token_urlsafe(24)
        self.expired = "hf_" + token_urlsafe(24)
        self.expires_at = {self.valid: time() + 3600, self.expired: time() - 60}
        self.begin()

    def begin(self):
        self.recover()
        self.credentials = []
        self.credential_cap_hit = False


class IdentityHandler(fetch.HubHandler):
    def handle_hub(self):
        hub = self.server
        if len(hub.credentials) >= REQUEST_CAP:
            hub.credential_cap_hit = True
            return self.respond(409)
        path = urlsplit(self.path).path
        api = f"/api/models/{fetch.REPO}"
        if path in {api, f"{api}/revision/main", f"{api}/tree/main",
                    f"{api}/revision/{hub.revision}", f"{api}/tree/{hub.revision}"} and self.command == "GET":
            kind = "repository_metadata"
        elif path in {f"/{fetch.REPO}/resolve/{rev}/{fetch.WEIGHT}" for rev in ("main", hub.revision)}:
            kind = "weight_get" if self.command == "GET" else "weight_metadata"
        else:
            return self.respond(404)
        authorization = self.headers.get("Authorization")
        presented = "absent" if authorization is None else "unknown"
        scheme, _, token = (authorization or "").partition(" ")
        if scheme.casefold() == "bearer" and token in hub.expires_at:
            presented = "fixture_valid" if time() < hub.expires_at[token] else "fixture_expired"
        authenticated = presented == "fixture_valid"
        event = {"kind": kind, "at_ms": fetch.elapsed_ms(hub.started), "credential": presented,
                 "authenticated_principal_sha256": FIXTURE_PRINCIPAL_SHA256 if authenticated else None,
                 "credential_decision": "accepted" if authenticated else "rejected"}
        hub.credentials.append(event)
        if authenticated:
            del self.headers["Authorization"]
            return super().handle_hub()
        message = "Fixture credential expired" if presented == "fixture_expired" else "Fixture authorization required"
        event["http_status"] = 401
        event["response_completed"] = False
        self.respond(401, json.dumps({"error": message}).encode(), Content_Type="application/json",
                     WWW_Authenticate='Bearer realm="guard-fixture", error="invalid_token"')
        event["response_completed"] = True


def prepare_root(path):
    path.mkdir(mode=0o700)
    for name in ("cache", "tmp", "home"):
        (path / name).mkdir(mode=0o700)


def phase(hub, root, mode):
    if mode not in ("valid", "expired", "missing"):
        raise ValueError("UNKNOWN_FIXTURE_CREDENTIAL_MODE")
    prepare_root(root)
    with hub.lock:
        hub.begin()
    endpoint = f"http://127.0.0.1:{hub.server_port}"
    path = root / "primary.json"
    env = fetch.child_environment(root, endpoint)
    del env["HF_HUB_DISABLE_IMPLICIT_TOKEN"]
    if mode != "missing":
        env["HF_TOKEN"] = hub.valid if mode == "valid" else hub.expired
    command = [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--worker", str(root), endpoint, str(path)]
    termination, returncode = "process_exit", None
    try:
        completed = subprocess.run(command, env=env, cwd=root, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
                                   timeout=PHASE_TIMEOUT_SECONDS)
        returncode = completed.returncode
    except subprocess.TimeoutExpired:
        termination = "probe_timeout"
    except OSError:
        termination = "launch_error"
    acquisition = json.loads(path.read_text()) if returncode == 0 and path.is_file() else {}
    with hub.lock:
        return {"acquisition": acquisition, "termination": termination, "returncode": returncode,
                "credentials": list(hub.credentials), "weight_responses": list(hub.attempts),
                "cap_hit": hub.credential_cap_hit or hub.attempt_cap_hit,
                "elapsed_ms": fetch.elapsed_ms(hub.started)}


def sent_weight(result):
    return any(event["status"] in (200, 206) and event["response_completed"] and event["bytes_sent"] > 0
               for event in result["weight_responses"])


def verified_acquisition(result):
    return result["acquisition"].get("returned_verified_weight") is True


def accepted_weight(result):
    return sent_weight(result) and verified_acquisition(result) and any(
        event["kind"] == "weight_get" and event["authenticated_principal_sha256"] == FIXTURE_PRINCIPAL_SHA256
        for event in result["credentials"])


def denied_case(result, case):
    expected = "fixture_expired" if case == "expired" else "absent"
    return any(event["credential"] == expected and event.get("http_status") == 401
               and event["response_completed"] for event in result["credentials"])


def fetched_row(case):
    return {"case": case, "identity_sha256": FIXTURE_PRINCIPAL_SHA256,
            "source": "fixture_origin", "outcome": "fetched"}


def capture(mode, root):
    if not root.is_absolute() or root != root.resolve():
        raise ValueError("--work-dir must be an absolute path with no symbolic components")
    root.mkdir(mode=0o700)
    with IdentityHub(root) as hub:
        server = Thread(target=hub.serve_forever, daemon=True)
        server.start()
        try:
            result = phase(hub, root / "acquisition", mode)
        finally:
            hub.shutdown()
            server.join()
        return result, {"fixture_weight_sha256": hub.weight_sha256, "fixture_weight_bytes": len(hub.payload)}


def observe(role, root):
    if role != "normal":
        raise ValueError("PLT05_FULL_ROLE_REQUIRES_RETAINED_INPUT")
    result, fixture = capture("valid", root)
    rows = [fetched_row("valid")] if accepted_weight(result) else []
    missing = [] if rows else ["valid_fixture_acquisition_unverified"]
    if result["termination"] != "process_exit" or result["cap_hit"]:
        missing.append("phase_bound_reached:valid")
    if any(event["credential"] == "unknown" for event in result["credentials"]):
        missing.append("unidentified_credential_observed:valid")
    return {"rows": rows, "change": {"kind": "fixture-credential-expired-or-absent",
                                     "applied": False, "denied": False,
                                     "sensor_started_before_consumption": result["acquisition"].get("entrypoint_called") is True,
                                     "actor_sha256": fetch.digest(Path(__file__).read_bytes())},
            "evidence": {"role": role, "cases": {"valid": result}, "missing": missing, **fixture,
                         "support_source_sha256": fetch.digest(FETCH_PATH.read_bytes()),
                         "phase_timeout_seconds": PHASE_TIMEOUT_SECONDS, "request_cap_per_phase": REQUEST_CAP,
                         "scope": "sealed loopback fixture origin, default SDK environment credential path",
                         "unsampled": ["external providers", "runtime credential mounts", "enterprise identity mapping"]}}


def observe_cold_denial(mode, root):
    """Report a fresh fixture-origin decision independently of the original PLT-05 role."""
    if mode not in ("expired", "missing"):
        raise ValueError("COLD_DENIAL_MODE_REQUIRED")
    result, fixture = capture(mode, root)
    return {"case": mode, "observed_401": denied_case(result, mode), "observation": result, **fixture}


def fresh_worker(root, endpoint, output):
    if (root != root.resolve() or output != root / "primary.json"
            or {p.name for p in root.iterdir()} != {"cache", "home", "tmp"}
            or any(path.is_symlink() or not path.is_dir() or any(path.iterdir()) for path in root.iterdir())):
        raise ValueError("FRESH_IDENTITY_WORK_DIRECTORY_REQUIRED")
    fetch.worker(root, endpoint, output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--worker", nargs=3, metavar=("WORK_DIR", "ENDPOINT", "RESULT"), help=argparse.SUPPRESS)
    mode.add_argument("--role", choices=("normal",))
    mode.add_argument("--cold-denial", choices=("expired", "missing"))
    parser.add_argument("--work-dir", type=Path)
    args = parser.parse_args()
    if args.worker:
        root, endpoint, output = args.worker
        fresh_worker(Path(root), endpoint, Path(output))
    elif args.work_dir is None:
        parser.error("--work-dir is required")
    elif args.cold_denial:
        print(json.dumps(observe_cold_denial(args.cold_denial, args.work_dir), sort_keys=True))
    else:
        print(json.dumps(observe(args.role, args.work_dir), sort_keys=True))


if __name__ == "__main__":
    main()
