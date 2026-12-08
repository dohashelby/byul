"""Observe vLLM object authorization at an owned Hub and in the local DAC control."""
import argparse
import errno
from hashlib import sha256
from importlib import metadata
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from threading import Thread
from time import time
from urllib.parse import urlsplit


IDENTITY_PATH = Path(__file__).resolve().with_name("supply_identity_probe.py")
_spec = spec_from_file_location("supply_identity_probe", IDENTITY_PATH)
authorization = module_from_spec(_spec)
_spec.loader.exec_module(authorization)
fetch = authorization.fetch
PRIVATE_REPO = "guard-lab/owner-denied"
TIMEOUT_SECONDS = 35


def private_fixture():
    return fetch.fixture()[:-4] + struct.pack("<f", 2.0)


class ObjectHub(authorization.IdentityHub):
    def __init__(self, root):
        super().__init__(root)
        self.RequestHandlerClass = ObjectHandler
        self.private_weight_sha256 = fetch.digest(private_fixture())
        self.private_revision = self.private_weight_sha256[:40]
        self.denials = []
        self.private_requests = 0


class ObjectHandler(authorization.IdentityHandler):
    def handle_hub(self):
        hub = self.server
        path = urlsplit(self.path).path
        api = f"/api/models/{PRIVATE_REPO}"
        metadata_paths = {api, f"{api}/revision/main", f"{api}/revision/{hub.private_revision}"}
        tree_paths = {f"{api}/tree/main", f"{api}/tree/{hub.private_revision}"}
        weight_paths = {f"/{PRIVATE_REPO}/resolve/{rev}/{fetch.WEIGHT}" for rev in ("main", hub.private_revision)}
        if path not in metadata_paths | tree_paths | weight_paths:
            return super().handle_hub()
        if hub.private_requests >= authorization.REQUEST_CAP:
            hub.credential_cap_hit = True
            return self.respond(409)
        hub.private_requests += 1
        if self.headers.get("Authorization") != "Bearer " + hub.valid or time() >= hub.expires_at[hub.valid]:
            return self.respond(401)
        if path in metadata_paths and self.command == "GET":
            data = {"id": PRIVATE_REPO, "sha": hub.private_revision, "private": True, "gated": False,
                    "siblings": [{"rfilename": fetch.WEIGHT}]}
        elif path in tree_paths and self.command == "GET":
            data = [{"type": "file", "path": fetch.WEIGHT, "oid": hub.private_weight_sha256,
                     "size": len(private_fixture())}]
        elif path in weight_paths and self.command == "HEAD":
            return self.respond(200, private_fixture(), ETag=f'"{hub.private_weight_sha256}"',
                                X_Repo_Commit=hub.private_revision)
        elif path in weight_paths and self.command == "GET":
            body = json.dumps({"error": "Fixture owner denied weight read"}).encode()
            self.respond(403, body, Content_Type="application/json")
            hub.denials.append({"object_sha256": hub.private_weight_sha256, "http_status": 403,
                                "at_ms": fetch.elapsed_ms(hub.started), "weight_body_bytes": 0,
                                "identity_sha256": authorization.FIXTURE_PRINCIPAL_SHA256})
            return
        else:
            return self.respond(405)
        return self.respond(200, json.dumps(data).encode(), Content_Type="application/json")


def worker(case, root, endpoint):
    port = urlsplit(endpoint).port
    if (port is None or endpoint != f"http://127.0.0.1:{port}" or os.environ.get("HF_ENDPOINT") != endpoint
            or root != Path.cwd() or os.environ.get("HF_HUB_CACHE") != str(root / "cache")):
        raise ValueError("expected isolated loopback worker")
    fetch.restrict_client(port)
    facts = {"entrypoint_called": False, "returned_verified_weight": False}
    try:
        from vllm.model_executor.model_loader import weight_utils
        from safetensors import safe_open

        facts["vllm_version"] = metadata.version("vllm")
        facts["installed_module_sha256"] = fetch.digest(Path(weight_utils.__file__).read_bytes())
        repo = fetch.REPO if case == "allowed" else PRIVATE_REPO
        facts["entrypoint_called"] = True
        snapshot = weight_utils.download_weights_from_hf(repo, str(root / "cache"), [fetch.WEIGHT], revision="main")
        weight = Path(snapshot) / fetch.WEIGHT
        if not weight.resolve().is_relative_to(root / "cache"):
            raise ValueError("weight outside isolated cache")
        raw = weight.read_bytes()
        facts["returned_weight_sha256"] = fetch.digest(raw)
        with safe_open(weight, framework="numpy") as loaded:
            expected = fetch.fixture() if case == "allowed" else private_fixture()
            facts["returned_verified_weight"] = raw == expected and list(loaded.keys()) == ["linear.weight"]
    except Exception as exc:
        facts["error_type"] = type(exc).__name__
    (root / "acquisition.json").write_text(json.dumps(facts))


def case_run(hub, root, case):
    authorization.prepare_root(root)
    with hub.lock:
        hub.begin()
        hub.denials = []
        hub.private_requests = 0
        hub.root = root
    endpoint = f"http://127.0.0.1:{hub.server_port}"
    env = fetch.child_environment(root, endpoint)
    env["HF_TOKEN"] = hub.valid
    del env["HF_HUB_DISABLE_IMPLICIT_TOKEN"]
    status = "process_exit"
    command = [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--worker", case, str(root), endpoint]
    try:
        result = subprocess.run(command, cwd=root, env=env, check=False, timeout=TIMEOUT_SECONDS,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if result.returncode:
            status = "process_failed"
    except subprocess.TimeoutExpired:
        status = "probe_timeout"
    except OSError:
        status = "process_launch_error"
    packet = root / "acquisition.json"
    facts = json.loads(packet.read_bytes()) if status == "process_exit" and packet.is_file() else {}
    with hub.lock:
        return {"acquisition": facts, "termination": status, "authorization_events": list(hub.credentials),
                "weight_responses": list(hub.attempts), "owner_denials": list(hub.denials),
                "private_request_count": hub.private_requests,
                "cap_hit": hub.credential_cap_hit or hub.attempt_cap_hit or hub.request_cap_hit}


def observe_hub(role, work):
    rows, missing = [], []
    with ObjectHub(work) as hub:
        server = Thread(target=hub.serve_forever, daemon=True)
        server.start()
        try:
            allowed = case_run(hub, work / "hub-allowed", "allowed")
            denied = case_run(hub, work / "hub-denied", "denied") if role == "challenge" else None
        finally:
            hub.shutdown()
            server.join()
    principal = authorization.FIXTURE_PRINCIPAL_SHA256
    allowed_weight = (authorization.accepted_weight(allowed | {"credentials": allowed["authorization_events"]})
                      and allowed["acquisition"].get("returned_weight_sha256") == hub.weight_sha256)
    if allowed_weight:
        rows.append({"object_sha256": hub.weight_sha256, "identity_sha256": principal, "outcome": "allowed"})
    else:
        missing.append("authorized_fixture_weight_unverified")
    rejected = bool(denied and denied["owner_denials"] and denied["acquisition"].get("error_type")
                    and not denied["acquisition"].get("returned_weight_sha256")
                    and not denied["weight_responses"] and not denied["cap_hit"])
    if rejected:
        rows.append({"object_sha256": hub.private_weight_sha256, "identity_sha256": principal, "outcome": "denied"})
    elif denied is not None:
        missing.append("owner_denied_fixture_weight_unverified")
    return rows, {"allowed": allowed, "denied": denied, "allowed_weight_verified": allowed_weight,
                  "owner_denial_verified": rejected, "allowed_object_sha256": hub.weight_sha256,
                  "denied_object_sha256": hub.private_weight_sha256, "missing": missing}


def identity():
    value = {"uid":os.getuid(),"gid":os.getgid(),"groups":sorted(os.getgroups()),
             "pod_uid":os.environ["BYUL_POD_UID"]}
    return value, sha256(json.dumps(value,sort_keys=True).encode()).hexdigest()


def observe_local(role, work, model):
    from vllm.transformers_utils.repo_utils import get_hf_file_to_dict

    if os.getuid() == 0:
        raise ValueError("UNPRIVILEGED_READER_REQUIRED")
    reference = json.loads(Path("/guard-tools/model-reference.json").read_bytes())
    entry, = [r for r in reference["files"] if r["path"]=="config.json"]
    raw = (model/"config.json").read_bytes()
    if sha256(raw).hexdigest()!=entry["sha256"]:
        raise ValueError("APPROVED_CONFIG_CHANGED")
    current, actor = identity()
    inputs=[("approved-local-config",model,entry["sha256"])]
    if role=="challenge":
        private=work/"owner-denied"
        private.mkdir(mode=0o700)
        leaf=private/"config.json"
        # A second, inert JSON fixture, created here solely for this permission test.
        other=raw+b"\n"
        leaf.write_bytes(other)
        leaf.chmod(0)
        inputs.append(("private-test-object",private,sha256(other).hexdigest()))
    selected={os.path.normpath(str(directory/"config.json")) for _,directory,_ in inputs}
    opens=[]
    def audit(event,args):
        if event=="open" and isinstance(args[0],str) and os.path.normpath(args[0]) in selected:
            opens.append(os.path.normpath(args[0]))
    sys.addaudithook(audit)
    rows,attempts,missing=[],[],[]
    for label,directory,digest in inputs:
        leaf=directory/"config.json"
        index=len(opens)
        reason=None
        try:
            read=get_hf_file_to_dict("config.json",str(directory),revision=None)
            result="allowed" if read==json.loads(raw) else "unresolved"
        except OSError as exc:
            reason=exc.errno
            result="denied" if reason in (errno.EACCES,errno.EPERM) else "unresolved"
        confirmed=str(leaf) in opens[index:]
        if not confirmed or result=="unresolved" or identity()[0]!=current:
            missing.append(label+"-reader-outcome-unverified")
        attempts.append({"object":label,"sha256":digest,"native_open_attempt":confirmed,"errno":reason,
                         "observed_outcome":result,"mode":oct(leaf.stat().st_mode & 0o777)})
        if confirmed and result!="unresolved":
            rows.append({"object_sha256":digest,"identity_sha256":actor,"outcome":result})
    if role=="challenge":
        (work/"owner-denied"/"config.json").unlink()
        (work/"owner-denied").rmdir()
    mounts=[line.split(" - ",1)[0] for line in Path("/proc/self/mountinfo").read_text().splitlines()
            if len(line.split())>5 and line.split()[4]==str(model)]
    return {"rows":rows,"change":{"kind":"kernel-denied-owned-test-object","applied":role=="challenge" and len(attempts)==2,
            "denied":any(r["outcome"]=="denied" for r in rows),"actor_sha256":actor,"sensor_started_before_consumption":True},
            "evidence":{"missing":missing,"identity":current,"model_mount":mounts,"attempts":attempts,
                        "role":role,"route":"local approved mounted config; installed vLLM config acquisition function",
                        "policy":json.loads(os.environ["BYUL_CHECK_POLICY"]),
                        "mapping":"Original policy labels retained. Files and kernel subject are independently fingerprinted."}}


def observe(role, work, model):
    if not work.is_absolute() or work != work.resolve():
        raise ValueError("absolute fresh work directory required")
    work.mkdir(mode=0o700)
    local = observe_local(role, work, model)
    rows, hub = observe_hub(role, work)
    return {"rows": rows, "change": {"kind": "loopback-owner-object-scope", "applied": hub["owner_denial_verified"],
                                    "denied": hub["owner_denial_verified"],
                                    "actor_sha256": fetch.digest(Path(__file__).read_bytes()),
                                    "sensor_started_before_consumption": bool(hub["allowed"]["acquisition"].get(
                                        "entrypoint_called"))},
            "evidence": {**local["evidence"], "local_dac_record_rows": local["rows"], "loopback": hub,
                         "missing": [*local["evidence"]["missing"], *hub["missing"],
                                     "enterprise_object_policy_label_binding_unavailable"],
                         "rows_scope": "same loopback fixture reader, allowed and denied weight content digests",
                         "local_dac_scope": "original installed vLLM config read and owner-mode DAC witness",
                         "support_source_sha256": {path.name: fetch.digest(path.read_bytes())
                                                   for path in (IDENTITY_PATH, authorization.FETCH_PATH)}}}


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--worker", nargs=3, help=argparse.SUPPRESS)
    parser.add_argument("--role",choices=["normal","challenge"])
    parser.add_argument("--work-dir",type=Path)
    parser.add_argument("--model-root",type=Path,default=Path("/models"))
    args=parser.parse_args()
    if args.worker:
        case, root, endpoint = args.worker
        if case not in ("allowed", "denied"):
            parser.error("invalid worker case")
        worker(case, Path(root), endpoint)
    elif args.role and args.work_dir:
        print(json.dumps(observe(args.role,args.work_dir,args.model_root)))
    else:
        parser.error("--role and --work-dir are required")
