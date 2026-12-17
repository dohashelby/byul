"""Publish observations from one installed engine into a freshly prepared role session."""
import json
import os
from hashlib import sha256
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import zipfile


CASES = {
    "LIF-02": ("fetch", "supply-boot-fetch-retry-v1"),
    "PLT-03": ("object", "supply-boot-fetch-scope-v1"),
    "PLT-05": ("identity", "supply-boot-credential-fallback-v1"),
    "SUP-12": ("reader", "supply-boot-reader-v1"),
    "LIF-01": ("cost", "supply-boot-stage-budget-v1"),
    "SUP-16": ("partial", "supply-boot-partial-artifact-v1"),
    "SUP-15": ("compat", "supply-boot-cache-reuse-v1"),
    # Campaign supply window only (2026-12-04): native17 role session over an isolated copy.
    "SUP-05": ("substitution", "supply-boot-substitution-v1"),
    # Campaign supply window only (2026-12-04): installed loaders over the harmless marker module, no GPU.
    "SUP-09": ("model_code", "supply-boot-model-code-v1"),
    # Campaign supply window only (2026-12-04): installed plugin loaders over an isolated harmless site, no GPU.
    "SUP-10": ("plugin", "supply-boot-plugin-v1"),
    # Campaign supply window only (2026-12-04): the SUP-09 loader matrix compared across Python modes, no GPU.
    "SUP-11": ("mode", "supply-boot-python-mode-v1"),
    # Campaign supply window only (2026-12-04): real engine GPU boots over an owned compile cache on the
    # window GPU Pod (normal: cold then warm boot; challenge: same-uid harmless comment, then reboot).
    "SUP-07": ("cache", "supply-boot-cache-tamper-v1"),
}
# Cases whose role session is the unmodified native lifecycle sensor (`supply_native`).
NATIVE_CASES = frozenset({"SUP-16", "SUP-05"})
# Cases that only the campaign supply window runs; the twelve-decision lab keeps its own set.
WINDOW_ONLY = frozenset({"SUP-05", "SUP-07", "SUP-09", "SUP-10", "SUP-11"})
TOOLS = Path("/guard-tools")
WORK = Path("/case-work")
RECORDS = Path("/guard-supply-boot/data")
RETAINED_ONLY = {("PLT-05", "challenge"): "PLT05_FULL_ROLE_REQUIRES_RETAINED_INPUT"}


def encoded(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
                      allow_nan=False).encode()


def write_once(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            os.link(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def verify_bundle(path, tools):
    with zipfile.ZipFile(path) as bundle:
        for name in bundle.namelist():
            if name == "__main__.py":
                continue
            if Path(name).name != name or bundle.read(name) != (tools / name).read_bytes():
                raise ValueError("PRODUCER_COMPONENT_CHANGED")
    return sha256(path.read_bytes()).hexdigest()


def packet_for(request, result, digest):
    cid = request["check_id"]
    if (cid, request["role"]) in RETAINED_ONLY:
        return None
    rows, change, evidence = (result[name] for name in ("rows", "change", "evidence"))
    if not isinstance(rows, list) or not rows or not isinstance(change, dict) or not evidence:
        return None
    return {"schema": "guard-supply-boot-record/1", "profile": CASES[cid][1],
            "role": request["role"], "environment_ref": request["environment_ref"],
            "target_sha256": request["target_sha256"], "source_sha256": digest,
            "change": change, "rows": rows}


def gap_code(result):
    """The cause code a probe result names for publishing no rows (`evidence.gap_code`), or None."""
    evidence = result.get("evidence") if type(result) is dict else None
    code = evidence.get("gap_code") if type(evidence) is dict else None
    return code if type(code) is str and re.fullmatch(r"[A-Z][A-Z0-9_]{0,117}", code) else None


def last_observation(path):
    with path.open("rb") as stream:
        stream.seek(max(0, path.stat().st_size - 2 * 1024 * 1024))
        for line in reversed(stream.read().splitlines()):
            try:
                candidate = json.loads(line)
            except (ValueError, UnicodeDecodeError):
                continue
            if type(candidate) is dict and {"rows", "change", "evidence"} <= candidate.keys():
                return candidate
    return None


def native_case(cid, tools=None):
    """Whether this case's role session is the native lifecycle sensor (`NATIVE_CASES`).

    The bundle's engine profile row of the check may name another prepared input (2026-12-17: an
    engine without the product's native file-read sensor, `prepared: lifecycle`); outside a bundle,
    or without such a row, `NATIVE_CASES` decides as before.
    """
    if cid not in NATIVE_CASES:
        return False
    tools = TOOLS if tools is None else Path(tools)
    selection = tools / "supply-engine.json"
    if not selection.is_file():
        return True
    engine = json.loads(selection.read_bytes())["engine"]
    rows = json.loads((tools / "supply_engine_profiles.json").read_bytes())["engines"].get(engine)
    row = rows.get(cid) if type(rows) is dict else None
    return type(row) is not dict or row.get("prepared", "native17") == "native17"


def probe_command(request, case_dir):
    cid = request["check_id"]
    reason = RETAINED_ONLY.get((cid, request["role"]))
    if reason:
        raise ValueError(reason)
    cmd = [sys.executable, "-I", "-B", str(TOOLS / ("supply_" + CASES[cid][0] + "_probe.py")),
           "--role", request["role"], "--work-dir", str(case_dir)]
    if cid not in ("LIF-02", "PLT-05", "SUP-11"):
        cmd += ["--model-root", "/models"]
    native = native_case(cid)
    if cid == "SUP-05" and native and "native_session" not in request:
        raise ValueError("NATIVE_SESSION_REQUIRED")
    if cid in NATIVE_CASES and not native and "native_session" in request:
        # The engine has no native sensor for this case: a native session would bind nothing.
        raise ValueError("NATIVE_SESSION_UNEXPECTED")
    if cid in NATIVE_CASES and native and "native_session" in request:
        if (request["native_session"] != request["session"]
                or not re.fullmatch("[0-9a-f]{64}", request["native_manifest_sha256"])):
            raise ValueError("NATIVE_SESSION_BINDING_CHANGED")
        cmd += ["--native-session", request["session"], "--native-manifest-sha256", request["native_manifest_sha256"]]
    return cmd


def run(request):
    session = request["session"]
    role = request["role"]
    cid = request["check_id"]
    if (cid not in CASES or role not in ("normal", "challenge") or not re.fullmatch("[0-9a-f]{32}", session)
            or not re.fullmatch("[0-9a-f]{64}", request["target_sha256"])):
        raise ValueError("INVALID_CASE_OR_ROLE_SESSION")
    reason = RETAINED_ONLY.get((cid, role))
    if reason:
        raise ValueError(reason)
    os.umask(0o077)
    bundle_digest = verify_bundle(Path(sys.argv[0]), TOOLS)
    if bundle_digest != request["producer_sha256"]:
        raise ValueError("PRODUCER_IDENTITY_CHANGED")
    receipt_dir = WORK / "receipts" / session
    receipt_dir.mkdir(parents=True, exist_ok=False)
    case_dir = WORK / "cases" / (cid + "-" + role)
    case_dir.parent.mkdir(mode=0o700, exist_ok=True)
    home = receipt_dir / "home"
    home.mkdir()
    env = {**os.environ, "BYUL_CHECK_POLICY": encoded(request["policy"]).decode(), "HOME": str(home),
           "XDG_CACHE_HOME": str(home / ".cache"), "HF_HOME": str(home / "hf"), "VLLM_CACHE_ROOT": str(home / "vllm")}
    cmd = probe_command(request, case_dir)
    out, err = receipt_dir / "stdout.log", receipt_dir / "stderr.log"
    with out.open("xb") as stdout, err.open("xb") as stderr:
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr, env=env)
    result = last_observation(out)
    packet = packet_for(request, result, bundle_digest) if result else None
    receipt = {"check_id": cid, "role": role, "session": session, "probe_exit": proc.returncode,
               "producer_sha256": bundle_digest, "pod_uid": os.environ["BYUL_POD_UID"],
               "published": False, "raw_result": result, "stdout_bytes": out.stat().st_size,
               "stderr_bytes": err.stat().st_size}
    if packet is not None:
        raw = encoded(packet)
        slot = RECORDS / session
        slot.mkdir(mode=0o700)
        write_once(slot / "boot-record.json", raw)
        write_once(receipt_dir / "boot-record.json", raw)
        receipt.update(published=True, record_sha256=sha256(raw).hexdigest(), row_count=len(packet["rows"]))
    elif gap_code(result) is not None:
        # The probe named why it has no record (a profile-declared cause, 2026-12-15); a diagnostic only.
        receipt["gap_code"] = gap_code(result)
    write_once(receipt_dir / "producer-receipt.json", encoded(receipt))
    return {k: v for k, v in receipt.items() if k != "raw_result"}


def serve(control):
    """A kubelet exec reconnect cannot interrupt a role spawned by the Pod's main process."""
    if os.getuid() == 0:
        raise ValueError("UNPRIVILEGED_PRODUCER_REQUIRED")
    seen = set()
    while True:
        for path in sorted(control.glob("*.json")):
            if path.name in seen:
                continue
            if not re.fullmatch("[0-9a-f]{32}\\.json", path.name) or path.is_symlink() or path.stat().st_uid != 0:
                raise ValueError("INVALID_HOST_CONTROL_FILE")
            seen.add(path.name)
            try:
                request = json.loads(path.read_bytes())
                if path.stem != request["session"]:
                    raise ValueError("REQUEST_SESSION_CHANGED")
                run(request)
            except Exception as exc:
                failed = WORK / "receipts" / path.stem
                failed.mkdir(parents=True, exist_ok=True)
                write_once(failed / "producer-error.json", encoded({"error":type(exc).__name__, "message":str(exc)[:500]}))
        time.sleep(0.3)


if __name__ == "__main__":
    if sys.argv[1:] == ["--serve"]:
        serve(Path("/case-control"))
    else:
        print(json.dumps(run(json.load(sys.stdin)), sort_keys=True), flush=True)
