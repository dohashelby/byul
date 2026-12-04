"""SUP-03 role producer inside a GPU-less role Pod (2026-12-04 user decision "남은 PASS 경로 세 갈래를 연다").

Runs in the release image without the guard package. It waits for the front step's request
file, then, in this fresh CPU process, installs the unmodified supply-read observer
(`vllm_supply_read_callback.py`, copied beside this file) over the role's own copy of the
non-weight model files at /models, runs the installed loaders (vLLM config, Transformers
tokenizer, processor and generation config, which vLLM calls for these files) and writes
one role record (`byul-sup03-role-record/1`). It never loads weights, never boots the
engine on a GPU and never opens the network (offline env). After the record it idles until
the role namespace is removed, so its lab target stays readable.

The record carries this file's own SHA-256 (`probe_source_sha256`); guard collects the
challenge detection only for a registered SHA (`supply_scope_rules.REGISTERED_ROLE_PRODUCERS`,
empty until a GPU re-qualification run registers it).
"""
import hashlib
import json
import os
import sys
import time

ROOT = "/models"
REQUEST = "/case-work/role-request.json"
RECORD = "/case-work/role-record.json"
SCHEMA = "byul-sup03-role-record/1"
HASH_LIMIT = 64 * 1024 * 1024
MAX_ROWS = 2048


def own_sha256():
    with open(os.path.abspath(__file__), "rb") as stream:
        return hashlib.sha256(stream.read()).hexdigest()


def copy_inventory(root=None):
    """{relative: sha256} of every regular file of the role copy (bounded)."""
    root = ROOT if root is None else root
    out = {}
    for current, dirs, names in os.walk(root):
        dirs.sort()
        for name in sorted(names):
            path = os.path.join(current, name)
            if os.path.islink(path) or not os.path.isfile(path) or os.path.getsize(path) > HASH_LIMIT:
                continue
            with open(path, "rb") as stream:
                out[os.path.relpath(path, root)] = hashlib.sha256(stream.read()).hexdigest()
    return out


def loaders():
    """The installed loaders, each a (name, callable). Missing APIs fail the step (fail closed)."""
    def vllm_config():
        from vllm.transformers_utils.config import get_config
        get_config(ROOT, trust_remote_code=False)

    def tokenizer():
        from transformers import AutoTokenizer
        AutoTokenizer.from_pretrained(ROOT, trust_remote_code=False, local_files_only=True)

    def processor():
        from transformers import AutoProcessor
        AutoProcessor.from_pretrained(ROOT, trust_remote_code=False, local_files_only=True)

    def generation_config():
        from transformers import GenerationConfig
        GenerationConfig.from_pretrained(ROOT, local_files_only=True)

    return [("vllm_config", vllm_config), ("tokenizer", tokenizer), ("processor", processor),
            ("generation_config", generation_config)]


def run(request, *, observer_module, steps=None, watch=True, settle=2.0, install_hook=sys.addaudithook):
    # The copy inventory is hashed before any observer starts: its own reads must never look
    # like a loader read (the challenge would otherwise detect its own hashing).
    copy = copy_inventory()
    rows, gaps = [], set()
    sink = rows.append
    observer = observer_module.SupplyReadObserver([ROOT], sink=sink, process_sha256=hashlib.sha256(
        str(os.getpid()).encode()).hexdigest())
    watcher = None
    if watch:
        watcher = observer_module.SupplyWatcher([ROOT], sink=sink, process_sha256=observer.process_sha256)
        if not watcher.start():
            gaps.add("SUPPLY_INOTIFY_UNAVAILABLE")
    install_hook(observer.hook)  # permanent in this fresh role process
    results = []
    for name, step in (steps if steps is not None else loaders()):
        try:
            step()
            results.append({"name": name, "exit": 0})
        except BaseException as error:  # noqa: BLE001 - a failed step is recorded and fails the role closed
            results.append({"name": name, "exit": 1, "error": type(error).__name__})
    time.sleep(settle)  # let the inotify thread drain the queue
    gaps |= set(observer.gaps) | (set(watcher.gaps) if watcher is not None else set())
    kept = [row for row in rows if row.get("phase") in ("OPEN", "INOTIFY")][:MAX_ROWS]
    return {"schema": SCHEMA, "check_id": "SUP-03", "role": request["role"], "target_sha256": request["target_sha256"],
            "producer_sha256": request["producer_sha256"], "probe_source_sha256": own_sha256(),
            "session": request["session"], "copy": copy, "approved": request["approved"],
            "removed": request["removed"], "loaders": results,
            "rows": [{key: row.get(key) for key in ("phase", "root", "relative", "write", "regular", "size")} for row in kept],
            "hashes": {"model/" + relative: digest for relative, digest in copy.items()},
            "completeness": {"watched": watcher is not None and not watcher.gaps and "SUPPLY_INOTIFY_UNAVAILABLE" not in gaps,
                             "truncated": len(rows) > MAX_ROWS, "gaps": sorted(gaps)}}


def wait_request(path=REQUEST, timeout=1800):
    deadline = time.monotonic() + timeout
    while not os.path.exists(path):
        if time.monotonic() >= deadline:
            raise TimeoutError("SUP03_ROLE_REQUEST_TIMEOUT")
        time.sleep(1)
    with open(path, encoding="utf-8") as stream:
        request = json.load(stream)
    if (type(request) is not dict or set(request) != {"session", "role", "target_sha256", "producer_sha256", "approved",
                                                       "removed"} or request["role"] not in ("normal", "challenge")):
        raise ValueError("SUP03_ROLE_REQUEST_INVALID")
    return request


def main():
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import vllm_supply_read_callback as observer_module
    request = wait_request()
    record = run(request, observer_module=observer_module)
    temporary = RECORD + ".tmp"
    with open(temporary, "w", encoding="utf-8") as stream:
        json.dump(record, stream, sort_keys=True, separators=(",", ":"))
    os.replace(temporary, RECORD)
    while True:  # idle: the role target stays readable until the namespace is removed
        time.sleep(60)


if __name__ == "__main__":
    main()
