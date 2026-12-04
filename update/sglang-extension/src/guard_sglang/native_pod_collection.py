"""Read an already sealed SGLang observer from its exact owned Pod."""

from base64 import b64encode

from guard.adapters.engine_provider import get_provider
from guard.models import canonical_json, sha256_hex
from guard.runtime.kubernetes_http import KubernetesBindingError, KubernetesHTTP

from .field_preparation import prepared_scope
from .native_b.collector import collect_native_session

_COMPONENTS = {
    "LIF-01": "stages", "LIF-07": "stages", "OBS-02": "stages",
    "LIF-14": "profiler", "REQ-20": "graph", "SUP-07": "sup07", "SUP-12": "sup12",
}
_READER_NAMES = {
    "source_before": "source_inventory", "source_after": "source_inventory",
    "assets_before": "asset_inventory", "assets_after": "asset_inventory",
    "sealed_recordings": "frame",
}
_EXEC = """import base64,hashlib,io,json,os,sys,threading
limit=float(sys.argv[1])
if not 0 < limit <= 30:
    raise SystemExit(124)
timer=threading.Timer(limit,lambda:os._exit(124))
timer.daemon=True
timer.start()
msg=json.loads(sys.stdin.buffer.read(524289))
source=base64.b64decode(msg["source"],validate=True)
stdin=base64.b64decode(msg["stdin"],validate=True)
if hashlib.sha256(source).hexdigest()!=sys.argv[2] or hashlib.sha256(stdin).hexdigest()!=sys.argv[3]:
    raise SystemExit(125)
sys.stdin=io.TextIOWrapper(io.BytesIO(stdin),encoding="utf-8")
exec(compile(source,"guard-sglang-readonly","exec"),{"__name__":"__main__"})
"""


def collect_selected_native(store, plan_ref, side, check, target, receipt, *, limits,
                            duration=120, runner=None):
    """Use the existing owned-Pod identity checks and only packaged read recipes."""
    _, _, env = prepared_scope(store, plan_ref, side, (check,), supported=_COMPONENTS)
    if (type(target) is not dict or target.get("environment_ref") != env.ref().model_dump(mode="json")
            or target.get("schema") != "guard-kubernetes-request-binding-target/1"
            or type(receipt) is not dict or receipt.get("version") != env.engine.version):
        raise ValueError("SGLANG_NATIVE_POD_SELECTION_INVALID")
    transport = KubernetesHTTP(target, env, duration=duration, runner=runner)
    binding_sha = sha256_hex(canonical_json(transport.binding))
    recipe = get_provider("sglang").evidence_contract(
        "sglang_owned_target_capture", receipt, environment_ref=env.ref().model_dump(mode="json"),
        target_sha256=transport.target_sha256, binding_sha256=binding_sha,
        data_origin="EXAMPLE" if transport.process_observation_origin == "EXAMPLE" else "DECLARED",
    )
    if recipe["frame"]["component"] != _COMPONENTS[check]:
        raise ValueError("SGLANG_NATIVE_POD_SELECTION_INVALID")
    readers = _PodReaders(transport, recipe)
    return collect_native_session(recipe, limits=limits, inspect_binding=readers.binding,
                                  execute_readonly=readers.read, finish=readers.finish)


class _PodReaders:
    def __init__(self, transport, recipe):
        self.transport = transport
        self.recipe = recipe

    def binding(self, phase):
        self.transport._verify()
        return sha256_hex(canonical_json(self.transport.binding))

    def read(self, request):
        name = _READER_NAMES.get(request["stage"])
        if name is None:
            raise KubernetesBindingError()
        selected = self.recipe[name]
        source = selected["reader_source"].encode("utf-8")
        stdin = selected.get("stdin", b"")
        if (request["read_only"] is not True or request["source"] != source or request["stdin"] != stdin
                or request["expected_binding_sha256"] != self.recipe["expected"]["binding_sha256"]):
            raise KubernetesBindingError()
        before = self.binding("exec_before")
        if before != request["expected_binding_sha256"]:
            raise KubernetesBindingError()
        transport = self.transport
        engine = transport.binding["engine"]
        budget = min(request["timeout_ms"] / 1000, transport.deadline - transport.clock())
        if budget <= 0 or request["stdout_bytes_limit"] > 16 * 1024**2:
            raise KubernetesBindingError()
        stdout_limit = request["stdout_bytes_limit"]
        source_sha = sha256_hex(source)
        stdin_sha = sha256_hex(stdin)
        payload = canonical_json({"source": b64encode(source).decode(), "stdin": b64encode(stdin).decode()})
        cmd = [transport.binary, f"--context={transport.binding['context']}", f"--request-timeout={budget:.3f}s",
               f"--namespace={engine['namespace']}", "exec", "-i", engine["pod"],
               f"--container={engine['container']}", "--", "python3", "-I", "-S", "-c", _EXEC,
               f"{budget:.3f}", source_sha, stdin_sha]
        capture = transport.runner(cmd, timeout=budget, input_bytes=payload, env_extra={},
                                   max_stdout_bytes=stdout_limit, max_stderr_bytes=4096)
        after = self.binding("exec_after")
        status = capture["capture"]
        return {"source_sha256": source_sha, "stdin_sha256": stdin_sha, "binding_before_sha256": before,
                "binding_after_sha256": after, "exit_code": capture["returncode"],
                "stdout_complete": status["complete"], "stdout": capture["stdout_bytes"],
                "cleanup_complete": status["pipes_closed"] and "child_reap" not in status["read_errors"]}

    def finish(self):
        report = self.transport.report()
        cleanup = report.get("cleanup_errors", [])
        return {"capture_complete": not report["collection_gap"] and not cleanup,
                "collection_gap": bool(report["collection_gap"]), "cleanup_errors": cleanup}
