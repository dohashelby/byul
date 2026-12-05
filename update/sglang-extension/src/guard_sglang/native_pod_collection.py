"""Read an already sealed SGLang observer from its exact owned Pod."""

from base64 import b64encode

from guard.adapters.engine_provider import get_provider
from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_http import KubernetesBindingError, KubernetesHTTP

from .field_preparation import prepared_scope
from .native_b.collector import collect_model_inputs, collect_native_session

_COMPONENTS = {
    "LIF-01": "stages", "LIF-07": "stages", "OBS-02": "stages",
    "LIF-14": "profiler", "REQ-20": "graph", "SUP-07": "sup07", "SUP-12": "sup12",
    "SUP-05": "supconsumption", "SUP-09": "supconsumption",
    "SUP-11": "supconsumption", "SUP-13": "supconsumption",
}
_READER_NAMES = {
    "source_before": "source_inventory", "source_after": "source_inventory",
    "assets_before": "asset_inventory", "assets_after": "asset_inventory",
    "sealed_recordings": "frame",
}
_MODEL_POLICY = {
    "SUP-03": ("allowed_template_sha256",), "SUP-05": (), "SUP-09": (),
    "SUP-11": (), "SUP-13": ("forbidden_template_attributes",),
}
_MODEL_MOUNT_SOURCE = """import json,os
fd=os.open("/models",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
try:
    st=os.fstat(fd)
    current=os.stat("/models",follow_symlinks=False)
    same_directory=(st.st_dev,st.st_ino)==(current.st_dev,current.st_ino)
    print(json.dumps({"readonly":bool(os.fstatvfs(fd).f_flag&os.ST_RDONLY) and same_directory,
                      "identity":[st.st_dev,st.st_ino]}))
finally:
    os.close(fd)
"""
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
                            duration=120, runner=None, retain_originals=False):
    """Read the selected Pod. SUP-05 callers may explicitly receive protected original bytes."""
    if type(retain_originals) is not bool or retain_originals and check != "SUP-05":
        raise ValueError("SGLANG_NATIVE_ORIGINAL_RETENTION_SELECTION_INVALID")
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
    component = recipe["frame"]["component"]
    if component != _COMPONENTS[check] and (check, component) != ("OBS-02", "termination"):
        raise ValueError("SGLANG_NATIVE_POD_SELECTION_INVALID")
    readers = _PodReaders(transport, recipe)
    return collect_native_session(recipe, limits=limits, inspect_binding=readers.binding,
                                  execute_readonly=readers.read, finish=readers.finish,
                                  **({"retain_originals": True} if retain_originals else {}))


def collect_selected_model_inputs(store, plan_ref, side, check, target, *, limits, declared_files=None,
                                  expected_arguments_sha256=None, duration=120, runner=None):
    """Read fixed model metadata only while the same model mount is read-only."""
    _, policy, env = prepared_scope(store, plan_ref, side, (check,), supported=_MODEL_POLICY)
    if (type(target) is not dict or target.get("environment_ref") != env.ref().model_dump(mode="json")
            or target.get("schema") != "guard-kubernetes-request-binding-target/1"):
        raise ValueError("SGLANG_NATIVE_POD_SELECTION_INVALID")
    transport = KubernetesHTTP(target, env, duration=duration, runner=runner)
    values = policy.values[check]
    model = get_provider("sglang").evidence_contract(
        "sglang_owned_model_input_recipe", version=env.engine.version, check_id=check,
        model_id=env.model.id, model_revision=env.model.revision,
        model_inventory_sha256=env.model.inventory_sha256, environment_ref=env.ref().model_dump(mode="json"),
        target_sha256=transport.target_sha256, binding_sha256=sha256_hex(canonical_json(transport.binding)),
        declared_files=declared_files, policy_values={name: values[name] for name in _MODEL_POLICY[check]},
        expected_arguments_sha256=expected_arguments_sha256,
    )
    readers = _ModelPodReaders(transport, model)
    return collect_model_inputs(model, limits=limits, inspect_binding=readers.binding,
                                inspect_model_mount=readers.mount, execute_readonly=readers.read,
                                finish=readers.finish)


class _PodReaders:
    exec_script = _EXEC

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
        return self._read_selected(request, selected)

    def _read_selected(self, request, selected):
        source = selected.get("reader_source", selected.get("source")).encode("utf-8")
        stdin = selected.get("stdin", b"")
        if (request["read_only"] is not True or request["source"] != source or request["stdin"] != stdin
                or request["expected_binding_sha256"] != self.recipe["expected"]["binding_sha256"]):
            raise KubernetesBindingError()
        return self._read_exact(source, stdin, request["timeout_ms"], request["stdout_bytes_limit"])

    def _read_exact(self, source, stdin, timeout_ms, stdout_limit):
        before = self.binding("exec_before")
        if before != self.recipe["expected"]["binding_sha256"]:
            raise KubernetesBindingError()
        transport = self.transport
        engine = transport.binding["engine"]
        budget = min(timeout_ms / 1000, transport.deadline - transport.clock())
        if budget <= 0 or stdout_limit > 16 * 1024**2:
            raise KubernetesBindingError()
        source_sha = sha256_hex(source)
        stdin_sha = sha256_hex(stdin)
        payload = canonical_json({"source": b64encode(source).decode(), "stdin": b64encode(stdin).decode()})
        cmd = [transport.binary, f"--context={transport.binding['context']}", f"--request-timeout={budget:.3f}s",
               f"--namespace={engine['namespace']}", "exec", "-i", engine["pod"],
               f"--container={engine['container']}", "--", "python3", "-I", "-S", "-c", self.exec_script,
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


class _ModelPodReaders(_PodReaders):
    mount_identity = None

    def read(self, request):
        stage = request["stage"]
        selected = self.recipe["readers"].get(stage.removeprefix("model_"))
        if not stage.startswith("model_") or selected is None:
            raise KubernetesBindingError()
        return self._read_selected(request, selected)

    def mount(self, phase):
        result = self._read_exact(_MODEL_MOUNT_SOURCE.encode(), b"", 5000, 1024)
        if (result["exit_code"] != 0 or not result["stdout_complete"] or not result["cleanup_complete"]
                or result["binding_before_sha256"] != result["binding_after_sha256"]):
            return False
        packet = strict_json(result["stdout"], limit=1024)
        if (type(packet) is not dict or set(packet) != {"readonly", "identity"} or packet["readonly"] is not True
                or type(packet["identity"]) is not list or len(packet["identity"]) != 2
                or any(type(value) is not int or value < 0 for value in packet["identity"])):
            return False
        if phase == "before":
            self.mount_identity = tuple(packet["identity"])
        return self.mount_identity == tuple(packet["identity"])
