"""Collect the retained exit journal from a separately bound surviving observer."""

from pathlib import Path
import base64

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_binding import validate_container_binding, verify_owned_pod
from guard.runtime.kubernetes_http import KubernetesBindingError, KubernetesHTTP

from .native_b.startup_exit import startup_exit_collection_contract


def collect_obs02_exit(env, target, observer, config, receipt, *, runner=None):
    """Observe the selected worker. External test control still owns the exit."""
    recipe = startup_exit_collection_contract(config, receipt)
    watch = config["watch"]
    transport = KubernetesHTTP(target, env, duration=180, runner=runner)
    binding = sha256_hex(canonical_json(transport.binding))
    if (type(observer) is not dict or receipt["version"] != env.engine.version
            or watch["environment_sha256"] != env.ref().sha256 or watch["target_sha256"] != transport.target_sha256
            or watch["binding_sha256"] != binding):
        raise ValueError("SGLANG_OBS02_EXIT_SCOPE_CHANGED")
    helper = Path(__file__).with_name("req08_start_control.py").read_text(encoding="utf-8")
    source = _observer_program(recipe, helper)
    transport._verify(require_ready=False)
    verify_surviving_observer(transport, observer)
    result = transport._call(["--namespace=" + observer["namespace"], "exec", "-i", observer["pod"],
                              "--container=" + observer["container"], "--", "python3", "-I", "-S", "-c", source],
                             payload=recipe["stdin"], cap=6 * 1024**2, budget=watch["timeout_ms"] / 1000 + 15)
    verification_gap = False
    try:
        verify_surviving_observer(transport, observer)
    except KubernetesBindingError:
        verification_gap = True
    archived = base64.b64decode(result["original"], validate=True)
    packet = strict_json(archived, limit=recipe["stdout_limit_bytes"])
    if sha256_hex(archived) != result["original_sha256"]:
        raise ValueError("SGLANG_OBS02_EXIT_ORIGINAL_CHANGED")
    process_pin = sha256_hex(recipe["dependency_assets"]["guard_process_observation.py"])
    envelope = {"source_before_sha256": recipe["source_sha256"], "source_after_sha256": recipe["source_sha256"],
                "process_source_before_sha256": process_pin, "process_source_after_sha256": result["dependency_sha256"],
                "stdin_sha256": recipe["stdin_sha256"], "binding_before_sha256": binding,
                "binding_after_sha256": None if verification_gap else binding, "observer_before": result["observer_before"],
                "observer_after": result["observer_after"],
                "same_observer_executable_before_after": result["same_executable"],
                "packet": packet, "data_origin": "EXAMPLE",
                "transport_report": {"capture_complete": True, "collection_gap": verification_gap, "cleanup_errors": []}}
    review = recipe["project"](envelope)
    return {"schema": "guard-sglang-obs02-surviving-exit-collection/1", "original": archived,
            "original_sha256": result["original_sha256"], "envelope": envelope, "review": review}


def verify_surviving_observer(transport, observer):
    engine = transport.binding["engine"]
    validate_container_binding(observer)
    if (observer["namespace"] != engine["namespace"] or observer["namespace_uid"] != engine["namespace_uid"]
            or observer["node"] != engine["node"] or observer["container_id"] == engine["container_id"]):
        raise ValueError("SGLANG_OBS02_SURVIVING_OBSERVER_REQUIRED")
    namespace = transport._call(["get", "namespace", observer["namespace"], "-o", "json"])
    pod = transport._call(["--namespace=" + observer["namespace"], "get", "pod", observer["pod"], "-o", "json"])
    if (namespace.get("kind") != "Namespace" or namespace["metadata"].get("name") != observer["namespace"]
            or pod.get("kind") != "Pod"):
        raise KubernetesBindingError()
    verify_owned_pod(pod, namespace["metadata"], observer, transport.binding["run_id"], require_ready=False)


def _observer_program(recipe, helper):
    return (_OBSERVER.replace("__HELPER__", repr(helper)).replace("__SOURCE__", repr(recipe["source"]))
            .replace("__SOURCE_SHA__", repr(recipe["source_sha256"]))
            .replace("__STDIN_SHA__", repr(recipe["stdin_sha256"])))


_OBSERVER = r"""import base64,hashlib,json,os,sys,types
from pathlib import Path
source=__SOURCE__
sha=lambda raw:hashlib.sha256(raw).hexdigest()
body=sys.stdin.buffer.read(131073)
if not 0<len(body)<=131072 or sha(source)!=__SOURCE_SHA__ or sha(body)!=__STDIN_SHA__:raise ValueError()
helper={'__name__':'_obs02_context'}
exec(__HELPER__,helper)
mod=types.ModuleType('_sglang_owned_exit')
mod.__file__='/guard-lifecycle/guard_sglang_startup_exit_observation.py'
exec(compile(source,mod.__file__,'exec',dont_inherit=True,optimize=0),vars(mod))
before=helper['_context'](os.getpid())
exe=Path('/proc/self/exe')
def identity():
    attrs=exe.stat()
    return (attrs.st_dev,attrs.st_ino,attrs.st_ctime_ns)
first=identity()
packet=mod.observe(json.loads(body))
raw=mod._canonical(packet)
after=helper['_context'](os.getpid())
mod.process_dependency()
print(json.dumps({'original':base64.b64encode(raw).decode(),'original_sha256':sha(raw),
    'observer_before':before,'observer_after':after,'same_executable':first==identity(),
    'dependency_sha256':mod.PROCESS_SHA256}))
"""
