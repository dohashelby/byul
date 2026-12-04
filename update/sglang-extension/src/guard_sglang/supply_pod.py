"""Read SUP-04 installation metadata from the selected SGLang workload."""

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_http import KubernetesBindingError, KubernetesHTTP

from .native_b.installation import installation_contract
from .native_pod_collection import _EXEC, _PodReaders
from .supply_study import supply_study_scope


_PROCESS_ASSET = b"""import hashlib,json,os,stat
from pathlib import Path
path=Path('/guard-lifecycle/guard_sglang_process_observation.py')
if any(p.is_symlink() for p in (path,*path.parents)): raise ValueError()
fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
with os.fdopen(fd,'rb') as stream:
    before=os.fstat(stream.fileno())
    raw=stream.read(32769)
    def stamp(st): return st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns
    if (not stat.S_ISREG(before.st_mode) or not 0<len(raw)<=32768 or len(raw)!=before.st_size
            or stamp(before)!=stamp(os.fstat(stream.fileno()))
            or stamp(before)!=stamp(path.stat(follow_symlinks=False))): raise ValueError()
print(json.dumps({'sha256':hashlib.sha256(raw).hexdigest()}))
"""


def collect_supply_inventory(store, plan_ref, side, target, config, *, duration=120, runner=None):
    """Return a bound candidate plus the exact bounded reader stdout."""
    plan, policy, env = supply_study_scope(store, plan_ref, side)
    if (type(target) is not dict or target.get("schema") != "guard-kubernetes-request-binding-target/1"
            or target.get("environment_ref") != env.ref().model_dump(mode="json")
            or type(config) is not dict or config.get("version") != env.engine.version
            or config.get("environment_sha256") != env.ref().sha256):
        raise ValueError("SGLANG_SUP04_TARGET_SCOPE_INVALID")
    recipe = installation_contract(config)
    transport = KubernetesHTTP(target, env, duration=duration, runner=runner)
    binding = sha256_hex(canonical_json(transport.binding))
    if config["target_sha256"] != transport.target_sha256 or config["binding_sha256"] != binding:
        raise ValueError("SGLANG_SUP04_TARGET_SCOPE_INVALID")
    readers = _SupplyReaders(transport, {"expected": {"binding_sha256": binding}})
    launch_before = readers.launch(target)
    digest_before = readers.process_source()
    if digest_before != recipe["dependency_asset"]["sha256"]:
        raise ValueError("SGLANG_SUP04_PROCESS_SOURCE_CHANGED")
    raw_capture = readers._read_exact(recipe["source"], recipe["stdin"], 30000, recipe["stdout_byte_limit"])
    raw = _complete_stdout(raw_capture, recipe["source"], recipe["stdin"])
    # Preserve incomplete evidence without deriving a package comparison if the
    # launch or target changed after the observed byte stream was acquired.
    envelope = None
    try:
        digest_after = readers.process_source()
        binding_after = readers.binding("installation_final")
        launch_after = readers.launch(target)
        report = readers.finish()
        if digest_after != digest_before or launch_after != launch_before:
            raise ValueError("SGLANG_SUP04_FINAL_SOURCE_OR_LAUNCH_CHANGED")
        checked_envelope = {
            "source_before_sha256": raw_capture["source_sha256"], "source_after_sha256": raw_capture["source_sha256"],
            "process_source_before_sha256": digest_before, "process_source_after_sha256": digest_after,
            "stdin_sha256": raw_capture["stdin_sha256"], "binding_before_sha256": raw_capture["binding_before_sha256"],
            "binding_after_sha256": binding_after, "packet": strict_json(raw, limit=recipe["stdout_byte_limit"]),
            "transport_report": report,
        }
        candidate = recipe["project"](checked_envelope, launch_argv_sha256=launch_before)
        envelope = checked_envelope
        status = "COLLECTED" if candidate["collection_usable"] else "INCOMPLETE"
    except (KeyError, TypeError, ValueError, KubernetesBindingError):
        candidate = None
        status = "FINAL_BINDING_OR_ORIGINAL_UNVERIFIED"
    return {
        "schema": "guard-sglang-selected-installation-collection/1", "status": status,
        "plan": plan.ref().model_dump(mode="json"), "policy": policy.ref().model_dump(mode="json"),
        "environment": env.ref().model_dump(mode="json"), "target_sha256": transport.target_sha256,
        "binding_sha256": binding, "attempt_sha256": config["attempt_sha256"], "version": env.engine.version,
        "source_sha256": recipe["source_sha256"], "stdin_sha256": recipe["stdin_sha256"],
        "raw_stdout": raw, "raw_stdout_sha256": sha256_hex(raw), "candidate": candidate,
        "installation_envelope": envelope, "launch_configuration_sha256": launch_before,
        "deployed_package_execution_verified": False, "whole_scope_complete": False,
    }


def _complete_stdout(receipt, source, stdin):
    if (receipt["exit_code"] != 0 or receipt["stdout_complete"] is not True
            or receipt["cleanup_complete"] is not True or receipt["source_sha256"] != sha256_hex(source)
            or receipt["stdin_sha256"] != sha256_hex(stdin)
            or receipt["binding_before_sha256"] != receipt["binding_after_sha256"]):
        raise ValueError("SGLANG_SUP04_TRANSPORT_UNVERIFIED")
    return receipt["stdout"]


class _SupplyReaders(_PodReaders):
    # Only this fixed reader accepts 1 MiB stdin and its base64 envelope.
    exec_script = _EXEC.replace("read(524289)", "read(2097153)")

    def process_source(self):
        capture = self._read_exact(_PROCESS_ASSET, b"", 5000, 1024)
        packet = strict_json(_complete_stdout(capture, _PROCESS_ASSET, b""), limit=1024)
        if type(packet) is not dict or set(packet) != {"sha256"}:
            raise ValueError("SGLANG_SUP04_PROCESS_SOURCE_CHANGED")
        return packet["sha256"]

    def launch(self, target):
        pods = self.transport._verify()
        selected = self.transport.binding["engine"]["container"]
        containers = [x for x in pods["engine"]["spec"]["containers"] if x.get("name") == selected]
        if len(containers) != 1:
            raise KubernetesBindingError()
        observed = containers[0]
        command, args = observed.get("command"), observed.get("args", [])
        if (type(command) is not list or not command or type(args) is not list
                or any(type(value) is not str for value in (*command, *args))
                or command != target.get("engine", {}).get("command")
                or args != target.get("comparison_config", {}).get("launch", {}).get("argv")):
            raise ValueError("SGLANG_SUP04_LAUNCH_CONFIGURATION_UNVERIFIED")
        return sha256_hex(canonical_json({"command": command, "args": args}))
