"""Run an isolated REQ-06 owner/other trial over the existing stored-response path."""

from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from copy import deepcopy
from dataclasses import dataclass, field
from pathlib import Path
import os
import re
import socket

from guard.adapters.vllm_file_read_sensor import dependency
from guard.core.execution_recipe import bind_recipe, validate_policy_time
from guard.core.select import select
from guard.executors.base import DraftArtifact, EvidenceDraft
from guard.models import DataOrigin, ExecStatus, Mode, Policy, Ref, canonical_json, new_id, sha256_hex, utcnow
from guard.models.checkdef import build_pack
from guard.runtime.bounded import strict_json
from guard.store import Store
from guard.store.packs import get_pack

from .catalog import RELEASES, validate_pack_scope
from .req03_deployment_preflight import _IMAGE, _approved_document
from .req03_private_probe import _check_ingress_inventory
from .req08_node_staging import _directory
from .seoul_site_resources import SeoulSiteResources, digest
from .selected_run import run_selected_pair
from .stored_http_wire import AUTH
from .stored_kubernetes_trial import StoredKubernetesTransport
from .stored_trial import _journal_root, _write_record, _run_owned_normal_trial
from .native_b.inventory import _source_subset_contract
from .native_c.sglang_serving_sources import source_profile


IMPL = "sglang-stored-seoul-site-v1"
PACK_ID = "PACK-SGLANG-STORED-SEOUL"
SITE_PROFILE = "sglang-seoul-owned-stored-response-v1"
_DEFINITION = "checks/REQ-06.yaml"
_LIVE = ContextVar("sglang_stored_seoul_site", default=None)
_NAMESPACES = {"candidate": "byul-sglang-stored-0523", "baseline": "byul-sglang-stored-0522"}
_LABEL = "guard.sglang.example/store-trial"
_SOURCE_PATHS = ("sglang/srt/entrypoints/http_server.py",
                 "sglang/srt/entrypoints/openai/serving_responses.py",
                 "sglang/srt/entrypoints/openai/protocol.py")

_ASSET_READER = r"""
import hashlib,json,os,re,stat,sys
from pathlib import Path
root=Path('/guard-lifecycle')
pins=json.loads(sys.stdin.buffer.read(65537))
if any(p.is_symlink() for p in (root,*root.parents)) or not 1<=len(pins)<=64:raise ValueError()
rows={}
for name,wanted in pins.items():
    if not re.fullmatch('[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,127}',name):raise ValueError()
    with os.fdopen(os.open(root/name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as stream:
        before=os.fstat(stream.fileno())
        body=stream.read(2*1024*1024+1)
        after=os.fstat(stream.fileno())
    identity=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    value=hashlib.sha256(body).hexdigest()
    if not stat.S_ISREG(before.st_mode) or not 0<len(body)<=2*1024*1024 or before.st_size!=len(body) or identity(before)!=identity(after) or value!=wanted:raise ValueError()
    rows[name]=value
with open('/proc/self/mountinfo','rb') as stream:
    mounts=[line.split()[:6] for line in stream.read(1024*1024+1).splitlines()]
selected=[fields for fields in mounts if len(fields)==6 and fields[4]==b'/guard-lifecycle']
if len(selected)!=1 or b'ro' not in selected[0][5].split(b','):raise ValueError()
print(json.dumps({'asset_sha256':rows,'mount_readonly':True}))
"""


def observe_stored_installation(sender, env, pins, preserve):
    transport = sender._route
    engine = transport.binding["engine"]
    prefix = ["--namespace=" + engine["namespace"], "exec"]
    python = [engine["pod"], "--container=" + engine["container"], "--", "python3", "-I", "-S", "-c"]
    profile = source_profile(env.engine.version)
    expected = {path: profile["sources"][path] for path in _SOURCE_PATHS}
    contract = _source_subset_contract(env.engine.version, expected, "req06")
    sender._verify()
    try:
        packet = transport._call([*prefix, *python, contract["reader_source"]], budget=30, cap=512*1024)
        preserve("req06-source-inventory", canonical_json(packet))
        asset_packet = transport._call([*prefix, "-i", *python, _ASSET_READER],
                                       payload=canonical_json(pins), budget=30, cap=64*1024)
        preserve("req06-asset-inventory", canonical_json(asset_packet))
    finally:
        sender._verify()
    checked = contract["analyze"](packet)["source_groups"]["req06"]
    if checked["source_bytes_match"] is not True or asset_packet != {"asset_sha256": pins, "mount_readonly": True}:
        raise ValueError("SGLANG_STORED_SITE_CURRENT_SOURCES_UNVERIFIED")
    return {"binding_sha256": digest(transport.binding),
            "source_comparison": {"source_bytes_match": True, "missing": [], "mismatched": [],
                                  "inventory_sha256": digest(packet)},
            "asset_comparison": {"asset_bytes_match": True, "asset_count": len(pins), "private_file_count": 0,
                                 "private_key_metadata_match": True, "mount_readonly": True,
                                 "native_producer_registered": False, "runtime_qualified": False,
                                 "inventory_sha256": digest(asset_packet)}}


@dataclass(frozen=True)
class StoredSubject:
    principal_sha256: str
    authorization: str = field(repr=False)


def _check_subjects(owner, other, identity_policy_sha256):
    if (not all(type(x) is StoredSubject and type(x.authorization) is str and AUTH.fullmatch(x.authorization)
                and re.fullmatch(r"[0-9a-f]{64}", x.principal_sha256) for x in (owner, other))
            or owner.principal_sha256 == other.principal_sha256 or owner.authorization == other.authorization
            or not re.fullmatch(r"[0-9a-f]{64}", identity_policy_sha256)):
        raise ValueError("SGLANG_STORED_SITE_TWO_APPROVED_SUBJECTS_REQUIRED")


def verify_stored_worker_assets(*, side, deployment, source, node):
    """Check the externally staged, pinned named-store assets on their worker."""
    if side not in RELEASES or socket.gethostname() != node or os.geteuid() != 0:
        raise ValueError("SGLANG_STORED_SITE_WORKER_STAGING_UNVERIFIED")
    meta, spec = deployment["metadata"], deployment["spec"]
    run, variant = meta["labels"]["guard.run"], meta["name"]
    if (meta["namespace"] != _NAMESPACES[side] or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,39}", run)
            or not re.fullmatch(r"sglang-store-[a-z0-9-]{1,40}", variant)):
        raise ValueError("SGLANG_STORED_SITE_WORKER_STAGING_UNVERIFIED")
    root = Path("/srv/serving/guard-env-s", run, variant)
    if not root.is_dir() or any(part.is_symlink() for part in (root, *root.parents)):
        raise ValueError("SGLANG_STORED_SITE_WORKER_STAGING_UNVERIFIED")
    expected = {"cache": "cache", "guard-sensor-assets": "assets", "guard-sensor-data": "data",
                "guard-profiler-traces": "traces"}
    paths = {v["name"]: v.get("hostPath") for v in spec["volumes"] if v["name"] in expected}
    if paths != {name: {"path": (root / child).as_posix(), "type": "Directory"} for name, child in expected.items()}:
        raise ValueError("SGLANG_STORED_SITE_WORKER_MOUNT_CHANGED")
    for name, pin in source.items():
        if not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}", name):
            raise ValueError("SGLANG_STORED_SITE_WORKER_ASSET_NAME_INVALID")
        dependency(root / "assets" / name, pin)
    for child in expected.values():
        _directory(root / child, spec["securityContext"]["runAsUser"], spec["securityContext"]["runAsGroup"])
    return {"pod_sha256": digest(deployment), "worker_assets_sha256": digest(source), "node": node}


def _load_side(side, item, env):
    doc = {name: _approved_document(item[name]) for name in ("pod", "probe", "probe_config", "network_policy")}
    namespace = _NAMESPACES[side]
    for name, kind in (("pod", "Pod"), ("probe", "Pod"), ("probe_config", "ConfigMap"),
                       ("network_policy", "NetworkPolicy")):
        if doc[name]["kind"] != kind or doc[name]["metadata"]["namespace"] != namespace:
            raise ValueError("SGLANG_STORED_SITE_MANIFEST_SCOPE_CHANGED")
    pod, probe = (doc[name] for name in ("pod", "probe"))
    engine, = pod["spec"]["containers"]
    probe_container, = probe["spec"]["containers"]
    variant = pod["metadata"]["name"]
    run = pod["metadata"]["labels"]["guard.run"]
    label = {_LABEL: variant}
    probe_labels = {_LABEL: variant, "guard.run": run, "guard.sglang.example/store-role": "probe"}
    secret, = [v["secret"] for v in pod["spec"]["volumes"] if v["name"] == "admin-key"]
    config, = [v["configMap"] for v in pod["spec"]["volumes"] if v["name"] == "probe-file"]
    ingress = {"podSelector": {"matchLabels": {**label, "guard.run": run},
                 "matchExpressions": [{"key": "guard.sglang.example/store-role", "operator": "DoesNotExist"}]},
               "policyTypes": ["Ingress"],
               "ingress": [{"from": [{"podSelector": {"matchLabels": probe_labels}}],
                            "ports": [{"port": 8000, "protocol": "TCP"}]}]}
    if (not re.fullmatch(r"sglang-store-[a-z0-9-]{1,40}", variant)
            or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,39}", run)
            or pod["metadata"]["labels"].get(_LABEL) != variant
            or "guard.sglang.example/store-role" in pod["metadata"]["labels"]
            or any(probe["metadata"]["labels"].get(k) != v for k, v in probe_labels.items())
            or pod["metadata"]["name"] == probe["metadata"]["name"]
            or engine["name"] != "engine" or engine["image"] != env.engine.image_digest
            or not _IMAGE.fullmatch(engine["image"]) or not _IMAGE.fullmatch(probe_container["image"])
            or [arg for arg in engine["args"] if arg.split("=")[0] == "--enable-response-store"] != ["--enable-response-store"]
            or pod["spec"].get("runtimeClassName") != "nvidia"
            or pod["spec"].get("restartPolicy") != "Never" or pod["spec"].get("serviceAccountName") != "default"
            or config["name"] != doc["probe_config"]["metadata"]["name"]
            or secret["secretName"] != item["secret_name"]
            or not re.fullmatch(r"byul-stored-admin-05(?:22|23)", item["secret_name"])
            or item["secret_name"] != "byul-stored-admin-" + namespace[-4:]
            or doc["network_policy"]["spec"] != ingress):
        raise ValueError("SGLANG_STORED_SITE_MANIFEST_SCOPE_CHANGED")
    for manifest in (probe, pod):
        spec = manifest["spec"]
        if (spec.get("automountServiceAccountToken") is not False or spec.get("hostNetwork", False) is not False
                or spec.get("initContainers") or spec.get("ephemeralContainers")
                or any(port.get("hostPort") or port.get("hostIP") for c in spec["containers"] for port in c.get("ports", ()))):
            raise ValueError("SGLANG_STORED_SITE_MANIFEST_SCOPE_CHANGED")
    return doc


class StoredSeoulOwner(SeoulSiteResources):
    """Own the bounded named resources of one store side at a time."""

    @contextmanager
    def activate(self, side, item, env, documents):
        doc = documents
        ns = self.namespace(_NAMESPACES[side], item["namespace_uid"])
        pod, probe = (doc[name] for name in ("pod", "probe"))
        run = pod["metadata"]["labels"]["guard.run"]
        namespace = ns["name"]
        _check_ingress_inventory(self._call(["--namespace=" + namespace, "get", "networkpolicies", "-o", "json"]),
                                 namespace, pod["metadata"]["labels"])
        stamp = self.stage_node(side=side, deployment=pod, source=item["worker_assets"], node=item["worker_node"])
        if stamp != {"pod_sha256": digest(pod), "worker_assets_sha256": digest(item["worker_assets"]),
                     "node": item["worker_node"]}:
            raise ValueError("SGLANG_STORED_SITE_WORKER_STAGING_UNVERIFIED")
        # Key bytes are passed only as create stdin and never to preserve().
        secret = {"apiVersion": "v1", "kind": "Secret", "type": "Opaque",
                  "metadata": {"name": item["secret_name"], "namespace": namespace},
                  "stringData": {item["engine_secret_key"]: item["engine_secret_value"]}}
        uids = {}
        try:
            with ExitStack() as stack:
                for name in ("probe_config", "network_policy"):
                    uids[name] = self.create_owned(doc[name], namespace=namespace, cleanup=stack)
                uids["secret"] = self.create_owned(secret, namespace=namespace, cleanup=stack)
                uids["probe"] = self.create_owned(probe, namespace=namespace, cleanup=stack)
                trusted = self.bound_probe(ns, probe, run=run, uid=uids["probe"])
                uids["pod"] = self.create_owned(pod, namespace=namespace, cleanup=stack)
                ready = self.ready_pod(namespace, pod["metadata"]["name"], uids["pod"], timeout=420)
                engine = self.pod_binding(ready, ns, "engine", run)
                configured, = ready["spec"]["containers"]
                if (engine["node"] != item["worker_node"]
                        or configured["args"] != pod["spec"]["containers"][0]["args"]
                        or configured.get("command") != pod["spec"]["containers"][0].get("command")):
                    raise ValueError("SGLANG_STORED_SITE_SELECTED_ENGINE_CHANGED")
                target = deepcopy(self.seeds[side])
                target["kubernetes"] = {"context": self.context, "run_id": run, "engine": engine, "probe": trusted}
                target["engine"]["trusted_url"] = f'http://{engine["pod_ip"]}:8000'
                if target.get("lab") is not False:
                    raise ValueError("SGLANG_STORED_SITE_TARGET_CHANGED")
                self.preserve(side=side, kind="req06-selected-target", raw=canonical_json(target))
                yield target
        finally:
            # A different generation does not establish absence of the approved scope.
            absent = {}
            for name in uids:
                document = secret if name == "secret" else doc[name]
                plural = {"Pod": "pods", "Secret": "secrets", "ConfigMap": "configmaps",
                          "NetworkPolicy": "networkpolicies"}[document["kind"]]
                absent[name] = self._selected_resource(plural, namespace, document["metadata"]["name"]) is None
            if uids:
                self.preserve(side=side, kind="req06-cleanup", raw=canonical_json({
                    "namespace": namespace, "owned_resource_uids": uids, "absent": absent,
                    "owned_pod_resources_removed": bool(absent) and all(absent.values()),
                    "worker_release_or_object_absence_independently_verified": False,
                }))
            if not all(absent.values()):
                raise ValueError("SGLANG_STORED_SITE_RESOURCE_REMAINS")


def _selection(store, plan_ref):
    plan = store.resolve(plan_ref)
    pack = get_pack(store, plan.inputs.pack)
    policy = store.resolve(plan.inputs.policy)
    envs = tuple(store.resolve(reference) for reference in plan.inputs.environments)
    if (plan.mode != Mode.update or len(envs) != 2
            or tuple((e.engine.name, e.engine.version) for e in envs) != tuple(("sglang", v) for v in RELEASES.values())
            or policy.pack != pack.ref() or plan.item("REQ-06").executor != "stored_responses"
            or {item.check_id for item in plan.items if item.selected} != {"REQ-06"}):
        raise ValueError("SGLANG_STORED_SITE_EXECUTOR_CHANGED")
    if pack.ref().id == PACK_ID:
        if not policy.source_document_sha256:
            raise ValueError("SGLANG_STORED_SITE_BASELINE_REQUIRED")
        raw = dependency(store.root / "artifacts" / policy.source_document_sha256, policy.source_document_sha256)
        parent = store.resolve(Ref.model_validate(strict_json(raw, limit=1024)))
        baseline = get_pack(store, parent.pack)
        validate_pack_scope(baseline)
        wanted, _ = _site_pack(store, baseline)
        if wanted.ref() != pack.ref() or policy.values != parent.values:
            raise ValueError("SGLANG_STORED_SITE_BASELINE_CHANGED")
    else:
        validate_pack_scope(pack)
    recipe = {"adapter": {"name": "sglang"}, "executors": {"stored_responses": IMPL},
              "sides": {side: {"stored_responses": {"environment_sha256": env.ref().sha256}}
                        for side, env in zip(RELEASES, envs, strict=True)}}
    return plan, pack, policy, envs, recipe


def _site_pack(store, baseline):
    # Reuse the exact original check and judge. Only the collection profile
    # changes because this executor binds an SGLang site, not a vLLM session.
    files = {f.path: dependency(store.root / "artifacts" / f.sha256, f.sha256)
             for f in baseline.manifest.files_sha256}
    check = baseline.checks["REQ-06"].model_copy(update={"collection_profile": SITE_PROFILE})
    files[_DEFINITION] = canonical_json(check.model_dump(mode="json"))
    manifest = baseline.manifest.model_dump(mode="json")
    manifest.update(pack_id=PACK_ID, revision=1, engines=["sglang"], review={"status": "DRAFT"},
                    files_sha256=[{"path": path, "sha256": sha256_hex(raw)} for path, raw in files.items()])
    return build_pack(manifest, files, source="store"), files


def prepare_req06_seoul(store_path, plan_ref):
    store = Store(store_path)
    plan, pack, policy, envs, recipe = _selection(store, plan_ref)
    if pack.ref().id != PACK_ID:
        private, files = _site_pack(store, pack)
        original = store.put_artifact(canonical_json(policy.ref().model_dump(mode="json")))
        for raw in files.values():
            store.put_artifact(raw)
        store.put_artifact(canonical_json(private.manifest.model_dump(mode="json")))
        policy = Policy.model_validate({**policy.model_dump(mode="json"),
            "id": new_id("POL"), "revision": 1, "created_at": utcnow(), "pack": private.ref(),
            "status": "DRAFT", "confirmed_by": None, "confirmed_at": None,
            "source_document_sha256": original.sha256}).seal()
        store.put(policy)
        plan = select(private, envs, policy, mode=Mode.update)
    if plan.inputs.execution_recipe_sha256 is None:
        plan = plan.model_copy(update={"id": new_id("PLAN"), "revision": 1, "created_at": utcnow()})
    sealed = bind_recipe(plan, recipe, envs)
    store.put(sealed)
    return sealed.ref()


class StoredSiteExecutor:
    name = "stored_responses"
    version = "0.1.0+sglang-seoul-owned-site"

    def __init__(self, store, plan, side, owner, item, documents):
        self.store, self.plan, self.side, self.owner = store, plan, side, owner
        self.item, self.documents = item, documents

    def run(self, check, env, values, adapter, workdir):
        journal = _journal_root(self.item["journal_root"])
        item, label = self.item, self.side.value
        with self.owner.activate(label, item, env, self.documents) as target:
            target_sha = digest(target)
            owner, other = item["owner"], item["other"]
            policy = item["identity_policy_sha256"]
            # Credential/actor approval is selected independently, before activation.
            claim = item["credential_pins"]
            sender = StoredKubernetesTransport(target, env, authorization=owner.authorization,
                approval={"target_sha256": target_sha, "owner_principal_sha256": claim["owner_principal_sha256"],
                          "identity_policy_sha256": policy, "authorization_sha256": claim["owner_authorization_sha256"]},
                owner_principal_sha256=owner.principal_sha256, identity_policy_sha256=policy, runner=self.owner.runner)
            installed = observe_stored_installation(sender, env, item["worker_assets"],
                lambda kind, body: self.owner.preserve(side=label, kind=kind, raw=body))
            result = _run_owned_normal_trial(self.plan, self.store.resolve(self.plan.inputs.policy), env, label, journal_root=journal,
                send=sender, target=target, session=item["session"], variant_id=self.documents["pod"]["metadata"]["name"],
                owner_principal_sha256=owner.principal_sha256, identity_policy_sha256=policy,
                installed_assessment=installed, observed_at=utcnow().isoformat())
            raw, status = sender.read_other(authorization=other.authorization,
                approval={"target_sha256": target_sha, "other_principal_sha256": claim["other_principal_sha256"],
                          "identity_policy_sha256": policy, "authorization_sha256": claim["other_authorization_sha256"]},
                principal_sha256=other.principal_sha256)
            other_response = {"schema": "guard-sglang-stored-seoul-other-response/1",
                "http_status": status, "response_sha256": sha256_hex(raw), "response_bytes": len(raw),
                "same_approved_synthetic_object": True, "subject_authenticated": False,
                "object_authorization_verified": False, "target_sha256": target_sha}
            self.owner.preserve(side=label, kind="req06-other-response", raw=canonical_json(other_response))
        root = Path(workdir)
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        report = root / "stored-seoul-execution.json"
        _write_record(report, {"owner_trial": result, "other_read": other_response, "cleanup_completed": True,
                               "target_sha256": target_sha, "whole_check_verified": False})
        artifact = DraftArtifact(name=report.name, path=report, collector=self.version)
        capture_ref = result["originals"]["capture"]
        capture = strict_json(dependency(capture_ref["path"], capture_ref["sha256"]), limit=65536)
        artifacts = [artifact]
        for key in ("create_body", "get_body", "receipt", "proof"):
            reference = capture[key]
            original = dependency(reference["path"], reference["sha256"])
            path = root / ("req06-owner-" + key.replace("_", "-") + ".json")
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            with os.fdopen(os.open(path, flags, 0o600), "wb") as stream:
                stream.write(original)
            artifacts.append(DraftArtifact(name=path.name, path=path, collector=self.version))
        # The local capture has response bytes for the ordinary owner pair, and
        # bounded metadata for the second subject. Neither proves enforcement.
        return EvidenceDraft(status=ExecStatus.COMPLETED, data_origin=DataOrigin.EXAMPLE,
            normal_control={"attempted": True, "succeeded": True},
            challenges=[{"step": step, "attempted": False} for step in check.challenge_steps],
            observations={"stored_missing": {"value": ["independent_subject_authentication",
                "actual_same_request_worker_effect", "independent_cleanup_and_clock"], "collected": True},
                "stored_scope_complete": {"value": False, "collected": True}},
            artifacts=artifacts)


def stored_site_factory(config):
    current = _LIVE.get()
    if current is None or config.get("stored_responses") != current[0]:
        raise ValueError("SGLANG_STORED_SEOUL_SELECTED_SITE_REQUIRED")
    return current[1]


def run_req06_seoul(store_path, plan_ref, *, attempt_id, side_inputs, owner):
    if (type(owner) is not StoredSeoulOwner or set(side_inputs) != set(RELEASES)
            or type(attempt_id) is not str or not re.fullmatch(r"ATTEMPT-[A-Za-z0-9][A-Za-z0-9-]{0,87}", attempt_id)):
        raise ValueError("SGLANG_STORED_SEOUL_SITE_INPUT_REQUIRED")
    store = Store(store_path)
    plan, pack, policy, envs, recipe = _selection(store, plan_ref)
    if plan.inputs.execution_recipe_sha256 is None or pack.ref().id != PACK_ID:
        raise ValueError("SGLANG_STORED_SEOUL_PLAN_NOT_SEALED")
    bind_recipe(plan, recipe, envs)
    validate_policy_time(policy)
    prepared = {}
    for side, env in zip(RELEASES, envs, strict=True):
        item = side_inputs[side]
        _check_subjects(item["owner"], item["other"], item["identity_policy_sha256"])
        expected = {f"{role}_{key}": value for role in ("owner", "other")
                    for key, value in (("principal_sha256", item[role].principal_sha256),
                                       ("authorization_sha256", sha256_hex(item[role].authorization.encode("ascii"))))}
        asset_pins = item["worker_assets"]
        if (item["credential_pins"] != expected
                or type(asset_pins) is not dict or not 1 <= len(asset_pins) <= 64 or "combined-launch.py" not in asset_pins
                or not all(type(name) is str and re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}", name)
                           and type(pin) is str and re.fullmatch(r"[0-9a-f]{64}", pin) for name, pin in asset_pins.items())
                or type(item["engine_secret_key"]) is not str or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", item["engine_secret_key"])
                or type(item["engine_secret_value"]) is not str or not 0 < len(item["engine_secret_value"]) <= 4096):
            raise ValueError("SGLANG_STORED_SITE_PROTECTED_INPUTS_NOT_STAGED")
        _journal_root(item["journal_root"])
        prepared[side] = _load_side(side, item, env)

    @contextmanager
    def open_target(side, selected_plan, attempt):
        yield StoredSiteExecutor(store, plan, side, owner, side_inputs[side.value], prepared[side.value])

    @contextmanager
    def bind_executor(side, env, executor):
        token = _LIVE.set((recipe["sides"][side.value]["stored_responses"], executor))
        try:
            yield
        finally:
            _LIVE.reset(token)

    evidence, results, report = run_selected_pair(store, pack, plan, envs, recipe, attempt_id=attempt_id,
        attempt_suffix="req06-seoul", open_target=open_target, bind_executor=bind_executor)
    return {"schema": "guard-sglang-stored-seoul-site-report/1", "attempt_id": attempt_id,
            "evidence": [value.ref().model_dump(mode="json") for value in evidence],
            "results": [value.ref().model_dump(mode="json") for value in results],
            "report": report.model_dump(mode="json")}
