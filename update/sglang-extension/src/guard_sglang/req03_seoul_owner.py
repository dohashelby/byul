"""Operate only the approved REQ-03 Environment S deployment pair."""

import base64
from contextlib import ExitStack, contextmanager
from copy import deepcopy
from pathlib import Path, PurePosixPath
import os
import re

from guard.models import canonical_json, sha256_hex
from guard.runtime.kubernetes_binding import verify_owned_pod

from .req03_owned_startup import Req03OwnedStartup, _FILES, execute_req03_owned_startup
from .req03_private_probe import _check_ingress_inventory
from .req08_node_staging import _directory, _write
from .seoul_site_resources import SeoulSiteResources, digest


def stage_req03_held_node(*, role, deployment, mount, raw):
    """Use the existing worker staging privilege only for the two selected mounts."""
    if os.name != "posix" or os.geteuid() != 0 or role not in ("engine", "gateway"):
        raise ValueError("SGLANG_REQ03_HELD_NODE_STAGER_REQUIRED")
    spec = deployment["spec"]["template"]["spec"]
    wanted = "guard-sensor-data" if role == "engine" else "runtime-data"
    volume, = [entry for entry in spec["volumes"] if entry["name"] == wanted]
    owner, = [entry for entry in spec["containers"] if entry["name"] == role]
    security = spec["securityContext"]
    uid = owner.get("securityContext", {}).get("runAsUser", security["runAsUser"])
    gid = owner.get("securityContext", {}).get("runAsGroup", security["runAsGroup"])
    root = PurePosixPath(volume.get("hostPath", {}).get("path", ""))
    relative = root.parts
    allowed_root = (root == PurePosixPath("/srv/serving/runtime/data") if role == "gateway"
                    else relative[:4] == ("/", "srv", "serving", "guard-env-s")
                    and len(relative) in (6, 7) and root.name == "data"
                    and all(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", part) for part in relative[4:-1]))
    subpath = mount["subpath"]
    if (not allowed_root or type(raw) is not bytes or not 0 < len(raw) <= 262144
            or type(uid) is not int or uid <= 0 or type(gid) is not int or gid < 0
            or mount["uid"] != uid or mount["volume_name"] != wanted
            or sha256_hex(raw) != mount["program_sha256"]
            or not re.fullmatch("req03-" + role + "-[0-9a-f]{32}", subpath)):
        raise ValueError("SGLANG_REQ03_HELD_NODE_SCOPE_CHANGED")
    parent = Path(root)
    if not parent.is_dir() or any(part.is_symlink() for part in (parent, *parent.parents)):
        raise ValueError("SGLANG_REQ03_HELD_VOLUME_UNAVAILABLE")
    path = parent / subpath
    path.mkdir(mode=0o700)
    os.chown(path, uid, gid, follow_symlinks=False)
    _directory(path / "data", uid, gid)
    _write(path, "req03-held.py", raw, uid, gid)
    return {"deployment_sha256": digest(deployment), "mount": mount}


_STAGE_BOUND = _FILES + r"""
import base64
value=json.loads(sys.stdin.buffer.read(4*1024*1024+1))
standby=json.loads((root/'req03-standby.json').read_bytes())
if {k:standby[k] for k in value['ticket']}!=value['ticket']:raise ValueError()
if not 1<=len(value['assets'])<=64:raise ValueError()
assets={}
for name, encoded in value['assets'].items():
    if name.startswith(('req03-', '.')) or not re.fullmatch(r'[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}',name):raise ValueError()
    raw=base64.b64decode(encoded,validate=True)
    if not 0<len(raw)<=2*1024*1024:raise ValueError()
    assets[name]=raw
for name,raw in assets.items():write(name,raw)
print(json.dumps({name:hash_raw(raw) for name,raw in assets.items()}))
os.close(fd)
"""


class Req03SeoulOwner(SeoulSiteResources):
    """Concrete callbacks for the existing held-entrypoint campaign."""

    deployment_annotation = "guard.byul/req03-deployment-sha256"

    def __init__(self, *, site, **options):
        super().__init__(**options)
        if type(site) is not dict or set(site) != set(self.seeds):
            raise ValueError("SGLANG_REQ03_SEOUL_SITE_PINS_REQUIRED")
        self.site = site
        self._target = None

    def hooks(self):
        return Req03OwnedStartup(self.activate, self.stage_bound_assets, self.wait_ready, self.preserve, self.runner)

    def _verify_bound(self, binding, *, ready):
        meta = self.namespace(binding["namespace"], binding["namespace_uid"])
        pod = self._call(["--namespace=" + binding["namespace"], "get", "pod", binding["pod"], "-o", "json"])
        verify_owned_pod(pod, meta, binding, self._target["kubernetes"]["run_id"], require_ready=ready)

    def stage_bound_assets(self, *, side, role, binding, ticket, assets):
        if self._target is None or self._target["site_side"] != side or role not in ("engine", "gateway"):
            raise ValueError("SGLANG_REQ03_SITE_STAGE_NOT_ACTIVE")
        expected = self._target["kubernetes"]["engine"] if role == "engine" else self._target["kubernetes_routes"]["gateway"]
        if binding != expected or ticket["role"] != role:
            raise ValueError("SGLANG_REQ03_SITE_STAGE_TARGET_CHANGED")
        self._verify_bound(binding, ready=False)
        payload = {"ticket": ticket, "assets": {name: base64.b64encode(raw).decode("ascii")
                                               for name, raw in assets.items()}}
        if len(canonical_json(payload)) > 4 * 1024 * 1024:
            raise ValueError("SGLANG_REQ03_SITE_STAGE_TOO_LARGE")
        try:
            return self._call(["exec", "-i", binding["pod"], "--container=" + role,
                               "--", "python3", "-I", "-S", "-c", _STAGE_BOUND], value=payload, timeout=35)
        finally:
            self._verify_bound(binding, ready=False)

    def wait_ready(self, *, side, role, binding):
        if self._target is None or self._target["site_side"] != side or role not in ("engine", "gateway"):
            raise ValueError("SGLANG_REQ03_SITE_READINESS_TARGET_CHANGED")
        self._verify_bound(binding, ready=False)
        self.ready_pod(binding["namespace"], binding["pod"], binding["pod_uid"],
                       timeout=360 if role == "engine" else 180)
        self._verify_bound(binding, ready=True)

    def _verify_restored(self, side, pins):
        for role in ("engine", "gateway"):
            if digest(self._deployment(role)["spec"]) != pins[role]:
                raise ValueError("SGLANG_REQ03_SEOUL_WORKLOAD_NOT_RESTORED")
        if self._call(["get", "pods", "-l", "app=serving-engine", "-o", "json"])["items"]:
            self._call(["wait", "--for=delete", "pod", "-l", "app=serving-engine",
                        "--timeout=120s", "-o", "json"], timeout=125)
        if self._call(["get", "pods", "-l", "app=serving-engine", "-o", "json"])["items"]:
            raise ValueError("SGLANG_REQ03_SEOUL_ENGINE_PODS_NOT_CLEARED")
        self._call(["wait", "deployment/serving-gateway", "--for=condition=Available",
                    "--timeout=180s", "-o", "json"], timeout=185)
        if digest(self._deployment("gateway")["spec"]) != pins["gateway"]:
            raise ValueError("SGLANG_REQ03_SEOUL_WORKLOAD_NOT_RESTORED")
        self.preserve(side=side, kind="req03-restoration", raw=canonical_json({"spec_sha256": pins}))

    @contextmanager
    def activate(self, *, side, held_programs, manifests, preparation):
        if self._target is not None or set(manifests) != {"probe", "engine", "gateway", "gateway_network_policy"}:
            raise ValueError("SGLANG_REQ03_SEOUL_PRIVATE_WORKLOADS_REQUIRED")
        site, seed = self.site[side], deepcopy(self.seeds[side])
        ns = self._namespace()["metadata"]
        probe = manifests["probe"]
        ext = self.namespace(probe["metadata"]["namespace"], site["external_namespace_uid"])
        bind = seed["kubernetes"]
        run = bind["run_id"]
        pins = site["original_specs"]
        labels = {**manifests["gateway"]["spec"]["template"]["metadata"]["labels"], "guard.run": run}
        _check_ingress_inventory(self._call(["get", "networkpolicies", "-o", "json"]), ns["name"], labels)
        if (seed["lab"] is not True or bind["context"] != self.context
                or probe["metadata"]["labels"].get("guard.run") != run
                or set(pins) != {"engine", "gateway"}):
            raise ValueError("SGLANG_REQ03_SEOUL_SCOPE_CHANGED")
        trusted = bind["probe"]
        trusted_doc = self._call(["get", "pod", trusted["pod"], "-o", "json"])
        verify_owned_pod(trusted_doc, ns, trusted, run)
        workloads = {}
        for role in ("engine", "gateway"):
            requested = deepcopy(manifests[role])
            previous = self._deployment(role)
            if (digest(previous["spec"]) != pins[role]
                    or digest(requested) != preparation["rendered_sha256"][role]
                    or previous["spec"]["replicas"] != (0 if role == "engine" else 1)):
                raise ValueError("SGLANG_REQ03_SEOUL_PRIOR_OR_RENDER_CHANGED")
            labels = requested["spec"]["template"]["metadata"]["labels"]
            if labels.setdefault("guard.run", run) != run:
                raise ValueError("SGLANG_REQ03_SEOUL_SCOPE_CHANGED")
            self.require_named_references(requested)
            workloads[role] = requested
        staged = {}
        for role, requested in workloads.items():
            mount = preparation["mounts"][role]
            staged[role] = self.stage_node(role=role, deployment=requested, mount=mount, raw=held_programs[role][1])
            if staged[role] != {"deployment_sha256": digest(requested), "mount": mount}:
                raise ValueError("SGLANG_REQ03_SEOUL_HELD_STAGE_UNVERIFIED")
        with ExitStack() as stack:
            stack.callback(self._verify_restored, side, pins)
            external_uid = self.create_owned(probe, namespace=ext["name"], cleanup=stack)
            external = self.bound_probe(ext, probe, run=run, uid=external_uid)
            self.create_owned(manifests["gateway_network_policy"], namespace=ns["name"], cleanup=stack)
            for role, requested in workloads.items():
                self.replace_owned(role, requested, staged[role], stack, expected_prior_spec_sha256=pins[role])
            engine = self._pod("engine", workloads["engine"], {"metadata": ns})
            gateway = self._pod("gateway", workloads["gateway"], {"metadata": ns})
            if engine["node"] != site["worker_node"] or gateway["node"] != site["worker_node"]:
                raise ValueError("SGLANG_REQ03_SEOUL_WORKER_PLACEMENT_CHANGED")
            bind["engine"] = engine
            seed["kubernetes_routes"] = {"external_probe": external, "gateway": gateway}
            seed["engine"]["trusted_url"] = f'http://{engine["pod_ip"]}:8000'
            seed["gateway"]["url"] = f'http://{gateway["pod_ip"]}:{preparation["route"]["gateway_port"]}'
            if seed.get("direct_targets"):
                seed["direct_targets"] = [{"origin": "external", "url": seed["engine"]["trusted_url"]}]
            self._target = {**seed, "site_side": side}
            try:
                self.preserve(side=side, kind="req03-selected-target", raw=canonical_json(seed))
                yield seed
            finally:
                self._target = None


def run_req03_seoul(store_path, plan_ref, *, attempt_id, side_inputs, owner):
    if type(owner) is not Req03SeoulOwner or set(side_inputs) != set(owner.site):
        raise ValueError("SGLANG_REQ03_SEOUL_SITE_OWNER_REQUIRED")
    for inputs in side_inputs.values():
        if inputs.get("private_deployment_inputs") is None:
            raise ValueError("SGLANG_REQ03_SEOUL_PRIVATE_WORKLOADS_REQUIRED")
    return execute_req03_owned_startup(store_path, plan_ref, attempt_id=attempt_id, side_inputs=side_inputs,
                                      owner=owner.hooks())
