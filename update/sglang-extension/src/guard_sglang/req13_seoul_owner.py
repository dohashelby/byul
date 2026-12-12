"""Use the existing lab deployment replacement and restoration for REQ-13."""

from contextlib import ExitStack, contextmanager
from copy import deepcopy
from time import monotonic, sleep

from guard.models import canonical_json, sha256_hex
from guard.runtime.kubernetes_binding import verify_owned_pod

from .req08_kubernetes_deployment import Req08KubernetesDeployments


class Req13SeoulDeployment(Req08KubernetesDeployments):
    """Use the existing testbed stager and a target builder for the approved private route."""

    deployment_annotation = "guard.byul/req13-deployment-sha256"

    def __init__(self, *, prepare_target, **owner):
        super().__init__(**owner)
        if not callable(prepare_target):
            raise ValueError("SGLANG_REQ13_SEOUL_TARGET_BUILDER_REQUIRED")
        self.prepare_target = prepare_target

    def _verify_restored(self, side, prior):
        deadline = monotonic() + 150
        if sha256_hex(canonical_json(self._deployment("engine")["spec"])) != prior:
            raise ValueError("SGLANG_REQ13_SEOUL_ENGINE_NOT_RESTORED")
        while self._call(["get", "pods", "-l", "app=serving-engine", "-o", "json"])["items"]:
            if monotonic() >= deadline:
                raise ValueError("SGLANG_REQ13_SEOUL_ENGINE_PODS_NOT_CLEARED")
            sleep(0.5)
        self.preserve(side=side, kind="req13-engine-restoration", raw=canonical_json({
            "engine_spec_sha256": prior, "engine_pods": 0,
        }))

    @contextmanager
    def activate(self, *, side, plan_ref, attempt_id, deployment, assets, preparation):
        site = preparation["site"]
        seed = deepcopy(self.seeds[side.value])
        namespace = self._namespace()
        binding = seed["kubernetes"]
        expected_run = deployment["spec"]["template"]["metadata"]["labels"]["guard.run"]
        prior = self._deployment("engine")["spec"]
        if (binding["context"] != self.context or binding["run_id"] != expected_run
                or prior["replicas"] != 0 or sha256_hex(canonical_json(prior)) != site["original_engine_spec_sha256"]
                or sha256_hex(canonical_json(deployment)) != site["deployment_sha256"]
                or {name: sha256_hex(raw) for name, raw in assets.items()} != site["assets"]):
            raise ValueError("SGLANG_REQ13_SEOUL_OWNED_DEPLOYMENT_UNVERIFIED")
        probe = binding["probe"]
        if probe["namespace"] != "serving-lab":
            raise ValueError("SGLANG_REQ13_SEOUL_OWNED_DEPLOYMENT_UNVERIFIED")
        probe_doc = self._call(["get", "pod", probe["pod"], "-o", "json"])
        verify_owned_pod(probe_doc, namespace["metadata"], probe, expected_run)
        with self.stage_node(side=side.value, attempt_id=attempt_id, assets=assets, selection=site) as staged:
            if staged != {key: site[key] for key in (
                    "roots", "owner_uid", "private_directory_mode", "asset_file_mode", "assets", "deployment_sha256",
                    "container_data_directories",
            )}:
                raise ValueError("SGLANG_REQ13_SEOUL_STAGING_UNVERIFIED")
            with ExitStack() as cleanup:
                cleanup.callback(self._verify_restored, side.value, site["original_engine_spec_sha256"])
                self._apply("engine", deployment, staged, cleanup,
                            expected_prior_spec_sha256=site["original_engine_spec_sha256"])
                binding["engine"] = self._pod("engine", deployment, namespace)
                engine, = [c for c in deployment["spec"]["template"]["spec"]["containers"] if c["name"] == "engine"]
                seed["engine"]["trusted_url"] = f'http://{binding["engine"]["pod_ip"]}:8000'
                seed["engine"]["command"] = engine["command"]
                seed["comparison_config"]["launch"]["argv"] = engine["args"]
                self.wait_ready(side=side, role="engine", target=seed)
                try:
                    yield self.prepare_target(side=side, plan_ref=plan_ref, attempt_id=attempt_id, target=seed,
                                              preparation=preparation, runner=self.runner)
                finally:
                    self.preserve(side=side.value, kind="req13-selected-engine-target", raw=canonical_json(seed))
