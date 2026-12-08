"""14th run LIF-10·REQ-13 NOT_COMPARABLE: per-side input file locations are run identity, not conditions.

Both sides of the 14th run hashed the same execution conditions except one setting that only named the
side's own file (LIF-10 `prepared` = <run>/<side>/lifecycle-prepared/manifest.json, REQ-13
`route_target` = the side's target file). The comparison condition binds that the setting was declared;
the executor configuration (`draft.config`, hashed into `execution.executor.config_sha256`) keeps the
exact value.
"""
import types

from guard.executors.http_common import HttpCheckExecutor
from guard.executors.kubernetes_request_attempts import KubernetesRequestAttemptsExecutor
from guard.executors.kubernetes_request_termination import KubernetesRequestTerminationExecutor
from guard.executors.kubernetes_response_content import KubernetesResponseContentExecutor
from guard.models import canonical_json, sha256_hex, utcnow
from tests.test_kubernetes_request_binding import env

RUN = "/srv/EXAMPLE-run"
TARGET = {"lab": False, "topology": "engine-only", "engine_kind": "vllm",
          "comparison_config": {"launch": {"argv": ["EXAMPLE-serve"]}},
          "origins": {"trusted": {"network": "kubernetes-probe"}},
          "engine": {"trusted_url": "http://10.0.0.1:8000"}}


def finish(executor, tmp_path, *, target=TARGET, timeout=10, profile="EXAMPLE-transport-profile"):
    """The shared HTTP finish only (the subclass finish adds abort handling, not conditions)."""
    executor.collect = lambda ctx: ({}, {"attempted": False, "succeeded": None}, [], {})
    ctx = types.SimpleNamespace(target=target, secrets=[], log=[], workdir=tmp_path, timeout=timeout,
                                allow_mutating=False, http_probe_profile=profile, env=env(), started=utcnow())
    return HttpCheckExecutor._finish(executor, ctx)


def termination(side, **extra):
    return KubernetesRequestTerminationExecutor({"target": f"{RUN}/{side}/target.json",
                                                 "prepared": f"{RUN}/{side}/lifecycle-prepared/manifest.json",
                                                 "shared_lifecycle_session": True, **extra})


def content(side, **extra):
    return KubernetesResponseContentExecutor({"target": f"{RUN}/{side}/target.json",
                                              "route_target": f"{RUN}/{side}/target.json",
                                              "allowed_key_env": "EXAMPLE_KEY_ENV", **extra})


def test_lif10_prepared_location_is_not_a_comparison_condition(tmp_path):
    baseline, candidate = finish(termination("baseline"), tmp_path), finish(termination("candidate"), tmp_path)
    assert baseline.comparability.config_sha256 == candidate.comparability.config_sha256
    # The executor configuration still records each side's exact location.
    assert baseline.config["settings"]["prepared"] == f"{RUN}/baseline/lifecycle-prepared/manifest.json"
    assert candidate.config["settings"]["prepared"] == f"{RUN}/candidate/lifecycle-prepared/manifest.json"
    assert sha256_hex(canonical_json(baseline.config)) != sha256_hex(canonical_json(candidate.config))
    assert baseline.comparability.config_sha256 != sha256_hex(canonical_json(baseline.config))


def test_lif10_real_conditions_still_differ(tmp_path):
    reference = finish(termination("baseline"), tmp_path).comparability.config_sha256
    unshared = KubernetesRequestTerminationExecutor({"target": f"{RUN}/candidate/target.json",
                                                     "prepared": f"{RUN}/candidate/lifecycle-prepared/manifest.json"})
    assert finish(unshared, tmp_path).comparability.config_sha256 != reference
    assert finish(termination("candidate"), tmp_path, profile="EXAMPLE-other-profile").comparability.config_sha256 != reference
    relaunched = {**TARGET, "comparison_config": {"launch": {"argv": ["EXAMPLE-serve", "--EXAMPLE-flag"]}}}
    assert finish(termination("candidate"), tmp_path, target=relaunched).comparability.config_sha256 != reference
    # A prepared session not declared at all is a different condition from a declared one.
    undeclared = KubernetesRequestTerminationExecutor({"target": f"{RUN}/candidate/target.json",
                                                       "shared_lifecycle_session": True})
    assert finish(undeclared, tmp_path).comparability.config_sha256 != reference


def test_lif10_subclass_consumers_inherit_the_location_rule(tmp_path):
    # REQ-12 (and the LIF-12 nonoccurrence consumer built on it) read the same per-side prepared folder.
    assert KubernetesRequestAttemptsExecutor.comparison_location_settings == frozenset({"prepared"})
    assert KubernetesRequestTerminationExecutor.comparison_location_settings == frozenset({"prepared"})


def test_req13_route_target_location_is_not_a_comparison_condition(tmp_path):
    baseline, candidate = finish(content("baseline"), tmp_path, timeout=10.0), finish(content("candidate"), tmp_path, timeout=10.0)
    assert baseline.comparability.config_sha256 == candidate.comparability.config_sha256
    assert baseline.config["settings"]["route_target"] == f"{RUN}/baseline/target.json"
    assert candidate.config["settings"]["route_target"] == f"{RUN}/candidate/target.json"
    assert baseline.config["roles"] == ["allowed"]
    # Whether the Gateway leg was declared is still a condition.
    engine_only = KubernetesResponseContentExecutor({"target": f"{RUN}/candidate/target.json"})
    assert finish(engine_only, tmp_path, timeout=10.0).comparability.config_sha256 != baseline.comparability.config_sha256
    assert finish(content("candidate", request_timeout=20), tmp_path, timeout=20.0).comparability.config_sha256 \
        != baseline.comparability.config_sha256


def test_executors_without_location_settings_keep_the_unchanged_condition_hash(tmp_path):
    class Plain(HttpCheckExecutor):
        requires_roles = False

    draft = finish(Plain({"target": f"{RUN}/baseline/target.json", "prepared": "EXAMPLE-path"}), tmp_path)
    assert HttpCheckExecutor.comparison_location_settings == frozenset()
    assert draft.comparability.config_sha256 == sha256_hex(canonical_json(draft.config))
    assert draft.config["settings"]["prepared"] == "EXAMPLE-path"


def test_no_comparison_config_still_leaves_the_condition_unknown(tmp_path):
    target = {key: value for key, value in TARGET.items() if key != "comparison_config"}
    assert finish(termination("baseline"), tmp_path, target=target).comparability.config_sha256 is None


def sampling(side, base=(101, 102, 103), **extra):
    from guard.executors.kubernetes_sampling import KubernetesSamplingExecutor
    return KubernetesSamplingExecutor({"target": f"{RUN}/{side}/target.json", "sampling_limits_join": {
        "prepared": f"{RUN}/{side}/callback-prepared/manifest.json",
        "prepared_sha256": ("a" if side == "baseline" else "b") * 64, "prompt_token_ids": list(base)}, **extra})


def test_req10_stock_join_session_is_not_a_comparison_condition(tmp_path):
    # Each side prepares its own callback session (folder, random session and secret): run identity.
    baseline, candidate = finish(sampling("baseline"), tmp_path), finish(sampling("candidate"), tmp_path)
    assert baseline.comparability.config_sha256 == candidate.comparability.config_sha256
    assert baseline.config["settings"]["sampling_limits_join"]["prepared_sha256"] == "a" * 64
    assert candidate.config["settings"]["sampling_limits_join"]["prepared"] == f"{RUN}/candidate/callback-prepared/manifest.json"
    # The token-ID prompt base and whether the join was declared stay conditions.
    reference = baseline.comparability.config_sha256
    assert finish(sampling("candidate", base=(101, 102)), tmp_path).comparability.config_sha256 != reference
    from guard.executors.kubernetes_sampling import KubernetesSamplingExecutor
    plain = finish(KubernetesSamplingExecutor({"target": f"{RUN}/candidate/target.json"}), tmp_path)
    assert plain.comparability.config_sha256 != reference
    assert plain.comparability.config_sha256 == sha256_hex(canonical_json(plain.config))
