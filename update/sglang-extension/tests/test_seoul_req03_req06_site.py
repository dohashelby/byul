from contextlib import ExitStack
from copy import deepcopy
from types import SimpleNamespace

import pytest

from guard.models import sha256_hex
from guard_sglang.req03_seoul_owner import Req03SeoulOwner
from guard_sglang.seoul_site_resources import SeoulSiteResources
from guard_sglang import stored_seoul_owner as stored
from guard_sglang.stored_kubernetes_trial import StoredKubernetesTransport
from test_stored_trial import selected


def never(*args, **kwargs):
    pytest.fail("unexpected live operation")


class MemoryResources(SeoulSiteResources):
    def __init__(self, failure=None):
        self.docs = {}
        self.operations = []
        self.failure = failure

    def _selected_resource(self, plural, namespace, name):
        return self.docs.get((plural, namespace, name))

    def _call(self, args, *, value=None, **kwargs):
        self.operations.append((tuple(args), deepcopy(value)))
        if "create" in args:
            resource = deepcopy(value)
            meta = resource["metadata"]
            meta["uid"] = "test-uid"
            self.docs["pods", meta["namespace"], meta["name"]] = resource
            if self.failure == "lost-create":
                raise ValueError("example response lost")
            return resource
        assert args[:2] == ["delete", "--raw"]
        _, namespace, plural, name = args[2].rsplit("/", 3)
        assert self.docs[plural, namespace, name]["metadata"]["uid"] == value["preconditions"]["uid"]
        return self.docs.pop((plural, namespace, name))


@pytest.mark.parametrize("error", [None, "lost-create"])
def test_owned_resource_cleanup_uses_uid_even_after_lost_create(error):
    cluster = MemoryResources(error)
    pod = {"kind": "Pod", "metadata": {"name": "approved", "namespace": "private"}}
    if error:
        with pytest.raises(ValueError, match="response lost"):
            with ExitStack() as cleanup:
                cluster.create_owned(pod, namespace="private", cleanup=cleanup)
    else:
        with ExitStack() as cleanup:
            assert cluster.create_owned(pod, namespace="private", cleanup=cleanup) == "test-uid"
    assert not cluster.docs
    assert cluster.operations[-1][1]["preconditions"] == {"uid": "test-uid"}
    assert "annotations" not in pod["metadata"]


def test_foreign_existing_pod_is_never_deleted():
    cluster = MemoryResources()
    pod = {"kind": "Pod", "metadata": {"name": "approved", "namespace": "private"}}
    cluster.docs["pods", "private", "approved"] = pod
    with pytest.raises(ValueError, match="ALREADY_EXISTS"):
        with ExitStack() as cleanup:
            cluster.create_owned(pod, namespace="private", cleanup=cleanup)
    assert cluster.docs and not cluster.operations


@pytest.mark.parametrize("side,version", [("candidate", "0.5.23"), ("baseline", "0.5.22")])
def test_req03_site_rejects_competing_ingress_before_any_writes(monkeypatch, side, version):
    owner = Req03SeoulOwner(context="approved", namespace_uid="lab-uid", seeds={side:{},
        ("baseline" if side == "candidate" else "candidate"):{}}, site={
        "baseline":{"external_namespace_uid":"probe-uid"}, "candidate":{"external_namespace_uid":"probe-uid"}},
        stage_node=never, preserve=never, runner=never)
    owner.seeds[side]["kubernetes"] = {"run_id":"selected"}
    monkeypatch.setattr(owner, "_namespace", lambda: {"metadata":{"name":"serving-lab","uid":"lab-uid"}})
    monkeypatch.setattr(owner, "namespace", lambda *args: {"name":"private","uid":"probe-uid"})
    def allowed(command, **kwargs):
        assert command == ["get", "networkpolicies", "-o", "json"]
        return {"kind":"NetworkPolicyList","items":[{"kind":"NetworkPolicy",
            "metadata":{"namespace":"serving-lab"}, "spec":{"podSelector":{},"ingress":[{}]}}]}
    monkeypatch.setattr(owner, "_call", allowed)
    setup = {"probe":{"metadata":{"namespace":"private"}}, "engine":{},
             "gateway":{"spec":{"template":{"metadata":{"labels":{"app":"serving-gateway"}}}}},
             "gateway_network_policy":{}}
    owner.site[side]["original_specs"] = {}
    with pytest.raises(ValueError, match="COMPETING_INGRESS"):
        with owner.activate(side=side, held_programs={}, manifests=setup, preparation={}):
            never()


@pytest.mark.parametrize("side,version", [("candidate", "0.5.23"), ("baseline", "0.5.22")])
def test_req06_second_subject_can_read_only_same_owned_object(monkeypatch, side, version):
    import guard_sglang.stored_kubernetes_trial as transport_module
    route = SimpleNamespace(target_sha256="a"*64, api_model="test-model")
    monkeypatch.setattr(transport_module, "KubernetesHTTP", lambda *args, **kwargs: route)
    calls = []
    monkeypatch.setattr(StoredKubernetesTransport, "_exchange",
        lambda self, method, path, body, auth: (calls.append((method,path,auth)) or (b'{}', 200 if auth.endswith('owner') else 403)))
    owner = "Bearer fixture-owner"
    other = "Bearer fixture-other"
    scope = {"target_sha256":route.target_sha256, "identity_policy_sha256":"b"*64}
    def approval(role, subject, authorization):
        return {**scope, role+"_principal_sha256":subject, "authorization_sha256":sha256_hex(authorization.encode())}
    sender = StoredKubernetesTransport({"lab":False}, SimpleNamespace(engine=SimpleNamespace(version=version)),
        authorization=owner, approval=approval("owner","c"*64,owner), owner_principal_sha256="c"*64, identity_policy_sha256="b"*64)
    fetch = {"authorization":other,"approval":approval("other","d"*64,other),"principal_sha256":"d"*64}
    with pytest.raises(ValueError, match="OTHER_SUBJECT"):
        sender.read_other(**fetch)
    sender({"method":"POST","path":"/v1/responses","owner_principal_sha256":"c"*64,
            "body":{"store":True,"stream":False,"request_id":"owned_test","model":"test-model"}})
    sender({"method":"GET","path":"/v1/responses/owned_test","owner_principal_sha256":"c"*64})
    with pytest.raises(ValueError, match="OTHER_SUBJECT"):
        sender.read_other(**{**fetch,"authorization":owner})
    assert sender.read_other(**fetch)[1] == 403
    assert [call[1] for call in calls] == ["/v1/responses", "/v1/responses/owned_test", "/v1/responses/owned_test"]
    with pytest.raises(ValueError, match="OTHER_SUBJECT"):
        sender.read_other(**fetch)


def test_req06_selected_recipe_pins_new_executor(tmp_path):
    store, plan_ref, _, _ = selected(tmp_path, "candidate")
    sealed = stored.prepare_req06_seoul(store.root, plan_ref)
    assert store.resolve(sealed).inputs.execution_recipe_sha256
    with pytest.raises(ValueError, match="SELECTED_SITE_REQUIRED"):
        stored.stored_site_factory({"stored_responses":{}})


@pytest.mark.parametrize("side", ["candidate", "baseline"])
def test_req03_restores_both_owned_roles_if_selected_run_raises(monkeypatch, side):
    from guard_sglang.seoul_site_resources import digest

    probes = {"namespace": "probe-ns", "name": "approved", "labels": {"guard.run": "selected"}}
    trusted = {"pod": "owner-probe"}
    seed = {"kubernetes": {"run_id": "selected", "context": "site", "probe": trusted},
            "lab": True, "engine": {}, "gateway": {}}
    prior = {"engine": {"replicas": 0}, "gateway": {"replicas": 1}}
    pins = {name: digest(value) for name, value in prior.items()}
    site = {"external_namespace_uid": "probe-uid", "original_specs": pins, "worker_node": "worker"}
    saved, changes = [], []
    owner = Req03SeoulOwner(context="site", namespace_uid="uid", seeds=dict.fromkeys(("candidate","baseline"),seed),
        site=dict.fromkeys(("candidate","baseline"),site),
        stage_node=lambda **item: {"deployment_sha256": digest(item["deployment"]), "mount": item["mount"]},
        preserve=lambda **item: saved.append(item["kind"]), runner=never)
    monkeypatch.setattr(owner, "_namespace", lambda: {"metadata": {"name":"serving-lab","uid":"uid"}})
    monkeypatch.setattr(owner, "namespace", lambda *args: {"name":"probe-ns","uid":"probe-uid"})
    monkeypatch.setattr(owner, "_call", lambda args, **kwargs:
                        {"kind":"NetworkPolicyList","items":[]} if "networkpolicies" in args else {})
    monkeypatch.setattr(owner, "_deployment", lambda role: {"spec": prior[role]})
    monkeypatch.setattr(owner, "require_named_references", lambda *args: None)
    monkeypatch.setattr(owner, "create_owned", lambda doc, *, namespace, cleanup: "new")
    monkeypatch.setattr(owner, "bound_probe", lambda *args, **kwargs: {"pod":"probe"})
    monkeypatch.setattr(owner, "_pod", lambda role, *args: {"node":"worker","pod_ip":"10.0.0.4" if role=="engine" else "10.0.0.5"})
    monkeypatch.setattr("guard_sglang.req03_seoul_owner.verify_owned_pod", lambda *args: None)
    monkeypatch.setattr(owner, "_verify_restored", lambda label, refs: saved.append("restored"))
    def replace(role, requested, staged, cleanup, *, expected_prior_spec_sha256):
        changes.append(role)
        assert expected_prior_spec_sha256 == pins[role]
        cleanup.callback(changes.append, "restore-" + role)
    monkeypatch.setattr(owner, "replace_owned", replace)
    workloads = {name: {"spec": {"template": {"metadata": {"labels": {"app": "serving-"+name}}}}}
                 for name in ("engine","gateway")}
    preview = {"rendered_sha256": {name:digest(value) for name,value in workloads.items()},
               "mounts": {"engine": {}, "gateway": {}}, "route": {"gateway_port": 9080}}
    with pytest.raises(RuntimeError, match="selected run failed"):
        with owner.activate(side=side, held_programs={"engine": ({},b"x"),"gateway": ({},b"y")},
                            manifests={**workloads,"probe":{"metadata":probes},"gateway_network_policy":{}},
                            preparation=preview) as target:
            assert target["engine"]["trusted_url"] == "http://10.0.0.4:8000"
            assert target["gateway"]["url"] == "http://10.0.0.5:9080"
            raise RuntimeError("selected run failed")
    assert owner._target is None
    assert changes == ["engine","gateway","restore-gateway","restore-engine"]
    assert saved == ["req03-selected-target","restored"]


def test_req06_selected_runner_publishes_exact_pair_with_incomplete_qualification(tmp_path, monkeypatch):
    from contextlib import contextmanager
    from guard.models import Ref
    from test_native_c_owned_inputs import body, inputs

    store, plan_ref, root, _ = selected(tmp_path, "candidate")
    sealed = stored.prepare_req06_seoul(store.root, plan_ref)
    source_plan = store.resolve(sealed)
    observed, http = [], []
    owners = {}
    targets, installed = {}, {}
    for side, version in stored.RELEASES.items():
        fixtures = inputs(version)
        env_ref = source_plan.inputs.environments[tuple(stored.RELEASES).index(side)]
        target = fixtures["target"]
        target["environment_ref"] = env_ref.model_dump(mode="json")
        targets[side] = target
        installed[version] = fixtures["installed_assessment"]
        normal, other = (stored.StoredSubject(f*64, "Bearer example-" + f) for f in "ab")
        owners[side] = {"owner":normal, "other":other, "identity_policy_sha256":"f"*64, "session":fixtures["session"],
            "journal_root":root, "worker_assets":{"combined-launch.py":"6"*64},
            "engine_secret_key":"api-key","engine_secret_value":"protected-example",
            "credential_pins":{f"{role}_{kind}":value for role, actor in (("owner",normal),("other",other))
                               for kind,value in (("principal_sha256",actor.principal_sha256),
                                   ("authorization_sha256",sha256_hex(actor.authorization.encode())))}}
    owner = stored.StoredSeoulOwner(context="example", namespace_uid="example-ns",
        seeds=targets, stage_node=never, preserve=lambda **item: observed.append(item["kind"]), runner=never)

    @contextmanager
    def activate(side, item, env, documents):
        observed.append("open-" + side)
        yield targets[side]
        observed.append("clean-" + side)

    class Sender:
        def __init__(self, target, env, **options):
            self.model = target["model_mapping"]["api_model"]

        def __call__(self, request):
            http.append(request["method"])
            if request["method"] == "POST":
                self.create = request
            return body(self.create, self.model), 200

        def read_other(self, **args):
            http.append("other")
            return b'{"error":"denied"}', 403

    def documents(side, item, env):
        return {"pod": {"metadata": {"name": targets[side]["kubernetes"]["engine"]["pod"]}}}

    monkeypatch.setattr(owner, "activate", activate)
    monkeypatch.setattr(stored, "StoredKubernetesTransport", Sender)
    monkeypatch.setattr(stored, "observe_stored_installation", lambda sender,env,*a: installed[env.engine.version])
    monkeypatch.setattr(stored, "_load_side", documents)
    result = stored.run_req06_seoul(store.root, sealed, attempt_id="ATTEMPT-EXAMPLE-SITE", side_inputs=owners, owner=owner)
    assert len(result["evidence"]) == len(result["results"]) == 2
    rpt = store.resolve(Ref.model_validate(result["report"]))
    assert rpt.official is False
    assert http == ["POST","GET","other"] * 2
    assert observed == ["open-candidate","req06-other-response","clean-candidate",
                        "open-baseline","req06-other-response","clean-baseline"]
    for item in result["evidence"]:
        evd = store.resolve(Ref.model_validate(item))
        assert evd.normal_control.succeeded is True
        assert evd.observations["stored_scope_complete"].value is False
        assert len(evd.artifacts) == 5
