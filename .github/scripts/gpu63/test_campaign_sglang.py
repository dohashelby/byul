"""SGLang 0.5.22→0.5.23 one-boot campaign front step (2026-12-13): stock release-row path, no cluster.

The SGLang rows (`adapters/assets/sglang_release_profiles.json`) carry `stock_campaign`: the front step boots
the row's stock launch unchanged, with no startup trace. Since 2026-12-18 the rows'
`lifecycle_overlay` adds the sensor chain's lifecycle part (environment and mounts only, no argument; the
observer adds its ASGI middleware from an import hook) and its `/2` prepared manifest goes to LIF-10, LIF-12 and
REQ-12 only. Its `callback_overlay` adds the `engine_callbacks` part (the callback root on PYTHONPATH and its
mount, still no argument); its callback session and case manifests go to REQ-17 and REQ-18 only. Its supply
window runs only the checks the rows name (`stock_campaign.supply_window`, 2026-12-15 user decision), in owned
window Pods whose probes take the SGLang engine profile from the producer bundle.
The vLLM path keeps its own render and checks; the assertions here pin that the vLLM outputs did not change.
"""
from __future__ import annotations

from copy import deepcopy
import json
from types import SimpleNamespace

import pytest

import campaign_update as front
import stock_capture as stock
from guard.adapters.sglang_release_profiles import release_profile as sglang_row

PAIR = ("0.5.22", "0.5.23")
SGLANG_ADDITIONS = ["--log-requests", "--log-requests-level", "1", "--enable-response-store"]
# The checks that read the rows' lifecycle overlay (2026-12-18).
OVERLAY_CHECKS = ("LIF-10", "LIF-12", "REQ-12")
# The checks that read the rows' engine-callback overlay (2026-12-18, step 3).
CALLBACK_CHECKS = ("REQ-17", "REQ-18")
CALLBACK_PROFILE = "sglang-engine-callback-metadata/1"


def _releases():
    return stock.pair_releases(PAIR, "sglang")


def _render(tmp_path, side="baseline", **options):
    release = _releases()[side]
    metadata, deployment, probe, cache = stock.render_side(tmp_path / "root", "run-sglang", release, tmp_path / "model",
                                                           **options)
    return release, metadata, deployment, probe, cache


def test_the_sglang_rows_admit_the_stock_only_campaign_and_the_vllm_rows_do_not():
    from tools.mvp_versions import versions
    releases = _releases()
    for release in (*versions().values(), *stock.pair_releases(("0.32.0", "0.33.0")).values()):
        assert stock.stock_admission(release) is None
    for side, release in releases.items():
        admission = stock.stock_admission(release)
        assert admission == sglang_row(release["version"])["stock_campaign"]
        assert admission["schema"] == stock.STOCK_ADMISSION_SCHEMA and "engine_sensor" in admission["executors"]
    # Another release's image is not that row's admission.
    assert stock.stock_admission({**releases["baseline"], "image": releases["candidate"]["image"]}) is None
    assert front.stock_release_pair(stock, releases) == {side: stock.stock_admission(releases[side])
                                                         for side in front.SIDES}
    assert front.stock_release_pair(stock, versions()) == {}
    with pytest.raises(ValueError, match="^CAMPAIGN_ENGINE_PAIR_MIXED$"):
        front.stock_release_pair(stock, {"baseline": versions()["baseline"], "candidate": releases["candidate"]})


# The window checks the SGLang rows turn on (2026-12-15 user decision: SUP-07, SUP-12; 2026-12-17: LIF-01,
# SUP-05, SUP-09, SUP-10, SUP-11), in the window order.
SGLANG_WINDOW = ("LIF-01", "SUP-07", "SUP-05", "SUP-09", "SUP-10", "SUP-11", "SUP-12")


def test_the_sglang_rows_turn_on_their_window_checks_only():
    admissions = front.stock_release_pair(stock, _releases())
    assert {side: row["supply_window"] for side, row in admissions.items()} == dict.fromkeys(front.SIDES,
                                                                                             list(SGLANG_WINDOW))
    assert front.campaign_window_checks(admissions, "sglang") == SGLANG_WINDOW
    # Each is an after-main window check with an SGLang probe profile; none is declared engine-record absent
    # (2026-12-17: the supply_boot engine-record declaration is gone, every supply-boot check is in the window).
    assert set(SGLANG_WINDOW) <= front.supply_window.engine_profile_checks("sglang")
    for side, row in admissions.items():
        assert "supply_boot" not in row["engine_records"]
        assert not set(SGLANG_WINDOW) & {cid for record in row["engine_records"].values() for cid in record["checks"]}


def test_the_window_is_per_check_and_release_and_every_vllm_pair_keeps_the_full_window(monkeypatch):
    """2026-12-15: the former all-or-nothing switch (`stock_only` -> no window) is per check and release data."""
    from tools.mvp_versions import versions
    assert front.campaign_window_checks({}, "vllm") == front.SUPPLY_WINDOW_CHECKS
    assert front.campaign_window_checks(front.stock_release_pair(stock, versions()), "vllm") == \
        front.SUPPLY_WINDOW_CHECKS
    profiled = {"EXAMPLE": frozenset({"SUP-03", "SUP-07", "SUP-12"})}
    monkeypatch.setattr(front.supply_window, "engine_profile_checks", lambda engine: profiled.get(engine, frozenset()))
    row = {"schema": stock.STOCK_ADMISSION_SCHEMA, "executors": [], "engine_records": {}}

    def pair(baseline, candidate):
        return {"baseline": {**row, "supply_window": baseline}, "candidate": {**row, "supply_window": candidate}}

    # The rows' list, in the window order (the GPU check first), the same on both sides.
    assert front.campaign_window_checks(pair(["SUP-12", "SUP-07"], ["SUP-07", "SUP-12"]), "EXAMPLE") == (
        "SUP-07", "SUP-12")
    assert front.campaign_window_checks(pair(["SUP-12"], ["SUP-12"]), "EXAMPLE") == ("SUP-12",)
    # A row that names no window check runs no window.
    assert front.campaign_window_checks({"baseline": row, "candidate": row}, "EXAMPLE") == ()
    for baseline, candidate, engine, code in (
            (["SUP-07"], ["SUP-12"], "EXAMPLE", "MIXED"),
            # No probe profile row for the check (SUP-05) or the engine; a before-main check needs the callback session.
            (["SUP-05"], ["SUP-05"], "EXAMPLE", "INVALID"),
            (["SUP-07"], ["SUP-07"], "EXAMPLE-other", "INVALID"),
            (["SUP-03"], ["SUP-03"], "EXAMPLE", "INVALID"),
            ("SUP-07", "SUP-07", "EXAMPLE", "INVALID"),
            ([{"check": "SUP-07"}], [{"check": "SUP-07"}], "EXAMPLE", "INVALID")):
        with pytest.raises(ValueError, match=f"^CAMPAIGN_STOCK_SUPPLY_WINDOW_{code}$"):
            front.campaign_window_checks(pair(baseline, candidate), engine)


@pytest.mark.parametrize("window", ["SUP-07", ["SUP-07", "SUP-07"], [7], {"SUP-07": True}])
def test_a_malformed_row_window_list_refuses_the_admission(monkeypatch, window):
    row = deepcopy(sglang_row("0.5.22"))
    row["stock_campaign"]["supply_window"] = window
    monkeypatch.setattr(stock, "release_row", lambda release: row)
    with pytest.raises(ValueError, match="^MAIN_STOCK_ADMISSION_INVALID$"):
        stock.stock_admission(_releases()["baseline"])


def test_the_window_pods_read_the_installed_version_from_the_row_package():
    from tools.mvp_versions import versions
    for release in versions().values():
        assert stock.release_version_program(release) == stock.VERSION_PROGRAM
    for release in _releases().values():
        assert stock.release_version_program(release) == stock.version_program(
            sglang_row(release["version"])["installed_package"]) != stock.VERSION_PROGRAM
    # Another release's image is not that row: the vLLM reader stays.
    other = {**_releases()["baseline"], "image": _releases()["candidate"]["image"]}
    assert stock.release_version_program(other) == stock.VERSION_PROGRAM


def test_the_installed_version_reader_follows_the_row_package_and_keeps_the_vllm_program():
    vllm = stock.version_program({"distribution": "vllm", "site_root": "/usr/local/lib/python3.12/dist-packages"})
    assert vllm == stock.VERSION_PROGRAM
    for version in PAIR:
        program = stock.version_program(sglang_row(version)["installed_package"])
        assert "distributions(path=['/opt/sglang/lib/python3.12/site-packages'])" in program
        assert "d.metadata['Name'] == 'sglang'" in program
        compile(program, "version-program", "exec")
    for damaged in (None, {"distribution": "sglang"}, {"distribution": "sglang'];import os;#", "site_root": "/opt/x"},
                    {"distribution": "sglang", "site_root": "relative/site"}):
        with pytest.raises(ValueError, match="^MAIN_INSTALLED_PACKAGE_UNDECLARED$"):
            stock.version_program(damaged)


def _template_identity():
    from guard.adapters import vllm
    return {"profile": "guard-text-chat-v1", "version": "1", "sha256": vllm.CHAT_TEMPLATE_SHA256,
            "container_path": vllm.CHAT_TEMPLATE_CONTAINER_PATH, "content_format": "string", "request_overrides": False}


@pytest.mark.parametrize("side", ["baseline", "candidate"])
def test_the_sglang_render_is_the_row_stock_launch_with_the_row_additions(tmp_path, side):
    from guard.adapters import vllm
    from guard.adapters.engine_provider import get_provider
    release, plain, _, _, _ = _render(tmp_path / "plain", side)
    _, metadata, deployment, probe, cache = _render(tmp_path / "campaign", side, approved_template=True,
                                                    request_logging=True, responses_store=True)
    row = sglang_row(release["version"])
    launch = row["launch"]
    pod = deployment["spec"]["template"]
    engine, = pod["spec"]["containers"]
    assert engine["image"] == release["image"] and engine["imagePullPolicy"] == "Never"
    assert engine["command"] == metadata["launch"]["command"] == launch["command"]
    template_args = ["--chat-template", vllm.CHAT_TEMPLATE_CONTAINER_PATH]
    # The campaign launch is the plain row launch, then the approved template selection, then the row additions.
    assert engine["args"] == metadata["launch"]["argv"] == plain["launch"]["argv"] + template_args + SGLANG_ADDITIONS
    args = engine["args"]
    assert args[:2] == ["--model-path", "/models"]
    for option, value in (("--served-model-name", "test-model"), ("--host", "0.0.0.0"), ("--port", "8000"),
                          ("--tp-size", "1"), ("--context-length", str(stock.APPROVED_MAX_MODEL_LEN)),
                          ("--max-running-requests", "2"), ("--mem-fraction-static", "0.70"),
                          ("--chat-template", vllm.CHAT_TEMPLATE_CONTAINER_PATH)):
        assert args.count(option) == 1 and args[args.index(option) + 1] == value
    # The row still forbids `--chat-template`; the one approved selection is the only exception.
    assert "--chat-template" in launch["forbidden_args"]
    assert not {"--max-model-len", "--tensor-parallel-size", "--middleware", "--profiler-config",
                "--enable-log-requests", *(set(launch["forbidden_args"]) - {"--chat-template"})} & set(args)
    assert "--chat-template" not in plain["launch"]["argv"] and "chat_template" not in plain
    environment = {row_["name"]: row_["value"] for row_ in engine["env"]}
    assert not any(name.startswith("VLLM_") or name in {"PYTHONPATH", "GUARD_LIFECYCLE_CONFIG", *launch["removed_env"]}
                   for name in environment)
    assert {name: environment[name] for name in launch["env"]} == launch["env"]
    assert environment["HOME"] == "/cache/home" and environment["HF_HUB_OFFLINE"] == "1"
    assert engine["env"] == metadata["stock_environment"] == plain["stock_environment"]
    # The approved template: one read-only hostPath file mount at the template path (as the vLLM v2-template).
    assert {mount["mountPath"] for mount in engine["volumeMounts"]} == {"/models", "/cache", "/dev/shm",
                                                                       vllm.CHAT_TEMPLATE_CONTAINER_PATH}
    mount, = [row_ for row_ in engine["volumeMounts"] if row_["mountPath"] == vllm.CHAT_TEMPLATE_CONTAINER_PATH]
    assert mount["readOnly"] is True and not any(mount.get(key) for key in ("subPath", "subPathExpr"))
    volume, = [row_ for row_ in pod["spec"]["volumes"] if row_["name"] == mount["name"]]
    assert volume["hostPath"] == {"path": metadata["chat_template"]["host_file"], "type": "File"}
    assert metadata["chat_template"] == {"host_file": str(tmp_path / "campaign" / "root" / "run-sglang"
                                                          / "guard-text-chat-v1.jinja"),
                                         "container_path": vllm.CHAT_TEMPLATE_CONTAINER_PATH,
                                         "sha256": vllm.CHAT_TEMPLATE_SHA256}
    assert get_provider("sglang").template_profile() == {"sha256": metadata["chat_template"]["sha256"],
                                                         "container_path": metadata["chat_template"]["container_path"]}
    for name in ("startupProbe", "readinessProbe"):
        assert engine[name]["httpGet"]["path"] == launch["readiness_path"] == "/ready"
    assert pod["spec"]["securityContext"]["runAsUser"] == front.ENGINE_UID
    assert (pod["metadata"]["labels"]["byul.a/generation"] == metadata["generation"]
            == stock.STOCK_RELEASE_TEMPLATE_GENERATION)
    assert probe["metadata"]["labels"]["byul.a/generation"] == stock.STOCK_RELEASE_TEMPLATE_GENERATION
    assert plain["generation"] == stock.STOCK_RELEASE_GENERATION
    cache_volume, = [volume for volume in pod["spec"]["volumes"] if volume["name"] == "cache"]
    assert cache_volume["hostPath"] == {"path": str(cache), "type": "Directory"} and metadata["cache_path"] == str(cache)
    assert metadata["engine"] == "sglang" and metadata["release_launch"] == launch
    assert metadata["installed_package"] == row["installed_package"]
    assert metadata["cache_directories"] == launch["cache_directories"]
    # The release's reviewed request log contract (2026-12-18, "SGLang 새 정책") names the declaration's profile;
    # its launch arguments and environment are the row's own.
    contract = get_provider("sglang").evidence_contract("native_log_contract", release["image"], release["version"])
    assert contract["profile"] == "sglang-request-log-text/1"
    assert contract["launch"]["args"] == launch["request_logging"]["args"] and contract["environment"] == {}
    assert metadata["request_logging"] == {"schema": stock.REQUEST_LOGGING_SCHEMA, "profile": contract["profile"],
                                           "args": launch["request_logging"]["args"], "environment": {}}
    assert metadata["responses_store"] == {"schema": stock.RESPONSES_STORE_SCHEMA, "args": ["--enable-response-store"],
                                           "environment": {}}
    assert "request_logging" not in plain and "responses_store" not in plain
    for key in ("sensor_overlay", "projection_window"):
        assert key not in metadata
    # The target launch names no vLLM reference profile; it binds the approved template identity the SGLang
    # adapter accepts (REQ-07·SUP-03) and records the logging declaration.
    launch_record = stock.comparison_launch(metadata)
    assert "profile" not in launch_record and "chat_template" not in stock.comparison_launch(plain)
    assert launch_record["chat_template"] == stock.approved_template_identity(metadata["chat_template"]) == _template_identity()
    assert get_provider("sglang").adapter().supports_template_profile(launch_record["chat_template"]) is True
    assert launch_record["argv"] == args and launch_record["request_logging"] == metadata["request_logging"]


@pytest.mark.parametrize("side", ["baseline", "candidate"])
def test_the_request_logging_profile_needs_the_exact_reviewed_contract_launch(side):
    release = _releases()[side]
    args = sglang_row(release["version"])["launch"]["request_logging"]["args"]
    assert stock._release_log_contract_profile(release, args, {}) == "sglang-request-log-text/1"
    for changed_args, environment in (([*args[:-1], "3"], {}), (args, {"SGLANG_LOG_MS": "1"}), ([args[0]], {})):
        assert stock._release_log_contract_profile(release, changed_args, environment) is None
    unreviewed = {**release, "image": "lmsysorg/sglang@sha256:" + "0" * 64}
    assert stock._release_log_contract_profile(unreviewed, args, {}) is None
    assert stock._release_log_contract_profile(None, args, {}) is None


def _engine_pod(deployment):
    return deepcopy(deployment["spec"]["template"])


@pytest.mark.parametrize("change", [None, "forbidden-arg", "tp2", "image-entrypoint", "python-path", "removed-env",
                                    "extra-mount", "writable-model", "second-model-argument", "template-undeclared",
                                    "second-template", "writable-template", "template-elsewhere"])
def test_the_stock_pod_checks_hold_the_row_launch(tmp_path, change):
    _, metadata, deployment, _, cache = _render(tmp_path, approved_template=True, request_logging=True,
                                                responses_store=True)
    pod = _engine_pod(deployment)
    container, = pod["spec"]["containers"]
    launch = deepcopy(metadata["launch"])
    expected = deepcopy(metadata["stock_environment"])
    chat_template = deepcopy(metadata["chat_template"])
    template_mount, = [mount for mount in container["volumeMounts"]
                       if mount["mountPath"] == chat_template["container_path"]]
    if change == "forbidden-arg":
        container["args"].append("--trust-remote-code")
        launch["argv"].append("--trust-remote-code")
    elif change == "tp2":
        index = container["args"].index("--tp-size") + 1
        container["args"][index] = launch["argv"][index] = "2"
    elif change == "image-entrypoint":
        container["command"] = launch["command"] = ["/opt/nvidia/nvidia_entrypoint.sh"]
    elif change == "python-path":
        container["env"].append({"name": "PYTHONPATH", "value": "/guard-sensor-chain"})
        expected.append({"name": "PYTHONPATH", "value": "/guard-sensor-chain"})
    elif change == "removed-env":
        container["env"].append({"name": "VLLM_NO_USAGE_STATS", "value": "1"})
        expected.append({"name": "VLLM_NO_USAGE_STATS", "value": "1"})
    elif change == "extra-mount":
        container["volumeMounts"].append({"name": "cache", "mountPath": "/guard-record-transport", "readOnly": True})
    elif change == "writable-model":
        model, = [mount for mount in container["volumeMounts"] if mount["mountPath"] == "/models"]
        model["readOnly"] = False
    elif change == "second-model-argument":
        container["args"] += ["--model-path", "/models"]
        launch["argv"] += ["--model-path", "/models"]
    elif change == "template-undeclared":
        chat_template = None
    elif change == "second-template":
        container["args"].append("--chat-template=/tmp/other.jinja")
        launch["argv"].append("--chat-template=/tmp/other.jinja")
    elif change == "writable-template":
        template_mount["readOnly"] = False
    elif change == "template-elsewhere":
        chat_template["host_file"] = "/srv/byul-a/other/guard-text-chat-v1.jinja"

    def check():
        stock._check_pod_spec(pod, "engine", "run-sglang", tmp_path / "model", launch, cache=cache,
                              expected_environment=expected, chat_template=chat_template,
                              release_launch=metadata["release_launch"])
    if change is None:
        check()
    else:
        with pytest.raises(ValueError, match="^MAIN_STOCK_OFFLINE_MODEL_SCOPE_UNVERIFIED$"):
            check()


def test_the_stock_pod_checks_hold_the_row_launch_without_a_template(tmp_path):
    _, metadata, deployment, _, cache = _render(tmp_path, request_logging=True, responses_store=True)
    assert "chat_template" not in metadata

    def check(chat_template):
        stock._check_pod_spec(_engine_pod(deployment), "engine", "run-sglang", tmp_path / "model", metadata["launch"],
                              cache=cache, expected_environment=metadata["stock_environment"],
                              chat_template=chat_template, release_launch=metadata["release_launch"])
    check(None)
    with pytest.raises(ValueError, match="^MAIN_STOCK_OFFLINE_MODEL_SCOPE_UNVERIFIED$"):
        check({"host_file": "/srv/byul-a/run/guard-text-chat-v1.jinja",
               "container_path": "/guard-assets/chat/guard-text-chat-v1.jinja", "sha256": "e" * 64})


def test_a_stock_only_release_takes_no_projection_boot_or_unclear_template_request(tmp_path):
    with pytest.raises(ValueError, match="^MAIN_STOCK_RELEASE_LAUNCH_ONLY$"):
        _render(tmp_path / "window", projection_window=2048)
    with pytest.raises(ValueError, match="^MAIN_STOCK_RELEASE_LAUNCH_ONLY$"):
        _render(tmp_path / "window-template", approved_template=True, projection_window=2048)
    with pytest.raises(ValueError, match="^MAIN_STOCK_RELEASE_LAUNCH_ONLY$"):
        _render(tmp_path / "unclear", approved_template="yes")


def test_an_engine_without_the_approved_template_profile_gets_no_template_launch(tmp_path, monkeypatch):
    from guard.adapters.engine_provider import get_provider
    provider = get_provider("sglang")
    monkeypatch.setattr(type(provider), "template_profile", lambda self: {})
    with pytest.raises(ValueError, match="^MAIN_APPROVED_TEMPLATE_RELEASE_UNSUPPORTED$"):
        _render(tmp_path, approved_template=True)


def test_the_vllm_render_is_unchanged_by_the_release_row_path(tmp_path):
    # The vLLM campaign render keeps its wrapper, positional model, V1 runner, approved template and argument
    # spelling, and carries none of the release-row keys.
    from tools.mvp_versions import versions
    for side, release in versions().items():
        metadata, deployment, _, _ = stock.render_side(tmp_path / side, "run-vllm", release, tmp_path / "model",
                                                       approved_template=True, request_logging=True,
                                                       responses_store=True)
        engine, = deployment["spec"]["template"]["spec"]["containers"]
        assert engine["command"] == stock.ENGINE_ENTRYPOINT and engine["args"][0] == "/models"
        assert "--max-model-len" in engine["args"] and "--tensor-parallel-size" in engine["args"]
        assert {"name": "VLLM_USE_V2_MODEL_RUNNER", "value": "0"} in engine["env"]
        assert metadata["generation"] == stock.STARTUP_GENERATION and metadata["launch"]["runner"] == "v1"
        for key in ("engine", "release_launch", "installed_package", "cache_directories"):
            assert key not in metadata
        assert metadata["request_logging"] == stock.request_logging_declaration()
        assert metadata["responses_store"] == stock.responses_store_declaration()
        for name in ("startupProbe", "readinessProbe"):
            assert engine[name]["httpGet"]["path"] == "/health"
        # The vLLM approved-template launch and its target identity are the earlier ones.
        assert engine["args"].count("--chat-template") == 1
        assert stock.comparison_launch(metadata)["chat_template"] == _template_identity()


def test_the_sglang_gateway_backend_is_the_row_readiness_route_and_vllm_keeps_its_documents():
    tokens = {name: name.lower() * 8 for name in front.GATEWAY_PRINCIPALS}
    common = (stock, "run-a", "docker.io/library/gw@sha256:" + "a" * 64, "10.0.0.9", "test-model")
    vllm = front.gateway_documents(*common, "0.31.0", tokens)
    assert vllm == front.gateway_documents(*common, "0.31.0", tokens, backend=dict(front.VLLM_GATEWAY_BACKEND))
    backend = json.loads(vllm[0]["data"]["backend.json"])
    assert (backend["kind"], backend["health_path"], backend["version_path"]) == ("vllm", "/health", "/version")
    assert vllm[1]["spec"]["containers"][0]["args"][:3] == ["mvp", "--backend", "vllm"]
    state = {"release": _releases()["baseline"], "metadata": {"release_launch": sglang_row("0.5.22")["launch"]}}
    assert front.gateway_backend(state) == {"kind": "sglang", "health_path": "/ready", "version_path": None}
    assert front.gateway_backend({"release": {"engine": "vllm"}, "metadata": {}}) == front.VLLM_GATEWAY_BACKEND
    config, gateway, _ = front.gateway_documents(*common, "0.5.22", tokens, backend=front.gateway_backend(state))
    backend = json.loads(config["data"]["backend.json"])
    assert backend["kind"] == "sglang" and backend["health_path"] == "/ready" and backend["version_path"] is None
    assert json.loads(config["data"]["target.json"])["engine"] == {"kind": "sglang", "version": "0.5.22"}
    args = gateway["spec"]["containers"][0]["args"]
    assert args[args.index("--backend") + 1] == "sglang"


def _binding(role, digit, ip):
    return {"namespace": "run-a", "namespace_uid": "1" * 8 + "-1111-1111-1111-" + "1" * 12, "pod": "record-" + role,
            "pod_uid": f"{digit * 8}-{digit * 4}-{digit * 4}-{digit * 4}-{digit * 12}", "container": role,
            "container_id": "containerd://" + digit * 64, "image": _releases()["baseline"]["image"],
            "image_id": "sha256:" + "b" * 64, "restart_count": 0, "node": "node-a", "pod_ip": ip,
            "started_at": "2026-12-01T00:00:00Z"}


def test_the_stock_engine_sender_reads_its_plt09_files_from_its_own_cache():
    from guard.executors import record_transport
    from guard.executors.kubernetes_record_transport import declared_transport
    collector, sink = _binding("collector", "3", "10.0.0.3"), _binding("sink", "4", "10.0.0.4")
    fake = SimpleNamespace(owned_namespace=lambda *_: {"metadata": {}}, read=lambda *args: {"role": args[-1]},
                           inputs=SimpleNamespace(_binding=lambda pod, namespace, role: {"collector": collector,
                                                                                         "sink": sink}[role]))
    assert front.record_engine_dir({"stock_only": True}) == front.STOCK_RECORD_DIR == "/cache/byul-record-transport"
    assert front.record_engine_dir({}) == front.RECORD_DIR
    declared = front.record_transport_declaration(fake, "/kubeconfig", "run-a", "uid", engine_dir=front.STOCK_RECORD_DIR)
    target = {"lab": False, "kubernetes": {"context": "owned", "engine": _binding("engine", "2", "10.0.0.2")},
              "record_transport": declared}
    _, segments = declared_transport(target)
    assert record_transport._segments({"record_segments": segments}, ["engine-collector", "collector-sink"]) == segments
    engine_segment, collector_segment = segments
    assert all(engine_segment[key].startswith(front.STOCK_RECORD_DIR + "/") for key in ("ca_file", "client_cert", "client_key"))
    assert all(collector_segment[key].startswith(front.RECORD_DIR + "/") for key in ("ca_file", "client_cert", "client_key"))
    # The vLLM declaration is the earlier one.
    assert front.record_transport_declaration(fake, "/kubeconfig", "run-a", "uid") == \
        front.record_transport_declaration(fake, "/kubeconfig", "run-a", "uid", engine_dir=front.RECORD_DIR)


def test_the_stock_cache_holds_the_row_directories_and_the_sender_files(tmp_path, monkeypatch):
    import os
    fake_os = SimpleNamespace(**{name: getattr(os, name) for name in dir(os) if not name.startswith("__")})
    fake_os.chown = lambda *args, **kwargs: None
    monkeypatch.setattr(front, "os", fake_os)
    engine_files = tmp_path / "record-transport" / "engine"
    engine_files.mkdir(parents=True)
    for name in ("ca.pem", "client.pem", "client-key.pem"):
        (engine_files / name).write_bytes(name.encode())
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "home").mkdir()
    directories = sglang_row("0.5.22")["launch"]["cache_directories"]
    state = {"cache": cache, "metadata": {"cache_directories": directories}, "record_dirs": {"engine": engine_files}}
    sender = front.stock_cache(state)
    assert sender == cache / front.STOCK_RECORD_SUBDIRECTORY
    assert all((cache / name).is_dir() for name in directories)
    assert sorted(path.name for path in sender.iterdir()) == ["ca.pem", "client-key.pem", "client.pem"]
    assert all((sender / name).read_bytes() == name.encode() for name in ("ca.pem", "client.pem", "client-key.pem"))
    assert oct((sender / "client-key.pem").stat().st_mode & 0o777) == oct(0o400)
    assert oct((cache / "tmp").stat().st_mode & 0o777) == oct(0o700)


def test_overlay_conditions_record_no_wrapper_on_a_stock_only_version():
    states = {"baseline": {"release": {"version": "0.5.22"}, "overlay": None},
              "candidate": {"release": {"version": "0.5.23"}, "overlay": None}}
    conditions = front.sensor_overlay_conditions(states)
    for side, version in zip(front.SIDES, PAIR):
        assert conditions[side]["version"] == version and conditions[side]["args"] == []
        assert conditions[side]["request_path_wrapped_by"] is None


def test_overlay_conditions_record_the_import_hook_wrapper_of_the_lifecycle_overlay():
    states = {side: {"release": {"version": version}, "overlay": {"args": []}, "asgi_import_hook": True}
              for side, version in zip(front.SIDES, PAIR)}
    for side, condition in front.sensor_overlay_conditions(states).items():
        assert condition["args"] == []
        assert condition["request_path_wrapped_by"] == front.PROFILER_MIDDLEWARE + " (import hook)"


def test_the_sglang_pair_runs_end_to_end_with_the_lifecycle_and_callback_overlays(tmp_path, monkeypatch):
    """Rendered SGLang Pods, stock checks, ENV declaration, campaign TOML and handoff; the cluster is replaced.

    Only kubectl/GPU/model custody and `guard update` itself are replaced, as in the vLLM end-to-end test.
    """
    import os
    import time as clock
    import uuid
    from guard import application

    run_root = tmp_path / "runs"
    root = run_root / "campaign-sglang"
    root.mkdir(parents=True)
    monkeypatch.setattr(stock, "RUN_ROOT", run_root)
    fake_os = SimpleNamespace(**{name: getattr(os, name) for name in dir(os) if not name.startswith("__")})
    fake_os.geteuid, fake_os.chown = (lambda: 0), (lambda *args, **kwargs: None)
    monkeypatch.setattr(front, "os", fake_os)
    monkeypatch.setenv("BYUL_SESSION_DEADLINE", "2099-01-01T00:00:00Z")
    for name in front.ROLE_KEY_ENV.values():
        monkeypatch.setenv(name, "")
    monkeypatch.setattr(front, "ROLLOUT_SECONDS", 1)
    releases = _releases()
    preflights = []

    def preflight(reference, pair=None, engine="vllm"):
        preflights.append((pair, engine))
        return {}, releases

    monkeypatch.setattr(stock, "preflight", preflight)
    monkeypatch.setattr(stock, "require_model", lambda *args: {"files": []})
    monkeypatch.setattr(stock, "verify_host", lambda *args: ("owned-context", {"GPU-1"}))
    monkeypatch.setattr(stock, "source_provenance", lambda *args: {})
    created, removed = [], []

    def create(kubeconfig, document):
        created.append(document)
        return {"metadata": {"uid": str(uuid.uuid4())}}

    monkeypatch.setattr(stock, "create", create)
    monkeypatch.setattr(stock, "kube", lambda *args, **kwargs: b"")
    monkeypatch.setattr(stock, "default_service_account", lambda *args, **kwargs: str(uuid.uuid4()))
    monkeypatch.setattr(stock, "add_network_policy", lambda *args: None)
    monkeypatch.setattr(stock, "verify_network", lambda *args, **kwargs: {"deny_all_verified": True})
    monkeypatch.setattr(stock, "owned_namespace", lambda *args, **kwargs: {"metadata": {}})

    def read(kubeconfig, *args):
        if "-l" in args:  # The running engine Pod the lab Gateway points at.
            return {"items": [{"status": {"podIP": "10.0.0.9"}}]}
        if args[-1] == "pods":
            return {"items": []}
        raise ValueError("NO_CLUSTER")

    monkeypatch.setattr(stock, "read", read)

    def cleanup(kubeconfig, namespaces):
        removed.extend(namespaces)
        return {run: "owned_namespace_removed" for run in namespaces}

    monkeypatch.setattr(stock, "cleanup_namespaces", cleanup)

    def observe(kubeconfig, context, run, uid, metadata, probe_name, output, *, declared_environment=None, augment=None):
        deployment, = [doc for doc in created if doc["kind"] == "Deployment" and doc["metadata"]["namespace"] == run]
        # The created engine Pod minus its declared lifecycle and callback overlay (environment and mounts only, 2026-12-18)
        # passes the stock checks of its release row, with the approved guard chat template the launch selects
        # (REQ-07·SUP-03, as on vLLM).
        overlay = metadata["sensor_overlay"]
        assert overlay["args"] == [] and metadata["chat_template"]["host_file"].endswith(f"/{run}/guard-text-chat-v1.jinja")
        stock._check_pod_spec(deepcopy(deployment["spec"]["template"]), "engine", run, metadata["model_host_snapshot"],
                              metadata["launch"], cache=metadata["cache_path"],
                              expected_environment=metadata["stock_environment"], overlay=overlay,
                              chat_template=metadata["chat_template"], release_launch=metadata["release_launch"])
        stock_engine = stock.strip_sensor_overlay(deepcopy(deployment["spec"]["template"]), overlay)
        env = stock.inputs.environment(metadata, inventory=stock.MODEL_INVENTORY, gpu_model="NVIDIA L4",
                                       driver="580.95.05", observed_engine_version=metadata["engine_version"],
                                       external_platform="Linux x86_64")
        env = env.model_copy(update={"runtime": env.runtime.model_copy(update={"tp_size": 1, "pp_size": 1, "dp_size": 1})}).seal()
        if declared_environment is not None:
            assert stock.same_environment(declared_environment, env)
            env = declared_environment
        target = {"lab": False, "engine_kind": metadata["engine"], "kubernetes": {"context": context, "run_id": run},
                  "comparison_config": {"launch": stock.comparison_launch(metadata)}}
        # The overlay keys the real `observe` writes (stock_capture), so the target declares what is attached.
        target.update(guard_sensor_overlay=deepcopy(overlay["declaration"]),
                      guard_sensor_mounts=stock.sensor_mounts_declaration(overlay),
                      guard_stock_container=stock.stock_container_record(stock_engine, "engine"))
        target = augment(target, env)
        env_path = stock.save(output, "environment.json", env.model_dump(mode="json"))
        target_path = stock.save(output, "target.json", target)
        return ({"environment": env, "target": target, "environment_path": env_path, "target_path": target_path,
                 "gpu_devices": ["GPU-1"]}, {"owner": run}, None)

    monkeypatch.setattr(stock, "observe", observe)
    seen = {}

    def execute_update(store, pack, envs, policy, cfg, run_dir, as_of):
        seen["cfg"], seen["envs"], seen["policy"] = cfg, envs, policy
        run_dir.mkdir(parents=True)
        (run_dir / "baseline-dispatched.txt").write_text("ATTEMPT\n")
        published = root / "published" / "candidate-target.json"
        deadline = clock.monotonic() + 60
        while not published.exists():
            assert clock.monotonic() < deadline, "candidate target never published"
            clock.sleep(0.05)
        seen["candidate_target"] = json.loads(published.read_bytes())
        return SimpleNamespace(id="RPT-SGLANG", official=False, to_dict=lambda: {"id": "RPT-SGLANG"}), False

    monkeypatch.setattr(application, "execute_update", execute_update)
    (tmp_path / "reference.json").write_text("{}", encoding="utf-8")
    args = SimpleNamespace(root=root, kubeconfig=tmp_path / "kubeconfig", reference=tmp_path / "reference.json",
                           model_root=tmp_path / "model", pair=PAIR, engine="sglang")
    ok = front.execute(args)
    result = json.loads((root / "export" / "result.json").read_bytes())
    assert ok, result
    assert preflights == [(PAIR, "sglang")]
    assert result["report_id"] == "RPT-SGLANG" and result["phase"] == "report" and result["engine"] == "sglang"
    assert result["pair"] == {"baseline": "0.5.22", "candidate": "0.5.23", "mvp_pair": False}
    for side, version in zip(front.SIDES, PAIR):
        admission = result["stock_admission"][side]
        assert admission["executors"] == sglang_row(version)["stock_campaign"]["executors"]
        assert admission["engine_record_absence"]["engine_sensor"] == "SGLANG_ENGINE_CALLBACK_OBSERVER_ABSENT"
        assert "request_termination" not in admission["engine_record_absence"]
        assert admission["lifecycle_overlay"] == {"profile": "sglang-native-lifecycle-metadata/2",
                                                  "checks": ["LIF-10", "LIF-12", "REQ-12"]}
        assert admission["callback_overlay"] == {"profile": CALLBACK_PROFILE, "checks": list(CALLBACK_CHECKS)}
        assert admission["supply_window"] == list(SGLANG_WINDOW)
        condition = result["sensor_overlay_conditions"][side]
        assert condition["args"] == [] and condition["request_path_wrapped_by"] == front.PROFILER_MIDDLEWARE + " (import hook)"
    # No startup trace, and the overlay code is declared without error.
    for key in ("startup_trace_sessions", "startup_trace_errors", "overlay_code_errors"):
        assert key not in result
    # The supply window runs only the rows' checks (2026-12-15), with a producer bundle that selects SGLang.
    import zipfile
    assert result["supply_window"]["checks"] == list(SGLANG_WINDOW)
    assert result["supply_window"]["estimate_per_side"] == front.supply_window.estimate(list(SGLANG_WINDOW))
    for side in front.SIDES:
        producer = root.resolve() / "supply-window-producer" / side / "producer.pyz"
        assert result["supply_window"]["producer_sha256"][side] == front.supply_window.file_sha256(producer)
        with zipfile.ZipFile(producer) as bundle:
            assert json.loads(bundle.read("supply-engine.json"))["engine"] == "sglang"
    # The fake guard writes no main-dispatch marker: the baseline window ends with its dispatch, nothing boots.
    assert result["supply_window"]["baseline"]["skipped"] == "SIDE_DISPATCHED_WITHOUT_WINDOW"
    assert not result["supply_window"]["candidate"]["opened"]
    # The lifecycle and engine-callback parts of each version's chain (2026-12-18), no native-input part.
    chains = json.loads((root / "export" / "sensor-chains.json").read_bytes())
    assert all([part["name"] for part in chains[side]["parts"]] == ["lifecycle", "engine_callbacks"] for side in front.SIDES)
    assert all("import_ownership" not in chains[side] for side in front.SIDES)
    assert (root / "callback-cases").is_dir()
    for side, version in zip(front.SIDES, PAIR):
        for name in ("sensor-chain", "lifecycle-prepared", "lifecycle-assets", "lifecycle-data", "profiler-traces",
                     "engine-callbacks", "callback-manifests"):
            assert (root / side / name).is_dir()
        callback = json.loads((root / side / "engine-callbacks" / "manifest.json").read_bytes())
        assert (callback["profile"], callback["release"]) == (CALLBACK_PROFILE, version)
        assert callback["request_carrier"]["tag_body_field"] == "rid"
        assert (root / side / "lifecycle-data" / callback["session"]).is_dir()
        assert sorted(path.name for path in (root / side / "callback-manifests").iterdir()) == list(CALLBACK_CHECKS)
        for check in CALLBACK_CHECKS:
            case_manifest = json.loads((root / side / "callback-manifests" / check / "manifest.json").read_bytes())
            assert case_manifest["session"] == callback["session"]
        manifest = json.loads((root / side / "lifecycle-prepared" / "manifest.json").read_bytes())
        assert manifest["profile"] == "sglang-native-lifecycle-metadata/2"
        assert manifest["public_commit"] == releases[side]["image"].rsplit("@sha256:", 1)[1]
        status = json.loads((root / "export" / "capture" / side / "image-sources-status.json").read_bytes())
        assert status == {"error": None, "skipped": "CAMPAIGN_IMAGE_SOURCE_PATHS_NOT_FOR_THIS_ENGINE"}
    engines = [doc for doc in created if doc["kind"] == "Deployment"]
    assert [doc["spec"]["template"]["spec"]["containers"][0]["image"] for doc in engines] == [
        releases[side]["image"] for side in front.SIDES]
    # The VE-NURI policy (2026-12-13 amendment) approves both pinned SGLang images and the launch the Pods run.
    from guard.executors import node_execution_scope as scope
    approved = seen["policy"].values["SUP-04"]
    for doc, version in zip(engines, PAIR):
        launch = sglang_row(version)["launch"]
        container, = doc["spec"]["template"]["spec"]["containers"]
        assert container["command"] == launch["command"]
        assert sglang_row(version)["images"][0] in approved["approved_image_digests"]
        assert container["command"] in scope.approved_entrypoints(scope.validate_launch_policy(approved["approved_launch"]))
        assert container["args"][:2] == ["--model-path", "/models"] and container["args"][-4:] == SGLANG_ADDITIONS
        assert "--middleware" not in container["args"] and "--profiler-config" not in container["args"]
        # The overlay environment only, appended last: the chain on PYTHONPATH and the lifecycle settings.
        assert container["env"][-2:] == [{"name": "PYTHONPATH", "value": front.sensor_chain.pythonpath({"lifecycle": None, "engine_callbacks": None})},
                                         {"name": "GUARD_LIFECYCLE_CONFIG", "value": front.LIFECYCLE_SETTINGS}]
        assert not any(entry["name"].startswith("VLLM_") for entry in container["env"])
        # The approved guard chat template on both versions: one `--chat-template <path>` and its read-only file.
        args = container["args"]
        assert args.count("--chat-template") == 1
        assert args[args.index("--chat-template") + 1] == _template_identity()["container_path"]
        assert {mount["mountPath"] for mount in container["volumeMounts"]} == {
            "/models", "/cache", "/dev/shm", _template_identity()["container_path"],
            *(front.SENSOR_MOUNTS[name][0] for name in ("sensor-chain", "lifecycle-assets", "lifecycle-data", "profiler-traces",
                                                         "engine-callbacks"))}
        template_mount, = [mount for mount in container["volumeMounts"]
                           if mount["mountPath"] == _template_identity()["container_path"]]
        assert template_mount["readOnly"] is True
        assert container["readinessProbe"]["httpGet"]["path"] == "/ready"
    for side in front.SIDES:
        # The engine-neutral approved template asset is installed where each version's Pod mounts it.
        from guard.adapters import vllm
        from guard.models import sha256_hex
        installed = root / f"{root.name}-{side}" / "guard-text-chat-v1.jinja"
        assert installed.read_bytes() == vllm.CHAT_TEMPLATE_ASSET.read_bytes()
        assert sha256_hex(installed.read_bytes()) == vllm.CHAT_TEMPLATE_SHA256
        cache = root / "cache" / f"{root.name}-{side}"
        assert all((cache / name).is_dir() for name in sglang_row("0.5.22")["launch"]["cache_directories"])
        sender = cache / front.STOCK_RECORD_SUBDIRECTORY
        assert sorted(path.name for path in sender.iterdir()) == ["ca.pem", "client-key.pem", "client.pem"]
        assert (sender / "ca.pem").read_bytes() == (root / side / "record-transport" / "engine" / "ca.pem").read_bytes()
        assert not (cache / front.TRACE_JOURNALS).exists()
    # The lab Gateway runs the SGLang backend against the engine's readiness route.
    configs = [doc for doc in created if doc["kind"] == "ConfigMap"]
    assert len(configs) == 2
    for config in configs:
        backend = json.loads(config["data"]["backend.json"])
        assert (backend["kind"], backend["health_path"], backend["version_path"]) == ("sglang", "/ready", None)
        assert json.loads(config["data"]["target.json"])["engine"]["kind"] == "sglang"
    gateways = [doc for doc in created if doc["kind"] == "Pod" and doc["metadata"]["labels"]["app"] == "serving-gateway"]
    assert [pod["spec"]["containers"][0]["args"][1:3] for pod in gateways] == [["--backend", "sglang"]] * 2
    record_pods = [doc for doc in created if doc["kind"] == "Pod" and doc["metadata"]["labels"]["app"].startswith("record-")]
    assert len(record_pods) == 4
    # ENV: the SGLang engine, adapter, version and image of each side.
    envs = seen["envs"]
    assert [(env.engine.name, env.engine.version, env.engine.image_digest) for env in envs] == [
        ("sglang", version, releases[side]["image"]) for side, version in zip(front.SIDES, PAIR)]
    assert [env.adapter.name for env in envs] == ["sglang", "sglang"]
    assert all("engine_requested=sglang-srt" in env.runtime.platform for env in envs)
    # The campaign TOML: the SGLang adapter, the rows' window checks only, the overlays' prepared files for their checks only.
    cfg = seen["cfg"]
    assert cfg["adapter"] == {"name": "sglang"}
    assert cfg["update"]["supply_window"] == {"mode": "after_main", "checks": sorted(SGLANG_WINDOW),
                                              "wait_seconds": front.supply_window.guard_wait_seconds(SGLANG_WINDOW)}
    for side in front.SIDES:
        sections = cfg["sides"][side]
        assert sections["run_binding"]["OBS-11"]["record_session"]
        for check in SGLANG_WINDOW:
            # The window check drops its normal-only entry for paired role files published inside the window.
            assert check not in cfg["check_config"]
            assert sections["check_config"][check] == front.supply_window.role_paths(
                root.resolve() / "published", side, check, "sglang")
            assert sections["run_binding"][check]["record_producer"] == str(
                root.resolve() / "supply-window-producer" / side / "producer.pyz")
        # Only the request-lifecycle checks read a prepared manifest: the version's /2 lifecycle overlay (2026-12-18).
        for check in OVERLAY_CHECKS:
            assert sections["check_config"][check]["prepared"].endswith(f"/{side}/lifecycle-prepared/manifest.json")
        # REQ-17 and REQ-18 read the version's callback session and their case manifests (2026-12-18, step 3); no
        # absence entry is left for them (the rows declare only REQ-19 and REQ-20 engine records absent).
        for check in CALLBACK_CHECKS:
            assert check not in cfg["check_config"]
            assert sections["check_config"][check] == {
                "prepared": str(root.resolve() / side / "engine-callbacks" / "manifest.json"),
                "manifest": str(root.resolve() / side / "callback-manifests" / check / "manifest.json"),
                "max_duration_seconds": 300}
        for name, section in sections.items():
            if name in ("check_config", "run_binding"):
                assert not any("prepared" in (value or {}) or "manifest" in (value or {})
                               for key, value in section.items()
                               if type(value) is dict
                               and not (name == "check_config" and key in (*OVERLAY_CHECKS, *CALLBACK_CHECKS)))
            elif type(section) is dict:
                assert "prepared" not in section and "manifest" not in section
    candidate = seen["candidate_target"]
    for key in ("guard_sensor_overlay", "guard_sensor_mounts", "guard_stock_container", "guard_overlay_code"):
        assert key in candidate
    assert candidate["guard_sensor_overlay"]["args"] == [] and candidate["guard_overlay_code"]["args"] == []
    assert set(candidate["guard_sensor_overlay"]["env"]) == {"PYTHONPATH", "GUARD_LIFECYCLE_CONFIG"}
    assert candidate["engine_kind"] == "sglang"
    # REQ-07·SUP-03 bind the approved template the candidate launch selects (the reviewed entry's target gate).
    candidate_launch = candidate["comparison_config"]["launch"]
    assert candidate_launch["chat_template"] == _template_identity()
    assert candidate_launch["argv"].count("--chat-template") == 1
    assert candidate_launch["argv"][candidate_launch["argv"].index("--chat-template") + 1] == \
        candidate_launch["chat_template"]["container_path"]
    handoff = json.loads((root / "export" / "handoff.json").read_bytes())
    assert handoff["candidate_published"] and handoff["baseline_removed"]
    assert set(result["plt07_cilium_errors"]) == set(front.SIDES) == set(result["plt09_transport_errors"])
    assert set(removed) == {root.name + "-baseline", root.name + "-candidate"}


# --- The engine-callback overlay of the release rows (2026-12-18, step 3) --------------------------------


def test_the_rows_name_the_callback_overlay_beside_the_lifecycle_overlay():
    admissions = front.stock_release_pair(stock, _releases())
    for side, row in admissions.items():
        assert row["callback_overlay"] == {"profile": CALLBACK_PROFILE, "checks": list(CALLBACK_CHECKS)}
        assert row["lifecycle_overlay"]["checks"] == list(OVERLAY_CHECKS)
        # REQ-17 and REQ-18 read engine records now; only REQ-19 and REQ-20 stay declared absent.
        assert row["engine_records"]["engine_sensor"]["checks"] == ["REQ-19", "REQ-20"]
    from tools.mvp_versions import versions
    assert all(stock.stock_admission(release) is None for release in versions().values())


def test_a_pair_mixing_callback_overlays_is_refused(monkeypatch):
    releases = _releases()
    original = stock.stock_admission

    def admission(release):
        row = original(release)
        if row is not None and release["version"] == PAIR[1]:
            row.pop("callback_overlay")
        return row

    monkeypatch.setattr(stock, "stock_admission", admission)
    with pytest.raises(ValueError, match="^CAMPAIGN_STOCK_CALLBACK_MIXED$"):
        front.stock_release_pair(stock, releases)


def test_a_release_row_callback_session_takes_no_vllm_option_and_serves_only_its_checks(tmp_path):
    with pytest.raises(ValueError, match="^CAMPAIGN_CALLBACK_PROFILE_OPTIONS_INVALID$"):
        front.prepare_callbacks(tmp_path / "callbacks", supply_roots=["/models"], profile=CALLBACK_PROFILE, release=PAIR[0])
    assert not (tmp_path / "callbacks").exists()
    for checks in ((), ("REQ-19",), ("REQ-17", "REQ-17"), "REQ-17"):
        with pytest.raises(ValueError, match="^CAMPAIGN_CALLBACK_CHECKS_INVALID$"):
            front.callback_manifests({"session": "a" * 32}, None, {}, {}, tmp_path / "manifests", checks=checks)
    assert front.CALLBACK_CHECKS == CALLBACK_CHECKS
