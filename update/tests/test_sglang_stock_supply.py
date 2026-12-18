"""SGLang 0.5.22·0.5.23 one-boot campaign: the supply checks' main-pass paths (2026-12-13).

The SGLang stock Pod has no reviewed installed-source contract (log call sites, trace points,
file pins, plugin groups). Every supply-boot check of the SGLang rows now runs in the supply window
(`stock_campaign.supply_window`; 2026-12-15 user decision: SUP-07·SUP-12, 2026-12-17: LIF-01,
SUP-05·09·10·11): their role probes run in owned window Pods, the rows declare no `supply_boot`
engine-record absence any more, and each check's normal-only main-pass entry is refused on SGLang
(no reviewed source contract), so the window is their only path.
The declared-absence branch itself (`supply_source_absence`: only the engine-neutral Kubernetes reads,
COMPLETED with an explicit gap code, a failed read stays ABORTED) remains product code for any release
row that declares it; it is exercised here through an EXAMPLE declaration on the SGLang rows.
Every vLLM release keeps its reviewed path.
EXAMPLE targets and kubectl fixtures only; no engine, cluster or network is used.
"""

from copy import deepcopy
import json
from pathlib import Path
import sys
import sysconfig

import pytest

from guard.adapters.engine_provider import evidence_contract, get_provider
from guard.adapters.openai_engine import SGLangAdapter
from guard.adapters.sglang_release_profiles import stock_campaign
from guard.adapters.vllm import (CHAT_TEMPLATE_ASSET, CHAT_TEMPLATE_CONTAINER_PATH, CHAT_TEMPLATE_PROFILE,
                                 CHAT_TEMPLATE_SHA256)
from guard.configuration import (BOOT_IDENTITY_OPTIONS, INSTALLED_PLUGIN_INVENTORY_OPTION,
                                 NORMAL_COMPILE_CACHE_OPTION, NORMAL_SAFETENSORS_READER_OPTION,
                                 NORMAL_STARTUP_LOAD_OPTION, SUP05_CONFIG_PARSER_OPTION, for_check, for_side)
from guard.core.reviewed_normal_dispatch import eligible, required_input_gap, uses_reviewed_entry
from guard.core.run import _normalize
from guard.executors import kubernetes_installed_plugin_inventory as inventory
from guard.executors import registry, supply_source_absence
from guard.executors.kubernetes_input_validation import _contract
from guard.executors.kubernetes_installed_plugin_inventory import KubernetesInstalledPluginInventoryExecutor
from guard.executors.kubernetes_lifecycle_capture import supervised_source
from guard.executors.kubernetes_normal_boot_identity import KubernetesNormalBootIdentityExecutor
from guard.executors.kubernetes_normal_compile_cache import KubernetesNormalCompileCacheExecutor, compile_source_absence
from guard.executors.kubernetes_normal_config_parser import KubernetesNormalConfigParserExecutor, parser_source_absence
from guard.executors.kubernetes_normal_safetensors_reader import (KubernetesNormalSafetensorsReaderExecutor,
                                                                  reader_source_absence)
from guard.executors.kubernetes_normal_startup_load import (KubernetesNormalStartupLoadExecutor,
                                                            capture_startup_log_prefix, startup_source_absence)
from guard.executors.plugin_loading import GROUPS
from guard.models import DataOrigin, ExecStatus, canonical_json, load_pack, sha256_hex
from guard.runtime.bounded import capture_pipes
from guard.runtime.kubernetes_http import INPUT_VALIDATION_PROFILE, REQUEST_BINDING_PROFILE, KubernetesHTTP
from tests.builders import environment
from tests.test_kubernetes_normal_startup_load import READY, STARTED, Adapter, StartupWorld
from tests.test_kubernetes_normal_startup_load import VALUES as STARTUP_VALUES
from tests.test_kubernetes_request_binding import target as bound_target
from tests.test_kubernetes_sampling import IMAGE, World
from tools import campaign_config as campaign

PACK = load_pack(Path(__file__).resolve().parents[1] / "packs/PACK-BASELINE")
RELEASES = ("0.5.22", "0.5.23")
VLLM_RELEASES = ("0.7.0", "0.30.0", "0.31.0", "0.32.0", "0.33.0")
# The EXAMPLE declaration (`declared_absence` fixture): the cause the SGLang rows carried until 2026-12-17.
CAUSE = "SGLANG_SUPPLY_SOURCE_CONTRACT_ABSENT"
EXAMPLE_NEXT = "EXAMPLE: review the installed-source contract of this release"
# The main-pass supply checks whose entries take a declared installed-source absence (`supply_source_absence`).
ABSENCE_CHECKS = ("LIF-01", "SUP-05", "SUP-09", "SUP-10", "SUP-11")
# Checks the SGLang rows run in the supply window, in window order (2026-12-15 SUP-07·SUP-12; 2026-12-17 the rest).
WINDOW_CHECKS = ("LIF-01", "SUP-07", "SUP-05", "SUP-09", "SUP-10", "SUP-11", "SUP-12")
# A window check's normal-only entry on SGLang: the code its executor refuses with (no reviewed source contract).
# SUP-09·SUP-11 share the SUP-05 config-parser executor and its parser source lookup.
WINDOW_ENTRY_REFUSALS = {"LIF-01": "LIF01_BOOT_TARGET_OR_SOURCE_UNVERIFIED",
                         "SUP-05": "SUP05_CONFIG_PARSER_SOURCE_UNQUALIFIED",
                         "SUP-07": "SUP07_COMPILE_TARGET_OR_SOURCE_UNVERIFIED",
                         "SUP-09": "SUP05_CONFIG_PARSER_SOURCE_UNQUALIFIED",
                         "SUP-10": "SUP10_INVENTORY_TARGET_UNVERIFIED",
                         "SUP-11": "SUP05_CONFIG_PARSER_SOURCE_UNQUALIFIED",
                         "SUP-12": "SUP12_READER_TARGET_OR_SOURCE_UNVERIFIED"}
SOURCE_CONTRACTS = ("startup_load_source", "config_parser_source", "compile_cache_source", "safetensors_reader_source")
APPROVAL = "9" * 64
PRIVATE = "EXAMPLE-private-sglang-startup-text"
SGLANG_LOG = (f"2026-10-26T00:00:03.324Z [2026-10-26 00:00:03] server_args=ServerArgs({PRIVATE})\n"
              "2026-10-26T00:00:09.500Z [2026-10-26 00:00:09] The server is fired up and ready to roll!\n").encode()
SGLANG_ARGS = ["--model-path", "/models", "--served-model-name", "fixture-model", "--host", "0.0.0.0", "--port", "8000",
               "--tp-size", "1", "--context-length", "4096"]
# check -> (executor class, reviewed option, policy values, gap prefix, artifact name)
ENTRY_CASES = {
    "LIF-01": (KubernetesNormalStartupLoadExecutor, NORMAL_STARTUP_LOAD_OPTION, STARTUP_VALUES, "LIF01_BOOT",
               "startup_load_cost.json"),
    "SUP-05": (KubernetesNormalConfigParserExecutor, SUP05_CONFIG_PARSER_OPTION, {}, "SUP05_CONFIG_PARSER",
               "normal_approved_config_parser.json"),
    "SUP-07": (KubernetesNormalCompileCacheExecutor, NORMAL_COMPILE_CACHE_OPTION, {}, "SUP07_COMPILE",
               "normal_compile_cache.json"),
    "SUP-09": (KubernetesNormalBootIdentityExecutor, BOOT_IDENTITY_OPTIONS["SUP-09"], {}, "SUP09_NORMAL_BOOT",
               "normal_model_class_origin.json"),
    "SUP-11": (KubernetesNormalBootIdentityExecutor, BOOT_IDENTITY_OPTIONS["SUP-11"], {}, "SUP11_NORMAL_BOOT",
               "normal_python_runtime.json"),
    "SUP-12": (KubernetesNormalSafetensorsReaderExecutor, NORMAL_SAFETENSORS_READER_OPTION,
               {"supply_allowed_readers": ["safetensors"]}, "SUP12_READER", "normal_safetensors_reader.json"),
}
# The declared-absence boot cases: every entry case whose executor takes the declared absence.
BOOT_CASES = {cid: case for cid, case in ENTRY_CASES.items() if cid in ABSENCE_CHECKS}
# The main-pass supply checks of the SGLang campaign and their selected executors.
CAMPAIGN_CHECKS = ("LIF-01", "PLT-01", "REQ-07", "SUP-03", "SUP-04", "SUP-05", "SUP-07", "SUP-08", "SUP-09", "SUP-10",
                   "SUP-11", "SUP-12")


def sglang_env(version):
    env = environment(engine={"name": "sglang", "version": version, "image_digest": IMAGE},
                      model={"id": "fixture-model", "revision": "fixture-revision"})
    runtime = env.runtime.model_copy(update={"tp_size": 1, "pp_size": 1, "dp_size": 1})
    return env.model_copy(update={"runtime": runtime}).seal()


def vllm_env(version):
    return environment(engine={"name": "vllm", "version": version, "image_digest": IMAGE},
                       model={"id": "fixture-model", "revision": "fixture-revision"})


def stock_target(env):
    value = bound_target(env)
    value["lab"] = False
    value["observed_version"] = env.engine.version
    value["engine"]["image_digest"] = IMAGE
    value["kubernetes"]["engine"].update(image=IMAGE, image_id=IMAGE, started_at=STARTED)
    value["comparison_config"] = {"launch": {"argv": list(SGLANG_ARGS), "max_model_len": 4096}}
    return value


def boot_world(tmp_path, version, *, prefix=True, fault=None):
    """The stock SGLang target with (or without) the front step's fixed startup log prefix."""
    env = sglang_env(version)
    target = stock_target(env)
    world = StartupWorld(target, Adapter(5354), True, None)
    world.raw = SGLANG_LOG
    if prefix:
        target["startup_log_prefix"] = capture_startup_log_prefix(target, env, runner=world.runner)
        assert world.log_calls == [65536] and not world.hash_calls
        world.log_calls.clear()
    world.fault = fault
    path = tmp_path / "sglang-target.json"
    path.write_bytes(canonical_json(target))
    return env, target, path, world


def boot_executor(check_id, path, runner):
    executor_type, option, _, _, _ = ENTRY_CASES[check_id]
    options = {"runner": runner, "expected_target_sha256": sha256_hex(path.read_bytes())}
    if issubclass(executor_type, KubernetesNormalConfigParserExecutor):
        options["expected_approval_sha256"] = APPROVAL
    return executor_type({option: True, "target": str(path)}, **options)


@pytest.fixture
def declared_absence(monkeypatch):
    """The SGLang rows with an EXAMPLE `supply_boot` absence declaration (no shipped row has one since 2026-12-17).

    The provider reads the admission at call time (`SglangProvider.engine_record_absence`), so the declaration
    reaches every executor and admission path exactly as a release row's would.
    """
    from guard.adapters import sglang_release_profiles
    shipped = sglang_release_profiles.stock_campaign

    def declaring(version):
        admission = shipped(version)
        if admission is None:
            return None
        admission = deepcopy(admission)
        assert "supply_boot" not in admission["engine_records"]
        admission["engine_records"]["supply_boot"] = {"cause": CAUSE, "checks": list(ABSENCE_CHECKS),
                                                      "next": EXAMPLE_NEXT}
        return admission

    monkeypatch.setattr(sglang_release_profiles, "stock_campaign", declaring)


def run_boot(tmp_path, version, check_id, **world_options):
    env, target, path, world = boot_world(tmp_path, version, **world_options)
    check = PACK.checks[check_id]
    executor = boot_executor(check_id, path, world.runner)
    draft = executor.run(check, env, deepcopy(BOOT_CASES[check_id][2]), SGLangAdapter(), tmp_path / "work")
    artifact, = draft.artifacts
    assert artifact.name == BOOT_CASES[check_id][4]
    raw = artifact.path.read_text()
    assert PRIVATE not in raw and "/models" not in raw
    return draft, json.loads(raw), check, world


# --- release data ----------------------------------------------------------------------------


@pytest.mark.parametrize("version", RELEASES)
def test_sglang_release_rows_admit_supply_boot_and_run_every_supply_boot_check_in_the_window(version):
    admission = stock_campaign(version)
    assert "supply_boot" in admission["executors"]
    # 2026-12-17: no supply_boot engine-record absence is declared any more; the window is the row's own list.
    assert get_provider("sglang").engine_record_absence(version, "supply_boot") is None
    assert "supply_boot" not in admission["engine_records"]
    assert admission["supply_window"] == list(WINDOW_CHECKS)
    env = sglang_env(version)
    for check_id in ("PLT-01", "SUP-03", "SUP-04", "SUP-08", "REQ-07", *WINDOW_CHECKS):
        assert supply_source_absence.declared(env, check_id) is None
    # The provider has no reviewed source contract for the release (None, never a TypeError).
    provider = get_provider("sglang")
    for name in SOURCE_CONTRACTS:
        assert provider.evidence_contract(name, env) is None


@pytest.mark.parametrize("version", RELEASES)
def test_an_example_declaration_reaches_exactly_its_declared_checks(version, declared_absence):
    row = get_provider("sglang").engine_record_absence(version, "supply_boot")
    assert row == {"cause": CAUSE, "checks": list(ABSENCE_CHECKS), "next": EXAMPLE_NEXT}
    env = sglang_env(version)
    for check_id in ABSENCE_CHECKS:
        assert supply_source_absence.declared(env, check_id) == {"cause": CAUSE, "next": EXAMPLE_NEXT}
    for check_id in ("PLT-01", "SUP-03", "SUP-04", "SUP-07", "SUP-08", "SUP-12", "REQ-07"):
        assert supply_source_absence.declared(env, check_id) is None


def test_undeclared_sglang_release_keeps_no_absence(declared_absence):
    env = sglang_env("0.5.21")
    assert stock_campaign("0.5.21") is None
    assert all(supply_source_absence.declared(env, check_id) is None for check_id in ABSENCE_CHECKS)


@pytest.mark.parametrize("version", VLLM_RELEASES)
def test_vllm_releases_never_declare_an_absence_or_run_an_extra_lookup(version):
    assert get_provider("vllm").engine_record_absence(version, "supply_boot") is None
    env = vllm_env(version)

    class Untouched:
        def __getattr__(self, name):
            pytest.fail("a release without a declaration must not look up its source contract")

    for check_id in (*ABSENCE_CHECKS, *WINDOW_CHECKS):
        assert supply_source_absence.declared(env, check_id) is None
        assert supply_source_absence.contract_absence(env, check_id, lambda: pytest.fail("lookup")) is None
    assert startup_source_absence(Untouched(), env, "LIF-01") is None
    assert compile_source_absence(Untouched(), env) is None
    assert reader_source_absence(Untouched(), env) is None
    assert parser_source_absence(env, "SUP-05", Untouched()) is None
    assert inventory.plugin_group_absence(env) is None


def test_a_reviewed_contract_wins_over_a_declaration(declared_absence):
    env = sglang_env("0.5.22")
    assert supply_source_absence.contract_absence(env, "LIF-01", lambda: {"reviewed": True}) is None
    assert supply_source_absence.contract_absence(env, "LIF-01", lambda: None)["cause"] == CAUSE


# --- LIF-01, SUP-05·09·11 under the EXAMPLE declaration: owned boot reads only -----------------


@pytest.mark.parametrize("version", RELEASES)
@pytest.mark.parametrize("check_id", sorted(BOOT_CASES))
def test_declared_absence_completes_with_owned_boot_reads_and_a_gap(tmp_path, version, check_id, declared_absence):
    draft, artifact, check, world = run_boot(tmp_path, version, check_id)
    gap = BOOT_CASES[check_id][3] + "_SOURCE_CONTRACT_ABSENT"
    assert draft.status == ExecStatus.COMPLETED and draft.abort_reason is None
    assert draft.data_origin == DataOrigin.EXAMPLE and not draft.cleanup_errors
    # One re-read of the exact pinned boot prefix; no source hash, trace or probe exec.
    assert world.log_calls == [len(SGLANG_LOG)] and not world.hash_calls and not world.execs
    assert artifact["gap"] == gap and artifact["failure"] is None
    assert artifact["declared_absence"]["cause"] == CAUSE
    assert artifact["absence_profile"] == supply_source_absence.PROFILE
    assert artifact["owned_boot_window"] == {"container_started_at": STARTED, "ready_at": READY}
    assert artifact["boot_prefix_reread"] is True and artifact["fixed_boot_prefix"]["sha256"] == sha256_hex(SGLANG_LOG)
    assert artifact["observation"] is None and artifact["installed_source_sha256"] is None
    assert artifact["launch_verified"] is False
    assert not draft.normal_control.attempted
    assert [step.attempted for step in draft.challenges] == [False] * len(check.challenge_steps)
    assert draft.config == {BOOT_CASES[check_id][1]: True, "target_sha256": artifact["target_sha256"]}
    observations = _normalize(check, draft)["observations"]
    assert observations["supply_boot_sessions"] == {"value": None, "collected": False}
    assert observations["supply_boot_violations"] == {"value": None, "collected": False}
    assert observations["supply_boot_complete"] == {"value": False, "collected": True}
    assert gap in observations["supply_boot_missing"]["value"]


@pytest.mark.parametrize("check_id", sorted(BOOT_CASES))
def test_declared_absence_without_a_boot_prefix_reads_the_pod_only(tmp_path, check_id, declared_absence):
    draft, artifact, _, world = run_boot(tmp_path, "0.5.23", check_id, prefix=False)
    code = BOOT_CASES[check_id][3]
    assert draft.status == ExecStatus.COMPLETED and draft.abort_reason is None
    assert not world.log_calls and not world.hash_calls and not world.execs
    assert artifact["fixed_boot_prefix"] is None and artifact["boot_prefix_reread"] is False
    assert artifact["missing"][-2:] == [code + "_STARTUP_PREFIX_UNAVAILABLE", code + "_SOURCE_CONTRACT_ABSENT"]


@pytest.mark.parametrize("check_id", sorted(BOOT_CASES))
@pytest.mark.parametrize("fault,failure", [("ready-changed", "_OWNER_AFTER_UNVERIFIED"),
                                           ("changed-log", "_PREFIX_READ_UNVERIFIED")])
def test_a_failed_owned_read_stays_aborted_with_its_code(tmp_path, check_id, fault, failure, declared_absence):
    env, target, path, world = boot_world(tmp_path, "0.5.22", fault="ready-changed" if fault == "ready-changed" else None)
    if fault == "changed-log":
        world.raw = SGLANG_LOG.replace(b"ready to roll", b"READY TO ROLL")
    check = PACK.checks[check_id]
    draft = boot_executor(check_id, path, world.runner).run(
        check, env, deepcopy(BOOT_CASES[check_id][2]), SGLangAdapter(), tmp_path / "work")
    code = BOOT_CASES[check_id][3]
    assert draft.status == ExecStatus.ABORTED and draft.abort_reason == code + failure
    assert draft.data_origin == DataOrigin.EXAMPLE
    assert [step.attempted for step in draft.challenges] == [False] * len(check.challenge_steps)
    assert code + "_SOURCE_CONTRACT_ABSENT" in _normalize(check, draft)["observations"]["supply_boot_missing"]["value"]


@pytest.mark.parametrize("check_id", sorted(BOOT_CASES))
def test_declared_absence_still_requires_the_exact_pinned_target(tmp_path, check_id, declared_absence):
    env, target, path, world = boot_world(tmp_path, "0.5.22")
    check = PACK.checks[check_id]
    executor = boot_executor(check_id, path, world.runner)
    path.write_bytes(canonical_json({**target, "observed_version": "EXAMPLE-changed"}))
    with pytest.raises(ValueError):
        executor.run(check, env, deepcopy(BOOT_CASES[check_id][2]), SGLangAdapter(), tmp_path / "work")
    assert not world.log_calls and not world.hash_calls


# --- SUP-10 under the EXAMPLE declaration: installed distributions only ---------------------------


def _venv_path(prefix, key):
    return Path(sysconfig.get_path(key, scheme="venv", vars={"base": str(prefix), "platbase": str(prefix)}))


def _sglang_venv(prefix, version):
    bin_dir = prefix / "bin"
    bin_dir.mkdir(parents=True)
    interpreter = bin_dir / "python3"
    interpreter.symlink_to(Path(sys.executable).resolve())
    (prefix / "pyvenv.cfg").write_text(
        f"home = {Path(sys.executable).resolve().parent}\ninclude-system-site-packages = false\n")
    pure, plat = (_venv_path(prefix, key) for key in ("purelib", "platlib"))
    for path in {pure, plat}:
        path.mkdir(parents=True)

    def dist(name, revision, entries=None):
        metadata = pure / f"{name}-{revision}.dist-info"
        metadata.mkdir()
        (metadata / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {revision}\n\n")
        if entries is not None:
            (metadata / "entry_points.txt").write_text(entries)

    dist("sglang", version)
    dist("private-distribution-one", "1.0",
         f"[{GROUPS[0]}]\nprivate-entry = private_fixture:activate\n[console_scripts]\nprivate-cli = private_fixture:cli\n")
    (pure / "private_fixture.py").write_text("raise AssertionError('the metadata reader must not import entry points')\n")
    (pure / "fixture.pth").write_text("import private_fixture\n")
    return interpreter


@pytest.mark.parametrize("version", RELEASES)
def test_sup10_reads_installed_distributions_only_under_the_declared_group_absence(tmp_path, version,
                                                                                   declared_absence):
    interpreter = _sglang_venv(tmp_path / "private-venv", version)
    env = sglang_env(version)
    target = stock_target(env)
    path = tmp_path / "sglang-target.json"
    path.write_bytes(canonical_json(target))
    dispatches = []

    class InstalledWorld(World):
        def runner(self, argv, **kwargs):
            if "exec" not in argv:
                return super().runner(argv, **kwargs)
            command = argv[argv.index("--") + 1:]
            assert command[:5] == ["python3", "-I", "-S", "-B", "-c"]
            assert command[5] == inventory._DISTRIBUTIONS_PROGRAM != inventory._PROGRAM
            assert command[-2:] == [sha256_hex(canonical_json("sglang")), sha256_hex(canonical_json(["sglang", version]))]
            dispatches.append(command)
            self.after_exec = True
            return capture_pipes([str(interpreter), *command[1:]], **kwargs)

    def owned_api(role, document, after):
        if role == "namespaces":
            for item in document["items"]:
                item["kind"] = "Namespace"
        else:
            document["kind"] = "Pod"

    world = InstalledWorld(target)
    world.mutate = owned_api
    check = PACK.checks["SUP-10"]
    executor = KubernetesInstalledPluginInventoryExecutor({INSTALLED_PLUGIN_INVENTORY_OPTION: True, "target": str(path)},
        runner=world.runner, expected_target_sha256=sha256_hex(path.read_bytes()))
    draft = executor.run(check, env, {}, SGLangAdapter(), tmp_path / "work")
    assert len(dispatches) == 1 and not world.execs
    assert draft.status == ExecStatus.COMPLETED and draft.abort_reason is None
    assert draft.data_origin == DataOrigin.EXAMPLE
    # Step 1 collects entry points and plugin groups; a distributions-only read never attempts it.
    assert [step.attempted for step in draft.challenges] == [False] * len(check.challenge_steps)
    raw = draft.artifacts[0].path.read_text()
    assert all(text not in raw for text in ("private-entry", "private_fixture", "private-venv", "private-distribution",
                                            *GROUPS))
    doc = json.loads(raw)
    session = doc["observed_session"]
    assert session["inventory"]["groups"] == [] and session["inventory"]["distribution_count"] == 2
    assert session["inventory"]["engine_distribution_sha256"] == sha256_hex(canonical_json(["sglang", version]))
    assert session["inventory_source_sha256"] == inventory._DISTRIBUTIONS_PROGRAM_SHA256 != inventory._PROGRAM_SHA256
    assert session["plugin_group_vocabulary"] is None and session["declared_absence"]["cause"] == CAUSE
    assert doc["missing"][-2:] == ["installed_plugin_groups", inventory.GROUPS_UNREVIEWED]
    observations = _normalize(check, draft)["observations"]
    assert observations["supply_boot_sessions"]["collected"] is True
    assert observations["supply_boot_complete"] == {"value": False, "collected": True}
    assert inventory.GROUPS_UNREVIEWED in observations["supply_boot_missing"]["value"]


def test_sup10_vllm_reader_bytes_and_vocabulary_are_unchanged():
    assert inventory._READER == inventory._reader(GROUPS)
    assert inventory._READER.startswith(f"GROUPS = {GROUPS!r}\n")
    assert inventory._PROGRAM_SHA256 == sha256_hex(supervised_source(inventory._READER).encode())
    assert inventory._reader(()).startswith("GROUPS = ()\n")
    for version in VLLM_RELEASES:
        assert inventory.plugin_group_absence(vllm_env(version)) is None


# --- transport admission without I/O -----------------------------------------------------------


def _no_kubectl(*args, **kwargs):
    raise AssertionError("no kubectl in admission tests")


@pytest.mark.parametrize("version", RELEASES)
@pytest.mark.parametrize("check_id,parser", [(cid, cid == "SUP-05") for cid in ABSENCE_CHECKS])
def test_scoped_target_pin_admits_the_declared_absence(tmp_path, version, check_id, parser, declared_absence):
    from guard.application import _scoped_target_sha256

    env, target, _, _ = boot_world(tmp_path, version)
    content = canonical_json(target)
    assert _scoped_target_sha256(content, env, scoped_check=check_id, config_parser=parser) == sha256_hex(content)


# --- window checks (2026-12-15·12-17): the normal-only main-pass entry is refused, only the window runs them ---


@pytest.mark.parametrize("version", RELEASES)
@pytest.mark.parametrize("check_id", WINDOW_CHECKS)
def test_a_window_check_normal_entry_is_refused_on_sglang(tmp_path, version, check_id):
    from guard.application import _scoped_target_sha256

    env, target, path, world = boot_world(tmp_path, version)
    with pytest.raises(ValueError, match="^KUBERNETES_SCOPED_TARGET_INVALID$"):
        _scoped_target_sha256(canonical_json(target), env, scoped_check=check_id, config_parser=check_id == "SUP-05")
    # No declared absence and no reviewed SGLang source contract: the executor refuses before any engine read.
    assert supply_source_absence.declared(env, check_id) is None
    if check_id == "SUP-10":
        executor = KubernetesInstalledPluginInventoryExecutor(
            {INSTALLED_PLUGIN_INVENTORY_OPTION: True, "target": str(path)}, runner=world.runner,
            expected_target_sha256=sha256_hex(path.read_bytes()))
        values = {}
    else:
        executor, values = boot_executor(check_id, path, world.runner), deepcopy(ENTRY_CASES[check_id][2])
    with pytest.raises(ValueError, match=f"^{WINDOW_ENTRY_REFUSALS[check_id]}$"):
        executor.run(PACK.checks[check_id], env, values, SGLangAdapter(), tmp_path / "work")
    assert not world.execs and not world.hash_calls


@pytest.mark.parametrize("check_id", WINDOW_CHECKS)
def test_the_sglang_campaign_runs_a_window_check_only_through_its_paired_roles(tmp_path, check_id):
    from guard.configuration import supply_window_checks
    envs = [sglang_env(version) for version in RELEASES]
    targets = {"baseline": str(tmp_path / "baseline-target.json"), "candidate": str(tmp_path / "candidate-target.json")}
    config = campaign.build(PACK, envs, list(CAMPAIGN_CHECKS), targets,
                            supply_window={"checks": list(WINDOW_CHECKS)})
    assert supply_window_checks(config) == set(WINDOW_CHECKS)
    # The normal-only entry the declared absence used is gone; the role files come from the window.
    assert check_id not in config["check_config"]
    assert config["update"]["supply_window"]["mode"] == "after_main"


@pytest.mark.parametrize("version", RELEASES)
def test_sup08_code_selection_contract_rides_the_sglang_native_input_transport(version):
    env = sglang_env(version)
    transport = KubernetesHTTP(stock_target(env), env, duration=5, runner=_no_kubectl, profile=INPUT_VALIDATION_PROFILE)
    values = {"code_selection_fields": ["code_revision", "mm_processor_kwargs.code_revision"],
              "code_selection_allowed": False, "rejection_codes": ["400", "422"],
              "approved_code_revisions": ["a239c75031d0d32a44f2a89135f574c2318244de"]}
    contract = _contract(PACK.checks["SUP-08"], values, {}, transport.api_model)
    assert contract["path"] == "/v1/chat/completions" and set(contract["fields"]) == {"code_revision",
                                                                                      "mm_processor_kwargs"}
    transport.declare_input_contract(contract)


@pytest.mark.parametrize("version", RELEASES)
def test_container_config_reads_the_sglang_target_through_the_engine_neutral_transport(version):
    env = sglang_env(version)
    transport = KubernetesHTTP(stock_target(env), env, duration=5, runner=_no_kubectl, profile=REQUEST_BINDING_PROFILE)
    assert transport.api_model == "fixture-model" and transport.injected


# --- campaign main pass ------------------------------------------------------------------------


def _campaign(tmp_path):
    envs = [sglang_env(version) for version in RELEASES]
    targets = {"baseline": str(tmp_path / "baseline-target.json"), "candidate": str(tmp_path / "candidate-target.json")}
    return envs, campaign.build(PACK, envs, list(CAMPAIGN_CHECKS), targets)


def test_sglang_campaign_selects_the_four_kubernetes_executors_and_reviewed_entries(tmp_path):
    _, config = _campaign(tmp_path)
    assert config["executors"] == dict.fromkeys(
        ["container_config", "input_validation", "supply_boot", "template_validation"], "kubernetes")
    assert config["check_config"] == {
        "LIF-01": {NORMAL_STARTUP_LOAD_OPTION: True}, "REQ-07": {"req07_normal_only": True},
        "SUP-04": {"node_image_verification": "local-containerd-v1"}, "SUP-05": {SUP05_CONFIG_PARSER_OPTION: True},
        "SUP-07": {NORMAL_COMPILE_CACHE_OPTION: True}, "SUP-09": {BOOT_IDENTITY_OPTIONS["SUP-09"]: True},
        "SUP-10": {INSTALLED_PLUGIN_INVENTORY_OPTION: True}, "SUP-11": {BOOT_IDENTITY_OPTIONS["SUP-11"]: True},
        "SUP-12": {NORMAL_SAFETENSORS_READER_OPTION: True}}


@pytest.mark.parametrize("check_id", ["LIF-01", "PLT-01", "SUP-03", "SUP-04", "SUP-05", "SUP-07", "SUP-09", "SUP-10",
                                      "SUP-11", "SUP-12"])
def test_sglang_main_pass_reaches_the_reviewed_executor_of_each_supply_check(tmp_path, check_id):
    envs, config = _campaign(tmp_path)
    check = PACK.checks[check_id]
    for side, env in zip(("baseline", "candidate"), envs):
        raw = for_check(for_side(config, side), check.executor, check_id)
        settings = raw[check.executor]
        assert uses_reviewed_entry(check_id, settings)
        executor = registry.build_executor(check.executor, "kubernetes", raw, engine=env.engine.name,
                                           version=env.engine.version)
        assert eligible(check, settings, executor)


@pytest.mark.parametrize("version", RELEASES)
def test_sup08_and_req07_take_their_ordinary_sglang_paths(version):
    for name in ("input_validation", "template_validation"):
        assert registry.resolve_executor(name, "kubernetes", engine="sglang", version=version) is not None
    assert not uses_reviewed_entry("SUP-08", {"target": "EXAMPLE"})
    # The front step drops `req07_normal_only`, so REQ-07 runs its fixed-template challenge path.
    assert not uses_reviewed_entry("REQ-07", {"target": "EXAMPLE", "max_total_probe_tokens": 16384})


# --- REQ-07·SUP-03: the shipped guard text-chat template ---------------------------------------


def template_identity():
    return {"profile": CHAT_TEMPLATE_PROFILE, "version": "1", "sha256": CHAT_TEMPLATE_SHA256,
            "container_path": CHAT_TEMPLATE_CONTAINER_PATH, "content_format": "string", "request_overrides": False}


def test_sglang_adapter_supports_only_the_shipped_guard_template():
    import hashlib

    adapter = SGLangAdapter()
    identity = template_identity()
    assert adapter.supports_template_profile(identity) is True
    assert hashlib.sha256(CHAT_TEMPLATE_ASSET.read_bytes()).hexdigest() == CHAT_TEMPLATE_SHA256
    assert get_provider("sglang").template_profile() == {"sha256": CHAT_TEMPLATE_SHA256,
                                                         "container_path": CHAT_TEMPLATE_CONTAINER_PATH}
    for key, value in (("profile", "EXAMPLE-other"), ("version", "2"), ("sha256", "0" * 64),
                       ("container_path", "/EXAMPLE/other.jinja"), ("content_format", "openai"),
                       ("request_overrides", True), ("request_overrides", 0)):
        assert adapter.supports_template_profile({**identity, key: value}) is None, key
    assert adapter.supports_template_profile({}) is None and adapter.supports_template_profile(None) is None
    # An absent contract stays absent (None), never a refusal proof.
    assert evidence_contract(adapter, "supports_template_profile", {}) is None


def _sup03_inputs(path, argv):
    target = {"comparison_config": {"launch": {"argv": argv, "chat_template": template_identity()}}}
    path.write_bytes(canonical_json(target))
    executor = type("Executor", (), {"cfg": {"target": str(path)}})()
    return executor, sha256_hex(canonical_json(target))


def test_sup03_reviewed_entry_needs_the_sglang_approved_template_launch(tmp_path):
    # SGLang selects the shipped template with `--chat-template <path>` alone (no content-format option).
    check = PACK.checks["SUP-03"]
    values = {"allowed_template_sha256": [CHAT_TEMPLATE_SHA256]}
    env = sglang_env("0.5.22")
    executor, pin = _sup03_inputs(tmp_path / "template-target.json",
                                  [*SGLANG_ARGS, "--chat-template", CHAT_TEMPLATE_CONTAINER_PATH])
    assert required_input_gap(check, env, values, executor, pin) is None
    stock, stock_pin = _sup03_inputs(tmp_path / "stock-target.json", list(SGLANG_ARGS))
    assert required_input_gap(check, env, values, stock, stock_pin) == "REVIEWED_TEMPLATE_APPROVED_TARGET_REQUIRED"
