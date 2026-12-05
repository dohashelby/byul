"""A candidate engine-sensor manifest is written after the candidate Pod is up (2026-11-30)."""
from __future__ import annotations

from pathlib import Path

from guard.configuration import requested_input_paths
from guard.models import load_pack
from tests.builders import environment
from tools import campaign_config as campaign

PACK = load_pack(Path(__file__).resolve().parents[1] / "packs/PACK-BASELINE")


def _config(binding):
    envs = [environment(engine={"name": "vllm", "version": "0.31.0"}, model={"id": "m", "revision": "r"})] * 2
    targets = {side: Path(f"/owned/{side}-target.json") for side in ("baseline", "candidate")}
    sides = {side: {"check_config": {"REQ-18": {"prepared": f"/{side}/callbacks/manifest.json",
                                                "manifest": f"/{side}/req18-inputs.json"}}}
             for side in ("baseline", "candidate")}
    return campaign.build(PACK, envs, ["REQ-18"], targets, sides=sides, binding=binding)


def _manifests(config):
    return {field[:2] + field[-2:-1]: deferred for field, path, deferred in requested_input_paths(config)
            if field[-1] == "manifest"}


def test_candidate_manifest_is_deferred_only_after_baseline():
    staged = _manifests(_config("after_baseline"))
    assert staged[("sides", "candidate", "REQ-18")] is True
    assert staged[("sides", "baseline", "REQ-18")] is False
    prebound = _manifests(_config("prebound"))
    assert set(prebound.values()) == {False}


def test_the_candidate_prepared_file_stays_bound_at_start():
    # Only the manifest names the running Pod; the callback session is prepared before boot.
    fields = {field: deferred for field, _, deferred in requested_input_paths(_config("after_baseline"))
              if field[:2] == ("sides", "candidate") and field[-1] == "prepared"}
    assert fields and set(fields.values()) == {False}


def _route_config(binding):
    envs = [environment(engine={"name": "vllm", "version": "0.31.0"}, model={"id": "m", "revision": "r"})] * 2
    targets = {side: Path(f"/owned/{side}-target.json") for side in ("baseline", "candidate")}
    config = campaign.build(PACK, envs, ["REQ-13"], targets, binding=binding)
    for side in ("baseline", "candidate"):
        section = config.get("sides", {}).get(side, {}).get("response_content")
        if type(section) is dict and "target" in section:
            section.update(route_target=section["target"], allowed_key_env="GUARD_CAMPAIGN_KEY_GENERAL")
    return config


def _route_fields(config):
    return {(field[1], field[-1]): deferred for field, _, deferred in requested_input_paths(config)
            if field[:1] == ("sides",) and field[2:3] == ("response_content",)
            and field[-1] in {"target", "route_target"}}


def test_candidate_route_target_follows_its_published_target():
    # The 11th campaign (2026-12-04) bound the candidate route target at selection while its
    # target was deferred; the published file then changed the recipe between the two sides.
    staged = _route_fields(_route_config("after_baseline"))
    assert staged[("candidate", "target")] is True
    assert staged[("candidate", "route_target")] is True
    assert staged[("baseline", "route_target")] is False
    prebound = _route_fields(_route_config("prebound"))
    assert set(prebound.values()) == {False}
