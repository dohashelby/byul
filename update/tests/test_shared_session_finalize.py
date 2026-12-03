"""Side wrap-up: the shared lifecycle session is sealed once after each side's dispatch (decision A)."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from guard.adapters import vllm_campaign_lifecycle_sensor as campaign
from guard.collectors import lifecycle
from guard.configuration import SHARED_LIFECYCLE_OPTION
from guard.executors import kubernetes_lifecycle_capture as capture
from guard.executors import shared_session
from guard.models import load_pack

REPOSITORY = Path(__file__).resolve().parents[2]
PACK = load_pack(Path(__file__).resolve().parents[1] / "packs/PACK-BASELINE")
ENV = SimpleNamespace(ref=lambda: SimpleNamespace(model_dump=lambda mode: {"id": "ENV"}))


class _Reader:
    calls = []
    sealed = True

    def __init__(self, target, env, prepared, **kwargs):
        self.calls.append((target, prepared["session"]))

    def seal_session(self):
        return {"sealed": self.sealed}

    def report(self):
        return {}


def _side(tmp_path, *, diverge=False):
    tmp_path.mkdir(parents=True, exist_ok=True)
    prepared = lifecycle.prepare_assets(tmp_path / "assets", REPOSITORY, profile=campaign.CAMPAIGN_031_PROFILE)
    manifest = str(tmp_path / "assets" / "manifest.json")
    target = tmp_path / "target.json"
    target.write_text(json.dumps({"lab": True, "kubernetes": {"run_id": "run", "context": "ctx",
                                                             "engine": {"container": "engine"}}}))
    raw = {"check_config": {}}
    for cid in ("LIF-10", "LIF-14"):
        # A per-check entry is that check's executor section, merged over the shared one (for_check).
        entry = {"prepared": manifest, "target": str(target)}
        if cid != "LIF-14":
            entry[SHARED_LIFECYCLE_OPTION] = True
        raw["check_config"][cid] = entry
    if diverge:
        raw["check_config"]["LIF-10"]["prepared"] = str(tmp_path / "other.json")
    return raw, prepared


def test_side_without_a_shared_session_is_left_alone():
    assert shared_session.finalize({"check_config": {"LIF-14": {}}}, ENV, PACK) is None


def test_finalize_seals_through_the_sealing_member_target(tmp_path, monkeypatch):
    raw, prepared = _side(tmp_path)
    monkeypatch.setattr(capture, "KubernetesLifecycleReader", _Reader)
    _Reader.calls, _Reader.sealed = [], True
    report = shared_session.finalize(raw, ENV, PACK)
    assert report["sealed"] is True and report["diagnostic_codes"] == []
    assert report["members"] == ["LIF-10", "LIF-14"] and report["session"] == prepared["session"]
    (target, session), = _Reader.calls
    assert target["run_id"] == "run" and target["kubernetes"] == {"context": "ctx", "engine": {"container": "engine"}}


def test_unsealed_or_divergent_sessions_are_reported_not_raised(tmp_path, monkeypatch):
    monkeypatch.setattr(capture, "KubernetesLifecycleReader", _Reader)
    raw, _ = _side(tmp_path / "a")
    _Reader.sealed = False
    assert shared_session.finalize(raw, ENV, PACK)["diagnostic_codes"] == ["SHARED_SESSION_FINALIZE_SEAL_UNAVAILABLE"]
    raw, _ = _side(tmp_path / "b", diverge=True)
    report = shared_session.finalize(raw, ENV, PACK)
    assert report["sealed"] is False
    assert report["diagnostic_codes"] == ["SHARED_SESSION_FINALIZE_PREPARED_DIVERGES"]


def test_stock_target_session_is_never_sealed(tmp_path, monkeypatch):
    # 2026-12-03 D3: sealing is a state change; even a qualified sensor overlay admits reads only.
    monkeypatch.setattr(capture, "KubernetesLifecycleReader", _Reader)
    raw, _ = _side(tmp_path)
    path = Path(raw["check_config"]["LIF-14"]["target"])
    path.write_text(json.dumps({**json.loads(path.read_text()), "lab": False}))
    _Reader.calls, _Reader.sealed = [], True
    report = shared_session.finalize(raw, ENV, PACK)
    assert report["sealed"] is False and _Reader.calls == []
    assert report["diagnostic_codes"] == ["SHARED_SESSION_FINALIZE_STOCK_TARGET_NOT_SEALED"]
