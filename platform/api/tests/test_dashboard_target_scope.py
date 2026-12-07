from byul_platform.sources.runtime import LiveRuntimeSource


def test_live_connection_assigns_only_missing_targets():
    class Gateway:
        def get(self, path, params=None):
            if path == "/api/requests":
                return {"detail_level": "summary", "requests": [{
                    "request_id": "a" * 32, "result": "DENIED",
                    "recorded_at": "2026-12-07T03:00:00Z",
                }]}
            if params["source"] in {"hubble", "tetragon"}:
                return {"detail_level": "summary", "observations": [{
                    "source": params["source"], "kind": "network_flow" if params["source"] == "hubble" else "process_exec",
                    "observed_at": "2026-12-07T03:00:00Z",
                }, {"source": params["source"], "kind": "network_flow",
                    "observed_at": "2026-12-07T03:00:00Z", "target_id": "explicit-target"}]}
            return {"detail_level": "summary", "observations": []}

    live = LiveRuntimeSource(Gateway(), "fixture", target_ref="assigned-target")
    rows = live.events().candidates
    assert sorted(r["target_ref"] for r in rows) == ["assigned-target"] * 3 + ["explicit-target"] * 2
    unknown = LiveRuntimeSource(Gateway(), "fixture").events().candidates
    assert sum(row["target_ref"] is None for row in unknown) == 3
