from byul_platform.sources.runtime import LiveRuntimeSource


def test_historical_rows_use_recorded_target_and_keep_unknown_target():
    class Gateway:
        def get(self, path, params=None):
            if path.startswith("/api/requests"):
                old, missing = ({
                    "request_id": rid * 32, "result": "DENIED",
                    "recorded_at": "2026-12-07T03:00:00Z", **fields,
                } for rid, fields in (("a", {"target_id": "old-target"}), ("b", {})))
                if path == "/api/requests":
                    return {"detail_level": "summary", "requests": [old, missing]}
                return {"detail_level": "summary", "final_state": old}
            if params["source"] in {"hubble", "tetragon"}:
                return {"detail_level": "summary", "observations": [{
                    "source": params["source"], "kind": "network_flow" if params["source"] == "hubble" else "process_exec",
                    "observed_at": "2026-12-07T03:00:00Z",
                }, {"source": params["source"], "kind": "network_flow",
                    "observed_at": "2026-12-07T03:00:00Z", "target_id": "explicit-target"}]}
            return {"detail_level": "summary", "observations": []}

    live = LiveRuntimeSource(Gateway(), "fixture", target_ref="assigned-target")
    for batch in (live.events(), live.request_rows()):
        requests = {row["event_id"]: row["target_ref"] for row in batch.candidates
                    if row["source"] == "gateway"}
        assert requests == {"req:" + "a" * 32: "old-target", "req:" + "b" * 32: None}
    rows = live.events().candidates
    assert sorted(r["target_ref"] for r in rows if r["target_ref"] is not None) == [
        "explicit-target", "explicit-target", "old-target",
    ]
    assert live.request_detail("a" * 32).event["target_ref"] == "old-target"
