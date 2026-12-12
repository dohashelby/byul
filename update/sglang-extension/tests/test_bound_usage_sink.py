"""Exercise the installed receiver and protected writer on an owned loopback."""

from contextlib import closing
import http.client
from pathlib import Path
import threading

import pytest

from guard.adapters.engine_provider import get_provider
from guard.core.select import select
from guard.models import Mode, load_pack, sha256_hex
from guard.store import Store
from guard.store.packs import put_pack
from guard_sglang.bound_usage_sink import review_usage_journal
from guard_sglang.catalog import RELEASES
from guard_sglang.field_preparation import stage_usage_settings
from tests.builders import environment, policy


@pytest.mark.parametrize("side", tuple(RELEASES))
def test_sealed_plan_receiver_records_original_with_process_and_clock(tmp_path, side):
    pack = load_pack(Path(__file__).resolve().parents[2] / "packs" / "PACK-BASELINE")
    rule = policy(pack.ref(), scope={"include": ["OBS-05"]}, values={"OBS-05": {
        "usage_allowed": True, "usage_report_paths": [], "usage_settings_fresh_process": True,
        "allowed_usage_fields": ["request_count"], "allowed_usage_sinks": ["internal-example"],
    }})
    envs = [environment(id=f"ENV-{label.upper()}", engine={"name": "sglang", "version": version})
            for label, version in RELEASES.items()]
    plan = select(pack, envs, rule, mode=Mode.update)
    store = Store(tmp_path / "store")
    put_pack(store, pack.path)
    store.put_many([rule, *envs, plan])
    observer = tmp_path / "usage-settings"
    staged = stage_usage_settings(store, plan.ref(), side, "OBS-05", "a" * 32, observer)
    assert staged["version"] == RELEASES[side] and not staged["observer_installed"]
    for name, info in staged["observer_receipt"]["assets"].items():
        assert sha256_hex((observer / name).read_bytes()) == info["sha256"]
    selection = tmp_path / "exporter-selection"
    selected = stage_usage_settings(store, plan.ref(), side, "OBS-05", "a" * 32, selection,
                                    exporter_selection=True)
    assert selected["observer_receipt"]["schema"] == "guard-sglang-usage-settings-session/2"
    assert not selected["observer_installed"] and not selected["actual_selected_sender_verified"]
    assert staged["observer_receipt"]["assets"]["usage-settings-bootstrap.py"]["sha256"] != (
        selected["observer_receipt"]["assets"]["usage-settings-bootstrap.py"]["sha256"])
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    journal = private / "arrivals.jsonl"
    scope = {"target_sha256": "d" * 64, "session": "e" * 32, "attempt": 1}
    provider = get_provider("sglang")
    body = b'{"request_count":4,"example_only_private":"EXAMPLE-fingerprint-only"}'
    with provider.evidence_contract(
        "sglang_owned_usage_receiver_capture", store, plan.ref(), side, "internal-example",
        address="127.0.0.1", port=0, journal_path=journal, **scope,
    ) as server:
        server.timeout = 2
        reader = threading.Thread(target=server.handle_request)
        reader.start()
        try:
            with closing(http.client.HTTPConnection(*server.server_address, timeout=2)) as connection:
                connection.request("POST", "/usage", body, {"Content-Type": "application/json"})
                assert connection.getresponse().status == 204
        finally:
            reader.join(3)
    raw = journal.read_bytes()
    read_scope = {"journal": journal, "journal_sha256": sha256_hex(raw), **scope}
    review = review_usage_journal(store, plan.ref(), side, "internal-example", **read_scope)
    received, = review["receipts"]
    assert received["original_receipt"]["payload_sha256"] == sha256_hex(body)
    assert received["original_receipt"]["unapproved_field_count"] == 1
    assert received["receiver_socket_observed"] and received["arrival_clock_ordered_before_callback"]
    assert not received["same_engine_send_verified"] and not review["sender_authenticated"]
    assert b"EXAMPLE-fingerprint-only" not in raw
    assert not list(store.iter_kind("EVD"))
    with pytest.raises(ValueError, match="JOURNAL_PIN_MISMATCH"):
        review_usage_journal(store, plan.ref(), side, "internal-example",
                             **{**read_scope, "journal_sha256": "0" * 64})
