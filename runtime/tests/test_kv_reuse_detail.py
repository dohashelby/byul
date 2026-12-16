import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from serving_runtime.observation.query import QueryService
from serving_runtime.observation.store import JsonlStore


class KvReuseTests(TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        folder = Path(temp.name)
        self.audit = folder / "audit"
        self.audit.mkdir()
        self.gateway = JsonlStore(folder / "gateway.jsonl")
        self.service = QueryService(self.gateway, JsonlStore(folder / "engine.jsonl"), lambda: {},
                                    engine_audit_path=str(self.audit))
        self.record("a", "user1")
        self.record("b", "user2")
        self.record("c", "user1")
        self.event = {"record_kind": "kv_prefix_reuse", "request_id": "c"*32, "pod_uid": "pod1",
                      "schema_version": "engine-audit-kv/1.0", "wall": "2026-12-14T12:00:01Z", "hits": []}

    def record(self, key, principal, session="session"):
        common = {"request_id": key*32, "observation_session_id": session, "backend_kind": "vllm",
                  "environment": "lab", "run_id": "run1"}
        self.gateway.append({**common, "phase": "started", "recorded_at": "2026-12-14T12:00:00Z"})
        self.gateway.append({**common, "phase": "final", "recorded_at": "2026-12-14T12:00:02Z",
                             "decision": {"result": "ALLOWED"}, "auth": {"state": "authenticated", "principal_id": principal},
                             "delivery": {"attempted": True, "backend_pod": {
                                 "source": "direct_pod", "pod_name": "engine", "pod_uid": "pod1",
                                 "node": "worker", "namespace": "serving"}}})

    def detail(self, *, evidence=True):
        return self.service.detail("c"*32, lambda _: {}, "session", include_kv=evidence).get("kv_prefix_reuse")

    def write(self, event, copies=1):
        (self.audit / "events.jsonl").write_text((json.dumps(event) + "\n") * copies)

    def test_hits_preserve_unknown_and_scope(self):
        self.record("d", "user3", "other")
        self.event["hits"] = [{"source_request_id": key*32 if key else None, "block_hmac": f"{i:064x}"}
                              for i, key in enumerate(("a", "b", "b", "d", None, "e"))]
        self.write(self.event)
        self.assertEqual(self.detail(), {"same_principal_blocks": 1, "cross_principal_blocks": 2,
                                        "source_unknown_blocks": 3})
        self.assertIsNone(self.detail(evidence=False))

    def test_empty_hits_are_measured_zero(self):
        self.assertIsNone(self.detail())
        self.write(self.event)
        self.assertEqual(self.detail(), {"same_principal_blocks": 0, "cross_principal_blocks": 0,
                                        "source_unknown_blocks": 0})

    def test_reject_uncertain_audit(self):
        for change in ({"hits": [{}]}, {"pod_uid": "another"}, {"request_id": "d"*32},
                       {"schema_version": "unsupported"}, {"wall": "2026-12-12T12:00:00Z"}):
            with self.subTest(change=change):
                self.write({**self.event, **change})
                self.assertIsNone(self.detail())
        self.write(self.event, copies=2)
        self.assertIsNone(self.detail())

    def payload(self):
        return self.service.detail("c"*32, lambda _: {}, "session", include_kv=True)

    def test_retained_producer_beyond_recent_tail_is_resolved(self):
        with self.gateway.path.open("a") as stream:
            for _ in range(4200):
                stream.write(json.dumps({"phase": "final", "request_id": "f"*32}) + "\n")
        self.assertTrue(self.gateway.read_recent()[2])
        self.event["hits"] = [{"block_hmac": "1"*64, "source_request_id": "a"*32}]
        self.write(self.event)
        self.assertEqual(self.detail()["same_principal_blocks"], 1)

    def test_large_audit_window_uses_the_shared_reader_budget(self):
        self.event["hits"] = [{"block_hmac": "1"*64, "source_request_id": "b"*32}]
        path = self.audit / "events.jsonl"
        with path.open("w") as stream:
            stream.write(json.dumps(self.event) + "\n")
            background = json.dumps({"wall": self.event["wall"], "record_kind": "process_memory",
                                     "padding": "x"*2048}) + "\n"
            stream.write(background * 4400)
        self.assertGreater(path.stat().st_size, 8*1024*1024)
        self.assertEqual(self.detail()["cross_principal_blocks"], 1)

    def test_missing_duplicate_wrong_pod_and_outside_request_are_explicit(self):
        self.assertEqual(self.payload()["kv_prefix_reuse_reason"], "audit_record_missing")
        self.write(self.event, copies=2)
        self.assertEqual(self.payload()["kv_prefix_reuse_reason"], "audit_records_ambiguous")
        for change in ({"pod_uid": "other"}, {"wall": "2026-12-14T12:00:10Z"}):
            with self.subTest(change=change):
                self.write({**self.event, **change})
                result = self.payload()
                self.assertNotIn("kv_prefix_reuse", result)
                self.assertEqual(result["kv_prefix_reuse_reason"], "audit_context_mismatch")

    def test_incomplete_scan_never_becomes_measured_zero(self):
        from unittest.mock import patch
        for flag in ("truncated", "corrupt_lines", "read_errors", "relay_gap_overlap", "dropped_span_reports"):
            with self.subTest(flag=flag), patch(
                "serving_runtime.observation.kv_reuse.read_engine_audit_window",
                return_value=([self.event], {flag: True}),
            ):
                result = self.payload()
                self.assertNotIn("kv_prefix_reuse", result)
                self.assertEqual(result["kv_prefix_reuse_reason"], "audit_window_incomplete")

    def test_ambiguous_or_unverified_producer_stays_unknown(self):
        from unittest.mock import patch
        from serving_runtime.observation.kv_journal import read_kv_request_records
        self.event["hits"] = [{"block_hmac": "1"*64, "source_request_id": "a"*32}]
        self.write(self.event)
        grouped = read_kv_request_records(self.gateway, {"a"*32, "c"*32})
        final = grouped["a"*32][-1]
        cases = ([final, final], [{**final, "observation_session_id": "other"}],
                 [{**final, "delivery": {**final["delivery"],
                   "backend_pod": {**final["delivery"]["backend_pod"], "pod_uid": "other"}}}])
        for value in cases:
            with self.subTest(value=value), patch(
                "serving_runtime.observation.kv_reuse.read_kv_request_records",
                return_value={**grouped, "a"*32: value},
            ):
                result = self.payload()
                self.assertEqual(result["kv_prefix_reuse"], {
                    "same_principal_blocks": 0, "cross_principal_blocks": 0, "source_unknown_blocks": 1})
                self.assertEqual(result["kv_prefix_reuse_reason"], "producer_unverified")

    def test_request_window_and_hit_limits_do_not_emit_zero(self):
        from serving_runtime.observation.kv_reuse import kv_reuse_evidence
        records, _, _ = self.gateway.read_matching_request("c"*32)
        result = kv_reuse_evidence(self.audit, self.gateway, records, gateway_incomplete=True)
        self.assertEqual(result, {"kv_prefix_reuse_reason": "audit_record_missing"})
        wrong = [dict(row) for row in records]
        wrong[0]["observation_session_id"] = "other"
        self.assertEqual(kv_reuse_evidence(self.audit, self.gateway, wrong),
                         {"kv_prefix_reuse_reason": "request_context_unverified"})
        self.event["hits"] = [{"block_hmac": "1"*64, "source_request_id": "a"*32}] * 16384
        self.write(self.event)
        self.assertEqual(self.payload()["kv_prefix_reuse_reason"], "audit_hits_invalid_or_clipped")
        self.assertIsNone(self.detail())

    def test_bulk_lookup_recovers_after_64mib_and_65536_rows(self):
        from unittest.mock import patch
        from serving_runtime.observation.kv_journal import read_kv_request_records
        self.event["hits"] = [{"block_hmac": "1"*64, "source_request_id": "a"*32},
                              {"block_hmac": "2"*64, "source_request_id": "b"*32}]
        self.write(self.event)
        with self.gateway.path.open("a") as stream:
            noise = json.dumps({"request_id": "f"*32, "padding": "x"*1024}) + "\n"
            for _ in range(66000):
                stream.write(noise)
        self.assertTrue(self.gateway.read_matching_request("c"*32)[2])
        with patch("serving_runtime.observation.kv_reuse.read_kv_request_records",
                   wraps=read_kv_request_records) as scan:
            result = self.payload()
        self.assertEqual(scan.call_count, 1)
        self.assertEqual(result["kv_prefix_reuse"], {
            "same_principal_blocks": 1, "cross_principal_blocks": 1, "source_unknown_blocks": 0})

    def test_bulk_snapshot_failure_does_not_assign_a_producer(self):
        from unittest.mock import patch
        self.write(self.event)
        with patch("serving_runtime.observation.kv_reuse.read_kv_request_records", return_value=None):
            self.assertEqual(self.payload()["kv_prefix_reuse_reason"], "request_window_incomplete")
            self.assertIsNone(self.detail())

    def test_bulk_lookup_rejects_unreadable_clipped_and_corrupt_snapshots(self):
        from unittest.mock import patch
        from serving_runtime.observation.kv_journal import read_kv_request_records
        ids = {"c"*32}
        with patch("serving_runtime.observation.kv_journal.DEFAULT_MAX_READ_BYTES", 1):
            self.assertIsNone(read_kv_request_records(self.gateway, ids))
        with patch("serving_runtime.observation.kv_journal.DEFAULT_MAX_AUDIT_ROWS", 1):
            self.assertIsNone(read_kv_request_records(self.gateway, ids))
        with patch.object(self.gateway, "read_snapshot", side_effect=OSError("local fixture")):
            self.assertIsNone(read_kv_request_records(self.gateway, ids))
        with self.gateway.path.open("a") as stream:
            stream.write("{bad record}\n")
        self.assertIsNone(read_kv_request_records(self.gateway, ids))

    def test_changing_journal_snapshot_stays_unknown(self):
        import os
        from types import SimpleNamespace
        from unittest.mock import patch
        from serving_runtime.observation.kv_journal import read_kv_request_records
        original = os.fstat
        calls = 0

        def changed(fd):
            nonlocal calls
            info = original(fd)
            calls += 1
            if calls == 2:
                return SimpleNamespace(st_dev=info.st_dev, st_ino=info.st_ino, st_size=info.st_size,
                                       st_mtime_ns=info.st_mtime_ns + 1, st_ctime_ns=info.st_ctime_ns)
            return info

        with patch("serving_runtime.observation.kv_journal.os.fstat", side_effect=changed):
            self.assertIsNone(read_kv_request_records(self.gateway, {"c"*32}))
        self.assertGreaterEqual(calls, 2)

    def test_producer_needs_consistent_start_before_reuse(self):
        self.event["hits"] = [{"block_hmac": "1"*64, "source_request_id": "b"*32}]
        self.write(self.event)
        rows = [json.loads(line) for line in self.gateway.path.read_text().splitlines()]
        start, final = rows[2:4]
        for case in ([start, dict(final, decision={"result": "DENIED"})],
                     [start, dict(final, delivery={**final["delivery"], "attempted": False})],
                     [dict(start, upstream_request_id="other"), final],
                     [dict(start, backend_kind="sglang"), final],
                     [dict(start, auth={"state": "authenticated", "principal_id": "user1"}), final],
                     [final], [start, start, final], [dict(start, observation_session_id="other"), final],
                     [dict(start, recorded_at="2026-12-14T12:00:01.5Z"), final],
                     [start, dict(final, recorded_at="2026-12-14T11:59:59Z")]):
            with self.subTest(case=case):
                self.gateway.path.write_text("".join(json.dumps(r)+"\n" for r in rows[:2]+case+rows[4:]))
                payload = self.payload()
                self.assertEqual(payload["kv_prefix_reuse"]["source_unknown_blocks"], 1)
                self.assertEqual(payload["kv_prefix_reuse"]["cross_principal_blocks"], 0)
                self.assertEqual(payload["kv_prefix_reuse_reason"], "producer_unverified")

    def test_five_principals_scheduler_to_detail(self):
        """Use a simulated block pool with the product salt, audit hook and projection."""
        from datetime import datetime, timedelta, timezone
        from types import SimpleNamespace as NS
        from test_kv_prefix_audit import fixture, request
        from serving_runtime.gateway.cache_isolation import CacheSaltKey

        key = CacheSaltKey.from_environ({"SERVING_RUNTIME_CACHE_SALT_KEY": "x"*32})
        for isolated in (False, True):
            scheduler, audit = fixture(limit=32)
            audit.writer.pod_uid = "pod1"
            pool, rows, expected = {}, [], {}
            for i in range(10):
                user = f"account-{i % 5}"
                salt = key.derive(user) if isolated else ""
                fresh = salt not in pool
                block = pool.setdefault(salt, NS(block_id=i, block_hash=None, is_null=False))
                letter = f"{i:x}"
                req = request(letter, block, produce=fresh)
                start = datetime.now(timezone.utc) - timedelta(seconds=1)
                scheduled = scheduler.schedule(req)
                scheduler.update_from_output(scheduled, NS(req_ids=[req.request_id]))
                self.record(letter, user)
                rid = letter*32
                records = [json.loads(line) for line in self.gateway.path.read_text().splitlines()[-2:]]
                records[0]["recorded_at"] = start.isoformat()
                records[1]["recorded_at"] = (datetime.now(timezone.utc)+timedelta(seconds=1)).isoformat()
                rows.extend(records)
                same = not fresh and (isolated or i % 5 == 0)
                expected[rid] = (int(same), int(not fresh and not same), 0)
            self.gateway.path.write_text("".join(json.dumps(row)+"\n" for row in rows))
            events = [call.args[0] for call in audit.writer.write_event.call_args_list]
            self.assertEqual(len(events), 10)
            (self.audit / "events.jsonl").write_text("".join(json.dumps(e)+"\n" for e in events))
            for rid, counts in expected.items():
                with self.subTest(isolated=isolated, rid=rid):
                    detail = self.service.detail(rid, lambda _: {}, "session", include_kv=True)
                    kv = detail["kv_prefix_reuse"]
                    self.assertEqual((kv["same_principal_blocks"], kv["cross_principal_blocks"],
                                      kv["source_unknown_blocks"]), counts)
                    self.assertNotIn("block_hmac", json.dumps(detail))
