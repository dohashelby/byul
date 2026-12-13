"""Local hook microbenchmark. This does not measure model TTFT or core RSS."""

import json
import resource
import statistics
import sys
import time
from types import SimpleNamespace as NS

from serving_runtime.audit_plugin.plugin import AuditSpanWriter, WriterOptions
from test_kv_prefix_audit import core_request_id, fixture, request


def run(output, enabled):
    rounds = []
    for repeat in range(5):
        with AuditSpanWriter(output, options=WriterOptions(async_write=True)) as writer:
            scheduler, _ = fixture(enabled, writer=writer)
            block = NS(block_id=1, block_hash=b"BENIGN-FIXTURE", is_null=False)
            samples = []
            start = time.perf_counter_ns()
            for i in range(5000):
                req = request("a", block)
                req.request_id = core_request_id(f"{i:032x}")
                begin = time.perf_counter_ns()
                step = scheduler.schedule(req)
                scheduler.update_from_output(step, NS(req_ids=[req.request_id]))
                samples.append(time.perf_counter_ns() - begin)
            elapsed = time.perf_counter_ns() - start
            rounds.append({
                "round": repeat + 1, "schedule_to_stub_output_p95_us": sorted(samples)[4749] / 1000,
                "stub_requests_per_s": len(samples) * 1e9 / elapsed,
                "writer_drops": writer.dropped_spans,
            })
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    print(json.dumps({
        "enabled": enabled, "rounds": rounds,
        "median_p95_us": statistics.median(r["schedule_to_stub_output_p95_us"] for r in rounds),
        "median_stub_requests_per_s": statistics.median(r["stub_requests_per_s"] for r in rounds),
        "process_peak_rss_bytes": rss if sys.platform == "darwin" else rss * 1024,
    }))


if __name__ == "__main__":
    run(sys.argv[1], sys.argv[2] == "on")
