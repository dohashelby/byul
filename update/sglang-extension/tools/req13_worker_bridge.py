"""Exchange attempt-bound stage/feed receipts through the owner transport."""

from contextlib import contextmanager
from pathlib import Path
import re
from time import monotonic, sleep

from guard.models import canonical_json, sha256_hex
from guard_sglang.req13_seoul import ORDER

from prepare_req13_private_trial import read_pinned
from run_req13_target_feed import COLLECTOR_SHA256


class WorkerReceipts:
    def __init__(self, directory, attempt):
        self.directory = Path(directory)
        self.attempt = attempt
        if (not self.directory.is_dir() or self.directory.is_symlink()
                or type(attempt) is not str or not re.fullmatch(r"ATTEMPT-[A-Za-z0-9][A-Za-z0-9-]{0,95}", attempt)):
            raise ValueError("REQ13_WORKER_BRIDGE_SCOPE_UNVERIFIED")

    def _write(self, name, value):
        target = self.directory / name
        temporary = target.with_suffix(".pending")
        with temporary.open("xb") as stream:
            stream.write(canonical_json(value))
        temporary.rename(target)

    def _wait(self, filename, *, timeout):
        path = self.directory / filename
        deadline = monotonic() + timeout
        while not path.is_file():
            if monotonic() >= deadline:
                raise ValueError("REQ13_WORKER_RECEIPT_UNAVAILABLE")
            sleep(0.25)
        if path.is_symlink():
            raise ValueError("REQ13_WORKER_RECEIPT_LINK")
        # The transport publishes the digest first and atomically moves the exact receipt into place.
        with path.with_suffix(".sha256").open(encoding="ascii") as stream:
            pin = stream.read(66).strip()
        if not re.fullmatch("[0-9a-f]{64}", pin):
            raise ValueError("REQ13_WORKER_RECEIPT_PIN_INVALID")
        return read_pinned(path, pin)

    @contextmanager
    def stage_node(self, *, side, attempt_id, assets, selection):
        if attempt_id != self.attempt or side not in ORDER:
            raise ValueError("REQ13_WORKER_STAGE_SELECTION_CHANGED")
        expected = {key: selection[key] for key in (
            "roots", "owner_uid", "private_directory_mode", "asset_file_mode", "assets", "deployment_sha256",
            "container_data_directories",
        )}
        if {name: sha256_hex(raw) for name, raw in assets.items()} != expected["assets"]:
            raise ValueError("REQ13_WORKER_STAGE_BYTES_CHANGED")
        receipt = self._wait(side + "-staged.json", timeout=120)
        if receipt != expected:
            raise ValueError("REQ13_WORKER_STAGE_RECEIPT_CHANGED")
        yield receipt

    @contextmanager
    def start_feed(self, *, side, binding, run, preparation):
        if side not in ORDER:
            raise ValueError("REQ13_WORKER_FEED_SELECTION_CHANGED")
        root = preparation["roots"]["data"].removesuffix("/data") + "/gateway"
        self._write(side + "-feed.json", {
            "attempt": self.attempt, "side": side, "run": run, "root": root, "binding": binding,
        })
        try:
            receipt = self._wait(side + "-feed-ready.json", timeout=110)
            if (set(receipt) != {"pod_uid", "container_id", "snapshot_sha256", "collector_sha256"}
                    or receipt["pod_uid"] != binding["pod_uid"] or receipt["container_id"] != binding["container_id"]
                    or receipt["collector_sha256"] != COLLECTOR_SHA256
                    or type(receipt["snapshot_sha256"]) is not str
                    or re.fullmatch("[0-9a-f]{64}", receipt["snapshot_sha256"]) is None):
                raise ValueError("REQ13_WORKER_FEED_GENERATION_CHANGED")
            yield receipt
        finally:
            self._write(side + "-feed-finish.json", {
                "attempt": self.attempt, "side": side, "pod_uid": binding["pod_uid"],
            })
