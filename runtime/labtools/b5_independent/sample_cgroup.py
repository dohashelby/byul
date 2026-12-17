"""Collect bounded Linux cgroup-v2 counter snapshots outside the request path."""

import argparse
import json
import os
from pathlib import Path
from time import monotonic, monotonic_ns, sleep, time_ns


FILES = ("cpu.stat", "cpu.pressure", "io.pressure", "io.stat", "memory.current")


def snapshot(cgroup, proc_stat=None, device=None):
    row = {"monotonic_ns": monotonic_ns(), "realtime_ns": time_ns(), "files": {}, "unavailable": {}}
    for name in FILES:
        try:
            row["files"][name] = (cgroup / name).read_text().strip()
        except OSError as error:
            row["unavailable"][name] = type(error).__name__
    if proc_stat is not None:
        try:
            major, minor = device.split(":")
            disk = next((line.split() for line in proc_stat.read_text().splitlines()
                         if line.split()[:2] == [major, minor]), None)
            if disk is None:
                row["unavailable"]["block_device"] = "missing from diskstats"
            else:
                row["files"]["block_device"] = disk
        except OSError as error:
            row["unavailable"]["block_device"] = type(error).__name__
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cgroup", type=Path, required=True, help="explicit cgroup-v2 directory of the Gateway")
    parser.add_argument("--seconds", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--device", help="optional MAJOR:MINOR from the resolved journal mount")
    args = parser.parse_args()
    root = Path("/sys/fs/cgroup").resolve()
    cgroup = args.cgroup.resolve()
    if not cgroup.is_relative_to(root) or not (root / "cgroup.controllers").is_file():
        parser.error("a Linux cgroup-v2 directory under /sys/fs/cgroup is required")
    if not 1 <= args.seconds <= 600:
        parser.error("capture duration must be from 1 to 600 seconds")
    if args.device and (len(args.device.split(":")) != 2 or not all(i.isdigit() for i in args.device.split(":"))):
        parser.error("device must be MAJOR:MINOR")
    if args.output.parent.stat().st_mode & 0o077:
        parser.error("sample output directory must be private (0700)")
    os.umask(0o077)
    with args.output.open("x", encoding="utf-8") as stream:
        rows = []
        initial = monotonic()
        try:
            for second in range(args.seconds + 1):
                sleep(max(0.0, initial + second - monotonic()))
                rows.append(snapshot(cgroup, Path("/proc/diskstats") if args.device else None, args.device))
        except KeyboardInterrupt:
            pass
        stream.write(json.dumps({"cgroup": str(cgroup), "device": args.device, "samples": rows}) + "\n")


if __name__ == "__main__":
    main()
