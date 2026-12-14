"""Discover live and rotated files using the journal stream ordering contract."""

from pathlib import Path
import re

from serving_runtime.observation.relay_gaps import RELAY_GAPS_FILENAME


_ROTATED_SUFFIX_RE = re.compile(r"^(.+\.jsonl)(?:\.(?:(segment)-(\d+)(?:\.(\d+))?|(\d+)))?$")


def discover_journal_streams(
    target: Path,
    *,
    rotation_pattern: re.Pattern[str] = _ROTATED_SUFFIX_RE,
) -> list[list[Path]]:
    """Group live .jsonl and rotated/segment files per stream, newest first."""
    groups: dict[str, list[tuple[tuple[int, int, int], Path]]] = {}
    if not target.exists():
        return []
    if target.is_file():
        candidates = [target]
        prefix = f"{target.name}."
        for sibling in target.parent.iterdir():
            if sibling.is_file() and sibling.name.startswith(prefix):
                candidates.append(sibling)
    elif target.is_dir():
        candidates = [child for child in target.iterdir() if child.is_file()]
    else:
        return []

    for path in candidates:
        if path.name in {RELAY_GAPS_FILENAME, "relay-provenance.jsonl"}:
            continue
        match = rotation_pattern.match(path.name)
        if not match:
            continue
        base_name = match.group(1)
        ngroups = len(match.groups())
        if ngroups >= 5 and match.group(2) == "segment":
            seg_num = int(match.group(3))
            sub_num = int(match.group(4)) if match.group(4) is not None else 0
            sort_key = (2, -seg_num, -sub_num)
        elif ngroups >= 5 and match.group(5) is not None:
            sort_key = (1, int(match.group(5)), 0)
        elif ngroups >= 2 and match.group(2) is not None and match.group(2).isdigit():
            sort_key = (1, int(match.group(2)), 0)
        else:
            sort_key = (0, 0, 0)
        groups.setdefault(base_name, []).append((sort_key, path))

    streams: list[list[Path]] = []
    for base_name in sorted(groups):
        ordered = [p for _, p in sorted(groups[base_name], key=lambda item: item[0])]
        streams.append(ordered)
    return streams
