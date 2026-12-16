"""binary-v3 test pack: the immutable seed with the current pack's ``impact`` values (EXAMPLE test data).

The seed (reference/pack-seeds/PACK-BASELINE-31, tests.builders.PACK_DIR) predates pack impact data, so every
check there has ``impact: null`` and binary-v3 can never FAIL on it. binary-v3 tests need the real
HIGH/MEDIUM/LOW split, so this writes a test-only copy outside the repository: the seed bytes, one changed
``impact`` line per check taken from packs/PACK-BASELINE, and pack.yaml with those files' new sha256. The seed
is never modified and load_pack still verifies every byte of the copy.
"""

from __future__ import annotations

import atexit
import shutil
import tempfile
from copy import deepcopy
from functools import lru_cache
from pathlib import Path

import yaml

from guard.models import load_pack, sha256_hex
from tests.builders import PACK_DIR, ROOT

CURRENT_PACK_DIR = ROOT / "packs/PACK-BASELINE"
_SEED_IMPACT_LINE = b"\nimpact: null\n"


@lru_cache(maxsize=1)
def impact_pack_dir() -> Path:
    destination = Path(tempfile.mkdtemp(prefix="byul-test-impact-pack-"))
    atexit.register(shutil.rmtree, destination, True)
    manifest_bytes = (PACK_DIR / "pack.yaml").read_bytes()
    manifest = yaml.safe_load(manifest_bytes)
    for entry in manifest["files_sha256"]:
        body = (PACK_DIR / entry["path"]).read_bytes()
        if entry["path"].startswith("checks/"):
            current = yaml.safe_load((CURRENT_PACK_DIR / entry["path"]).read_text(encoding="utf-8"))
            impact = current.get("impact")
            assert body.count(_SEED_IMPACT_LINE) == 1, entry["path"]
            if impact is not None:
                assert impact in ("HIGH", "MEDIUM", "LOW"), (entry["path"], impact)
                body = body.replace(_SEED_IMPACT_LINE, f"\nimpact: {impact}\n".encode())
                assert manifest_bytes.count(entry["sha256"].encode()) == 1, entry["path"]
                manifest_bytes = manifest_bytes.replace(entry["sha256"].encode(), sha256_hex(body).encode())
        target = destination / entry["path"]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(body)
    (destination / "pack.yaml").write_bytes(manifest_bytes)
    return destination


@lru_cache(maxsize=1)
def _verified_impact_pack():
    return load_pack(impact_pack_dir())


def impact_pack():
    """A fresh copy of the verified impact pack (never the shared cached instance)."""
    return deepcopy(_verified_impact_pack())
