"""Small local bundle-only checks. No Docker, image, or external service."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sys
import tarfile
from unittest.mock import patch

import pytest

from serving_runtime.operations.bundle_tools import _canonical, build_bundle
from serving_runtime.policy.policy_bundle import verify_policy_bundle

ROOT = Path(__file__).resolve().parents[1]
with patch.object(sys, "path", [str(ROOT), *sys.path]):
    from scripts import release_candidate as release


@pytest.fixture
def approved(tmp_path, request):
    from test_bundle_tools import BundleToolsTest

    sample = BundleToolsTest()
    sample.setUp()
    try:
        policy = sample.policy
    finally:
        sample.doCleanups()
    expiry = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(hours=6)
    policy["validity"] = {"valid_from": None, "valid_until": expiry.isoformat()}
    server = json.loads((ROOT / "tests/fixtures/bundle-server-vllm.json").read_text())
    server["target"]["launch_settings"] = {"byul_audit_plugin_sha256": "a"*64}
    server["target"]["launch_settings"].update(getattr(request, "param", {}))
    intent = (ROOT / "deploy/gpu-lab/intent.aws-lab.json").read_text()
    (tmp_path / "intent.json").write_text(intent.replace("REPLACE_IMAGE_DIGEST_HEX", "a"*64)
                                       .replace("REPLACE_PROFILE", "test"))
    for name, value in [("policy", policy), ("server", server)]:
        (tmp_path / name).write_text(json.dumps(value))
    build_bundle(str(tmp_path / "policy"), hashlib.sha256(_canonical(policy)).hexdigest(),
                 str(tmp_path / "server"), str(tmp_path / "intent.json"), str(tmp_path), "sample.1")
    source = tmp_path / "sample.1"
    return dict(source=source, manifest_sha=release.digest(source / "bundle.json"),
                destination=tmp_path / "results", wheel_sha="a"*64, expiry=expiry,
                approved_by=policy["approval"]["approved_by"], approval_ref=policy["approval"]["approval_ref"])


def test_preserve_customer_bytes(approved):
    source = approved["source"]
    original = {p.name: p.read_bytes() for p in source.iterdir()}
    result, = release.package_customer_bundle(**approved)
    assert result[:2] == ("customer", approved["manifest_sha"])
    target = approved["destination"] / "customer"
    assert verify_policy_bundle(target / source.name).sha256 == approved["manifest_sha"]
    archive = target / "sample.1.tar.gz"
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == result[2]
    with tarfile.open(archive) as tar:
        assert {p.name: tar.extractfile(p).read() for p in tar} == {
            f"sample.1/{k}": v for k, v in original.items()}
    assert {p.name: p.read_bytes() for p in source.iterdir()} == original


@pytest.mark.parametrize("key", ["approved_by", "approval_ref", "expiry", "manifest_sha", "wheel_sha", "extra"])
def test_changed_customer_input_denied(approved, key):
    if key == "expiry":
        approved[key] += timedelta(hours=1)
    elif key == "extra":
        (approved["source"] / "extra").write_bytes(b"extra")
    else:
        approved[key] = "b"*64
    with pytest.raises(ValueError):
        release.package_customer_bundle(**approved)
    assert not approved["destination"].exists()


def test_only_reissue_has_historical_expiry_floor(tmp_path):
    now = release.OLD_EXPIRY - timedelta(days=2)
    future = now + timedelta(hours=1)
    release.validate_expiry(future, "customer-single", now)
    with pytest.raises(ValueError):
        release.validate_expiry(future, "reissue-four", now)
    for mode in ("reissue-four", "customer-single"):
        for invalid in (now, now.replace(tzinfo=None)):
            with pytest.raises(ValueError):
                release.validate_expiry(invalid, mode, now)
    with pytest.raises(ValueError, match="four bundles"):
        release.issue_bundles(tmp_path, {"customer": {}}, tmp_path / "out", "a"*64, future, "user", "ref", "revision")


@pytest.mark.parametrize("approved", [
    {"byul_audit_lab_inject": True}, {"byul_audit_lab_wheel_sha256": "d"*64}
], indirect=True)
def test_valid_manifest_cannot_enable_lab(approved):
    with pytest.raises(ValueError, match="LAB audit settings"):
        release.package_customer_bundle(**approved)
    assert not approved["destination"].exists()


def test_mutated_bundle_rejected_even_with_original_manifest_pin(approved):
    target = approved["source"] / "target.json"
    target.write_bytes(target.read_bytes() + b" ")
    with pytest.raises(ValueError):
        release.package_customer_bundle(**approved)
    assert not approved["destination"].exists()


def test_first_customer_release_does_not_require_a_prior_template(approved, monkeypatch):
    args = ["release_candidate", "--mode", "customer-single",
            "--manifest-sha256", approved["manifest_sha"], "--approved-source", str(approved["source"]),
            "--valid-until", approved["expiry"].isoformat(), "--approved-by", approved["approved_by"],
            "--approval-ref", approved["approval_ref"], "--output", str(approved["destination"])]
    monkeypatch.setattr(sys, "argv", args)
    # Stop at the space preflight before git, Docker or network access.
    monkeypatch.setattr(release.shutil, "disk_usage", lambda _: type("Disk", (), {"free": 0})())
    with pytest.raises(RuntimeError, match="10 GiB"):
        release.main()
