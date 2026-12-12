"""Pinned interface decisions with small independent source fixtures."""
import sys
import pytest
from guard.models import sha256_hex
from guard_sglang.native_c import usage_support

EXPORTER = "sglang/srt/observability/request_metrics_exporter.py"


@pytest.fixture
def source_root(tmp_path, monkeypatch):
    source = tmp_path / "source"
    fixed_profiles = {version: usage_support.profile(version) for version in ("0.5.22", "0.5.23")}
    source_bytes = {
        "sglang/srt/arg_groups/fields/observability.py":
            b"enable_trace: bool = False\nexport_metrics_to_file: bool = False\n",
        EXPORTER: b"def create_request_metrics_exporters():\n"
                  b"    from sglang.private.managers.request_metrics_exporter_factory import private_factory\n"
                  b"    return [FileRequestMetricsExporter()]\n",
    }
    for version, profile in fixed_profiles.items():
        for row in profile:
            path = source / version / row["path"]
            path.parent.mkdir(parents=True, exist_ok=True)
            raw = source_bytes.get(row["path"], b"# EXAMPLE source used by the pin check\n")
            path.write_bytes(raw)
            row.update(bytes=len(raw), sha256=sha256_hex(raw))
    monkeypatch.setattr(usage_support, "profile", fixed_profiles.__getitem__)
    return source


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_standard_factory_interfaces_are_distinct_from_approved_JSON_sender(source_root, version):
    before={n for n in sys.modules if n in {'sglang','vllm','torch'} or n.startswith(('sglang.','vllm.','torch.'))}
    result=usage_support.probe_usage_interfaces(version, source_root / version)
    after={n for n in sys.modules if n in {'sglang','vllm','torch'} or n.startswith(('sglang.','vllm.','torch.'))}
    assert before==after and result['source_bytes_verified']
    assert result['source_declared_defaults']['export_metrics_to_file'] is False
    assert result['source_declared_defaults']['enable_trace'] is False
    assert result['standard_factory_constructors']==['FileRequestMetricsExporter']
    assert result['standard_request_metrics_transport']=='file'
    assert not result['approved_JSON_sender_trial_ready'] and not result['usage_feature_absence_proven']
    assert not result['effective_settings_verified'] and not result['current_installation_and_process_binding_verified']


@pytest.mark.parametrize('change',['missing-source','changed-source','private-extension'])
def test_missing_changed_or_optional_private_source_is_not_feature_absence(source_root,change):
    source = source_root / "0.5.23"
    p=source / EXPORTER
    if change=='missing-source':p.unlink()
    elif change=='changed-source':p.write_bytes(p.read_bytes()+b'\n')
    else:
        p=source/'sglang/private/managers/request_metrics_exporter_factory.py';p.parent.mkdir(parents=True);p.write_bytes(b'raise RuntimeError("EXAMPLE-do-not-execute")\n')
    result=usage_support.probe_usage_interfaces('0.5.23',source)
    assert not result['approved_JSON_sender_trial_ready'] and not result['usage_feature_absence_proven']
    if change=='private-extension':assert result['private_extension']['state'].startswith('PRESENT_REQUIRES')
    else:assert not result['source_bytes_verified'] and result['diagnostics']
