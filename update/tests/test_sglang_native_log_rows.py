"""Reviewed SGLang request log contract rows (OBS-09, 2026-12-18 user decision "SGLang 새 정책").

The rows are adapter data (`adapters/assets/sglang_native_log_contract_rows.json`) bound to a review record
by SHA-256. These tests recompute every digest, compare the rows with the release rows, read the pinned
request log formatter and writer from the tag-source fixtures (`tests/fixtures/sglang-<version>/`) and show
that any change serves no row.
"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path

import pytest

from guard.adapters import engine_provider, native_log_profiles, sglang_native_log_rows as rows_module
from guard.adapters.openai_engine import SGLangAdapter
from guard.adapters.sglang_release_profiles import release_profile

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures"
VERSIONS = ("0.5.22", "0.5.23")


@pytest.fixture
def fresh_rows():
    rows_module.rows.cache_clear()
    yield rows_module
    rows_module.rows.cache_clear()


def _data():
    return json.loads(rows_module.ROWS.read_bytes())


def _serve(monkeypatch, tmp_path, data):
    changed = tmp_path / "rows.json"
    changed.write_text(json.dumps(data), encoding="utf-8")
    monkeypatch.setattr(rows_module, "ROWS", changed)
    rows_module.rows.cache_clear()
    return rows_module.rows()


def test_every_row_verifies_and_matches_its_release_row(fresh_rows):
    served = fresh_rows.rows()
    assert [row["version"] for row in served] == list(VERSIONS)
    record_raw = (rows_module.ASSETS / "sglang_obs09_native_log_review.json").read_bytes()
    record = json.loads(record_raw)
    for row in served:
        release = release_profile(row["version"])
        assert row["images"] == release["images"] and row["source_commit"] == release["source_commit"]
        contract = row["contract"]
        assert contract["launch"]["args"] == release["launch"]["request_logging"]["args"]
        assert contract["environment"] == release["launch"]["request_logging"]["environment"] == {}
        canonical = json.dumps(contract, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        assert hashlib.sha256(canonical).hexdigest() == row["contract_sha256"]
        assert row["review_record_sha256"] == hashlib.sha256(record_raw).hexdigest()
        assert {key: row[key] for key in rows_module.ROW_FIELDS} in record["rows"]
        assert contract["pin_status"] == row["pin_status"] == "candidate_pin"
        assert contract["profile"] == record["contract_profile"] == "sglang-request-log-text/1"
    assert record["schema"] == "guard-obs09-native-log-review/1" and record["judgment"] == "non_affecting"
    assert all(point["meaning_holds"] is True for point in record["points"])


@pytest.mark.parametrize("version", VERSIONS)
def test_the_pinned_request_log_formatter_and_writer_are_the_fixture_bytes(fresh_rows, version):
    contract = next(row for row in fresh_rows.rows() if row["version"] == version)["contract"]
    fixture = FIXTURES / f"sglang-{version}"
    sources = {source["path"]: source["sha256"] for source in contract["sources"]}
    for name, key in (("sglang/srt/utils/request_logger.py", "request_logger_sha256"),
                      ("sglang/srt/utils/log_utils.py", "log_utils_sha256")):
        raw = (fixture / name).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == contract[key] == sources[name]
    record = json.loads((rows_module.ASSETS / "sglang_obs09_native_log_review.json").read_bytes())
    for point in record["points"]:
        path = fixture / point["path"]
        if not path.is_file():
            continue  # only the formatter and writer are kept as fixtures
        first, last = point["span"][version]
        lines = path.read_text(encoding="utf-8").split("\n")[first - 1:last]
        assert hashlib.sha256(("\n".join(lines) + "\n").encode("utf-8")).hexdigest() == point["span_sha256"][version]
    log_utils = (fixture / "sglang/srt/utils/log_utils.py").read_text(encoding="utf-8")
    assert 'logging.Formatter("[%(asctime)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S")' in log_utils
    assert "logging.StreamHandler(sys.stdout)" in log_utils and "logger.propagate = False" in log_utils
    writer = (fixture / "sglang/srt/utils/request_logger.py").read_text(encoding="utf-8")
    assert 'f"Receive: obj={_dataclass_to_string_truncated(obj, max_length, skip_names=skip_names)}{headers_str}"' in writer
    assert 'return f"{repr(data)}"' in writer


@pytest.mark.parametrize("version", VERSIONS)
def test_the_contract_is_served_only_for_the_exact_image_and_version(fresh_rows, version):
    images = release_profile(version)["images"]
    other = next(v for v in VERSIONS if v != version)
    for image in images:
        served = engine_provider.evidence_contract(SGLangAdapter(), "native_log_contract", image, version)
        assert served["profile"] == "sglang-request-log-text/1"
        served["launch"]["args"].append("--changed")  # a deep copy: the next answer is unchanged
        again = rows_module.reviewed_contract("native_log_contract", image, version)
        assert again["launch"]["args"] == release_profile(version)["launch"]["request_logging"]["args"]
        assert rows_module.reviewed_contract("native_log_contract", image, other) is None
    assert rows_module.reviewed_contract("native_log_contract", "lmsysorg/sglang@sha256:" + "0" * 64, version) is None
    assert rows_module.reviewed_contract("request_binding_contract", images[0], version) is None
    assert rows_module.reviewed_contract("native_log_contract", images[0]) is None
    assert engine_provider.evidence_contract(SGLangAdapter(), "native_log_contract", {}) is None
    # The provider lookup serves the same reviewed row.
    provider = engine_provider.get_provider("sglang")
    assert provider.evidence_contract("native_log_contract", images[0], version) == again


@pytest.mark.parametrize("version", VERSIONS)
def test_the_contract_builds_the_closed_bracketed_profile(fresh_rows, version):
    contract = rows_module.reviewed_contract("native_log_contract", release_profile(version)["images"][1], version)
    profile = native_log_profiles.collection_profile(contract)
    assert profile is not None and profile.legacy is False
    assert profile.collector_profile == "guard-sglang-request-log-v1"
    assert profile.contract_profile == "sglang-request-log-text/1"
    assert profile.trusted_fields == ("timestamp", "event")
    assert profile.line_grammar == "bracketed-asctime/1"
    assert profile.argv_once == ("--log-requests",) and profile.argv_values == (("--log-requests-level", "1"),)
    assert profile.argv_family == "--log-requests" and profile.argv_forbidden == ("--config",)
    assert profile.empty_env == ("SGLANG_LOGGING_CONFIG_PATH", "SGLANG_LOG_REQUEST_HEADERS")
    assert profile.environment == () and profile.empty_env_strict is True
    assert profile.body_field == "rid" and profile.response_id_prefix == ""
    assert profile.override_headers == ("x-request-id", "x-override-rid")
    assert profile.kubernetes_source == native_log_profiles.CRI_SOURCE_PROFILE == "kubernetes-cri-time-v1"
    assert profile.pin_status == "candidate_pin"
    request_id = "G0123456789ab_crlf\r\nGUARD_CRLF"
    message = "Receive: obj=GenerateReqInput(rid=" + repr(request_id) + ", session_id=None, text='guard log control')"
    assert profile.matches_trial(message, request_id) and profile.event_label(message) == "Receive"
    assert "\n" not in profile.trial_prefix(request_id) and "\r" not in profile.trial_prefix(request_id)
    assert not profile.matches_trial("Receive OpenAI: obj={'rid': " + repr(request_id) + "}", request_id)
    assert profile.event_label("Receive OpenAI: obj={}") == "ReceiveOpenAI"
    assert profile.event_label("Finish: obj=GenerateReqInput(rid='x'), out={}") == "Finish"
    assert profile.event_label("Prefill batch. #new-seq: 1") == "other"


@pytest.mark.parametrize("change", ["contract", "record_digest", "images", "commit", "launch", "pin", "schema",
                                    "duplicate", "profile"])
def test_any_change_serves_no_row(fresh_rows, monkeypatch, tmp_path, change):
    data = _data()
    row = data["rows"][0]
    if change == "contract":
        row["contract"]["trusted_fields"] = ["timestamp", "event", "level"]
    elif change == "record_digest":
        row["review_record_sha256"] = "0" * 64
    elif change == "images":
        row["images"] = row["images"][:1]
    elif change == "commit":
        row["source_commit"] = "0" * 40
    elif change == "launch":
        # A consistent contract digest is not enough: the release row's launch must be the contract's.
        row["contract"]["launch"]["args"][-1] = "3"
        row["contract_sha256"] = rows_module.contract_sha256(row["contract"])
    elif change == "pin":
        row["pin_status"] = "installed_pin"
    elif change == "schema":
        data["schema"] = "guard-sglang-native-log-contract-rows/0"
    elif change == "duplicate":
        data["rows"].append(deepcopy(row))
    elif change == "profile":
        row["contract"]["line_grammar"] = "vllm-native-info/1"
        row["contract_sha256"] = rows_module.contract_sha256(row["contract"])
    served = _serve(monkeypatch, tmp_path, data)
    assert all(item["version"] != "0.5.22" for item in served) or change == "duplicate" and served == ()
    if change in {"schema", "duplicate"}:
        assert served == ()


def test_a_malformed_file_serves_no_rows(fresh_rows, monkeypatch, tmp_path):
    broken = tmp_path / "rows.json"
    broken.write_text("{", encoding="utf-8")
    monkeypatch.setattr(rows_module, "ROWS", broken)
    rows_module.rows.cache_clear()
    assert rows_module.rows() == ()
    assert rows_module.reviewed_contract("native_log_contract", release_profile("0.5.22")["images"][0], "0.5.22") is None


def test_collection_profile_refuses_open_contract_shapes(fresh_rows):
    contract = rows_module.reviewed_contract("native_log_contract", release_profile("0.5.23")["images"][0], "0.5.23")
    assert native_log_profiles.collection_profile(contract) is not None
    changes = [
        lambda c: c.update(extra=True),
        lambda c: c.update(kubernetes_source="kubernetes-cri-time-attach-bytes-v1"),
        lambda c: c["trial_event"].update(id_render="plain"),
        lambda c: c["trial_event"].update(label="other"),
        lambda c: c["event_heads"].update({"Receive: obj=GenerateReqInput(rid='x": "Forged"}),
        lambda c: c["event_heads"].update({"Receive: obj=": "Finish"}),
        lambda c: c["launch"].update(args=["--log-requests", "--other-flag"]),
        lambda c: c["launch"].update(argv_family="log-requests"),
        lambda c: c["request_id"].update(body_field="prompt"),
        lambda c: c.update(trusted_fields=["process"]),
        lambda c: c.update(request_logger_sha256="0" * 64),
        lambda c: c.update(custom_config_allowed=True),
        lambda c: c.update(collector_profile="guard-vllm-native-info-v1"),
        lambda c: c.update(environment={"SGLANG_LOGGING_CONFIG_PATH": ""}, launch={**c["launch"]}),
    ]
    for change in changes:
        changed = deepcopy(contract)
        change(changed)
        assert native_log_profiles.collection_profile(changed) is None, changed
    assert native_log_profiles.collection_profile(None) is None
    assert native_log_profiles.collection_profile({"profile": "EXAMPLE"}) is None
