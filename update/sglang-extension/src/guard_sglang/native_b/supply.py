"""Prepare the existing source-bound supply observer without changing Guard.

These assets are candidates for pre-engine installation. Preparation does not
authenticate a native producer, qualify an image, or prove reader effects.
The lifecycle helper is read from the unchanged installed core and checked
against its existing source identity; no vLLM provider contract is added.
"""

from importlib.resources import files
import json
import os
from pathlib import Path
import re
import secrets
import stat
import uuid

import guard.adapters
from guard.models import canonical_json, sha256_hex

PROFILE = "sglang-source-bound-supply-candidate-v1"
SLOTS = ("sup07", "sup12", "supconsumption")
BASE_SHA256 = "e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39"
PINS = {
    "sglang_request_identity_sensor.py.txt": "294bfef6e1a15c7b8d3fb3ebc786eaf919de738256229ef3020854ddd6ff231e",
    "sglang_sealed_session.py.txt": "8d278ced5f63e746efb6790e33e89490181be1e99f264b082d34f43fc82b0db1",
    "sglang_profiler_sensor.py.txt": "3c9ef1db6ba2364177ffd06553aa080d52b8efe0b01ff643dacd381e3fcf83a5",
    "sglang_supply_sensor.py.txt": "30924db58a4e06c13911d4ee4fc5fc1099041d0bd881e2e698f704dbd81b9fe4",
    "sglang_supply_sensor_fc78e83e2b2b.py.txt": "fc78e83e2b2b5ec20c676f3fc8f072ca222c4d3508158da359d28b0497f0305e",
    "sglang_supply_sensor_53560a1c6818.py.txt": "53560a1c681874283616575bd1d1feaad325ad35239ccc750efa71c0be4044f2",
    "sglang_supply_sensor_40da92270c24.py.txt": "40da92270c24914b547fb2eda1134d36724eeb90ed39f0bf54749bb8e2d3e219",
    "sglang_supply_sensor_00a021ee1024.py.txt": "00a021ee10242865a6f1f5905723830bebfd7cffbf2d7b9eaae2631a7f77b596",
    "sglang_supply_sensor_bc6fcc017088.py.txt": "bc6fcc0170886d837919566914267ee16ab3e5e92904ddcbf08e7427e77f6de3",
    "sglang_supply_sensor_1364b0ba2ef0.py.txt": "1364b0ba2ef0aab02920fd481e820ff457cbd2825cc0612c6f0749a6217831f3",
    "sglang_supply_sensor_b92ca5d89ec2.py.txt": "b92ca5d89ec2f76856ef3aa32ba69634fb9ac5eb1d2a73c9c8b6801499daece2",
    "sglang_supply_sources.json": "39892374f10292081b67012889e8b2de9aab23d0b5feb64760a7ff686cdbe7d3",
}


def _resource(name):
    location = (("sensor.py",) if name == "sglang_supply_sensor.py.txt" else ("assets", name))
    raw = files(__package__).joinpath(*location).read_bytes()
    if sha256_hex(raw) != PINS[name]:
        raise ValueError("SGLANG_SUPPLY_ASSET_CHANGED")
    return raw


def release(version):
    if type(version) is not str:
        raise ValueError("SGLANG_SUPPLY_VERSION_UNSUPPORTED")
    catalog = json.loads(_resource("sglang_supply_sources.json"))
    if catalog.get("schema") != "guard-sglang-supply-source-candidates/1":
        raise ValueError("SGLANG_SUPPLY_CATALOG_INVALID")
    selected = [row for row in catalog["releases"] if row["version"] == version]
    if len(selected) != 1:
        raise ValueError("SGLANG_SUPPLY_VERSION_UNSUPPORTED")
    return selected[0]


def lifecycle_base():
    """Read the unchanged upstream helper; never reconfigure its module."""
    helper = (Path(guard.adapters.__file__).parent / "vllm_lifecycle_sensor.py").read_bytes()
    if sha256_hex(helper) != BASE_SHA256:
        raise ValueError("SGLANG_SUPPLY_BASE_SOURCE_CHANGED")
    return helper


def _sensor_resource(expected_sha256=None):
    if expected_sha256 is None or expected_sha256==PINS['sglang_supply_sensor.py.txt']:
        return _resource('sglang_supply_sensor.py.txt')
    if type(expected_sha256) is str and expected_sha256==PINS['sglang_supply_sensor_53560a1c6818.py.txt']:
        return _resource('sglang_supply_sensor_53560a1c6818.py.txt')
    if type(expected_sha256) is str and expected_sha256==PINS['sglang_supply_sensor_40da92270c24.py.txt']:
        return _resource('sglang_supply_sensor_40da92270c24.py.txt')
    if expected_sha256==PINS['sglang_supply_sensor_00a021ee1024.py.txt']:
        return _resource('sglang_supply_sensor_00a021ee1024.py.txt')
    if type(expected_sha256) is str and expected_sha256==PINS['sglang_supply_sensor_bc6fcc017088.py.txt']:
        return _resource('sglang_supply_sensor_bc6fcc017088.py.txt')
    if type(expected_sha256) is str and expected_sha256==PINS['sglang_supply_sensor_1364b0ba2ef0.py.txt']:
        return _resource('sglang_supply_sensor_1364b0ba2ef0.py.txt')
    if type(expected_sha256) is str and expected_sha256==PINS['sglang_supply_sensor_b92ca5d89ec2.py.txt']:
        return _resource('sglang_supply_sensor_b92ca5d89ec2.py.txt')
    if type(expected_sha256) is str and expected_sha256==PINS['sglang_supply_sensor_fc78e83e2b2b.py.txt']:
        return _resource('sglang_supply_sensor_fc78e83e2b2b.py.txt')
    raise ValueError('SGLANG_SUPPLY_SENSOR_VERSION_UNSUPPORTED')


def _assets(version, slot, session, *, sensor_sha256=None):
    release(version)
    if type(slot) is not str or slot not in SLOTS:
        raise ValueError("SGLANG_SUPPLY_SLOT_INVALID")
    if type(session) is not str or re.fullmatch("[0-9a-f]{32}", session) is None:
        raise ValueError("SGLANG_SUPPLY_SESSION_INVALID")
    result = {
        "guard_lifecycle_base.py": lifecycle_base(),
        "guard_request_identity_sensor.py": _resource("sglang_request_identity_sensor.py.txt"),
        "guard_sealed_session.py": _resource("sglang_sealed_session.py.txt"),
        "guard_reuse_b_dispatch.py": _resource("sglang_profiler_sensor.py.txt"),
        "guard_supply_sensor.py": _sensor_resource(sensor_sha256),
        "sglang_supply_sources.json": _resource("sglang_supply_sources.json"),
    }
    if slot=='supconsumption' and sha256_hex(result['guard_supply_sensor.py']) in (
            PINS['sglang_supply_sensor.py.txt'],PINS['sglang_supply_sensor_fc78e83e2b2b.py.txt'],PINS['sglang_supply_sensor_53560a1c6818.py.txt'],PINS['sglang_supply_sensor_40da92270c24.py.txt'],PINS['sglang_supply_sensor_b92ca5d89ec2.py.txt'],
            PINS['sglang_supply_sensor_00a021ee1024.py.txt']):
        raw=files(__package__).joinpath('renderer_provenance.py').read_bytes()
        if sha256_hex(raw)!='d306fb5fbe04bffa9dc239b59f1c99832d2c61702558f1a34bbc6eaf9982bfb2':
            raise ValueError('SGLANG_RENDERER_PROVENANCE_ASSET_CHANGED')
        result['guard_renderer_provenance.py']=raw
    if slot=='supconsumption' and sha256_hex(result['guard_supply_sensor.py']) in (
            PINS['sglang_supply_sensor.py.txt'],PINS['sglang_supply_sensor_fc78e83e2b2b.py.txt'],PINS['sglang_supply_sensor_53560a1c6818.py.txt'],PINS['sglang_supply_sensor_40da92270c24.py.txt']):
        raw=files(__package__).joinpath('source_provenance.py').read_bytes()
        if sha256_hex(raw)!='8e580a4c1e68f54a3c5b527ceaf8f1e54a51a76e80d91039a81cbd2034fc4f45':
            raise ValueError('SGLANG_SOURCE_PROVENANCE_ASSET_CHANGED')
        result['guard_source_provenance.py']=raw
    result[slot + "-supply-settings.json"] = canonical_json({
        "schema": "guard-native-lifecycle-settings/1", "session": session,
        "output_dir": "/guard-lifecycle/data/" + session,
        "control_path": "/guard-lifecycle/data/" + session + "/SEALED",
    })
    return result


def _receipt(version, slot, session, assets, private):
    return {
        "schema": "guard-sglang-supply-candidate-session/1", "profile": PROFILE,
        "version": version, "session": session, "slot": slot,
        "source_commit_claim": release(version)["source_commit"],
        "assets": {name: {"bytes": len(raw), "sha256": sha256_hex(raw)} for name, raw in assets.items()},
        "private_files": private, "private_file_mode": "0600", "data_directory_mode": "0700",
        "data_directory": "/guard-lifecycle/data/" + session,
        "native_producer_registered": False, "runtime_qualified": False,
        "gpu_execution": False, "whole_check_complete": False,
        "required_before_execution": [
            "pre-engine installation and exact image/source/dependency validation",
            "same physical process and approved model/cache file correspondence",
            "reader effects or cache writer/integrity/enforcement and normal controls",
        ],
    }


def prepare_supply_session(version, slot):
    session = uuid.uuid4().hex
    assets = _assets(version, slot, session)
    private = {slot + "-supply-key.json": canonical_json({
        "schema": "guard-lifecycle-request-key/1", "session": session,
        "key_hex": secrets.token_hex(32),
    })}
    metadata = {name: {"bytes": len(raw), "sha256": sha256_hex(raw)} for name, raw in private.items()}
    return assets, private, _receipt(version, slot, session, assets, metadata)


def validate_supply_receipt(receipt):
    try:
        if type(receipt) is not dict or type(receipt.get("slot")) is not str:
            raise ValueError
        private = receipt["private_files"]
        name = receipt["slot"] + "-supply-key.json"
        if type(private) is not dict or set(private) != {name}:
            raise ValueError
        metadata = private[name]
        if (type(private) is not dict or set(private) != {name}
                or type(metadata) is not dict or set(metadata) != {"bytes", "sha256"}
                or type(metadata["bytes"]) is not int or not 0 < metadata["bytes"] <= 256
                or type(metadata["sha256"]) is not str
                or re.fullmatch("[0-9a-f]{64}", metadata["sha256"]) is None):
            raise ValueError
        assets = _assets(receipt["version"], receipt["slot"], receipt["session"],
                         sensor_sha256=receipt['assets']['guard_supply_sensor.py']['sha256'])
        expected = _receipt(receipt["version"], receipt["slot"], receipt["session"], assets, private)
        if canonical_json(receipt) != canonical_json(expected):
            raise ValueError
        return assets
    except (KeyError, TypeError, ValueError):
        raise ValueError("SGLANG_SUPPLY_SESSION_UNVERIFIED") from None


def write_supply_bundle(version, slot, directory):
    """Create a private POSIX bundle; public receipt contains only key hashes."""
    if os.name != "posix":
        raise ValueError("SGLANG_SUPPLY_PRIVATE_OUTPUT_REQUIRES_POSIX")
    assets, private, receipt = prepare_supply_session(version, slot)
    write_assets_bundle(assets, private, directory)
    return receipt


def write_assets_bundle(assets, private, directory):
    """Create the same private bundle boundary for SGLang native sessions."""
    if os.name != "posix":
        raise ValueError("SGLANG_SUPPLY_PRIVATE_OUTPUT_REQUIRES_POSIX")
    if (type(assets) is not dict or type(private) is not dict or set(assets)&set(private)
            or not assets or len(assets)+len(private)>32
            or any(type(name) is not str or re.fullmatch('[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}',name) is None
                or type(raw) is not bytes or not 0<len(raw)<=2*1024**2 for name,raw in {**assets,**private}.items())):
        raise ValueError('SGLANG_NATIVE_BUNDLE_ASSETS_INVALID')
    directory = Path(directory).absolute()
    if directory.parent.resolve() != directory.parent:
        raise ValueError("SGLANG_SUPPLY_OUTPUT_PARENT_UNVERIFIED")
    directory.mkdir(mode=0o700)
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        identity = os.fstat(descriptor)
        if identity.st_uid != os.getuid() or stat.S_IMODE(identity.st_mode) != 0o700:
            raise ValueError("SGLANG_SUPPLY_OUTPUT_NOT_PRIVATE")
        for name, raw in {**assets, **private}.items():
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600 if name in private else 0o644, dir_fd=descriptor)
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            if name in private:
                written = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
                if written.st_uid != os.getuid() or stat.S_IMODE(written.st_mode) != 0o600:
                    raise ValueError("SGLANG_SUPPLY_KEY_NOT_PRIVATE")
    finally:
        os.close(descriptor)
