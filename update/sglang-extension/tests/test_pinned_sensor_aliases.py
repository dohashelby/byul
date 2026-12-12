"""The checkout and the installed wheel retain the original sensor paths and bytes."""

from importlib import import_module
from pathlib import Path
import subprocess
import sys

import pytest

from guard.models import sha256_hex
from guard_sglang.native_a.sglang_reuse_a_source_bundle import identity_source_bundle
from guard_sglang.native_b.graph import prepare_graph_session
from guard_sglang.native_c import sglang_graph_preparation, sglang_request_identity_preparation


@pytest.mark.parametrize("version", ["0.5.23", "0.5.22"])
def test_pinned_sensors_in_existing_bundles_and_imports(tmp_path, version):
    a_assets = identity_source_bundle(include_sealed=False)["assets"]
    c_identity, _, c_identity_receipt = sglang_request_identity_preparation.candidate_session(
        version, slot="lif10", include_flow=True,
    )
    b_graph, _, b_graph_receipt = prepare_graph_session(version)
    c_graph, c_graph_receipt = sglang_graph_preparation.candidate_session(version)
    pairs = [
        (
            ("native_a.sglang_reuse_a_request_flow_sensor", "native_c.sglang_request_flow_sensor"),
            a_assets["owned_a/sglang_reuse_a_request_flow_sensor.py"],
            c_identity["guard_request_flow_sensor.py"],
            c_identity_receipt["assets"]["guard_request_flow_sensor.py"]["sha256"],
            "8de715efe27a803ee46731c89466d67b918a27ceddc6ddbf7d5b2c87b619cd57",
            "guard_request_flow_sensor.py",
        ),
        (
            ("native_b.graph_sensor", "native_c.sglang_graph_sensor"),
            b_graph["guard_graph_sensor.py"], c_graph["guard_graph_sensor.py"],
            c_graph_receipt["assets"]["guard_graph_sensor.py"]["sha256"],
            b_graph_receipt["assets"]["guard_graph_sensor.py"]["sha256"],
            "guard_graph_sensor.py",
        ),
    ]
    for modules, canonical, alternate, recorded, pinned, deployed in pairs:
        assert canonical == alternate
        assert sha256_hex(canonical) == recorded == pinned
        for name in modules:
            module = import_module("guard_sglang." + name)
            path = Path(module.__file__)
            assert path.name == name.split(".")[-1] + ".py"
            assert path.read_bytes() == canonical
        script = tmp_path / deployed
        script.write_bytes(canonical)
        subprocess.run([sys.executable, "-I", "-S", str(script)], check=True, cwd=tmp_path)
