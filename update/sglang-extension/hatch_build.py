"""Keep checkout and wheel sensor compatibility files byte-identical."""

from pathlib import Path

def verify_sensor_aliases(root, *, write=False):
    package = root / "src" / "guard_sglang"
    for source, alias in (
        ("native_a/sglang_reuse_a_request_flow_sensor.py", "native_c/sglang_request_flow_sensor.py"),
        ("native_b/graph_sensor.py", "native_c/sglang_graph_sensor.py"),
    ):
        raw = (package / source).read_bytes()
        target = package / alias
        if write:
            target.write_bytes(raw)
        elif not target.is_file() or target.read_bytes() != raw:
            raise ValueError(f"Sensor compatibility file {alias} must match {source}; run hatch_build.py --sync.")


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sync", action="store_true", help="Copy canonical bytes to the existing compatibility paths.")
    verify_sensor_aliases(Path(__file__).resolve().parent, write=parser.parse_args().sync)
else:
    from hatchling.builders.hooks.plugin.interface import BuildHookInterface

    class CustomBuildHook(BuildHookInterface):
        def initialize(self, version, build_data):
            verify_sensor_aliases(Path(self.root))
