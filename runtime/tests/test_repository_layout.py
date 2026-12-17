from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_lab_inputs_are_separate():
    for name in ("gpu-lab", "cpu-lab", "gpu-lab-sglang", "gpu-lab-split", "gpu-lab-split-full", "gpu-lab-split-full-lab"):
        assert (ROOT / "lab" / name).is_dir()
        assert not (ROOT / "deploy" / name).exists()
    assert (ROOT / "lab/kind/run_fake_engine.py").is_file()
    assert not list((ROOT / "deploy").rglob("Dockerfile.lab"))


def test_internal_material_is_not_in_operator_docs():
    for pattern in ("*촬영*", "결정기록*", "2026*", "*20261106*", "*사전분석*"):
        assert list((ROOT / "internal").rglob(pattern))
        assert not list((ROOT / "docs").rglob(pattern))
