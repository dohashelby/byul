"""Non-MVP comparison pair for the campaign (2026-12-06 user decision); no cluster needed."""
from __future__ import annotations

from pathlib import Path

import pytest

import stock_capture as stock
from guard.adapters.vllm_release_profiles import release_profile


def test_pair_releases_are_the_exact_catalog_images_in_side_order():
    releases = stock.pair_releases(("0.32.0", "0.33.0"))
    assert list(releases) == ["baseline", "candidate"]
    for side, version, role in (("baseline", "0.32.0", "기준 판본"), ("candidate", "0.33.0", "후보 판본")):
        row = releases[side]
        assert row == {"role": role, "engine": "vllm", "version": version, "image": release_profile(version)["images"][0]}
        assert row["image"].startswith("docker.io/vllm/vllm-openai@sha256:")


@pytest.mark.parametrize("pair", [("0.32.0",), ("0.32.0", "0.32.0"), ("0.32", "0.33.0"), "0.32.0,0.33.0", None])
def test_malformed_pairs_are_refused(pair):
    with pytest.raises(ValueError, match="CAMPAIGN_PAIR_INVALID"):
        stock.pair_releases(pair)


def test_a_version_without_a_pinned_release_profile_is_refused():
    with pytest.raises(ValueError, match="CAMPAIGN_PAIR_RELEASE_UNPINNED"):
        stock.pair_releases(("0.32.0", "9.9.9"))


def test_without_a_pair_the_preflight_keeps_the_mvp_table():
    import inspect
    assert inspect.signature(stock.preflight).parameters["pair"].default is None
    assert stock.RELEASES == {"baseline": "0.30.0", "candidate": "0.31.0"}


def test_runner_pair_mode_pulls_runs_the_front_with_the_pair_and_removes_pulled_images():
    runner = (Path(__file__).parent / "campaign_local_run.sh").read_text()
    assert '--pair) [ $# -ge 2 ]' in runner and 'CAMPAIGN_PAIR_WITHOUT_CAMPAIGN' in runner
    assert '"$session_minutes" "${release:-${pair:--}}" "$images" "$variant" \\\n' in runner
    assert 'if [ -n "$pair" ]; then limit_minutes=$((limit_minutes + 40))' in runner
    pair = runner.split("cat >\"$stage/pair.sh\" <<'PAIR'", 1)[1].split("\nPAIR\n", 1)[0]
    assert '--model-root "$model" --pair "$pair"' in pair
    # Its own process group (own timeout, as in release.sh): one forwarded SIGTERM, not the unit's group one too.
    assert 'run_child timeout --signal=TERM --kill-after=210s 240m \\\n' in pair
    assert 'if [ "$stopping" -ne 0 ]; then status=143; fi' in pair
    assert 'ctr -n k8s.io images pull --platform linux/amd64 "$image"' in pair
    assert 'ctr -n k8s.io images rm "$image"' in pair and 'pulled+=("$image")' in pair
    assert 'workload=(/bin/bash "$stage/pair.sh" "$stage" "$campaign" "$model" "$releases" "$images")' in runner


def test_pair_mode_starts_no_front_step_past_the_kubelet_image_gc_threshold(tmp_path):
    """campaign-59fab93c6f5d (2026-12-14): the kubelet image GC removed the lab Gateway image after the pulls."""
    import os
    import subprocess
    runner = (Path(__file__).parent / "campaign_local_run.sh").read_text()
    pair = runner.split("cat >\"$stage/pair.sh\" <<'PAIR'", 1)[1].split("\nPAIR\n", 1)[0]
    gate = pair.split("# The kubelet removes unused images", 1)[1].split('if [ "$status" -eq 0 ]; then\n    echo', 1)[0]
    assert '$1 == "imageGCLowThresholdPercent"' in gate and '|| low=80' in gate
    assert 'df --output=pcent /var/lib/containerd' in gate
    # The gate runs after the pulls and before the front step; the pulled images are still removed after it.
    assert pair.index("PAIR_IMAGE_DISK_OVER_GC_THRESHOLD") < pair.index('echo "PAIR_CAMPAIGN_START')
    assert pair.index("PAIR_IMAGE_DISK_OVER_GC_THRESHOLD") > pair.index("PAIR_IMAGE_PULL_FAILED")
    block = "if [ \"$status\" -eq 0 ]; then\n" + gate.split('if [ "$status" -eq 0 ]; then\n', 1)[1]
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()

    def run(percent, config):
        (bin_dir / "df").write_text(f"#!/bin/bash\necho ' Use%'\necho ' {percent}%'\n")
        (bin_dir / "df").chmod(0o755)
        script = block.replace("/var/lib/kubelet/config.yaml", str(config))
        reply = subprocess.run(["bash", "-c", f"status=0\n{script}\necho status=$status"], capture_output=True,
                               text=True, timeout=30, env={"PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}"})
        return reply.stdout.strip().splitlines()[-1], reply.stderr

    absent = tmp_path / "absent.yaml"
    assert run(79, absent) == ("status=0", "")
    assert run(80, absent) == ("status=5", "PAIR_IMAGE_DISK_OVER_GC_THRESHOLD 80% low=80%\n")
    assert run("-", absent)[0] == "status=5"
    config = tmp_path / "config.yaml"
    config.write_text("kind: KubeletConfiguration\nimageGCHighThresholdPercent: 90\nimageGCLowThresholdPercent: 70\n")
    assert run(69, config) == ("status=0", "")
    assert run(70, config) == ("status=5", "PAIR_IMAGE_DISK_OVER_GC_THRESHOLD 70% low=70%\n")


def test_front_records_whether_the_pair_is_the_mvp_pair():
    front = (Path(__file__).parent / "campaign_update.py").read_text()
    assert 'else stock.preflight(args.reference, pair=pair))' in front
    assert '"mvp_pair": pair is None' in front
    assert 'parser.error("--pair is for the campaign only")' in front


# --- SGLang 0.5.22→0.5.23 (2026-12-13): the engine names the provider whose release rows name the pair. ---

def test_an_engine_named_pair_reads_that_engines_release_rows():
    from guard.adapters.sglang_release_profiles import release_profile as sglang_profile
    releases = stock.pair_releases(("0.5.22", "0.5.23"), "sglang")
    assert list(releases) == ["baseline", "candidate"]
    for side, version, role in (("baseline", "0.5.22", "기준 판본"), ("candidate", "0.5.23", "후보 판본")):
        assert releases[side] == {"role": role, "engine": "sglang", "version": version,
                                  "image": sglang_profile(version)["images"][0]}
        assert releases[side]["image"].startswith("docker.io/lmsysorg/sglang@sha256:")
    # The vLLM default is the earlier lookup; one engine's versions are never read from the other's rows.
    assert stock.pair_releases(("0.32.0", "0.33.0")) == stock.pair_releases(("0.32.0", "0.33.0"), "vllm")
    with pytest.raises(ValueError, match="CAMPAIGN_PAIR_RELEASE_UNPINNED"):
        stock.pair_releases(("0.5.22", "0.5.23"))
    with pytest.raises(ValueError, match="CAMPAIGN_PAIR_RELEASE_UNPINNED"):
        stock.pair_releases(("0.32.0", "0.33.0"), "sglang")
    for engine in ("tensorrt-llm", "SGLang", ""):
        with pytest.raises(ValueError, match="CAMPAIGN_PAIR_INVALID"):
            stock.pair_releases(("0.5.22", "0.5.23"), engine)


def test_the_preflight_engine_defaults_to_the_vllm_pair():
    import inspect
    parameters = inspect.signature(stock.preflight).parameters
    assert parameters["pair"].default is None and parameters["engine"].default == "vllm"
    assert inspect.signature(stock.pair_releases).parameters["engine"].default == "vllm"


def test_the_front_step_names_the_engine_only_with_a_campaign_pair():
    front = (Path(__file__).parent / "campaign_update.py").read_text()
    # Without --engine the preflight calls are the earlier ones (above); with it the engine is passed on.
    assert 'approved, releases = stock.preflight(args.reference, pair=pair, engine=engine)' in front
    assert 'parser.add_argument("--engine")' in front
    assert 'parser.error("--engine names the engine of a campaign --pair")' in front


def test_runner_engine_option_reads_that_engines_rows_and_keeps_the_vllm_commands():
    runner = (Path(__file__).parent / "campaign_local_run.sh").read_text()
    assert 'pair="" engine=vllm' in runner
    assert '--engine) [ $# -ge 2 ] || { echo "CAMPAIGN_ENGINE_INVALID: missing value" >&2; exit 2; }' in runner
    assert r"vllm) image_pin='^docker\.io/vllm/vllm-openai@sha256:[0-9a-f]{64}$';;" in runner
    assert r"sglang) image_pin='^docker\.io/lmsysorg/sglang@sha256:[0-9a-f]{64}$';;" in runner
    assert '[ "$engine" = vllm ] || [ -n "$pair" ] || { echo "CAMPAIGN_ENGINE_WITHOUT_PAIR" >&2; exit 2; }' in runner
    assert '"$commit:update/src/guard/adapters/assets/${engine}_release_profiles.json"' in runner
    assert '[[ "$image" =~ $image_pin ]] || { echo "CAMPAIGN_RELEASE_IMAGE_UNPINNED: $version"' in runner
    # The start call passes the engine last; the node defaults to vllm.
    assert '"$images" "$variant" \\\n        "$engine" >>"$out/start.stdout"' in runner
    assert 'engine=${13:-vllm}' in runner
    # vLLM: the pair workload and the front-step command line are the earlier ones (no engine argument).
    assert ('workload=(/bin/bash "$stage/pair.sh" "$stage" "$campaign" "$model" "$releases" "$images")\n'
            '    [ "$engine" = vllm ] || workload+=("$engine")') in runner
    pair = runner.split("cat >\"$stage/pair.sh\" <<'PAIR'", 1)[1].split("\nPAIR\n", 1)[0]
    assert 'stage=$1 campaign=$2 model=$3 pair=$4 images=$5 engine=${6:-vllm}' in pair
    assert '[ "$engine" = vllm ] || engine_args=(--engine "$engine")' in pair
    assert '--model-root "$model" --pair "$pair" \\\n        ${engine_args[@]+"${engine_args[@]}"} || status=$?' in pair
    # The node self-stop stands down for SGLang processes as for vLLM ones.
    assert "pgrep -fic 'vll[m]|sglan[g]|guard[ ]update|python3 -m guar[d]|campaign_updat[e]|release_boot_chec[k]'" in runner


@pytest.mark.parametrize("argv,code", [
    (["--engine", "sglang"], "CAMPAIGN_ENGINE_WITHOUT_PAIR"),
    (["--engine", "sglang", "--release", "0.5.22"], "CAMPAIGN_ENGINE_WITHOUT_PAIR"),
    (["--engine", "tensorrt-llm", "--pair", "0.5.22,0.5.23"], "CAMPAIGN_ENGINE_INVALID"),
    (["--engine"], "CAMPAIGN_ENGINE_INVALID"),
    (["--engine", "sglang", "--preboot", "--pair", "0.5.22,0.5.23"], "CAMPAIGN_PAIR_WITHOUT_CAMPAIGN"),
    (["--engine", "sglang", "--pair", "0.5.22"], "CAMPAIGN_PAIR_INVALID"),
    # A valid SGLang pair passes the argument checks and stops only at the missing private config.
    (["--engine", "sglang", "--pair", "0.5.22,0.5.23"], "CAMPAIGN_PRIVATE_CONFIG_REQUIRED"),
    (["--pair", "0.32.0,0.33.0"], "CAMPAIGN_PRIVATE_CONFIG_REQUIRED"),
])
def test_runner_engine_arguments_are_checked_before_anything_else(tmp_path, argv, code):
    import os
    import subprocess
    runner = Path(__file__).parent / "campaign_local_run.sh"
    reply = subprocess.run(["bash", str(runner), "--estimate", "--config", str(tmp_path / "absent.env"), *argv],
                           capture_output=True, text=True, timeout=30,
                           env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tmp_path)})
    assert reply.returncode == 2 and code in reply.stderr, reply.stderr
