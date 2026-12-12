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


def test_front_records_whether_the_pair_is_the_mvp_pair():
    front = (Path(__file__).parent / "campaign_update.py").read_text()
    assert 'else stock.preflight(args.reference, pair=pair))' in front
    assert '"mvp_pair": pair is None' in front
    assert 'parser.error("--pair is for the campaign only")' in front
