"""Versioned, observed engine log patterns for phase timelines."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
import re


@dataclass(frozen=True)
class SignalPattern:
    signal: str
    expression: re.Pattern[str]


@dataclass(frozen=True)
class EnginePatternSet:
    engine: str
    name: str
    support_level: str
    basis: str
    patterns: tuple[SignalPattern, ...]
    limitations: tuple[str, ...]


def _pattern(signal: str, text: str) -> SignalPattern:
    return SignalPattern(signal, re.compile(re.escape(text)))


# Grounded in the supplied vLLM CPU v0.29.0 startup log.  GPU-only
# torch.compile and CUDA graph markers are intentionally absent: that variant
# has not been observed for this project.
VLLM_CPU_029 = EnginePatternSet(
    engine="vllm",
    name="vllm-cpu-0.29.0-observed",
    support_level="observed_cpu_log_excerpt",
    basis="engine_signal",
    patterns=(
        _pattern("eager_compile_disabled", "Enforce eager set, disabling torch.compile"),
        _pattern("loading_start", "Loading model from scratch..."),
        _pattern("weights_loaded", "Loading weights took"),
        SignalPattern(
            "loading_end",
            re.compile(r"Model loading took .* seconds"),
        ),
        _pattern("compiling_start", "Warming up model for the compilation..."),
        _pattern("compiling_end", "Warming up done."),
        _pattern(
            "engine_init_end",
            "init engine (profile, create kv cache, warmup model) took",
        ),
        _pattern("inferring_start", "Application startup complete."),
        _pattern("shutdown_start", "[shutdown] API server: shutdown triggered"),
    ),
    limitations=(
        "CPU vLLM v0.29.0 로그 발췌에서 관찰한 표지만 지원",
        "torch.compile·CUDA graph capture GPU 표지는 미확인이라 패턴 없음",
        "타임스탬프 없는 표지는 경계 시각을 추정하지 않고 생략",
    ),
)


SGLANG_GPU_0522 = EnginePatternSet(
    engine="sglang",
    name="sglang-gpu-0.5.22-start-observed",
    support_level="observed_gpu_cached_start_excerpt_and_one_cold_start",
    basis="engine_signal",
    patterns=(
        _pattern("loading_start", "Load weight begin."),
        _pattern("loading_end", "Load weight end."),
        _pattern("compiling_start", "Capture target prefill CUDA graph begin."),
        _pattern("capture_end", "Capture target decode CUDA graph end."),
        _pattern("inferring_start", "The server is fired up and ready to roll!"),
    ),
    limitations=(
        "SGLang v0.5.22 GPU 캐시 재기동 발췌와 GPU 빈 캐시 첫 기동 1회 관찰; 다른 image·재기동에서 재확인 필요",
        "캐시 재기동은 컨테이너 시작 07:31:15Z부터 첫 Load weight begin. 07:31:55Z까지 약 40초간 단계 없음; 07:31:23Z ptxas 등 단계 전용 실행은 phase_unknown이며 AWS-11 잘못된 경고 집계에서 제외",
        "11/4 빈 캐시 첫 기동의 캡처 종료 뒤 준비 완료 전 11초간 nvcc·ninja 자식 셸 9건은 compiling; 준비 표지 누락 시 캡처 뒤 15초, 캡처 누락 시 시작 뒤 20분 상한",
        "engine_signal은 신뢰된 단계 근거가 아님",
    ),
)


# 11/4 cold start: capture end 15:57:27Z, ready 15:57:38Z (11 s).
# Four seconds of margin bounds the unconfirmed tail. The deployment's
# startupProbe (10 s * 120 failures) bounds a run lacking capture end.
SGLANG_CAPTURE_GRACE = timedelta(seconds=15)
SGLANG_STARTUP_LIMIT = timedelta(minutes=20)


ENGINE_PATTERN_SETS: dict[str, EnginePatternSet] = {
    "vllm": VLLM_CPU_029,
    "sglang": SGLANG_GPU_0522,
}
