"""Source pins for stock CUDA V1 startup observations."""

import re

from .vllm import REQUEST_BINDING_GPU_IMAGE


# The tagged final runtime stages install the vLLM wheel into system Python.
# The collector verifies these files inside the selected container at runtime.
_SOURCE_ROOT = "/usr/local/lib/python3.12/dist-packages/vllm"
_AOT_LOG_PATTERN = (
    r"(?P<time>[0-9T:.Z-]{20,30}) (?P<process>\([A-Za-z0-9_-]{1,40} pid=[1-9][0-9]{0,8}\) )?"
    r"INFO [0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} "
    r"\[decorators\.py:(?P<line>[0-9]{1,5})\] "
    r"(?:saved AOT compiled function to|(?P<load>Directly load AOT compilation from path)) "
    r"(?P<path>/cache/vllm/torch_compile_cache/torch_aot_compile/[a-f0-9]{64}/rank_0_0)/model"
)
_SOURCE_PROFILES = {
    "0.30.0": {
        "image": "docker.io/vllm/vllm-openai@sha256:5f5e535216848d0c52159c8c13a0af04be5f6fe1a84e79914300610796f76d40",
        "commit": "ced6857afa0ea7b2e3f0846a62e1394e90f15607",
        "line": 5416,
        "graph_capture_line": 6929,
        "config_parser_sha256": "aaaf215c9166f85656b7491fca3c1abd48d395d084973e7ca8c3e73188b6b2e8",
        "compile_backend": ("fa4bff8920b363efbbde9456f135fa9d2c004a5bde1898877f177418b2d8b008", 1094),
        "compile_aot": ("cab6962e8a1fead59c75f5ed8cb4732f9e5441ff972030c2f4b1c4ba0c58de3c", 719, 313),
        "safetensors_reader": {
            "file_sha256": {
                "model_executor/model_loader/weight_utils.py":
                    "7443e55184777dcc99f621b0d97d9149d52c2ea8b4304c6621eb4902e1c8ba5b",
                "model_executor/model_loader/default_loader.py":
                    "9c9d54b1b650bf5affc924ebb8b8c73711e187ae7486cadd9f737bb1279cc7b8",
            },
            "filesystem_call_linenumber": 895,
            "default_strategy_call_linenumber": 918,
            "loader_completion_call_linenumber": 430,
        },
        "files": {
            "v1/worker/gpu_model_runner.py": "87c29d08c0bbf66993d8b984811e7325e35e6436242a773feb55ec88f16b2c51",
            "utils/mem_utils.py": "d2b5c90f643d9a4ae17cb68fac19032161bc83329db3c8b30db589620f25b5a7",
            "platforms/cuda.py": "f0464617920723fd7a088b05aee84aa6b97ff8bf3ff4301fc474de67afb0ca31",
            "logger.py": "17a9293737985a6e5f68c5d7dd848b4c9ac666e55e9c867ae6a4db84a2c7645c",
            "logging_utils/formatter.py": "d8caa69bf25884f6d4f59ca1b3c27e1162f7ab775874b236afc32e0696d5fe7c",
        },
    },
    "0.31.0": {
        "image": "docker.io/" + REQUEST_BINDING_GPU_IMAGE,
        "commit": "db9527a46873454610df6dbedf79a36d6bf1a7f6",
        "line": 5354,
        "graph_capture_line": 6854,
        "config_parser_sha256": "bfa2d8ed9fc0971694e7873351a06dc9d5948775984f120148ad8a8e38a5acbc",
        "compile_backend": ("16af622b799f22f30eaa1c78f7ccca9d54c7c72785ad89e90c87e859bf8ef876", 1090),
        "compile_aot": ("ebbb909015f31c9d71cddef6718dc77459e05e3c70f49383f6b639595272c8a7", 717, 312),
        "safetensors_reader": {
            "file_sha256": {
                "model_executor/model_loader/weight_utils.py":
                    "7d2573931b9684147b17018c1f6de318eea1c105556ffea03154201a72418afd",
                "model_executor/model_loader/default_loader.py":
                    "d17ab54969489de2338bea88190b4af78c8a1f66e866796f612ff554eea3cca9",
            },
            "filesystem_call_linenumber": 1063,
            "default_strategy_call_linenumber": 1086,
            "loader_completion_call_linenumber": 484,
        },
        "files": {
            "v1/worker/gpu_model_runner.py": "bb903dffcb5a6e5b8a477daf0854b3812e135349d61fc20c6133f91cd3c9752a",
            "utils/mem_utils.py": "8b21755c8cae378b64d2d5c72c901135820072764218808191f266a65cf3aad5",
            "platforms/cuda.py": "27bd20e6fe42dd70b72fe58ce12cb615a2385776f0ac705349646c67ca68bb26",
            "logger.py": "4e26afd9feab3448f2af529867b00e8bed6a22690defd81a54d2df6b5afdd010",
            "logging_utils/formatter.py": "cc2153d8edfd59ed401f0c3f3ae985a7dd678799daad6829a2d33ac6ccb20ea5",
        },
    },
    # 0.32.0·0.33.0: 이미지 설치 bytes(태그 원본과 같음). 로그 호출 줄은 0.31.0 행과 문구·인자 블록이 같은
    # 호출로 옮겼고 weight_utils 판단 구간은 세 판본이 같다(docs/dev-1/vllm-032-033-pin-compare.md).
    # compile 로그는 0.32.0부터 모델 tag 접두("[backbone] ")가 붙는다(디렉터리·완료·AOT 저장·적재 모두).
    "0.32.0": {
        "image": "docker.io/vllm/vllm-openai@sha256:6ee133356d49ed24cee03dd0cda3d3980279a11c107ce3e752c89e76540f41c9",
        "commit": "5df63a7203cdb9328d824a27b682e77c7b9928be",
        # SUP-05: vLLM get_config·HFConfigParser.parse(Qwen2 경로)와 transformers 5.19.0
        # PreTrainedConfig._dict_from_json_file이 0.31.0과 같은 흐름이다.
        "config_parser_sha256": "4bba67c5f85e1fc0b956e6bb9f09f27dbcb4a8683ab0e4c3eb2a4de0150228cc",
        "config_filesystem_sha256": "2f85c43a79770f43dfb98acb1f47e6fb35657c5dbe86325e21672640413d5f84",
        "line": 5149,
        "graph_capture_line": 6581,
        "compile_backend": ("938d729926fe0681a2f9c0fff72428520e1099eeb38a0d62756dccb47596a065", 1104),
        "compile_monitor": ("c0afa328d44b4a0afff4195c94c613675b174c06d97a47325d30f27718bb445b", 62, "[backbone] "),
        "compile_aot": ("605fb8b1df7503dc17743e336d1a398a79c698fd05513d4bb2e462b3a1aa9fd7", 743, 319),
        "safetensors_reader": {
            "file_sha256": {
                "model_executor/model_loader/weight_utils.py":
                    "a8fd6c258774406b4611474a351c1e64ac320cda21d9e8f10d648ebaf621f7b8",
                "model_executor/model_loader/default_loader.py":
                    "3101d49e14d78321ad9aa2aa5fb1a8d478d1c8a57511d12433afa5a174a53615",
            },
            "filesystem_call_linenumber": 1108,
            "default_strategy_call_linenumber": 1131,
            "loader_completion_call_linenumber": 501,
        },
        "files": {
            "v1/worker/gpu_model_runner.py": "4cf95efe4ea8caa3110dcd231ff95ceb97e8136f5056e6bdd388300a484c4a81",
            "utils/mem_utils.py": "8b21755c8cae378b64d2d5c72c901135820072764218808191f266a65cf3aad5",
            "platforms/cuda.py": "18ae1dfc34848afcade72821892db50fd3a2e3a57b48829521cc263e3f877caa",
            "logger.py": "316735df005efddfbfe6eae6919e4bbb830757a67e183c543de24046aaab6fad",
            "logging_utils/formatter.py": "6f7dadd9d442a3edc291fef0bb9f41254e028214e148e600893ed96829fb0bd6",
        },
    },
    "0.33.0": {
        "image": "docker.io/vllm/vllm-openai@sha256:91ee972ab751fb7180bc71c175865e36b091686600dca783d52b2511399810b3",
        "commit": "4ba787ec9959e566d3b587a796dff07673324da5",
        "config_parser_sha256": "db2a6f8d292b6e4e545c51df3e7e0756ff5377ca1b2879be204d04f06d854ff7",
        "config_filesystem_sha256": "9b27e37bfcfa33fdcca8389ddac6bcd87285057aa64fbb1205d380909525c736",
        "line": 5088,
        "graph_capture_line": 6516,
        "compile_backend": ("5b860bbb94374d83bdc9a4a050d33faaf44384b9c44193741b0e75009c1145c1", 1125),
        "compile_monitor": ("c0afa328d44b4a0afff4195c94c613675b174c06d97a47325d30f27718bb445b", 62, "[backbone] "),
        "compile_aot": ("cec7c84bb2d4c36349a25048ee546fb6f8104215ad8c72f263ff28537e19247e", 752, 326),
        "safetensors_reader": {
            "file_sha256": {
                "model_executor/model_loader/weight_utils.py":
                    "d601523002f2f40a5467a7e68ad3c25625cda82bf5bdd888d6ef0ffcee5b1ec7",
                "model_executor/model_loader/default_loader.py":
                    "995afc9196c02ca600094d73aec7f07e3fbff0d873f1952c64e98e325b3b857d",
            },
            "filesystem_call_linenumber": 1144,
            "default_strategy_call_linenumber": 1167,
            "loader_completion_call_linenumber": 506,
        },
        "files": {
            "v1/worker/gpu_model_runner.py": "3ba41733f7062b9b70801025ee263979a0b11b8c0cea418d5d18caa26de6524d",
            "utils/mem_utils.py": "8b21755c8cae378b64d2d5c72c901135820072764218808191f266a65cf3aad5",
            "platforms/cuda.py": "0cfa80cce99aae194689d822edef808e5c78454eec696fb1c2ded7d17dfe71bb",
            "logger.py": "316735df005efddfbfe6eae6919e4bbb830757a67e183c543de24046aaab6fad",
            "logging_utils/formatter.py": "6f7dadd9d442a3edc291fef0bb9f41254e028214e148e600893ed96829fb0bd6",
        },
    },
}


def _reviewed_profile(env):
    engine = env.engine
    profile = _SOURCE_PROFILES.get(engine.version)
    if (engine.name != "vllm" or profile is None or engine.image_digest != profile["image"]
            or engine.source_commit not in {None, profile["commit"]}):
        return None
    return profile


def source_profile(env):
    """Select the reviewed image and installed file identities for this startup reader."""
    profile = _reviewed_profile(env)
    if profile is None:
        raise ValueError("LIF01_BOOT_SOURCE_UNQUALIFIED")
    return {
        "source_root": _SOURCE_ROOT,
        "file_sha256": dict(profile["files"]),
        "logger_call_linenumber": profile["line"],
        "entrypoint": ["/usr/local/bin/vllm-nonroot-entrypoint.sh"],
        "required_env": {"VLLM_USE_V2_MODEL_RUNNER": "0"},
        "optional_env": {
            "VLLM_CONFIGURE_LOGGING": "1",
            "VLLM_LOGGING_CONFIG_PATH": "",
            "VLLM_LOGGING_LEVEL": "INFO",
            "VLLM_LOGGING_PREFIX": "",
            "VLLM_LOGGING_COLOR": "0",
            "VLLM_LOGGING_STREAM": "ext://sys.stdout",
            "VLLM_PLUGINS": "",
        },
        "forbidden_args": [
            "--config", "--log-config-file", "--logging-config", "--load-format", "--trust-remote-code",
            "--worker-cls", "--worker-extension-cls", "--speculative-config",
        ],
    }


def config_parser_profile(env):
    """Select the installed config parser and the stock process journal contract."""
    profile = _reviewed_profile(env)
    if profile is None or "config_parser_sha256" not in profile:
        raise ValueError("SUP05_CONFIG_PARSER_SOURCE_UNQUALIFIED")
    engine_parser = _SOURCE_ROOT + "/transformers_utils/config.py"
    filesystem_parser = _SOURCE_ROOT.rsplit("/", 1)[0] + "/transformers/configuration_utils.py"
    return {
        "source_pins": {
            engine_parser: profile["config_parser_sha256"],
            # The image's installed transformers parser; rows without this key keep the reviewed constant.
            filesystem_parser: profile.get(
                "config_filesystem_sha256", "02826ac9e987487b645135d8f1d747f60a7e567d1b8f72327de8514d02b6f15d"),
        },
        "argv_tokens": ("/usr/local/bin/vllm", "/models"),
        "actor": "stock-vllm-cli",
        "points": {
            "engine-config": ("get_config", engine_parser, "approved_config_instance_returned"),
            "hf-config": ("HFConfigParser.parse", engine_parser, "approved_config_pair_returned"),
            "config-parser": ("PreTrainedConfig._dict_from_json_file", filesystem_parser, "approved_model_type_parsed"),
        },
    }


def compile_cache_profile(env):
    """Select the compile log call sites and known cache layout for the same GPU image."""
    profile = _reviewed_profile(env)
    if profile is None or "compile_backend" not in profile:
        raise ValueError("SUP07_COMPILE_CACHE_SOURCE_UNQUALIFIED")
    backend_sha256, directory_line = profile["compile_backend"]
    monitor_sha256, completion_line, log_prefix = profile.get(
        "compile_monitor", ("43b24c5cb1bc4d32dc979f3222596905c7b3acc58415328a234402e6edc76abf", 53, ""))
    source = {
        "file_sha256": {
            "compilation/backends.py": backend_sha256,
            "compilation/monitor.py": monitor_sha256,
        },
        "directory_call_linenumber": directory_line,
        "completion_call_linenumber": completion_line,
        "cache_env": "VLLM_CACHE_ROOT",
        "cache_root": "/cache/vllm",
        "relative_directory_pattern": "torch_compile_cache/[0-9a-f]{10}/rank_0_0/backbone",
        "artifact_name": "vllm_compile_cache.py",
    }
    if log_prefix:
        source["log_prefix"] = log_prefix
    if aot := profile.get("compile_aot"):
        source_sha256, save_line, load_line = aot
        source["aot"] = {
            "file_sha256": {"compilation/decorators.py": source_sha256},
            "save_call_linenumber": save_line,
            "load_call_linenumber": load_line,
            "log_pattern": _AOT_LOG_PATTERN.replace(r"(?:saved AOT", re.escape(log_prefix) + r"(?:saved AOT", 1),
        }
    return source


def safetensors_reader_profile(env):
    """Select the stock loader call sites and installed source pins for this image."""
    profile = _reviewed_profile(env)
    if profile is None:
        raise ValueError("SUP12_SAFETENSORS_READER_SOURCE_UNQUALIFIED")
    reader = profile["safetensors_reader"]
    return {**reader, "file_sha256": dict(reader["file_sha256"])}


def graph_capture_profile(env):
    """Select the capture completion line of the already-pinned runner source."""
    profile = _reviewed_profile(env)
    if profile is None:
        raise ValueError("REQ20_CAPTURE_SOURCE_UNQUALIFIED")
    return {"capture_completion_call_linenumber": profile["graph_capture_line"]}
