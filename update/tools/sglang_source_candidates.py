"""Refresh candidate hashes from an already fetched official bare Git checkout.

This command never imports SGLang or grants installed-image/GPU qualification.
It preserves the reviewed release list and existing groups, and uses peeled tags.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "src/guard/adapters/assets"
GROUPS = {
    "normal_templates": ["entrypoints/openai/protocol.py", "entrypoints/openai/serving_chat.py",
                         "entrypoints/openai/serving_tokenize.py", "parser/template_manager.py",
                         "parser/jinja_template_utils.py", "parser/python_chat_template.py"],
    "stored_responses": ["entrypoints/http_server.py", "entrypoints/openai/protocol.py",
                         "entrypoints/openai/serving_responses.py"],
    "request_logging": ["utils/request_logger.py", "utils/log_utils.py", "managers/configure_logging.py"],
    "profiler_control": ["entrypoints/http_server.py", "managers/tokenizer_control_mixin.py",
                         "managers/scheduler_components/profiler_manager.py"],
}
OPTIONAL_SOURCES = {"sglang/srt/parser/python_chat_template.py"}


def refresh(git_dir, data):
    def git(*args):
        return subprocess.check_output(["git", "--git-dir", str(git_dir), *args])

    remote = git("remote", "get-url", "origin").decode().strip().removesuffix(".git")
    if remote != data["upstream_repository"]:
        raise ValueError("SGLANG_OFFICIAL_SOURCE_REMOTE_MISMATCH")
    for release in data["releases"]:
        commit = git("rev-parse", release["tag"] + "^{commit}").decode().strip()
        if commit != release["source_commit"]:
            raise ValueError("SGLANG_OFFICIAL_TAG_COMMIT_CHANGED")
        tree = set(git("ls-tree", "-r", "--name-only", commit, "python/sglang").decode().splitlines())
        absent = []
        for name, paths in GROUPS.items():
            required = []
            for relative in paths:
                path = "sglang/srt/" + relative
                if "python/" + path not in tree:
                    if path not in OPTIONAL_SOURCES:
                        raise ValueError("SGLANG_REQUIRED_TAG_SOURCE_ABSENT:" + path)
                    absent.append(path)
                else:
                    required.append(path)
            release["groups"][name] = required
        release["absent_optional_sources"] = sorted(absent)
        release["groups"]["normal_graph_capture"] = sorted(set(release["groups"]["normal_graph_capture"]) | {
            "sglang/launch_server.py", "sglang/srt/server_args.py", "sglang/srt/entrypoints/engine.py",
            "sglang/srt/entrypoints/http_server.py", "sglang/srt/model_executor/cuda_graph_config.py",
            "sglang/srt/utils/common.py"})
        for path in sorted({path for paths in release["groups"].values() for path in paths}):
            raw = git("show", commit + ":python/" + path)
            release["sources"][path] = {"size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        release["template_api_projection"] = {
            "tokenizer_window_kind": "tokenizer_max_length", "prompt_ids_path": ["choices", 0, "prompt_token_ids"],
        }
    data["inventory_script_sha256"] = hashlib.sha256((ASSETS / "sglang_image_inventory_v1.py.txt").read_bytes()).hexdigest()
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--git-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    data = refresh(args.git_dir, json.loads((ASSETS / "sglang_serving_sources.json").read_bytes()))
    with args.out.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps({"out": str(args.out), "releases": len(data["releases"]),
                      "source_counts": {r["version"]: len(r["sources"]) for r in data["releases"]},
                      "runtime_qualified": False}))


if __name__ == "__main__":
    main()
