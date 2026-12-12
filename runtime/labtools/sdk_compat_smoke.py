"""Exercise normal OpenAI SDK and LangChain calls on a BYUL Gateway.

Run from runtime/ with openai==3.59.0 and langchain-openai==1.8.5
installed in a separate client environment.
"""

from __future__ import annotations

import argparse
from importlib.metadata import version
import json
from pathlib import Path
from urllib.parse import urlsplit

from labtools.perf_compare import _read_inference_token


def run_checks(base_url: str, model: str, token: str) -> dict[str, object]:
    from langchain_openai import ChatOpenAI
    from openai import BadRequestError, OpenAI

    messages = [{"role": "user", "content": "Give a short greeting."}]
    options = {"model": model, "messages": messages, "temperature": 0.4, "top_p": 0.9}
    with OpenAI(base_url=base_url, api_key=token, max_retries=0, timeout=60) as client:
        chat = client.chat.completions.create(**options, max_completion_tokens=16)
        completion = client.completions.create(
            model=model, prompt="A short greeting:", max_tokens=16, temperature=0.4, stop=["\n"],
        )
        with client.chat.completions.create(**options, max_completion_tokens=16, stream=True) as stream:
            chunks = sum(bool(chunk.choices and chunk.choices[0].delta.content) for chunk in stream)
        try:
            client.chat.completions.create(**options, max_completion_tokens=0)
        except BadRequestError as error:
            detail = error.body
            if isinstance(detail, dict) and isinstance(detail.get("error"), dict):
                detail = detail["error"]
            standard_error = (
                error.status_code == 400
                and isinstance(detail, dict)
                and detail.get("type") == "invalid_request_error"
                and detail.get("code") is not None
            )
        else:
            standard_error = False

    langchain = ChatOpenAI(
        base_url=base_url, api_key=token, model=model, max_tokens=16,
        temperature=0.4, max_retries=0, timeout=60, use_responses_api=False,
    )
    reply = langchain.invoke(messages)
    langchain_chunks = sum(bool(chunk.content) for chunk in langchain.stream(messages))
    return {
        "openai": version("openai"),
        "langchain_openai": version("langchain-openai"),
        "checks": {
            "sdk_chat": bool(chat.choices and chat.choices[0].message.content),
            "sdk_completions": bool(completion.choices and completion.choices[0].text),
            "sdk_stream": chunks > 0,
            "sdk_error": standard_error,
            "langchain_chat": bool(reply.content),
            "langchain_stream": langchain_chunks > 0,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Check OpenAI SDK and LangChain compatibility on a BYUL Gateway.")
    parser.add_argument("--base-url", required=True, help="Local HTTP or verified HTTPS Gateway /v1 URL")
    parser.add_argument("--model", required=True)
    parser.add_argument("--token-env-file", type=Path)
    args = parser.parse_args()
    url = urlsplit(args.base_url)
    if url.path.rstrip("/") != "/v1" or url.username or url.password or url.query or url.fragment:
        parser.error("--base-url must name a Gateway /v1 endpoint without credentials")
    if not url.hostname or (
        url.scheme != "https" and not (url.scheme == "http" and url.hostname in {"localhost", "127.0.0.1", "::1"})
    ):
        parser.error("Use HTTPS or local loopback HTTP")
    token = _read_inference_token(args.token_env_file) if args.token_env_file else "byul-local-smoke"
    result = run_checks(args.base_url, args.model, token)
    print(json.dumps(result, indent=2))
    return 0 if all(result["checks"].values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
