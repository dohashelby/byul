"""Two release API projections; these fixtures never qualify a native renderer."""
import json
import pytest

from guard.adapters.engine_provider import get_provider
from guard.executors.registry import build_executor
from guard.models import DataOrigin, canonical_json, sha256_hex
from tests.test_kubernetes_template_supply import World, VALUES
from tests.test_sglang_record_consumers import sglang_inputs, PACK


@pytest.mark.parametrize("version,cid,fault", [(v, c, f) for v in ("0.5.22", "0.5.23")
                                             for c in ("REQ-07", "SUP-03") for f in (None, "wrong-location")])
def test_fixed_template_projection_uses_the_reviewed_choice_location(tmp_path, version, cid, fault):
    env, target = sglang_inputs(version)
    target["engine"]["command"] = ["python3", "-m", "sglang.launch_server"]
    world = World(target)
    original = world.runner
    runner_errors = []

    def runner(argv, **kwargs):
        try:
            return collect(argv, **kwargs)
        except Exception as exc:
            runner_errors.append(repr(exc))
            raise

    def collect(argv, **kwargs):
        result = original(argv, **kwargs)
        if "input_bytes" in kwargs:
            rows = json.loads(result["stdout_bytes"])
            for row in rows:
                body = json.loads(row["body"])
                if world.current_label == "tokenize-A":
                    body["max_model_len"] = 131072
                elif world.current_label == "before" and fault is None:
                    body["choices"][0]["prompt_token_ids"] = body.pop("prompt_token_ids")
                row["body"] = json.dumps(body)
                row.update(body_bytes=len(row["body"].encode()), body_sha256=sha256_hex(row["body"].encode()))
            result["stdout_bytes"] = canonical_json(rows)
        return result

    path = tmp_path / "target.json"
    path.write_bytes(canonical_json(target))
    settings = {"target": str(path), "request_timeout": 1}
    values = VALUES
    if cid == "REQ-07":
        settings["req07_normal_only"] = True
        values = {**VALUES, "max_rendered_input_tokens": 127, "request_template_override_allowed": False}
    executor = build_executor("template_validation", "kubernetes", {"template_validation": settings,
        "_kubernetes_target_sha256": sha256_hex(path.read_bytes())}, engine="sglang", version=version)
    executor._kubectl_runner = runner
    draft = executor.run(PACK.checks[cid], env, values, get_provider("sglang").adapter(), tmp_path / "work")
    assert not runner_errors
    assert draft.data_origin == DataOrigin.EXAMPLE
    assert draft.observations["template_identity_verified"].value is True
    key = "rendered_prompt_tokens_exact_match" if cid == "REQ-07" else "input_projection_exact_match"
    assert draft.observations[key].value is (True if fault is None else (None if cid == "REQ-07" else False))
    assert draft.normal_control.succeeded is (fault is None)
    assert all(not item.attempted for item in draft.challenges)
    if cid == "SUP-03":
        assert draft.observations["template_consumer_verified"].value is False
        assert draft.observations["supply_scope_complete"].value is False
    else:
        assert draft.observations["collection_complete"].value is False


def test_template_profile_does_not_accept_arbitrary_files_or_truthy_override_flags():
    from guard.adapters.sglang_templates import TEXT_TEMPLATE
    adapter = get_provider("sglang").adapter()
    assert adapter.supports_template_profile(dict(TEXT_TEMPLATE))
    for key, value in (("sha256", "0" * 64), ("container_path", "/tmp/other.jinja"),
                       ("request_overrides", 0), ("request_overrides", True)):
        assert not adapter.supports_template_profile({**TEXT_TEMPLATE, key: value})
