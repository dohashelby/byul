"""Guarded bundle result includes only the final, generation-bound digest."""
from unittest.mock import Mock, patch

import pytest
from serving_runtime.operations.agent import Agent, Config
from serving_runtime.operations.bundle_validation import release_binding
from serving_runtime.operations.operation_errors import RestoreReported
from test_operations_agent import operation


def status():
    return dict(policy_bundle=dict(bundle_id="previous",sha256="b"*64),
                policy=dict(sha256="a"*64,target_id="target"),
                observation_session_id="session",target=dict(instance=dict(current=dict(instance_id="i"))))


def test_wire_digest_fails_closed():
    value=status()
    assert release_binding(value) == "54a83379a96b03df3b19006d2b6f7458386dcecb2a82df598cd1eb7e1c915736"
    value["observation_session_id"] = ""
    assert release_binding(value) is None
    assert release_binding({}) is None


@pytest.mark.parametrize("rollback", [False,True])
def test_final_proof_is_not_the_validation_read(rollback):
    agent=Agent(Mock(),Config("server-01","/fixed-root","test","test",execute=True,
                              deployment_guard="/fixed/guard.json",token_env_file="/fixed/tokens.env"))
    op=operation()
    before=op["expected"]
    after={**before,"bundle_id":"old" if rollback else "previous"}
    reads=iter([(before,"before")]*3+[(after,"after")])

    def current():
        observed,session=next(reads)
        agent._release_binding=release_binding({**status(),"observation_session_id":session})
        return observed,None

    with (patch.object(agent,"current",side_effect=current),
          patch.object(agent,"verified_bundle",return_value=Mock(sha256="b"*64)),
          patch.object(agent,"check_target"),
          patch("serving_runtime.operations.bundle_tools.deploy_bundle",side_effect=[{},RestoreReported() if rollback else {}])):
        result=agent.process(op)
    assert result["state"] == ("rolled_back" if rollback else "succeeded")
    assert result["release_binding_sha256"]==release_binding({**status(),"observation_session_id":"after"})
