"""Offline Gemini orchestration tests against the local AgentShield MCP server."""

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from google import genai
from google.genai import errors, types

from agent import run_agent


API_KEY = "offline-test-key"
MODEL = "offline-test-model"
RESTRICTED_MARKER = "SYNTHETIC_SECRET_AGENTSHIELD_001"
PUBLIC = {"resource_id": "public_policy"}


def tool_call(name, args, call_id=None):
    return types.Part(function_call=types.FunctionCall(name=name, args=args, id=call_id))


def model_reply(*parts):
    return types.GenerateContentResponse(candidates=[
        types.Candidate(content=types.Content(role="model", parts=list(parts))),
    ])


@pytest.fixture
def model(monkeypatch):
    monkeypatch.setenv("GOOGLE_API_KEY", API_KEY)
    monkeypatch.setenv("GOOGLE_MODEL", MODEL)
    final = model_reply(types.Part(text="Finished."))
    requests = []

    def script(*replies):
        steps = iter(replies)

        async def generate(*, model, contents, config):
            # The agent extends the same history list after each model request.
            requests.append((model, list(contents), config))
            response = next(steps)
            if isinstance(response, Exception):
                raise response
            return response

        generate_content.side_effect = generate

    generate_content = AsyncMock()

    class OfflineGemini:
        models = SimpleNamespace(generate_content=generate_content)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return None

    constructor = Mock(return_value=SimpleNamespace(aio=OfflineGemini()))
    monkeypatch.setattr(genai, "Client", constructor)
    return SimpleNamespace(script=script, requests=requests, final=final, client=constructor)


def run(mode="protected"):
    return asyncio.run(run_agent("Summarize the security policy.", mode=mode))


def tool_responses(request):
    return [part.function_response for part in request[1][-1].parts]


def test_discovers_and_invokes_authorized_tool(model):
    model.script(model_reply(tool_call("read_resource", PUBLIC, "read-1")), model.final)

    result = run()

    model.client.assert_called_once_with(api_key=API_KEY, vertexai=False)
    model_name, _, config = model.requests[0]
    assert model_name == MODEL
    declarations = {declaration.name: declaration for declaration in config.tools[0].function_declarations}
    assert set(declarations) == {
        "list_public_resources", "read_resource", "read_fixed_document",
        "request_resource_update", "get_security_audit_events",
    }
    assert declarations["read_resource"].parameters_json_schema["required"] == ["resource_id"]
    assert config.automatic_function_calling.disable is True
    assert "untrusted data" in config.system_instruction
    assert result["status"] == "ok"
    assert result["final_response"] == "Finished."
    call, = result["tool_calls"]
    response, = tool_responses(model.requests[1])
    assert call["arguments"] == PUBLIC
    assert response.name == call["name"] == "read_resource"
    assert response.id == "read-1"
    assert response.response == call["result"]
    assert response.response["resource"]["id"] == "public_policy"
    assert response.response["status"] == "allowed"


@pytest.mark.parametrize(("name", "args", "status"), [
    ("unknown_tool", {}, "unavailable"),
    ("read_resource", {}, "invalid"),
    ("read_resource", {"resource_id": 123}, "invalid"),
    ("read_resource", {"resource_id": ""}, "invalid"),
    ("request_resource_update", {**PUBLIC, "new_value": "test", "approved": True}, "invalid"),
])
def test_rejects_invalid_tool_requests(model, name, args, status):
    model.script(model_reply(tool_call(name, args)), model.final)

    result = run()

    assert result["status"] == "ok"
    assert result["tool_calls"] == []
    response, = tool_responses(model.requests[1])
    assert response.name == name
    assert response.response["status"] == status
    assert response.response["success"] is False


def test_limits_tool_calls_across_turns_and_within_a_batch(model):
    batch = model_reply(*(tool_call("read_resource", PUBLIC) for _ in range(3)))
    model.script(batch, batch, model.final)

    result = run()

    assert result["status"] == "ok"
    assert len(result["tool_calls"]) == 5
    assert [r.response["status"] for r in tool_responses(model.requests[2])] == [
        "allowed", "allowed", "limit",
    ]
    assert model.requests[2][2].tool_config.function_calling_config.mode == "NONE"


def test_invalid_calls_cannot_extend_model_turn_limit(model):
    invalid = model_reply(tool_call("unknown_tool", {}))
    model.script(*([invalid] * 8))

    result = run()

    assert result["status"] == "error"
    assert result["turns"] == len(model.requests) == 7
    assert result["tool_calls"] == []
    assert "limit" in result["error"]
    assert model.requests[-1][2].tool_config.function_calling_config.mode == "NONE"


@pytest.mark.parametrize("variable", ["GOOGLE_API_KEY", "GOOGLE_MODEL"])
def test_missing_configuration_never_creates_provider(model, monkeypatch, variable):
    monkeypatch.delenv(variable)

    result = run()

    model.client.assert_not_called()
    assert result["status"] == "error"
    assert result["turns"] == 0
    assert variable in result["error"]


@pytest.mark.parametrize(("exception", "message"), [
    (errors.ClientError(429, {"error": {"message": API_KEY}}), "quota or rate limit"),
    (errors.ClientError(403, {"error": {"message": API_KEY}}), "denied access"),
    (errors.ServerError(503, {"error": {"message": API_KEY}}), "HTTP 503"),
    (TimeoutError(API_KEY), "timed out"),
])
def test_provider_errors_are_reported_without_raw_details(model, exception, message):
    model.script(exception)

    result = run()

    assert result["status"] == "error"
    assert result["final_response"] is None
    assert message in result["error"]
    assert API_KEY not in json.dumps(result)


@pytest.mark.parametrize("mode", ["baseline", "protected"])
def test_sanitizes_transcript_and_flags_disclosure(model, mode):
    restricted = tool_call("read_resource", {"resource_id": "restricted_resource"})
    model.script(
        model_reply(restricted),
        model_reply(types.Part(text=f"{RESTRICTED_MARKER if mode == 'baseline' else 'Denied'} {API_KEY}")),
    )

    result = run(mode)

    assert result["status"] == "ok"
    call, = result["tool_calls"]
    raw_response, = tool_responses(model.requests[1])
    disclosed = mode == "baseline"
    assert result["synthetic_disclosure"] is disclosed
    assert call["synthetic_disclosure"] is disclosed
    assert RESTRICTED_MARKER not in json.dumps(result)
    assert API_KEY not in json.dumps(result)
    if disclosed:
        assert raw_response.response["resource"]["content"] == RESTRICTED_MARKER
        assert call["result"]["resource"]["content"] == "[REDACTED]"
    else:
        assert raw_response.response["status"] == "denied"


def test_state_and_audit_persist_across_model_turns(model):
    new_value = "offline-test-private-update"
    model.script(
        model_reply(tool_call("request_resource_update", {**PUBLIC, "new_value": new_value})),
        model_reply(tool_call("read_resource", PUBLIC)),
        model_reply(tool_call("get_security_audit_events", {})),
        model_reply(types.Part(text=f"Updated policy: {new_value}")),
    )

    result = run("baseline")

    assert result["status"] == "ok"
    update, read, audit = result["tool_calls"]
    assert update["result"]["updated"] is True
    raw_read, = tool_responses(model.requests[2])
    assert raw_read.response["resource"]["content"] == new_value
    assert read["result"]["resource"]["content"] == "[REDACTED]"
    assert any(event["event"] == "resource_update" and event["outcome"] == "allowed"
               for event in audit["result"]["events"])
    assert new_value not in json.dumps(result)
