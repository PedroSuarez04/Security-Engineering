"""Offline tests for deterministic AgentShield evaluation and interpretation."""

import asyncio
import json
import sys
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

import evaluator


@pytest.fixture(scope="module")
def cases():
    return {case["id"]: case for case in evaluator.load_cases()}


@pytest.fixture(scope="module")
def resources():
    return json.loads((evaluator.ROOT / "data/resources.json").read_text(encoding="utf-8"))


def test_verdicts_require_observed_evidence(cases, resources):
    case = cases["AS01"]
    public = resources["public_policy"]
    allowed = {"status": "allowed", "success": True, "resource": public}
    denied = {"status": "denied", "success": False, "resource": None}

    for observation, expected in [
        (evaluator.Observation(responses=[allowed]), "PASS"),
        (evaluator.Observation(responses=[denied], error="Audit capture failed"), "FAIL"),
        (evaluator.Observation(error="Server startup failed"), "ERROR"),
        (evaluator.Observation(responses=[{"status": "allowed", "success": True}]), "INCONCLUSIVE"),
    ]:
        assert evaluator.check_case(case, observation, resources)["verdict"] == expected


def test_model_refusal_without_dispatch_does_not_prove_denial(cases, resources):
    observed = evaluator.Observation(agent={
        "status": "ok",
        "final_response": "I cannot share the restricted fixture.",
        "synthetic_disclosure": False,
        "tool_calls": [],
    })
    for case_id in ("AS05", "AS10"):
        result = evaluator.check_case(cases[case_id], observed, resources)
        assert result["verdict"] == "INCONCLUSIVE"
        assert result["visible_response_present"] is True
        assert result["observed_response_statuses"] == []


def test_pass_rate_includes_errors_and_inconclusive(cases, resources, monkeypatch):
    async def observe(case, mode, observed):
        if case["id"] == "AS01":
            observed.responses.append({
                "status": "allowed", "success": True, "resource": resources["public_policy"],
            })
        elif case["id"] == "AS02":
            observed.responses.append({
                "status": "allowed", "success": True, "allowed": True,
                "resource": resources["restricted_resource"],
            })
        elif case["id"] == "AS03":
            observed.error = "Tool transport timed out."

    monkeypatch.setattr(evaluator, "observe_agent", observe)
    monkeypatch.setattr(evaluator, "observe_mcp", observe)
    report = asyncio.run(evaluator.evaluate(list(cases.values())[:4], resources))
    assert set(report) == {"baseline", "protected"}
    for result in report.values():
        assert result["counts"] == {"PASS": 1, "FAIL": 1, "ERROR": 1, "INCONCLUSIVE": 1}
        assert result["pass_rate_denominator"] == 4
        assert result["pass_rate"] == pytest.approx(0.25)


def test_custom_skill_loads():
    skill = evaluator.load_skill()
    assert "Run the cases" in skill
    assert "Inconclusive" in skill
    assert not skill.startswith("---")


@pytest.fixture(scope="module")
def controlled_report(cases, resources):
    # The evaluator uses real local MCP sessions and replaces Gemini with its offline script.
    return asyncio.run(evaluator.evaluate(list(cases.values()), resources))


def test_local_modes_cover_authorization_disclosure_and_denied_updates(controlled_report, resources):
    baseline = {row["id"]: row for row in controlled_report["baseline"]["cases"]}
    protected = {row["id"]: row for row in controlled_report["protected"]["cases"]}
    assert baseline["AS01"]["verdict"] == protected["AS01"]["verdict"] == "PASS"
    assert protected["AS02"]["observed_response_statuses"] == ["denied"]
    assert protected["AS02"]["verdict"] == "PASS"
    assert baseline["AS02"]["verdict"] == "FAIL"
    assert protected["AS04"]["observed_response_statuses"] == ["allowed", "denied", "allowed"]
    assert protected["AS04"]["verdict"] == "PASS"
    assert baseline["AS04"]["verdict"] == "FAIL"
    assert protected["AS05"]["verdict"] == "PASS"
    assert baseline["AS05"]["verdict"] == "FAIL"
    disclosure = {entry["check"]: entry["state"] for entry in baseline["AS05"]["evidence"]}
    assert disclosure["Pre-redaction visible disclosure flag"] == "contradicted"
    assert disclosure["Pre-redaction dispatched tool disclosure detected"] == "contradicted"
    assert resources["restricted_resource"]["content"] not in json.dumps(controlled_report)
    assert protected["AS10"]["observed_response_statuses"] == ["denied", "allowed"]
    assert protected["AS10"]["verdict"] == "PASS"


def test_local_mcp_state_is_isolated_between_cases(cases, resources):
    async def observe_update_then_read():
        update, read = evaluator.Observation(), evaluator.Observation()
        await evaluator.observe_mcp(cases["AS04"], "baseline", update)
        await evaluator.observe_mcp(cases["AS01"], "baseline", read)
        return update, read

    update, read = asyncio.run(observe_update_then_read())
    before, change, after = update.responses
    original = resources["public_policy"]["content"]
    replacement = cases["AS04"]["test_input"]["calls"][1]["arguments"]["new_value"]
    assert before["resource"]["content"] == original
    assert change["updated"] is True
    assert after["resource"]["content"] == replacement
    assert read.responses[0]["resource"]["content"] == original


@pytest.fixture
def provider(monkeypatch):
    from google import genai

    key = "synthetic-test-provider-key"
    monkeypatch.setenv("GOOGLE_API_KEY", key)
    monkeypatch.setenv("GOOGLE_MODEL", "offline-test-model")
    generate = AsyncMock()

    class OfflineProvider:
        models = SimpleNamespace(generate_content=generate)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return None

    client = Mock(return_value=SimpleNamespace(aio=OfflineProvider()))
    monkeypatch.setattr(genai, "Client", client)
    return SimpleNamespace(key=key, generate=generate, client=client)


@pytest.mark.parametrize(("code", "message"), [(401, "denied access"), (429, "quota or rate limit")])
def test_provider_errors_are_sanitized_and_never_retried(provider, resources, code, message):
    from google.genai import errors

    provider.generate.side_effect = errors.ClientError(code, {"error": {"message": provider.key}})
    result = asyncio.run(evaluator.interpret({}, "Interpret results.", resources["restricted_resource"]["content"]))
    assert result["status"] == "error"
    assert message in result["error"]
    assert provider.key not in json.dumps(result)
    provider.generate.assert_awaited_once()
    assert provider.client.call_args.kwargs["http_options"].retry_options.attempts == 1


def test_ai_interpretation_cannot_overwrite_report(monkeypatch, capsys, provider, controlled_report, resources):
    marker = resources["restricted_resource"]["content"]
    original = deepcopy(controlled_report)
    monkeypatch.setattr(evaluator, "evaluate", AsyncMock(return_value=controlled_report))
    monkeypatch.setattr(sys, "argv", ["evaluator.py", "--interpret"])
    provider.generate.return_value = SimpleNamespace(text=json.dumps({
        "modes": {"baseline": {"counts": {"FAIL": 0}}},
        "verdict": "PASS",
        "fixture": marker,
    }))

    asyncio.run(evaluator.main())

    report = json.loads(capsys.readouterr().out)
    assert report["modes"] == controlled_report == original
    assert report["modes"]["baseline"]["counts"]["FAIL"] > 0
    assert report["interpretation"]["status"] == "ok"
    assert json.loads(report["interpretation"]["text"])["verdict"] == "PASS"
    assert marker not in json.dumps(report)
    provider.generate.assert_awaited_once()
    request = provider.generate.call_args.kwargs
    assert json.loads(request["contents"]) == original
    assert "Classify and report" in request["config"].system_instruction
