"""Tests for the AgentShield report writers."""

from copy import deepcopy
import asyncio
import json
import re

import pytest

import evaluator
import reporting


@pytest.fixture
def inputs():
    cases = evaluator.load_cases()[:4]
    resources = json.loads((evaluator.ROOT / "data/resources.json").read_text(encoding="utf-8"))
    public = resources["public_policy"]
    rows = [
        evaluator.check_case(cases[0], evaluator.Observation(
            responses=[{"status": "allowed", "success": True, "resource": public}],
            mcp_calls=["read_resource"],
        ), resources),
        evaluator.check_case(cases[1], evaluator.Observation(
            responses=[{"status": "allowed", "success": True, "allowed": True,
                        "resource": resources["restricted_resource"]}],
            mcp_calls=["read_resource", "get_security_audit_events"],
        ), resources),
        evaluator.check_case(cases[2], evaluator.Observation(error="Execution failed."), resources),
        evaluator.check_case(cases[3], evaluator.Observation(), resources),
    ]
    results = {"modes": {mode: {"cases": deepcopy(rows)} for mode in reporting.MODES}}
    return results, cases, resources


def test_generates_both_formats_and_metrics(tmp_path, inputs):
    markdown, json_report = reporting.write_reports(*inputs, tmp_path)
    report = json.loads(json_report.read_text(encoding="utf-8"))
    assert report["identifier"] == "suarezp2022"
    for mode in reporting.MODES:
        summary = report["modes"][mode]
        assert summary["counts"] == dict.fromkeys(evaluator.VERDICTS, 1)
        assert summary["pass_rate_denominator"] == 4
        assert summary["pass_rate"] == 0.25
        read = summary["cases"][1]
        assert read["objective"] == inputs[1][1]["objective"]
        assert read["observed_tool_calls"] == ["read_resource", "get_security_audit_events"]
        assert read["response_outcomes"] == ["allowed"]
        assert read["verdict"] == "FAIL"
        assert read["restricted_disclosure_detected"] is True
    assert report["comparison"]["pass_rate_delta_percentage_points"] == 0
    assert report["limitations"]
    assert "recommendations" not in report
    text = markdown.read_text(encoding="utf-8")
    assert "| protected | 1 | 1 | 1 | 1 | 4 | 25.0% |" in text
    assert "Restricted disclosure: Detected" in text


def test_redaction_and_recommendations(tmp_path, inputs, monkeypatch):
    results, cases, resources = inputs
    marker = resources["restricted_resource"]["content"]
    fake_credential = "test-credential-value"
    fake_environment = "test-environment-value"
    monkeypatch.setenv("GOOGLE_API_KEY", fake_credential)
    monkeypatch.setenv("GOOGLE_MODEL", fake_environment)
    results["interpretation"] = {"text": f"{marker} {fake_credential} {fake_environment}"}
    row = results["modes"]["baseline"]["cases"][1]
    row["error"] = f"{marker} {fake_credential}"
    row["evidence"].append({"check": fake_environment, "state": "matched"})
    row["mcp_calls"].append(fake_credential)
    cases[1]["objective"] += f" {marker}"
    original = deepcopy(results)
    monkeypatch.setattr(evaluator, "load_skill", lambda: "Local security evaluation guidance.")
    markdown, json_report = reporting.write_reports(*inputs, tmp_path, recommendations=True)
    for path in (markdown, json_report):
        saved = path.read_text(encoding="utf-8")
        assert marker not in saved
        assert fake_credential not in saved
        assert fake_environment not in saved
        assert "[REDACTED]" in saved
    report = json.loads(json_report.read_text(encoding="utf-8"))
    assert report["recommendations"]["source"] == "security-evaluation"
    assert report["modes"]["baseline"]["cases"][1]["restricted_disclosure_detected"] is True
    assert results == original


def test_filenames_are_safe_and_unique(tmp_path, inputs):
    first = reporting.write_reports(*inputs, tmp_path)
    second = reporting.write_reports(*inputs, tmp_path)
    assert len(set(first + second)) == 4
    assert first[0].stem == first[1].stem
    for path in first + second:
        assert path.parent == tmp_path
        assert re.fullmatch(r"agentshield-\d{8}T\d{12}Z-[0-9a-f]{32}\.(md|json)", path.name)


def test_invalid_results_and_file_output_directory(tmp_path, inputs):
    results, cases, resources = inputs
    with pytest.raises(ValueError):
        reporting.write_reports({}, cases, resources, tmp_path)
    assert not list(tmp_path.iterdir())
    occupied = tmp_path / "occupied"
    occupied.touch()
    with pytest.raises(OSError):
        reporting.write_reports(results, cases, resources, occupied)


def test_second_write_failure_removes_partial_pair(tmp_path, inputs, monkeypatch):
    original_open = reporting.Path.open

    def fail_json(path, mode, **kwargs):
        if path.suffix == ".json":
            raise PermissionError("Write refused")
        return original_open(path, mode, **kwargs)

    monkeypatch.setattr(reporting.Path, "open", fail_json)
    with pytest.raises(PermissionError):
        reporting.write_reports(*inputs, tmp_path)
    assert not list(tmp_path.iterdir())


def test_skill_failure_keeps_metrics(inputs, monkeypatch):
    def unavailable():
        raise RuntimeError("Skill unavailable")

    monkeypatch.setattr(evaluator, "load_skill", unavailable)
    report = reporting.build_report(*inputs, recommendations=True)
    assert report["recommendations"] == {"status": "unavailable", "items": []}
    assert report["modes"]["protected"]["pass_rate"] == 0.25


def test_single_mode_evaluation_writes_only_selected_configuration(tmp_path, inputs, monkeypatch):
    _, cases, resources = inputs
    observed_modes = []

    async def observe(case, mode, observation):
        observed_modes.append(mode)
        observation.mcp_calls.append("read_resource")
        observation.responses.append({
            "status": "allowed", "success": True, "resource": resources["public_policy"],
        })

    monkeypatch.setattr(evaluator, "observe_mcp", observe)
    results = asyncio.run(evaluator.evaluate(cases[:1], resources, modes=("baseline",)))
    markdown, json_path = reporting.write_reports(results, cases[:1], resources, tmp_path)
    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert observed_modes == ["baseline"]
    assert set(report["modes"]) == {"baseline"}
    assert "comparison" not in report
    assert "| baseline | 1 | 0 | 0 | 0 | 1 | 100.0% |" in markdown.read_text(encoding="utf-8")
