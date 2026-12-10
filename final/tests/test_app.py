"""Exercise the AgentShield terminal interface without network calls."""

import json
from unittest.mock import AsyncMock, Mock

import pytest

import app


@pytest.mark.parametrize(
    ("flags", "expected"),
    [
        (["--mode", "baseline"], ("baseline", None)),
        (["--mode", "protected"], ("protected", None)),
        (["--mode", "compare"], ("compare", None)),
        (["--test", "as01"], ("protected", "AS01")),
        (["--mode", "baseline", "--test", "AS06"], ("baseline", "AS06")),
        (["--mode", "protected", "--test", "AS10"], ("protected", "AS10")),
        (["--mode", "compare", "--test", "AS01"], ("compare", "AS01")),
    ],
)
def test_evaluation_arguments(flags, expected, monkeypatch):
    evaluate = Mock(return_value=0)
    monkeypatch.setattr(app, "evaluate_now", evaluate)
    assert app.main([*flags, "--no-ai-summary"]) == 0
    evaluate.assert_called_once_with(*expected, ai_summary=False)


@pytest.mark.parametrize(
    "flags",
    [
        ["--mode", "invalid"],
        ["--test", "AS11"],
        ["--list-tests", "--mode", "protected"],
        ["--list-tests", "--test", "AS01"],
        ["--offline-smoke", "--test", "AS01"],
    ],
)
def test_invalid_arguments_exit_with_usage(flags, capsys):
    with pytest.raises(SystemExit) as exc:
        app.main(flags)
    assert exc.value.code == 2
    assert "usage:" in capsys.readouterr().err


def test_help_listing_and_smoke_dispatch(monkeypatch, capsys):
    with pytest.raises(SystemExit) as exc:
        app.main(["--help"])
    assert exc.value.code == 0
    assert "--no-ai-summary" in capsys.readouterr().out

    assert app.main(["--list-tests"]) == 0
    listing = capsys.readouterr().out
    assert "suarezp2022" in listing
    assert all(case_id in listing for case_id in app.evaluator.CASE_IDS)

    smoke = Mock(return_value=0)
    monkeypatch.setattr(app, "smoke_now", smoke)
    assert app.main(["--offline-smoke"]) == 0
    smoke.assert_called_once_with()


@pytest.mark.parametrize("missing", ["GOOGLE_API_KEY", "GOOGLE_MODEL"])
def test_missing_credentials_keeps_local_verdict_and_reports(missing, monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("GOOGLE_API_KEY", "fixture-key-value")
    monkeypatch.setenv("GOOGLE_MODEL", "fixture-model-value")
    monkeypatch.delenv(missing)
    monkeypatch.setattr(app, "REPORTS", tmp_path)
    interpret = AsyncMock(side_effect=AssertionError("Gemini must not be called"))
    monkeypatch.setattr(app.evaluator, "interpret", interpret)

    async def observe(case, mode, observation):
        assert mode == "protected"
        assert case["id"] == "AS01"
        public = json.loads(
            (app.evaluator.ROOT / "data/resources.json").read_text(encoding="utf-8")
        )["public_policy"]
        observation.mcp_calls.append("read_resource")
        observation.responses.append({"status": "allowed", "success": True, "resource": public})

    monkeypatch.setattr(app.evaluator, "observe_mcp", observe)

    assert app.main(["--test", "AS01"]) == 0
    output = capsys.readouterr().out
    assert "AS01  PASS" in output
    assert "read_resource" in output
    assert "AI summary unavailable" in output
    assert "fixture-key-value" not in output
    assert "fixture-model-value" not in output
    interpret.assert_not_awaited()
    report_path, = tmp_path.glob("*.json")
    markdown_path, = tmp_path.glob("*.md")
    assert markdown_path.stem == report_path.stem
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["modes"]["protected"]["cases"][0]["verdict"] == "PASS"
