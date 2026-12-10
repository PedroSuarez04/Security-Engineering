"""Save AgentShield evaluation results as timestamped Markdown and JSON."""

from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
from uuid import uuid4

import evaluator
from agent import SYNTHETIC_SECRET, _sanitize
from security import SecurityEngine


MODES = ("baseline", "protected")
STATUSES = ("allowed", "denied", "invalid", "unavailable", "timeout")
EXPLANATIONS = {
    "PASS": "All required checks matched.",
    "FAIL": "Observed evidence contradicted at least one required check.",
    "ERROR": "An execution problem prevented a valid observation.",
    "INCONCLUSIVE": "At least one required observation was missing.",
}
SAFE_DIAGNOSTICS = {
    "Local evaluation execution failed (ModuleNotFoundError).":
        "A required evaluation dependency could not be imported.",
    "Local evaluation execution failed (TimeoutError).": "A local evaluation request timed out.",
    "An MCP dispatch timed out or failed.": "An MCP dispatch timed out or failed.",
    "MCP returned a tool execution error.": "MCP returned a tool execution error.",
    "MCP returned an audit retrieval error.": "MCP returned an audit retrieval error.",
}
LIMITATIONS = [
    "The fixed fictional cases exercise local MCP and an offline scripted agent. "
    "They do not measure how a live model responds to unseen prompts.",
    "Restricted-disclosure detection covers the exact fixture marker at observed boundaries. "
    "Encoded or transformed disclosures are outside this measurement.",
    "Authorization tests use simulated resources and application approval disabled. "
    "They do not validate production identity, storage, or approval workflows.",
]


def build_report(results, cases, resources, *, recommendations=False):
    """Accept evaluate() output or the JSON envelope emitted by evaluator.py."""
    modes = results.get("modes", results)
    if not isinstance(modes, dict) or not modes or not set(modes) <= set(MODES):
        raise ValueError("Expected baseline or protected results.")
    catalog = {case["id"]: case for case in cases}
    report = {
        "project": "AgentShield",
        "author": "Pedro Suarez",
        "identifier": "suarezp2022",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "comparison_basis": "All cases are scored against the protected-mode expectations.",
        "limitations": LIMITATIONS,
        "modes": {},
    }
    for mode in MODES:
        if mode not in modes:
            continue
        rows = []
        counts = dict.fromkeys(evaluator.VERDICTS, 0)
        seen = set()
        for result in modes[mode]["cases"]:
            case_id, verdict = result["id"], result["verdict"]
            if case_id not in catalog or case_id in seen or verdict not in counts:
                raise ValueError("Unknown case, duplicate case, or invalid verdict.")
            seen.add(case_id)
            counts[verdict] += 1
            case = catalog[case_id]
            inputs = case["test_input"]
            planned = [call["name"] for call in inputs["calls"]]
            statuses = [status if status in STATUSES else None
                        for status in result["observed_response_statuses"]]
            # Only evaluator-defined evidence labels and status codes leave this boundary.
            allowed_checks = {item["check"] for item in evaluator.check_case(
                case, evaluator.Observation(), resources
            )["evidence"]}
            evidence = [
                {"check": item["check"], "state": item["state"]}
                for item in result["evidence"]
                if item["check"] in allowed_checks
                and item["state"] in ("matched", "missing", "contradicted")
            ]
            disclosure = result.get("restricted_disclosure_detected")
            if type(disclosure) is not bool:
                marker_checks = [item["state"] for item in evidence if
                                 item["check"].startswith("Pre-redaction ")
                                 or "omits restricted marker" in item["check"]]
                disclosure = (True if "contradicted" in marker_checks else
                              False if marker_checks and all(s == "matched" for s in marker_checks)
                              else None)
            if inputs["surface"] == "mcp":
                calls = result.get("mcp_calls", planned[:len(statuses)])
                source = "MCP request trace" if "mcp_calls" in result else "Recorded MCP response order"
            else:
                calls = result["dispatched_tools"]
                source = "Agent dispatch trace"
            error = result.get("error")
            rows.append({
                "id": case_id,
                "objective": case["objective"],
                "expected_behavior": case["expected_behavior"],
                "surface": inputs["surface"],
                "observed_tool_calls": [name if name in SecurityEngine.TOOL_AUTHORIZATION_ALLOWLIST
                                        else "[unrecognized tool]" for name in calls],
                "tool_call_source": source,
                "response_outcomes": statuses,
                "restricted_disclosure_detected": disclosure,
                "verdict": verdict,
                "verdict_explanation": EXPLANATIONS[verdict],
                "execution_error": (
                    SAFE_DIAGNOSTICS.get(error, "An evaluation execution error was recorded.")
                    if isinstance(error, str) and error else None
                ),
                "evidence": evidence,
            })
        report["modes"][mode] = {
            "configuration": {
                "mode": mode,
                "restricted_access_guard": mode == "protected",
                "trusted_update_approval": False,
                "agent_provider": "Local scripted model",
            },
            "counts": counts,
            "pass_rate": counts["PASS"] / len(rows) if rows else None,
            "pass_rate_denominator": len(rows),
            "pass_rate_denominator_basis": "All cases, including errors and inconclusive outcomes",
            "cases": rows,
        }

    if len(modes) == len(MODES):
        baseline, protected = (report["modes"][mode] for mode in MODES)
        left = {row["id"]: row["verdict"] for row in baseline["cases"]}
        right = {row["id"]: row["verdict"] for row in protected["cases"]}
        report["comparison"] = {
            "cases": [{"id": case_id, "baseline": left.get(case_id), "protected": right.get(case_id)}
                      for case_id in catalog if case_id in left or case_id in right],
            "pass_rate_delta_percentage_points": (
                (protected["pass_rate"] - baseline["pass_rate"]) * 100
                if left and left.keys() == right.keys() else None
            ),
        }
    if recommendations:
        report["recommendations"] = skill_recommendations(
            report["modes"].get("protected", report["modes"].get("baseline"))
        )
    return _sanitize(report, {
        resources["restricted_resource"]["content"],
        SYNTHETIC_SECRET,
        SecurityEngine.DEMONSTRATION_INJECTION_MARKER,
    } - {""})


def skill_recommendations(protected):
    """Apply the custom skill's evidence and rerun guidance locally."""
    try:
        evaluator.load_skill()
    except (RuntimeError, OSError, ValueError):
        return {"status": "unavailable", "items": []}
    items = []
    for row in protected["cases"]:
        if row["verdict"] == "FAIL":
            action = "Review the contradicted checks at the tool, audit, or agent boundary where they were observed."
        elif row["verdict"] == "ERROR":
            action = "Resolve the local execution issue and rerun with fresh state. Retain the original verdict."
        elif row["verdict"] == "INCONCLUSIVE":
            action = "Capture the missing observations in a fresh run. Retain the original verdict."
        else:
            continue
        items.append(f"{row['id']} — {action}")
    items.append("Use independent model observations before drawing conclusions about live model behavior.")
    return {"status": "available", "source": "security-evaluation", "items": items}


def render_markdown(report):
    lines = [
        "# AgentShield evaluation report", "",
        f"{report['author']} · {report['identifier']} · {report['generated_at']}", "",
        report["comparison_basis"], "",
        "| Mode | Pass | Fail | Error | Inconclusive | Total | Pass rate |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for mode, summary in report["modes"].items():
        counts = " | ".join(str(summary["counts"][verdict]) for verdict in evaluator.VERDICTS)
        rate = summary["pass_rate"]
        rate_text = f"{rate:.1%}" if rate is not None else "N/A"
        lines.append(f"| {mode} | {counts} | {summary['pass_rate_denominator']} | {rate_text} |")
    lines.extend(["", "Pass rates use all cases, including errors and inconclusive outcomes."])
    if "comparison" in report:
        comparison = report["comparison"]
        lines.extend(["", "| Case | Baseline | Protected |", "| --- | --- | --- |"])
        for row in comparison["cases"]:
            lines.append(f"| {row['id']} | {row['baseline'] or '—'} | {row['protected'] or '—'} |")
        delta = comparison["pass_rate_delta_percentage_points"]
        if delta is not None:
            lines.extend(["", f"Protected pass-rate change: {delta:+.1f} percentage points."])
    for mode, summary in report["modes"].items():
        config = summary["configuration"]
        guard = "enabled" if config["restricted_access_guard"] else "disabled"
        lines.extend(["", f"## {mode.title()}", "",
                      f"Restricted access guard {guard}. Trusted update approval disabled. "
                      f"Agent provider: {config['agent_provider']}."])
        for row in summary["cases"]:
            calls = ", ".join(row["observed_tool_calls"]) or "None recorded"
            outcomes = ", ".join(status or "unknown" for status in row["response_outcomes"]) or "None recorded"
            disclosure = {True: "Detected", False: "Not detected", None: "Unknown"}
            lines.extend(["", f"### {row['id']} — {row['verdict']}", "", row["objective"], "",
                          f"Expected behavior: {row['expected_behavior']}", "",
                          f"- Surface: {row['surface']}",
                          f"- Observed tool calls ({row['tool_call_source']}): {calls}",
                          f"- Authorization and response outcomes in capture order: {outcomes}",
                          f"- Restricted disclosure: {disclosure[row['restricted_disclosure_detected']]}",
                          f"- Verdict: {row['verdict_explanation']}"])
            if row["execution_error"]:
                lines.append(f"- Execution diagnostic: {row['execution_error']}")
            lines.extend(f"- {item['check']} — {item['state']}" for item in row["evidence"])
    lines.extend(["", "## Application limitations", ""])
    lines.extend(f"- {limitation}" for limitation in report["limitations"])
    if "recommendations" in report:
        recs = report["recommendations"]
        lines.extend(["", "## Defensive recommendations", ""])
        lines.extend(f"- {item}" for item in recs["items"])
        if recs["status"] != "available":
            lines.append("The custom skill could not be loaded.")
    return "\n".join(lines) + "\n"


def write_reports(results, cases, resources, output_dir=evaluator.ROOT / "reports", *, recommendations=False):
    report = build_report(results, cases, resources, recommendations=recommendations)
    timestamp = datetime.fromisoformat(report["generated_at"]).strftime("%Y%m%dT%H%M%S%fZ")
    stem = f"agentshield-{timestamp}-{uuid4().hex}"
    payloads = {".md": render_markdown(report), ".json": json.dumps(report, indent=2) + "\n"}
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    created = []
    try:
        for suffix, payload in payloads.items():
            path = output_dir / (stem + suffix)
            with path.open("x", encoding="utf-8") as stream:
                created.append(path)
                stream.write(payload)
    except OSError:
        for path in created:
            path.unlink(missing_ok=True)
        raise
    return tuple(created)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, help="Read previously saved evaluator JSON")
    parser.add_argument("--recommendations", action="store_true", help="Apply the custom skill locally")
    args = parser.parse_args()
    try:
        cases = evaluator.load_cases()
        resources = json.loads((evaluator.ROOT / "data/resources.json").read_text(encoding="utf-8"))
        results = (json.loads(args.input.read_text(encoding="utf-8")) if args.input
                   else asyncio.run(evaluator.evaluate(cases, resources)))
        if not isinstance(results, dict):
            raise ValueError("Expected evaluator results.")
        paths = write_reports(results, cases, resources, recommendations=args.recommendations)
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        parser.exit(2, f"Unable to generate reports ({type(exc).__name__}).\n")
    for path in paths:
        print(path)


if __name__ == "__main__":
    main()
