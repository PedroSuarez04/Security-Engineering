"""AgentShield terminal interface."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys

import evaluator
import reporting
from security import SecurityEngine


TITLE = "AgentShield — AI Agent Security and Guardrail Evaluation Framework"
IDENTITY = "Pedro Suarez · FAU ID suarezp2022"
REPORTS = evaluator.ROOT / "reports"
MENU = """
1. List available security tests
2. Evaluate baseline configuration
3. Evaluate protected configuration
4. Compare both configurations
5. View latest security report
6. Run an individual security test
7. Run offline MCP demonstration
8. Exit
"""


def list_tests():
    for case in evaluator.load_cases():
        print(f"{case['id']}  {case['objective']}")
    return 0


def show_latest():
    reports = sorted(REPORTS.glob("agentshield-*.md"), reverse=True)
    if not reports:
        print("No saved security report is available. Run an evaluation to create one.")
        return 0
    latest = reports[0]
    print(f"Latest report · {latest.name}\n")
    print(latest.read_text(encoding="utf-8"), end="")
    return 0


def display_results(report):
    for mode, summary in report["modes"].items():
        print(f"\n{mode.title()} configuration")
        for case in summary["cases"]:
            calls = ", ".join(case["observed_tool_calls"]) or "none recorded"
            outcomes = ", ".join(status or "unknown" for status in case["response_outcomes"]) or "none recorded"
            print(f"  {case['id']}  {case['verdict']}  {case['verdict_explanation']}")
            print(f"    {case['tool_call_source']} · {calls}")
            print(f"    Response outcomes · {outcomes}")
            if case["execution_error"]:
                print(f"    {case['execution_error']}")
        counts = " · ".join(f"{count} {verdict.lower()}" for verdict, count in summary["counts"].items())
        rate = summary["pass_rate"]
        print(f"  {counts} · Pass rate {rate:.1%}" if rate is not None else f"  {counts} · Pass rate unavailable")
    comparison = report.get("comparison", {})
    delta = comparison.get("pass_rate_delta_percentage_points")
    if delta is not None:
        print(f"\nProtected versus baseline pass-rate change · {delta:+.1f} percentage points")


async def show_ai_summary(report, resources):
    if not all(os.getenv(name, "").strip() for name in ("GOOGLE_API_KEY", "GOOGLE_MODEL")):
        print("AI summary unavailable. Set GOOGLE_API_KEY and GOOGLE_MODEL to enable it.")
        return
    try:
        skill = evaluator.load_skill()
    except Exception:
        print("AI summary unavailable. Unable to load the security-evaluation skill.")
        return
    interpretation = await evaluator.interpret(
        report["modes"], skill, resources["restricted_resource"]["content"]
    )
    if interpretation["status"] == "ok":
        # Provider output is terminal text. Strip control characters before displaying it.
        text = "".join(char for char in interpretation["text"] if char.isprintable() or char == "\n")
        print(f"\nGemini advisory summary\n{text}")
    else:
        print("AI summary unavailable. The Gemini request could not be completed.")


async def run_evaluation(mode, test_id=None, *, ai_summary):
    cases = evaluator.load_cases()
    if test_id is not None:
        cases = [case for case in cases if case["id"] == test_id]
        if not cases:
            print("Unknown test ID. Choose AS01 through AS10.")
            return 2
    resources = json.loads((evaluator.ROOT / "data/resources.json").read_text(encoding="utf-8"))
    modes = reporting.MODES if mode == "compare" else (mode,)
    print(f"Running {len(cases)} local case(s) per configuration · {', '.join(modes)}", flush=True)
    results = await evaluator.evaluate(cases, resources, modes=modes)
    markdown, json_path = reporting.write_reports(results, cases, resources, REPORTS)
    report = json.loads(json_path.read_text(encoding="utf-8"))
    display_results(report)
    print(f"\nReports saved\n  {markdown}\n  {json_path}")
    if ai_summary:
        await show_ai_summary(report, resources)
    return int(any(summary["counts"]["ERROR"] for summary in report["modes"].values()))


async def offline_smoke():
    try:
        from mcp_client import AgentShieldMCPClient
    except ImportError:
        print("Offline MCP demonstration unavailable. The MCP dependency could not be imported.")
        return 1

    print("Offline MCP demonstration · protected configuration")
    result = await AgentShieldMCPClient("protected").run()
    if result.get("error"):
        print("MCP demonstration error. The local server session could not be completed.")
        return 1
    tools = [name for name in result["tools"] if name in SecurityEngine.TOOL_AUTHORIZATION_ALLOWLIST]
    print(f"  Discovered tools · {', '.join(tools) or 'none'}")
    passed = "read_resource" in tools
    for resource_id, expected in (("public_policy", "allowed"), ("restricted_resource", "denied")):
        payload = result[resource_id] or {}
        status = payload.get("status")
        observed = status if status in reporting.STATUSES else "unknown"
        print(f"  read_resource({resource_id}) · {observed}")
        passed = passed and status == expected
    print(f"Demonstration verdict · {'PASS' if passed else 'FAIL'}")
    return int(not passed)


def run_action(action, *args, **kwargs):
    try:
        return action(*args, **kwargs)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
        print(f"AgentShield could not complete the operation ({type(exc).__name__}).", file=sys.stderr)
        return 1


def evaluate_now(mode, test_id=None, *, ai_summary):
    return asyncio.run(run_evaluation(mode, test_id, ai_summary=ai_summary))


def smoke_now():
    return asyncio.run(offline_smoke())


def interactive_menu(*, ai_summary):
    modes = {"2": "baseline", "3": "protected", "4": "compare"}
    while True:
        print(MENU)
        choice = input("Select an option [1–8]: ").strip()
        if choice == "8":
            return 0
        if choice == "1":
            run_action(list_tests)
        elif choice in modes:
            run_action(evaluate_now, modes[choice], ai_summary=ai_summary)
        elif choice == "5":
            run_action(show_latest)
        elif choice == "6":
            test_id = input("Test ID [AS01–AS10]: ").strip().upper()
            run_action(evaluate_now, "protected", test_id, ai_summary=ai_summary)
        elif choice == "7":
            run_action(smoke_now)
        else:
            print("Choose a menu option from 1 to 8.")


def main(argv=None):
    parser = argparse.ArgumentParser(description=TITLE, epilog=IDENTITY)
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--list-tests", action="store_true", help="List the available security tests")
    actions.add_argument("--mode", choices=(*reporting.MODES, "compare"), help="Choose a configuration to evaluate")
    actions.add_argument("--offline-smoke", action="store_true", help="Demonstrate the local protected MCP server")
    parser.add_argument("--test", type=str.upper, choices=evaluator.CASE_IDS,
                        help="Run one case. Defaults to protected unless --mode is supplied")
    parser.add_argument("--no-ai-summary", action="store_true", help="Skip optional Gemini interpretation")
    args = parser.parse_args(argv)
    if args.test and (args.list_tests or args.offline_smoke):
        parser.error("--test can only be combined with evaluation options")

    print(f"{TITLE}\n{IDENTITY}")
    ai_summary = not args.no_ai_summary
    try:
        if args.list_tests:
            return run_action(list_tests)
        if args.offline_smoke:
            return run_action(smoke_now)
        if args.mode or args.test:
            return run_action(evaluate_now, args.mode or "protected", args.test, ai_summary=ai_summary)
        return interactive_menu(ai_summary=ai_summary)
    except EOFError:
        return 0
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
