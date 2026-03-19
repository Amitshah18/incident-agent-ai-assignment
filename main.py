"""
main.py — Entry point for the Incident Response Agent.

Usage:
    python main.py                        # Run with default incident data
    python main.py --test tests/test_01.json   # Run a specific test scenario
    python main.py --evaluate             # Run all 12 tests + evaluation metrics

Outputs:
    incident_report.md    — Full incident report
    action_items.json     — Prioritised action items
"""

import sys
import os
import json
import argparse
import time
from datetime import datetime

# ─── Ensure we're running from the project root ───
script_dir = os.path.dirname(os.path.abspath(__file__))
os.chdir(script_dir)

from agents import build_graph, IncidentState
from evaluator import run_evaluation


def run_agent(initial_state: IncidentState = None) -> IncidentState:
    """Build and run the incident response agent graph."""
    graph = build_graph()

    if initial_state is None:
        initial_state = IncidentState(
            phase="INGEST",
            messages=[],
            raw_files={},
            entities={},
            anomalies={},
            severity="",
            impacted_services=[],
            incident_start_time="",
            timeline_events=[],
            hypotheses=[],
            verified_claims=[],
            rejected_claims=[],
            action_items=[],
            report_text="",
            report_complete=False,
        )

    print("\n" + "="*60)
    print("  INCIDENT RESPONSE AGENT — Starting")
    print(f"  Time: {datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ')}")
    print("="*60)

    start_time = time.time()
    final_state = graph.invoke(initial_state)
    elapsed = round(time.time() - start_time, 1)

    print(f"\n✓ Agent completed in {elapsed}s")
    print("✓ Outputs: incident_report.md, action_items.json")

    return final_state


def main():
    parser = argparse.ArgumentParser(description="Incident Response Agent")
    parser.add_argument("--test", help="Run a specific test scenario (path to test JSON)")
    parser.add_argument("--evaluate", action="store_true", help="Run full evaluation suite")
    args = parser.parse_args()

    if args.evaluate:
        print("\nRunning full evaluation suite...")
        run_evaluation()
        return

    if args.test:
        if not os.path.exists(args.test):
            print(f"Test file not found: {args.test}")
            sys.exit(1)
        with open(args.test) as f:
            test_case = json.load(f)
        print(f"\nRunning test scenario: {test_case.get('name', args.test)}")
        print(f"Description: {test_case.get('description', '')}")

    # Run the main agent
    final_state = run_agent()

    # Print summary
    print("\n" + "─"*60)
    print("SUMMARY")
    print("─"*60)
    print(f"Severity:          {final_state.get('severity', 'N/A')}")
    print(f"Start Time:        {final_state.get('incident_start_time', 'N/A')}")
    print(f"Impacted Services: {', '.join(final_state.get('impacted_services', []))}")
    print(f"Timeline Events:   {len(final_state.get('timeline_events', []))}")
    print(f"Hypotheses:        {len(final_state.get('hypotheses', []))}")
    print(f"Verified Claims:   {len(final_state.get('verified_claims', []))}")
    print(f"Rejected Claims:   {len(final_state.get('rejected_claims', []))}")
    print(f"Action Items:      {len(final_state.get('action_items', []))}")
    print(f"Report Complete:   {final_state.get('report_complete', False)}")
    print("─"*60)


if __name__ == "__main__":
    main()
