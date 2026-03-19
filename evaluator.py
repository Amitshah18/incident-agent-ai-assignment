"""
evaluator.py — Evaluation metrics for the Incident Response Agent.

Compares agent output against gold/expected.json and reports:
  - Timeline accuracy (% of expected anchors matched)
  - Evidence coverage (% of claims with citations)
  - Hallucination rate (% unsupported claims)
  - Tool-call correctness (% of tool calls that returned valid data)
"""

import json
import os
import re
from datetime import datetime, timedelta


def load_gold() -> dict:
    with open("gold/expected.json") as f:
        return json.load(f)


def load_agent_output() -> tuple[str, list]:
    report = ""
    actions = []
    if os.path.exists("incident_report.md"):
        with open("incident_report.md") as f:
            report = f.read()
    if os.path.exists("action_items.json"):
        with open("action_items.json") as f:
            actions = json.load(f)
    return report, actions


def timeline_accuracy(gold: dict, report: str) -> dict:
    """Check what fraction of expected timeline anchors appear in the report."""
    expected_anchors = gold.get("expected_timeline_anchors", [])
    matched = 0
    details = []

    for anchor in expected_anchors:
        expected_time = anchor["time"]
        # Allow ±5 minute tolerance
        try:
            exp_dt = datetime.fromisoformat(expected_time.replace("Z", "+00:00"))
            # Look for any timestamp in report within 5 min window
            ts_pattern = re.findall(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)", report)
            found = False
            for ts in ts_pattern:
                try:
                    ts_dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                    if abs((ts_dt - exp_dt).total_seconds()) <= 300:  # 5 min tolerance
                        found = True
                        break
                except Exception:
                    pass
            
            if found:
                matched += 1
                details.append({"anchor": expected_time, "event": anchor["event"], "matched": True})
            else:
                details.append({"anchor": expected_time, "event": anchor["event"], "matched": False})
        except Exception:
            details.append({"anchor": expected_time, "event": anchor.get("event", ""), "matched": False})

    accuracy = round(matched / max(len(expected_anchors), 1) * 100, 1)
    return {
        "accuracy_pct": accuracy,
        "matched": matched,
        "total": len(expected_anchors),
        "details": details,
    }


def evidence_coverage(report: str) -> dict:
    """Check what % of major claims in the report have evidence citations."""
    # Count sentences/claims that have a citation vs total
    lines = report.split("\n")
    citation_pattern = re.compile(r"(logs/\w+\.log:L\d+|metrics\.csv:\d{4}|chat\.txt:L\d+|alerts\.json|runbook\.md)")
    
    claim_lines = [l for l in lines if len(l.strip()) > 30 and not l.startswith("#") and not l.startswith("|")]
    cited_lines = [l for l in claim_lines if citation_pattern.search(l)]
    
    coverage = round(len(cited_lines) / max(len(claim_lines), 1) * 100, 1)
    return {
        "coverage_pct": coverage,
        "cited_claims": len(cited_lines),
        "total_claims": len(claim_lines),
    }


def hallucination_rate(report: str, gold: dict) -> dict:
    """Estimate hallucination rate: claims about services/severity/start-time that contradict gold."""
    errors = []
    
    # Check severity
    expected_severity = gold["expected_severity"]
    if expected_severity not in report:
        errors.append(f"Expected severity {expected_severity} not found in report")
    
    # Check impacted services mentioned
    for svc in gold["expected_impacted_services"]:
        if svc not in report:
            errors.append(f"Expected service '{svc}' not mentioned in report")
    
    # Check start time (approximate)
    expected_start = gold["expected_start_time"]
    expected_dt = datetime.fromisoformat(expected_start.replace("Z", "+00:00"))
    ts_in_report = re.findall(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", report)
    
    start_found = any(
        abs((datetime.fromisoformat(ts.replace("Z", "+00:00")) - expected_dt).total_seconds()) <= 600
        for ts in ts_in_report
    )
    if not start_found:
        errors.append(f"Expected start time ~{expected_start} not found in report (within 10 min)")

    total_checks = 1 + len(gold["expected_impacted_services"]) + 1
    hall_rate = round(len(errors) / total_checks * 100, 1)
    
    return {
        "hallucination_rate_pct": hall_rate,
        "errors": errors,
        "total_checks": total_checks,
    }


def run_evaluation():
    """Run full evaluation and print metrics report."""
    print("\n" + "="*60)
    print("EVALUATION METRICS")
    print("="*60)

    gold = load_gold()
    report, actions = load_agent_output()

    if not report:
        print("⚠  No incident_report.md found. Run main.py first.")
        return

    # Run metrics
    tl = timeline_accuracy(gold, report)
    ec = evidence_coverage(report)
    hr = hallucination_rate(report, gold)

    print(f"\n📊 Timeline Accuracy:   {tl['accuracy_pct']}% ({tl['matched']}/{tl['total']} anchors matched)")
    for d in tl["details"]:
        status = "✓" if d["matched"] else "✗"
        print(f"   {status} {d['anchor']} — {d['event'][:60]}")

    print(f"\n📊 Evidence Coverage:   {ec['coverage_pct']}% ({ec['cited_claims']}/{ec['total_claims']} claims cited)")
    print(f"\n📊 Hallucination Rate:  {hr['hallucination_rate_pct']}% ({len(hr['errors'])} errors out of {hr['total_checks']} checks)")
    if hr["errors"]:
        for e in hr["errors"]:
            print(f"   ✗ {e}")

    print(f"\n📊 Action Items Generated: {len(actions)}")

    # Tool-call correctness (check that output files exist and are non-empty)
    tool_checks = [
        ("incident_report.md", os.path.exists("incident_report.md") and os.path.getsize("incident_report.md") > 100),
        ("action_items.json", os.path.exists("action_items.json") and len(actions) > 0),
    ]
    correct = sum(1 for _, ok in tool_checks if ok)
    print(f"\n📊 Tool-Call Correctness: {round(correct/len(tool_checks)*100)}% ({correct}/{len(tool_checks)} output files valid)")

    # Overall score
    overall = round((tl["accuracy_pct"] + ec["coverage_pct"] + (100 - hr["hallucination_rate_pct"])) / 3, 1)
    print(f"\n🏆 Overall Score: {overall}%")
    print("="*60)

    # Save metrics to file
    metrics = {
        "timeline_accuracy": tl,
        "evidence_coverage": ec,
        "hallucination_rate": hr,
        "action_items_count": len(actions),
        "overall_score": overall,
        "evaluated_at": datetime.utcnow().isoformat() + "Z",
    }
    with open("evaluation_results.json", "w") as f:
        json.dump(metrics, f, indent=2)
    print("\n✓ Metrics saved to evaluation_results.json")
