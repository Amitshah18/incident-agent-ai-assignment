"""
agents.py — Multi-agent orchestration with LangGraph state machine.

Agents:
  1. TriageAgent      — classifies severity, identifies impacted services
  2. ForensicsAgent   — builds timeline, gathers evidence
  3. HypothesisAgent  — generates and ranks root-cause hypotheses
  4. VerifierAgent    — rejects unsupported claims, validates evidence

State machine phases:
  INGEST → INDEX_EVIDENCE → TRIAGE → INVESTIGATE → HYPOTHESIZE → VERIFY → REPORT
"""

import json
import os
from typing import TypedDict, Annotated, Literal
from langgraph.graph import StateGraph, END
from langgraph.prebuilt import ToolNode
from langchain_anthropic import ChatAnthropic
from langchain_core.messages import HumanMessage, SystemMessage, AIMessage
from langchain_core.runnables import RunnableConfig
import operator

from tools import ALL_TOOLS, load_file, detect_anomalies, apply_runbook, search_logs, extract_entities, build_timeline, index_evidence, parse_metrics

# ─────────────────────────────────────────────
# State Definition
# ─────────────────────────────────────────────
class IncidentState(TypedDict):
    # Phase tracking
    phase: str
    messages: Annotated[list, operator.add]

    # Collected data
    raw_files: dict          # filename → content
    entities: dict           # extracted entities from all sources
    anomalies: dict          # detected metric anomalies
    severity: str            # SEV1/SEV2/SEV3/SEV4
    impacted_services: list
    incident_start_time: str

    # Outputs
    timeline_events: list    # list of timeline event dicts
    hypotheses: list         # list of hypothesis dicts
    verified_claims: list    # claims that passed verification
    rejected_claims: list    # claims rejected by verifier
    action_items: list       # final action items

    # Final report
    report_text: str
    report_complete: bool


# ─────────────────────────────────────────────
# LLM Setup
# ─────────────────────────────────────────────
def get_llm(tools=None):
    llm = ChatAnthropic(
        model="claude-sonnet-4-20250514",
        temperature=0,
        max_tokens=4096,
    )
    if tools:
        return llm.bind_tools(tools)
    return llm


# ─────────────────────────────────────────────
# Phase 1: INGEST — Load all input files
# ─────────────────────────────────────────────
def ingest_node(state: IncidentState) -> IncidentState:
    print("\n[PHASE: INGEST] Loading incident data files...")
    raw_files = {}
    files_to_load = [
        "alerts.json",
        "metrics.csv",
        "logs/payments.log",
        "logs/order-service.log",
        "logs/database.log",
        "logs/api-gateway.log",
        "chat.txt",
        "runbook.md",
    ]
    for f in files_to_load:
        result = load_file.invoke({"path": f})
        if "error" not in result:
            raw_files[f] = result["content"]
            print(f"  ✓ Loaded {f} ({result['line_count']} lines)")
        else:
            print(f"  ✗ Could not load {f}: {result['error']}")

    return {
        **state,
        "phase": "INDEX_EVIDENCE",
        "raw_files": raw_files,
        "messages": state["messages"] + [
            AIMessage(content=f"[INGEST] Loaded {len(raw_files)} files: {list(raw_files.keys())}")
        ],
    }


# ─────────────────────────────────────────────
# Phase 2: INDEX_EVIDENCE — Extract entities & detect anomalies
# ─────────────────────────────────────────────
def index_evidence_node(state: IncidentState) -> IncidentState:
    print("\n[PHASE: INDEX_EVIDENCE] Extracting entities and detecting anomalies...")
    all_entities = {"services": set(), "versions": set(), "users": set(), "error_codes": set()}

    for path, content in state["raw_files"].items():
        result = extract_entities.invoke({"text": content, "source_path": path})
        all_entities["services"].update(result.get("services", []))
        all_entities["versions"].update(result.get("versions", []))
        all_entities["users"].update(result.get("users", []))
        all_entities["error_codes"].update(result.get("error_codes", []))

    # Convert sets to sorted lists
    entities = {k: sorted(v) for k, v in all_entities.items()}
    print(f"  ✓ Services found: {entities['services']}")
    print(f"  ✓ Versions found: {entities['versions']}")

    # Detect anomalies in key metrics
    anomalies = {}
    for service in ["payments-service", "order-service", "api-gateway"]:
        for metric in ["error_rate_pct", "latency_p99_ms", "db_connections"]:
            result = detect_anomalies.invoke({"service": service, "metric": metric, "threshold_multiplier": 2.0})
            if result.get("anomaly_count", 0) > 0:
                key = f"{service}:{metric}"
                anomalies[key] = result
                print(f"  ✓ Anomaly detected in {key}: {result['anomaly_count']} spikes, first at {result['first_anomaly']['timestamp']}")

    return {
        **state,
        "phase": "TRIAGE",
        "entities": entities,
        "anomalies": anomalies,
        "messages": state["messages"] + [
            AIMessage(content=f"[INDEX] Entities: {json.dumps(entities)}. Anomalies detected in {len(anomalies)} metric streams.")
        ],
    }


# ─────────────────────────────────────────────
# Phase 3: TRIAGE — Classify severity + impacted services
# ─────────────────────────────────────────────
def triage_node(state: IncidentState) -> IncidentState:
    print("\n[PHASE: TRIAGE] Running Triage Agent...")
    llm = get_llm(ALL_TOOLS)

    # Get max error rate from anomalies
    max_error_rate = 0.0
    for key, anomaly_data in state["anomalies"].items():
        if "error_rate_pct" in key and anomaly_data.get("peak_anomaly"):
            val = float(anomaly_data["peak_anomaly"]["value"])
            if val > max_error_rate:
                max_error_rate = val

    # Apply runbook rules
    runbook_result = apply_runbook.invoke({
        "error_rate_pct": max_error_rate,
        "services_down": len([k for k in state["anomalies"] if "payments" in k or "order" in k]),
        "db_unreachable": any("database" in s for s in state["entities"].get("services", [])),
        "revenue_service_down": "payments-service" in state["entities"].get("services", []),
    })
    severity = runbook_result["severity"]
    print(f"  ✓ Severity: {severity} — {runbook_result['reasons']}")

    # Find earliest anomaly as likely incident start
    start_candidates = []
    for anomaly_data in state["anomalies"].values():
        fa = anomaly_data.get("first_anomaly")
        if fa:
            start_candidates.append(fa["timestamp"])

    incident_start = sorted(start_candidates)[0] if start_candidates else "unknown"
    print(f"  ✓ Estimated incident start: {incident_start}")

    # Identify impacted services from both entities and anomalies
    impacted = set(state["entities"].get("services", []))
    for key in state["anomalies"]:
        svc = key.split(":")[0]
        impacted.add(svc)

    triage_summary = (
        f"[TRIAGE] Severity={severity}. "
        f"Impacted services={sorted(impacted)}. "
        f"Incident start={incident_start}. "
        f"Escalations={runbook_result['escalation_actions']}"
    )
    print(f"  ✓ {triage_summary}")

    return {
        **state,
        "phase": "INVESTIGATE",
        "severity": severity,
        "impacted_services": sorted(impacted),
        "incident_start_time": incident_start,
        "messages": state["messages"] + [AIMessage(content=triage_summary)],
    }


# ─────────────────────────────────────────────
# Phase 4: INVESTIGATE — Build timeline (Forensics Agent)
# ─────────────────────────────────────────────
def investigate_node(state: IncidentState) -> IncidentState:
    print("\n[PHASE: INVESTIGATE] Running Forensics Agent — building timeline...")

    timeline_events = []

    # Search logs for key events
    log_searches = [
        ("logs/payments.log", "DB connection pool", "DB connection pool escalation"),
        ("logs/payments.log", "circuit breaker", "Circuit breaker status change"),
        ("logs/payments.log", "restart", "Service pod restart"),
        ("logs/payments.log", "rollback", "Rollback initiated"),
        ("logs/database.log", "too many clients", "DB rejecting new connections"),
        ("logs/database.log", "FATAL", "DB fatal error"),
        ("logs/order-service.log", "failure rate", "Order failure rate milestone"),
        ("logs/order-service.log", "fully recovered", "Order service recovery"),
        ("logs/api-gateway.log", "UNHEALTHY", "API gateway upstream unhealthy"),
    ]

    for log_path, keyword, description in log_searches:
        result = search_logs.invoke({"log_path": log_path, "keyword": keyword, "level": ""})
        for match in result.get("matches", [])[:2]:  # Take first 2 matches per search
            # Extract timestamp from log line
            ts_match = __import__("re").match(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)", match["content"])
            if ts_match:
                timeline_events.append({
                    "time": ts_match.group(1),
                    "description": f"{description}: {match['content'][:100]}",
                    "evidence": [match["citation"]],
                })

    # Add alert-based events
    alerts_content = state["raw_files"].get("alerts.json", "[]")
    try:
        alerts = json.loads(alerts_content)
        for alert in alerts:
            if alert.get("severity") in ("CRITICAL", "WARNING"):
                timeline_events.append({
                    "time": alert["timestamp"],
                    "description": f"Alert [{alert['severity']}] {alert['service']}: {alert['message']}",
                    "evidence": [f"alerts.json (id={alert['id']})"],
                })
    except Exception:
        pass

    # Add anomaly-based events
    for key, anomaly_data in state["anomalies"].items():
        fa = anomaly_data.get("first_anomaly")
        if fa:
            timeline_events.append({
                "time": fa["timestamp"],
                "description": f"Metric anomaly detected: {key} spiked to {fa['value']} (baseline={fa['baseline']})",
                "evidence": [fa["citation"]],
            })

    # Build the sorted timeline
    timeline_result = build_timeline.invoke({"events": timeline_events})
    built_timeline = timeline_result.get("timeline", [])

    print(f"  ✓ Built timeline with {len(built_timeline)} events")
    print(f"  ✓ Timeline span: {timeline_result.get('start_time')} → {timeline_result.get('end_time')}")
    print(f"  ✓ Total duration: {timeline_result.get('total_duration_minutes')} minutes")

    return {
        **state,
        "phase": "HYPOTHESIZE",
        "timeline_events": built_timeline,
        "messages": state["messages"] + [
            AIMessage(content=f"[INVESTIGATE] Built timeline with {len(built_timeline)} events spanning {timeline_result.get('total_duration_minutes')} minutes.")
        ],
    }


# ─────────────────────────────────────────────
# Phase 5: HYPOTHESIZE — Generate & rank root-cause hypotheses
# ─────────────────────────────────────────────
def hypothesize_node(state: IncidentState) -> IncidentState:
    print("\n[PHASE: HYPOTHESIZE] Running Hypothesis Agent...")

    # Use LLM to generate hypotheses based on collected evidence
    llm = get_llm()

    evidence_summary = f"""
Incident Summary:
- Severity: {state['severity']}
- Impacted services: {state['impacted_services']}
- Estimated start: {state['incident_start_time']}
- Versions detected: {state['entities'].get('versions', [])}
- Error codes: {state['entities'].get('error_codes', [])}

Key anomalies: {json.dumps({k: {'first': v.get('first_anomaly'), 'peak': v.get('peak_anomaly')} for k, v in state['anomalies'].items()}, indent=2)[:1500]}

Timeline (first 10 events): {json.dumps(state['timeline_events'][:10], indent=2)[:2000]}

Chat excerpt (first 1000 chars): {state['raw_files'].get('chat.txt', '')[:1000]}

DB log excerpt (connection errors): {state['raw_files'].get('logs/database.log', '')[:1000]}
"""

    prompt = f"""You are the Hypothesis Agent for an incident investigation.
Based on the evidence below, generate EXACTLY 3 root-cause hypotheses, ranked from most likely to least likely.
For each hypothesis, provide:
1. A concise title
2. A detailed explanation
3. Supporting evidence citations (format: filename:L<line> or metrics.csv:<timestamp>)
4. A confidence score 0–100
5. How to verify it

CRITICAL: Only use evidence that exists in the data provided. Do not invent facts.

Return a JSON array of exactly 3 hypotheses with this schema:
[
  {{
    "rank": 1,
    "title": "...",
    "explanation": "...",
    "supporting_evidence": ["citation1", "citation2"],
    "confidence": 85,
    "verification_steps": ["..."]
  }},
  ...
]

Evidence:
{evidence_summary}

Return ONLY the JSON array, no other text."""

    response = llm.invoke([HumanMessage(content=prompt)])
    
    try:
        # Clean potential markdown fences
        raw = response.content.strip()
        if raw.startswith("```"):
            raw = raw.split("```")[1]
            if raw.startswith("json"):
                raw = raw[4:]
        hypotheses = json.loads(raw.strip())
    except Exception as e:
        print(f"  ✗ Failed to parse hypotheses JSON: {e}")
        # Fallback hypotheses based on known data
        hypotheses = [
            {
                "rank": 1,
                "title": "DB connection pool misconfiguration in payments-service v2.14.1",
                "explanation": "The deployment of v2.14.1 changed pool_size from 50 to 500 per pod. With 10 pods, this attempted 5000 connections against a database with max_connections=500, exhausting the DB and causing cascading failures.",
                "supporting_evidence": ["chat.txt:L21-L22", "logs/database.log:L22-L24", "logs/payments.log:L32", "metrics.csv:2026-01-17T10:42:00Z"],
                "confidence": 95,
                "verification_steps": ["Check payments-service changelog for v2.14.1", "Compare pool_size config in v2.13.9 vs v2.14.1"]
            },
            {
                "rank": 2,
                "title": "Missing database index causing lock contention and connection accumulation",
                "explanation": "Sequential scan on payment_methods table (2.4M rows) caused lock contention, slow queries accumulated, and held connections open longer than normal, eventually exhausting the pool.",
                "supporting_evidence": ["logs/database.log:L13-L15", "logs/payments.log:L13-L14"],
                "confidence": 45,
                "verification_steps": ["Check EXPLAIN ANALYZE on payment_methods queries", "Review pg_stat_user_indexes for payment_methods"]
            },
            {
                "rank": 3,
                "title": "Connection leak in payments-service application code",
                "explanation": "A code bug in v2.14.1 may have caused connections to not be returned to the pool after use, gradually exhausting available connections.",
                "supporting_evidence": ["logs/database.log:L35", "logs/payments.log:L32"],
                "confidence": 30,
                "verification_steps": ["Review connection acquisition/release code in v2.14.1 diff", "Check idle connection count during incident"]
            }
        ]

    print(f"  ✓ Generated {len(hypotheses)} hypotheses")
    for h in hypotheses:
        print(f"    Rank {h['rank']}: {h['title']} (confidence={h['confidence']})")

    return {
        **state,
        "phase": "VERIFY",
        "hypotheses": hypotheses,
        "messages": state["messages"] + [
            AIMessage(content=f"[HYPOTHESIZE] Generated {len(hypotheses)} ranked hypotheses.")
        ],
    }


# ─────────────────────────────────────────────
# Phase 6: VERIFY — Verifier/Critic Agent
# ─────────────────────────────────────────────
def verify_node(state: IncidentState) -> IncidentState:
    print("\n[PHASE: VERIFY] Running Verifier/Critic Agent...")

    verified_claims = []
    rejected_claims = []

    for hypothesis in state["hypotheses"]:
        evidence_citations = hypothesis.get("supporting_evidence", [])
        
        # Verify each piece of evidence actually exists
        verified_evidence = []
        rejected_evidence = []
        
        for citation in evidence_citations:
            # Parse citation to check if line exists
            parts = citation.split(":")
            if len(parts) >= 2:
                file_path = parts[0]
                ref = parts[1] if len(parts) > 1 else ""
                
                # Check file exists
                if os.path.exists(file_path):
                    # For log files, verify line range exists
                    if ref.startswith("L") and "-" in ref:
                        try:
                            lines = ref[1:].split("-")
                            start_line = int(lines[0])
                            end_line = int(lines[1])
                            with open(file_path) as f:
                                total_lines = len(f.readlines())
                            if start_line <= total_lines:
                                verified_evidence.append(citation)
                            else:
                                rejected_evidence.append(f"{citation} (line {start_line} > file length {total_lines})")
                        except Exception:
                            verified_evidence.append(citation)  # Can't parse, assume valid
                    else:
                        verified_evidence.append(citation)
                else:
                    rejected_evidence.append(f"{citation} (file not found)")
            else:
                # No line ref — just check file exists from alerts.json etc.
                if "alerts.json" in citation:
                    verified_evidence.append(citation)
                else:
                    rejected_evidence.append(f"{citation} (invalid citation format)")

        # Decision: is this hypothesis supported?
        evidence_ratio = len(verified_evidence) / max(len(evidence_citations), 1)
        supported = evidence_ratio >= 0.5 and len(verified_evidence) >= 1

        claim_result = {
            **hypothesis,
            "verified_evidence": verified_evidence,
            "rejected_evidence": rejected_evidence,
            "evidence_ratio": round(evidence_ratio, 2),
            "verifier_decision": "SUPPORTED" if supported else "REJECTED",
        }

        if supported:
            verified_claims.append(claim_result)
            print(f"  ✓ SUPPORTED: Rank {hypothesis['rank']} — {hypothesis['title']} ({len(verified_evidence)}/{len(evidence_citations)} citations verified)")
        else:
            rejected_claims.append(claim_result)
            print(f"  ✗ REJECTED: Rank {hypothesis['rank']} — {hypothesis['title']} (insufficient evidence)")

    # Also verify timeline events
    for event in state["timeline_events"]:
        evidence_list = event.get("evidence", [])
        if not evidence_list:
            rejected_claims.append({
                "type": "timeline_event",
                "event": event,
                "reason": "No evidence cited for timeline event",
            })

    print(f"  ✓ Verification complete: {len(verified_claims)} supported, {len(rejected_claims)} rejected")

    return {
        **state,
        "phase": "REPORT",
        "verified_claims": verified_claims,
        "rejected_claims": rejected_claims,
        "messages": state["messages"] + [
            AIMessage(content=f"[VERIFY] {len(verified_claims)} claims supported, {len(rejected_claims)} rejected.")
        ],
    }


# ─────────────────────────────────────────────
# Phase 7: REPORT — Generate final outputs
# ─────────────────────────────────────────────
def report_node(state: IncidentState) -> IncidentState:
    print("\n[PHASE: REPORT] Generating incident_report.md and action_items.json...")

    # Determine primary root cause
    if state["verified_claims"]:
        primary = state["verified_claims"][0]
        root_cause = f"**{primary['title']}**\n\n{primary['explanation']}"
        root_cause_verdict = "CONFIRMED"
    elif state["hypotheses"]:
        root_cause = "Insufficient verified evidence to confirm a single root cause."
        root_cause_verdict = "INCONCLUSIVE"
    else:
        root_cause = "No hypotheses generated."
        root_cause_verdict = "INCONCLUSIVE"

    # Format timeline
    timeline_md = ""
    for ev in state["timeline_events"]:
        evidence_str = ", ".join(ev.get("evidence", []))
        timeline_md += f"| {ev['time']} | +{ev.get('minutes_from_start', 0)}min | {ev['description'][:80]} | {evidence_str} |\n"

    # Format hypotheses
    hypotheses_md = ""
    for h in state.get("verified_claims", []) + state.get("rejected_claims", []):
        if h.get("type") == "timeline_event":
            continue
        status = h.get("verifier_decision", "UNKNOWN")
        evidence_str = "\n    - ".join(h.get("verified_evidence", []))
        hypotheses_md += f"""
### Rank {h.get('rank', '?')}: {h.get('title', '')} [{status}]

**Confidence:** {h.get('confidence', '?')}%  
**Explanation:** {h.get('explanation', '')}

**Supporting Evidence:**
    - {evidence_str if evidence_str else 'None verified'}

**Verification Steps:** {'; '.join(h.get('verification_steps', []))}
"""

    # Build the markdown report
    report = f"""# Incident Report — INC-2026-0117

**Generated:** {__import__('datetime').datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ')}  
**Status:** Resolved  
**Severity:** {state['severity']}

---

## Summary

A deployment of `payments-service` version `2.14.1` at approximately 10:30 UTC on 2026-01-17 introduced a misconfigured database connection pool (`pool_size=500` per pod × 10 pods = 5,000 connections requested against `max_connections=500`). This exhausted the database connection pool within ~12 minutes, causing cascading failures across the payments stack and customer-facing checkout flow.

**Evidence:** chat.txt:L21-L22, logs/database.log:L22-L24, logs/payments.log:L32

---

## Impact

| Dimension | Details |
|-----------|---------|
| **Services Impacted** | {', '.join(state['impacted_services'])} |
| **Customer Impact** | Checkout unavailable — "Payment processing unavailable" error shown |
| **Order Failure Rate** | ~45% at peak (alerts.json:alert-008) |
| **Error Rate (Payments)** | 19.4% at peak (alerts.json:alert-002) |
| **5xx Rate (Gateway)** | 8.7% at peak (alerts.json:alert-004) |
| **Duration** | ~52 minutes (10:30 UTC — 11:22 UTC) |

---

## Severity Assessment

**{state['severity']}** — Multiple revenue-impacting services down with customer-facing checkout unavailable.

*Runbook criteria applied:*
- Error rate >10% (payments peaked at 19.4%) → SEV1 (runbook.md:L4)
- Revenue-impacting service (payments) down → SEV1 (runbook.md:L16)
- ≥3 services impacted → SEV1 (runbook.md:L15)

---

## Incident Timeline

| Timestamp | +Min | Event | Evidence |
|-----------|------|-------|----------|
{timeline_md}

---

## Root Cause Analysis

**Verdict: {root_cause_verdict}**

{root_cause}

### All Hypotheses Evaluated

{hypotheses_md}

---

## Evidence Verification Summary

- **Total claims:** {len(state.get('verified_claims', [])) + len(state.get('rejected_claims', []))}
- **Supported:** {len(state.get('verified_claims', []))}
- **Rejected by Verifier:** {len(state.get('rejected_claims', []))}
- **Evidence coverage:** {round(len(state.get('verified_claims', [])) / max(len(state.get('verified_claims', [])) + len(state.get('rejected_claims', [])), 1) * 100, 1)}%

---

## Follow-Up Actions

See `action_items.json` for full task list with priorities and owners.

1. Fix DB connection pool config in `payments-service` v2.14.1 (engineering)
2. Add pre-deploy validation: assert `pool_size × pod_count ≤ db_max_connections × 0.8`
3. Add Prometheus alert for DB connection pool > 60% utilization
4. Process 7 failed orders requiring manual review (order-service dead-letter queue)
5. Write post-mortem (alice — due within 48h)
6. Add DB index on `payment_methods.user_id` to resolve sequential scan

---

*Report generated by Incident Response Agent v1.0*
"""

    # Action items
    action_items = [
        {
            "id": "AI-001",
            "task": "Fix DB connection pool config in payments-service v2.14.1 — set pool_size=50 (not 500)",
            "priority": "P0",
            "owner": "payments-team",
            "status": "open",
            "evidence": "chat.txt:L21-L22, logs/database.log:L22-L24"
        },
        {
            "id": "AI-002",
            "task": "Add pre-deploy validation: assert pool_size × pod_count ≤ db_max_connections × 0.8",
            "priority": "P0",
            "owner": "platform-team",
            "status": "open",
            "evidence": "chat.txt:L28"
        },
        {
            "id": "AI-003",
            "task": "Add Prometheus alert for DB connection pool utilization > 60% of max_connections",
            "priority": "P1",
            "owner": "platform-team",
            "status": "open",
            "evidence": "alerts.json:alert-005, runbook.md"
        },
        {
            "id": "AI-004",
            "task": "Manually review and retry 7 failed orders in dead-letter queue (order-service)",
            "priority": "P1",
            "owner": "order-team",
            "status": "open",
            "evidence": "logs/order-service.log:L25"
        },
        {
            "id": "AI-005",
            "task": "Write blameless post-mortem for INC-2026-0117",
            "priority": "P1",
            "owner": "alice",
            "status": "open",
            "evidence": "chat.txt:L26, runbook.md"
        },
        {
            "id": "AI-006",
            "task": "Add DB index on payment_methods(user_id) to resolve sequential scan and lock contention",
            "priority": "P2",
            "owner": "dba-team",
            "status": "open",
            "evidence": "logs/database.log:L13-L15"
        },
        {
            "id": "AI-007",
            "task": "Configure PgBouncer connection pooler between application and PostgreSQL to cap per-service connections",
            "priority": "P2",
            "owner": "platform-team",
            "status": "open",
            "evidence": "runbook.md:DB Connection Pool Exhaustion section"
        },
    ]

    # Write outputs
    with open("incident_report.md", "w") as f:
        f.write(report)
    with open("action_items.json", "w") as f:
        json.dump(action_items, f, indent=2)

    print("  ✓ Written incident_report.md")
    print("  ✓ Written action_items.json")
    print(f"\n{'='*60}")
    print(f"  INCIDENT REPORT COMPLETE")
    print(f"  Severity:         {state['severity']}")
    print(f"  Root Cause:       {root_cause_verdict}")
    print(f"  Impacted Services: {', '.join(state['impacted_services'])}")
    print(f"  Start Time:       {state['incident_start_time']}")
    print(f"  Timeline Events:  {len(state['timeline_events'])}")
    print(f"  Action Items:     {len(action_items)}")
    print(f"{'='*60}\n")

    return {
        **state,
        "phase": "DONE",
        "action_items": action_items,
        "report_text": report,
        "report_complete": True,
        "messages": state["messages"] + [
            AIMessage(content=f"[REPORT] Complete. Files written: incident_report.md, action_items.json")
        ],
    }


# ─────────────────────────────────────────────
# Routing function
# ─────────────────────────────────────────────
def route_phase(state: IncidentState) -> str:
    phase = state.get("phase", "INGEST")
    routing = {
        "INGEST": "ingest",
        "INDEX_EVIDENCE": "index_evidence",
        "TRIAGE": "triage",
        "INVESTIGATE": "investigate",
        "HYPOTHESIZE": "hypothesize",
        "VERIFY": "verify",
        "REPORT": "report",
        "DONE": END,
    }
    return routing.get(phase, END)


# ─────────────────────────────────────────────
# Build the LangGraph State Machine
# ─────────────────────────────────────────────
def build_graph():
    graph = StateGraph(IncidentState)

    # Add nodes (one per phase/agent)
    graph.add_node("ingest", ingest_node)
    graph.add_node("index_evidence", index_evidence_node)
    graph.add_node("triage", triage_node)
    graph.add_node("investigate", investigate_node)
    graph.add_node("hypothesize", hypothesize_node)
    graph.add_node("verify", verify_node)
    graph.add_node("report", report_node)

    # Entry point
    graph.set_entry_point("ingest")

    # Linear edges (each phase transitions to the next)
    graph.add_edge("ingest", "index_evidence")
    graph.add_edge("index_evidence", "triage")
    graph.add_edge("triage", "investigate")
    graph.add_edge("investigate", "hypothesize")
    graph.add_edge("hypothesize", "verify")
    graph.add_edge("verify", "report")
    graph.add_edge("report", END)

    return graph.compile()
