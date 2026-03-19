"""
tools.py — All 6+ agent tools for the Incident Response Agent.
These are real callable modules used by the agent via LangGraph tool nodes.
"""

import json
import re
import csv
import os
from datetime import datetime, timezone
from typing import Any
from langchain_core.tools import tool


# ─────────────────────────────────────────────
# TOOL 1: File Loader / Parser
# ─────────────────────────────────────────────
@tool
def load_file(path: str) -> dict:
    """
    Load and parse a file from the incident data directory.
    Supports .json, .csv, .md, .txt, .log files.
    Returns file contents as a dict with keys: path, content, line_count, file_type.
    SAFETY: Only reads from the incident data directory. No shell execution.
    """
    # Allowlist: only files in known safe directories
    safe_prefixes = ("alerts.json", "metrics.csv", "logs/", "chat.txt", "runbook.md", "gold/")
    if not any(path.startswith(p) for p in safe_prefixes):
        return {"error": f"Path '{path}' not in allowlist. Only incident data files are readable."}

    if not os.path.exists(path):
        return {"error": f"File not found: {path}"}

    ext = os.path.splitext(path)[1].lower()
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = f.read()
        lines = raw.splitlines()

        if ext == ".json":
            try:
                parsed = json.loads(raw)
            except Exception:
                parsed = None
            return {"path": path, "content": raw, "parsed": parsed, "line_count": len(lines), "file_type": "json"}

        elif ext == ".csv":
            rows = list(csv.DictReader(raw.splitlines()))
            return {"path": path, "content": raw, "parsed": rows, "line_count": len(lines), "file_type": "csv"}

        else:  # .md, .txt, .log
            return {"path": path, "content": raw, "parsed": None, "line_count": len(lines), "file_type": ext.lstrip(".")}

    except Exception as e:
        return {"error": str(e)}


# ─────────────────────────────────────────────
# TOOL 2: Log Search (regex/keyword + time range)
# ─────────────────────────────────────────────
@tool
def search_logs(log_path: str, keyword: str = "", regex: str = "", start_time: str = "", end_time: str = "", level: str = "") -> dict:
    """
    Search a log file by keyword, regex pattern, time range, or log level.
    Returns matching lines with line numbers for evidence citation.
    Args:
        log_path: Path to the log file (e.g. logs/payments.log)
        keyword: Plain text keyword to search for (case-insensitive)
        regex: Regular expression pattern
        start_time: ISO8601 start time (e.g. 2026-01-17T10:35:00Z)
        end_time: ISO8601 end time
        level: Log level filter (e.g. ERROR, WARN, CRITICAL, INFO)
    """
    if not log_path.startswith("logs/"):
        return {"error": "Only files under logs/ directory are searchable"}
    if not os.path.exists(log_path):
        return {"error": f"Log file not found: {log_path}"}

    with open(log_path, "r", encoding="utf-8") as f:
        lines = f.readlines()

    results = []
    ts_pattern = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)")

    start_dt = datetime.fromisoformat(start_time.replace("Z", "+00:00")) if start_time else None
    end_dt = datetime.fromisoformat(end_time.replace("Z", "+00:00")) if end_time else None

    compiled_regex = re.compile(regex, re.IGNORECASE) if regex else None

    for i, line in enumerate(lines, start=1):
        line_stripped = line.strip()

        # Time filter
        if start_dt or end_dt:
            m = ts_pattern.match(line_stripped)
            if m:
                try:
                    line_dt = datetime.fromisoformat(m.group(1).replace("Z", "+00:00"))
                    if start_dt and line_dt < start_dt:
                        continue
                    if end_dt and line_dt > end_dt:
                        continue
                except Exception:
                    pass

        # Level filter
        if level and f" {level.upper()} " not in line_stripped:
            continue

        # Keyword filter
        if keyword and keyword.lower() not in line_stripped.lower():
            continue

        # Regex filter
        if compiled_regex and not compiled_regex.search(line_stripped):
            continue

        results.append({"line_number": i, "content": line_stripped, "citation": f"{log_path}:L{i}"})

    return {
        "log_path": log_path,
        "matches": results,
        "match_count": len(results),
        "total_lines": len(lines),
    }


# ─────────────────────────────────────────────
# TOOL 3: Metrics Parser (CSV → time series)
# ─────────────────────────────────────────────
@tool
def parse_metrics(service: str = "", metric: str = "", start_time: str = "", end_time: str = "") -> dict:
    """
    Parse metrics.csv into a time series filtered by service and/or metric column.
    Returns data points with timestamps and row citations.
    Args:
        service: Service name to filter (e.g. payments-service)
        metric: Metric column name (e.g. error_rate_pct, latency_p99_ms)
        start_time: ISO8601 start time
        end_time: ISO8601 end time
    """
    path = "metrics.csv"
    if not os.path.exists(path):
        return {"error": "metrics.csv not found"}

    with open(path, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        rows = list(reader)

    start_dt = datetime.fromisoformat(start_time.replace("Z", "+00:00")) if start_time else None
    end_dt = datetime.fromisoformat(end_time.replace("Z", "+00:00")) if end_time else None

    results = []
    for i, row in enumerate(rows, start=2):  # row 1 is header
        if service and row.get("service") != service:
            continue

        ts_str = row.get("timestamp", "")
        if ts_str:
            try:
                ts_dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                if start_dt and ts_dt < start_dt:
                    continue
                if end_dt and ts_dt > end_dt:
                    continue
            except Exception:
                pass

        if metric:
            val = row.get(metric)
            results.append({
                "timestamp": ts_str,
                "service": row.get("service"),
                "metric": metric,
                "value": val,
                "citation": f"metrics.csv:{ts_str}",
                "row": i,
            })
        else:
            results.append({**row, "citation": f"metrics.csv:{ts_str}", "row": i})

    return {
        "service": service,
        "metric": metric,
        "data_points": results,
        "count": len(results),
    }


# ─────────────────────────────────────────────
# TOOL 4: Anomaly Detection (spike / change detection)
# ─────────────────────────────────────────────
@tool
def detect_anomalies(service: str, metric: str, threshold_multiplier: float = 2.0) -> dict:
    """
    Detect spikes and anomalies in a metric for a given service.
    Uses rolling baseline (mean of first 5 data points) and flags deviations
    above threshold_multiplier × baseline.
    Returns list of anomaly events with timestamps and evidence citations.
    """
    result = parse_metrics.invoke({"service": service, "metric": metric})
    if "error" in result:
        return result

    points = result.get("data_points", [])
    if len(points) < 3:
        return {"error": "Not enough data points for anomaly detection (need ≥ 3)"}

    # Compute baseline from first 5 clean points
    baseline_points = [float(p["value"]) for p in points[:5] if p["value"] is not None]
    if not baseline_points:
        return {"error": "No numeric values found for baseline computation"}

    baseline = sum(baseline_points) / len(baseline_points)
    anomalies = []

    for p in points:
        try:
            val = float(p["value"])
        except (TypeError, ValueError):
            continue

        if baseline > 0 and val > baseline * threshold_multiplier:
            anomalies.append({
                "timestamp": p["timestamp"],
                "value": val,
                "baseline": round(baseline, 2),
                "ratio": round(val / baseline, 2),
                "citation": p["citation"],
            })

    # Find first anomaly timestamp (likely incident start)
    first_anomaly = anomalies[0] if anomalies else None
    peak = max(anomalies, key=lambda x: x["value"]) if anomalies else None

    return {
        "service": service,
        "metric": metric,
        "baseline": round(baseline, 2),
        "threshold_multiplier": threshold_multiplier,
        "anomaly_count": len(anomalies),
        "first_anomaly": first_anomaly,
        "peak_anomaly": peak,
        "anomalies": anomalies,
    }


# ─────────────────────────────────────────────
# TOOL 5: Entity Extraction
# ─────────────────────────────────────────────
@tool
def extract_entities(text: str, source_path: str = "") -> dict:
    """
    Extract structured entities from text: services, error codes, owners/users,
    endpoints, versions, and timestamps.
    Used to identify impacted services and key actors from logs/chat/runbook.
    SAFETY: This only parses text — no code is executed from the input.
    """
    # Known service names
    service_pattern = re.compile(
        r"\b(payments[-_]service|order[-_]service|api[-_]gateway|database[-_]primary|"
        r"notification[-_]service|inventory[-_]service|analytics[-_]service)\b",
        re.IGNORECASE,
    )
    # Error codes
    error_pattern = re.compile(r"\b(5\d{2}|4\d{2})\b")
    # Versions
    version_pattern = re.compile(r"\bv?(\d+\.\d+\.\d+)\b")
    # Usernames / emails
    user_pattern = re.compile(r"\b([a-z]+)@[a-z]+\.[a-z]+\b|\b(alice|bob|charlie|dave|oncall)\b", re.IGNORECASE)
    # Timestamps
    ts_pattern = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
    # Order/transaction IDs
    id_pattern = re.compile(r"\b(ORD-\d+|PAY-\d+|INC-\d+|alert-\d+)\b")

    services = list({m.group(0).lower() for m in service_pattern.finditer(text)})
    error_codes = list({m.group(0) for m in error_pattern.finditer(text)})
    versions = list({m.group(1) for m in version_pattern.finditer(text)})
    users = list({m.group(1) or m.group(2) for m in user_pattern.finditer(text)})
    timestamps = list({m.group(0) for m in ts_pattern.finditer(text)})
    entity_ids = list({m.group(0) for m in id_pattern.finditer(text)})

    return {
        "source": source_path,
        "services": sorted(services),
        "error_codes": sorted(error_codes),
        "versions": sorted(versions),
        "users": [u for u in users if u],
        "timestamps": sorted(timestamps),
        "entity_ids": sorted(entity_ids),
    }


# ─────────────────────────────────────────────
# TOOL 6: Runbook Application
# ─────────────────────────────────────────────
@tool
def apply_runbook(error_rate_pct: float = 0.0, services_down: int = 0, db_unreachable: bool = False, revenue_service_down: bool = False) -> dict:
    """
    Apply severity and escalation rules from runbook.md to determine
    the incident severity level and required escalation actions.
    Args:
        error_rate_pct: Current overall error rate percentage
        services_down: Number of services experiencing degradation
        db_unreachable: Whether the primary database is unreachable
        revenue_service_down: Whether payments or orders service is down
    Returns severity level and escalation actions per runbook.md rules.
    """
    severity = "SEV4"
    escalation_actions = []
    reasons = []

    # SEV1 conditions
    if error_rate_pct > 10:
        severity = "SEV1"
        escalation_actions.append("Page VP Engineering and CTO")
        reasons.append(f"Error rate {error_rate_pct}% > 10% SEV1 threshold (runbook.md:L4)")
    if revenue_service_down:
        severity = "SEV1"
        escalation_actions.append("Page CTO immediately")
        reasons.append("Revenue-impacting service (payments/orders) down (runbook.md:L16)")
    if db_unreachable:
        severity = "SEV1"
        escalation_actions.append("Page DBA on-call immediately")
        reasons.append("Database primary unreachable (runbook.md:L13)")
    if services_down >= 3:
        severity = "SEV1"
        escalation_actions.append("Page VP Engineering")
        reasons.append(f"{services_down} services impacted (>= 3 threshold) (runbook.md:L15)")

    # SEV2 conditions (only if not already SEV1)
    if severity != "SEV1":
        if 5 <= error_rate_pct <= 10:
            severity = "SEV2"
            escalation_actions.append("Page Engineering Manager")
            reasons.append(f"Error rate {error_rate_pct}% in SEV2 range 5-10% (runbook.md:L5)")

    # SEV3 conditions
    if severity == "SEV4" and error_rate_pct > 0:
        severity = "SEV3"
        escalation_actions.append("Notify Team Lead")
        reasons.append("Minor degradation detected (runbook.md:L6)")

    return {
        "severity": severity,
        "escalation_actions": list(set(escalation_actions)),
        "reasons": reasons,
        "runbook_reference": "runbook.md",
    }


# ─────────────────────────────────────────────
# TOOL 7: Evidence Indexer
# ─────────────────────────────────────────────
@tool
def index_evidence(claim: str, sources: list[str]) -> dict:
    """
    Given a claim and a list of source files, search all sources and return
    supporting evidence with line/row citations.
    Used by the Verifier agent to ground every claim in source evidence.
    """
    evidence_found = []
    keywords = [w for w in claim.lower().split() if len(w) > 4][:5]

    for source in sources:
        if source.startswith("logs/"):
            for kw in keywords:
                result = search_logs.invoke({"log_path": source, "keyword": kw})
                for match in result.get("matches", []):
                    evidence_found.append({
                        "source": source,
                        "citation": match["citation"],
                        "content": match["content"][:120],
                        "keyword": kw,
                    })
        elif source == "metrics.csv":
            # Check if claim mentions a metric value
            nums = re.findall(r"\d+\.?\d*", claim)
            for num in nums[:3]:
                result = parse_metrics.invoke({"service": ""})
                for dp in result.get("data_points", []):
                    for col, val in dp.items():
                        if str(val) == num:
                            evidence_found.append({
                                "source": source,
                                "citation": dp.get("citation", source),
                                "content": str(dp),
                                "keyword": num,
                            })
        elif source in ("chat.txt", "runbook.md", "alerts.json"):
            try:
                with open(source, "r") as f:
                    lines = f.readlines()
                for i, line in enumerate(lines, 1):
                    if any(kw in line.lower() for kw in keywords):
                        evidence_found.append({
                            "source": source,
                            "citation": f"{source}:L{i}",
                            "content": line.strip()[:120],
                        })
            except Exception:
                pass

    deduped = {e["citation"]: e for e in evidence_found}
    results = list(deduped.values())[:10]

    return {
        "claim": claim,
        "evidence_count": len(results),
        "supported": len(results) > 0,
        "evidence": results,
    }


# ─────────────────────────────────────────────
# TOOL 8: Timeline Builder
# ─────────────────────────────────────────────
@tool
def build_timeline(events: list[dict]) -> dict:
    """
    Build a sorted, deduplicated incident timeline from a list of events.
    Each event must have: time (ISO8601), description, evidence (list of citation strings).
    Returns a sorted timeline with calculated durations.
    """
    if not events:
        return {"error": "No events provided"}

    # Parse and sort
    parsed = []
    for ev in events:
        try:
            ts = datetime.fromisoformat(ev["time"].replace("Z", "+00:00"))
            parsed.append({**ev, "_dt": ts})
        except Exception:
            continue

    parsed.sort(key=lambda x: x["_dt"])

    # Calculate durations
    timeline = []
    for i, ev in enumerate(parsed):
        entry = {
            "seq": i + 1,
            "time": ev["time"],
            "description": ev["description"],
            "evidence": ev.get("evidence", []),
        }
        if i > 0:
            delta = ev["_dt"] - parsed[0]["_dt"]
            entry["minutes_from_start"] = round(delta.total_seconds() / 60, 1)
        else:
            entry["minutes_from_start"] = 0
        timeline.append(entry)

    total_duration = None
    if len(parsed) >= 2:
        delta = parsed[-1]["_dt"] - parsed[0]["_dt"]
        total_duration = round(delta.total_seconds() / 60, 1)

    return {
        "event_count": len(timeline),
        "start_time": timeline[0]["time"] if timeline else None,
        "end_time": timeline[-1]["time"] if timeline else None,
        "total_duration_minutes": total_duration,
        "timeline": timeline,
    }


# Export all tools as a list for LangGraph binding
ALL_TOOLS = [
    load_file,
    search_logs,
    parse_metrics,
    detect_anomalies,
    extract_entities,
    apply_runbook,
    index_evidence,
    build_timeline,
]
