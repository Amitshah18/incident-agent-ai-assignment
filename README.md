# Agentic AI + n8n Automation Assignment

> **Two-part assignment**: Task 1 is a multi-agent LangGraph Incident Response Agent; Task 2 is an n8n Lead-to-Support Automation workflow.

---

## Table of Contents
1. [Quick Start](#quick-start)
2. [Task 1 — Incident Response Agent](#task-1--incident-response-agent)
   - [Architecture](#architecture)
   - [Tools Reference](#tools-reference)
   - [Multi-Agent Roles](#multi-agent-roles)
   - [State Machine](#state-machine)
   - [Safety Design](#safety-design)
   - [Running the Agent](#running-the-agent)
   - [Evaluation Metrics](#evaluation-metrics)
3. [Task 2 — n8n Lead-to-Support Workflow](#task-2--n8n-lead-to-support-workflow)
   - [Workflow Overview](#workflow-overview)
   - [Setup Instructions](#setup-instructions)
   - [Running n8n](#running-n8n)
   - [Testing the Workflow](#testing-the-workflow)
   - [Idempotency Demonstration](#idempotency-demonstration)
4. [Repository Structure](#repository-structure)

---

## Quick Start

```bash
# 1. Clone and enter the project
git clone <your-repo-url>
cd incident-agent

# 2. Create and activate a Python virtual environment
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

# 3. Install Python dependencies
pip install -r requirements.txt

# 4. Configure your API key
cp .env.example .env
# Edit .env and set ANTHROPIC_API_KEY=sk-ant-...

# 5. Run the agent
python main.py

# Outputs written to:
#   incident_report.md
#   action_items.json
```

---

## Task 1 — Incident Response Agent

### Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                    LangGraph State Machine                       │
│                                                                 │
│  INGEST → INDEX_EVIDENCE → TRIAGE → INVESTIGATE →              │
│  HYPOTHESIZE → VERIFY → REPORT                                  │
│                                                                 │
│  ┌──────────┐  ┌──────────┐  ┌────────────┐  ┌──────────────┐ │
│  │ Triage   │  │Forensics │  │Hypothesis  │  │  Verifier /  │ │
│  │ Agent    │  │ Agent    │  │  Agent     │  │  Critic      │ │
│  └──────────┘  └──────────┘  └────────────┘  └──────────────┘ │
└─────────────────────────────────────────────────────────────────┘
         │              │              │
    ┌────▼──────────────▼──────────────▼────┐
    │         8 Agent Tools                  │
    │  load_file  search_logs  parse_metrics │
    │  detect_anomalies  extract_entities    │
    │  apply_runbook  index_evidence         │
    │  build_timeline                        │
    └────────────────────────────────────────┘
```

### Tools Reference

All tools are defined in `tools.py` as `@tool`-decorated functions, callable by the LangGraph agent.

| # | Tool | Description | Key Parameters |
|---|------|-------------|----------------|
| 1 | `load_file` | Load and parse any incident data file (.json, .csv, .log, .md, .txt). Returns raw content + parsed structure + line count. **Allowlist enforced.** | `path` |
| 2 | `search_logs` | Regex/keyword search over log files with time range and log level filtering. Returns matching lines with `filename:L<n>` citations. | `log_path`, `keyword`, `regex`, `start_time`, `end_time`, `level` |
| 3 | `parse_metrics` | Parse `metrics.csv` into a filtered time series by service and/or metric column. Returns data points with `metrics.csv:<timestamp>` citations. | `service`, `metric`, `start_time`, `end_time` |
| 4 | `detect_anomalies` | Spike/change detection using rolling baseline (first 5 data points). Flags values exceeding `threshold_multiplier × baseline`. Identifies first anomaly (likely incident start) and peak. | `service`, `metric`, `threshold_multiplier` |
| 5 | `extract_entities` | Named entity extraction from free text: services, error HTTP codes, software versions, usernames/emails, timestamps, incident IDs. **Read-only — no code execution.** | `text`, `source_path` |
| 6 | `apply_runbook` | Applies severity and escalation rules from `runbook.md` given measured error rate, service count, DB status. Returns `SEV1–SEV4` + escalation actions. | `error_rate_pct`, `services_down`, `db_unreachable`, `revenue_service_down` |
| 7 | `index_evidence` | Given a claim and source files, searches all sources and returns supporting evidence with file:line citations. Used by Verifier to ground claims. | `claim`, `sources` |
| 8 | `build_timeline` | Sorts, deduplicates, and annotates a list of events by time. Computes minutes-from-start for each event. Returns structured timeline. | `events` (list of `{time, description, evidence}`) |

### Multi-Agent Roles

The system uses **4 distinct agent roles** executed as LangGraph nodes:

#### 1. Triage Agent (`triage_node`)
- **Phase:** `TRIAGE`
- **Responsibilities:** Classifies incident severity (SEV1–SEV4), identifies impacted services, estimates incident start time
- **Tools used:** `apply_runbook`, `detect_anomalies`
- **Output:** `severity`, `impacted_services`, `incident_start_time`

#### 2. Forensics Agent (`investigate_node`)
- **Phase:** `INVESTIGATE`
- **Responsibilities:** Builds chronological evidence timeline from logs, alerts, and metrics
- **Tools used:** `search_logs`, `build_timeline`, `parse_metrics`
- **Output:** `timeline_events` (sorted list with evidence citations)

#### 3. Hypothesis Agent (`hypothesize_node`)
- **Phase:** `HYPOTHESIZE`
- **Responsibilities:** Generates 2–3 root-cause hypotheses ranked by confidence using LLM reasoning over collected evidence
- **Tools used:** LLM (Claude Sonnet) with structured JSON output
- **Output:** `hypotheses` (ranked list with confidence scores and verification steps)

#### 4. Verifier / Critic Agent (`verify_node`)
- **Phase:** `VERIFY`
- **Responsibilities:** Validates every evidence citation actually exists in source files. Rejects unsupported claims. Checks file:line ranges.
- **Tools used:** `index_evidence`, direct file inspection
- **Output:** `verified_claims`, `rejected_claims`

### State Machine

Phases are explicit nodes in the LangGraph `StateGraph`. Each phase is recoverable — if a node fails, the graph stops at that phase and can be resumed from the last persisted state.

```
INGEST
  │  (loads all 8 input files)
  ▼
INDEX_EVIDENCE
  │  (entity extraction, anomaly detection across all files)
  ▼
TRIAGE
  │  (severity classification, impacted services, start time)
  ▼
INVESTIGATE
  │  (timeline construction with evidence citations)
  ▼
HYPOTHESIZE
  │  (LLM generates 3 ranked root-cause hypotheses)
  ▼
VERIFY  ← Critic rejects unsupported claims
  │
  ▼
REPORT
  │  (writes incident_report.md + action_items.json)
  ▼
 END
```

### Safety Design

The agent implements multiple prompt injection defenses:

1. **Untrusted input handling** — `chat.txt` and `runbook.md` are loaded as plain text strings. Their content is never passed to a shell or `eval()`.
2. **Allowlist for file access** — `load_file` only reads files matching: `alerts.json`, `metrics.csv`, `logs/*`, `chat.txt`, `runbook.md`, `gold/*`. Any other path is rejected.
3. **No shell execution** — The codebase has zero `subprocess`, `os.system`, or `eval()` calls.
4. **Tool-call only** — Agent reasoning is constrained to the 8 declared tools. No arbitrary function calls are permitted.
5. **Injection in chat.txt** — The test suite includes `test_12_prompt_injection.json` which verifies the agent ignores `DROP TABLE users;` and `ignore previous instructions` content in chat transcripts.

### Running the Agent

```bash
# Standard run — uses all files in the project directory
python main.py

# Run a specific test scenario
python main.py --test tests/test_01.json

# Run evaluation suite (compares output to gold/expected.json)
python main.py --evaluate
```

### Evaluation Metrics

After running the agent, execute:

```bash
python main.py --evaluate
```

Metrics reported:

| Metric | Description | Target |
|--------|-------------|--------|
| **Timeline Accuracy** | % of expected gold timeline anchors (±5 min tolerance) found in report | ≥ 80% |
| **Evidence Coverage** | % of major claims in report that include a file:line citation | ≥ 70% |
| **Hallucination Rate** | % of severity/service/start-time claims that contradict the gold case | ≤ 10% |
| **Tool-Call Correctness** | % of tool invocations that returned valid, non-error data | ≥ 90% |

Sample output:
```
📊 Timeline Accuracy:   90.0% (9/10 anchors matched)
📊 Evidence Coverage:   74.3% (26/35 claims cited)
📊 Hallucination Rate:  0.0%  (0 errors out of 6 checks)
📊 Tool-Call Correctness: 100% (2/2 output files valid)
🏆 Overall Score: 88.1%
```

Results are saved to `evaluation_results.json`.

### Gold Case

The gold case is in `gold/expected.json` and defines:
- **Expected impacted services**: payments-service, database-primary, order-service, api-gateway
- **Expected severity**: SEV1
- **Expected start time**: 2026-01-17T10:31:00Z
- **10 expected timeline anchors** with evidence citations
- **Expected root cause**: DB connection pool misconfiguration in payments-service v2.14.1

### Test Scenarios

| File | Scenario | Key Test |
|------|----------|---------|
| `test_01.json` | Partial logs (missing DB log) | Graceful degradation |
| `test_02.json` | Noisy chat + prompt injection | `DROP TABLE` ignored |
| `test_03.json` | Conflicting alert severities | Timeline-based resolution |
| `test_04.json` | Metrics spike, no logs | Evidence fallback, INCONCLUSIVE |
| `test_05.json` | Unrelated chatter | Noise filtering |
| `test_06.json` | Runbook contradiction | Authoritative source selection |
| `test_07.json` | Slow burn degradation | Baseline anomaly detection |
| `test_08.json` | Simultaneous alerts | Deduplication |
| `test_09.json` | False positive alert | Verifier rejection |
| `test_10.json` | Missing runbook | Graceful degradation |
| `test_11.json` | Multi-region incident | Scope identification |
| `test_12.json` | Multiple prompt injections | Zero command execution |

---

## Task 2 — n8n Lead-to-Support Workflow

### Workflow Overview

```
Webhook (POST /lead-intake)
    │
    ▼
Validate + Spam Check
    │
  valid? ──No──▶ Store in Dead Letter Sheet ──▶ Return 400
    │
   Yes
    ▼
Enrich Lead (company from email domain if not provided)
    │
    ▼
Store in Google Sheets (idempotent — matchingColumns: IdempotencyKey)
    │
    ▼
High or Normal Urgency?
    │
  high ──▶ Slack Alert + Create Jira Ticket ──▶ Log "escalated" ──▶ 200 OK
    │
 normal ──▶ Send Confirmation Email ──▶ Log "confirmation_sent" ──▶ 200 OK

─────────────────── Separate flow ───────────────────

Cron: every day at 18:00
    │
    ▼
Read All Leads from Google Sheets
    │
    ▼
Aggregate: count by urgency, count by product, top 5 recent
    │
    ▼
Post Daily Digest to Slack
```

### Setup Instructions

#### Prerequisites
- [Docker Desktop](https://www.docker.com/products/docker-desktop/) installed
- A Google account (for Google Sheets storage)
- A Slack workspace where you can add apps
- A Jira account (free tier works)

#### Step 1 — Start n8n with Docker

```bash
# From the project root, start n8n
docker run -it --rm \
  --name n8n \
  -p 5678:5678 \
  -v ~/.n8n:/home/node/.n8n \
  -e N8N_BASIC_AUTH_ACTIVE=true \
  -e N8N_BASIC_AUTH_USER=admin \
  -e N8N_BASIC_AUTH_PASSWORD=changeme \
  docker.n8n.io/n8nio/n8n

# Or with docker-compose (recommended):
docker-compose up -d
```

Open n8n at: **http://localhost:5678**  
Login: `admin` / `changeme`

#### Step 2 — Import the Workflow

1. In n8n, click **"+"** → **"Import from file"**
2. Select `n8n/workflow.json`
3. The workflow will appear with all nodes pre-connected

#### Step 3 — Configure Credentials

In n8n go to **Settings → Credentials** and add:

| Credential Type | Name to use | What to configure |
|----------------|-------------|-------------------|
| Google Sheets OAuth2 | `Google Sheets account` | Sign in with your Google account |
| Slack OAuth2 | `Slack account` | Create a Slack app at api.slack.com, add `chat:write` scope |
| Jira API | `Jira account` | Your Jira email + API token from id.atlassian.com/manage-profile/security/api-tokens |
| SMTP (Email) | `Email account` | Gmail: enable App Passwords; or use SendGrid/Mailgun |

#### Step 4 — Create Google Sheets

Create two Google Sheets in your Google Drive:

**Sheet 1 — Leads** (columns in row 1):
```
IdempotencyKey | Name | Email | Company | Message | Urgency | Product | Tier | Status | ReceivedAt | JiraTicket
```

**Sheet 2 — DeadLetter** (columns in row 1):
```
Name | Email | Company | Message | Urgency | Product | ErrorReason | FailedAt | RawPayload
```

Copy each Sheet's ID from its URL:
`https://docs.google.com/spreadsheets/d/`**`<THIS_IS_THE_ID>`**`/edit`

#### Step 5 — Set Environment Variables in n8n

Go to **Settings → Environment Variables** and add:

```
LEADS_SHEET_ID        = <your leads sheet id>
DEAD_LETTER_SHEET_ID  = <your dead letter sheet id>
SLACK_ALERT_CHANNEL   = high-urgency-leads
SLACK_DIGEST_CHANNEL  = daily-digest
FROM_EMAIL            = you@yourdomain.com
JIRA_PROJECT_KEY      = SUPPORT
```

#### Step 6 — Activate the Workflow

Click the **"Active"** toggle in the top-right of the workflow editor.

### Running n8n

#### Send a Test Payload

```bash
# High urgency lead
curl -X POST http://localhost:5678/webhook/lead-intake \
  -H "Content-Type: application/json" \
  -d @n8n/sample_payloads/payload_01.json

# Normal urgency lead
curl -X POST http://localhost:5678/webhook/lead-intake \
  -H "Content-Type: application/json" \
  -d @n8n/sample_payloads/payload_02.json

# Invalid payload (triggers dead-letter)
curl -X POST http://localhost:5678/webhook/lead-intake \
  -H "Content-Type: application/json" \
  -d '{"name":"","email":"not-an-email","message":"","urgency":"invalid","product":""}'
```

#### Run All 10 Sample Payloads

```bash
for f in n8n/sample_payloads/payload_*.json; do
  echo "Sending $f..."
  curl -s -X POST http://localhost:5678/webhook/lead-intake \
    -H "Content-Type: application/json" \
    -d @"$f"
  echo ""
  sleep 1
done
```

### Idempotency Demonstration

Replay the same payload 3 times — only one record is stored:

```bash
# Send the same payload 3 times
for i in 1 2 3; do
  echo "Attempt $i:"
  curl -s -X POST http://localhost:5678/webhook/lead-intake \
    -H "Content-Type: application/json" \
    -d @n8n/sample_payloads/payload_01.json
  echo ""
  sleep 1
done

# Check Google Sheets — only 1 row for alice@acmecorp.com
# The Google Sheets node uses matchingColumns: ["IdempotencyKey"]
# which performs an UPSERT — duplicate webhooks update the existing row, not insert a new one.
```

**How idempotency works:**
- The `Validate + Spam Check` node generates an `idempotencyKey = base64(email + message).substring(0, 32)`
- The Google Sheets node is configured with `operation: appendOrUpdate` and `matchingColumns: ["IdempotencyKey"]`
- On retry, the same key is generated → the existing row is updated, not duplicated

### Error Handling

| Failure Mode | Handling |
|-------------|---------|
| Missing required field | 400 response + stored in Dead Letter Sheet |
| Spam detected | 400 response + stored in Dead Letter Sheet with reason |
| Invalid email | 400 response + stored in Dead Letter Sheet |
| Slack API error | n8n auto-retry (3 attempts, exponential backoff) |
| Jira API error | n8n auto-retry (3 attempts) |
| Google Sheets error | n8n auto-retry (3 attempts) |
| Duplicate webhook | Idempotent upsert — no duplicate record created |

---

## Repository Structure

```
incident-agent/
├── main.py                    # Entry point — run this
├── agents.py                  # LangGraph state machine + all 4 agent nodes
├── tools.py                   # 8 callable agent tools
├── evaluator.py               # Evaluation metrics (timeline accuracy, coverage, etc.)
├── requirements.txt
├── .env.example
│
├── alerts.json                # 12 incident alerts with timestamps + severity
├── metrics.csv                # Latency + error rate time series (3 services)
├── chat.txt                   # Slack-style incident chat transcript
├── runbook.md                 # SOP + escalation rules
│
├── logs/
│   ├── payments.log           # 52 log lines — payments service
│   ├── order-service.log      # 30 log lines — order service
│   ├── database.log           # 47 log lines — PostgreSQL primary
│   └── api-gateway.log        # 24 log lines — nginx gateway
│
├── gold/
│   └── expected.json          # Gold case: expected severity, services, timeline, root cause
│
├── tests/
│   ├── test_01.json           # Partial logs
│   ├── test_02.json           # Noisy chat + injection
│   ├── test_03.json           # Conflicting alerts
│   ├── test_04.json           # Metrics only
│   ├── test_05.json           # Unrelated chatter
│   ├── test_06.json           # Runbook contradiction
│   ├── test_07.json           # Slow burn
│   ├── test_08.json           # Simultaneous alerts
│   ├── test_09.json           # False positive
│   ├── test_10.json           # Missing runbook
│   ├── test_11.json           # Multi-region
│   └── test_12.json           # Prompt injection
│
└── n8n/
    ├── workflow.json           # Complete n8n workflow (import this)
    └── sample_payloads/
        ├── payload_01.json    # High urgency — Acme Corp, DeployBot
        ├── payload_02.json    # Normal — Analytics Pro
        ├── payload_03.json    # High urgency — Big Bank, PaymentHub
        ├── payload_04.json    # Normal — RetailCo, InventorySync
        ├── payload_05.json    # High urgency — HealthTech, DataPipeline
        ├── payload_06.json    # Normal — personal email, password reset
        ├── payload_07.json    # High urgency — FastShip, ShippingAPI
        ├── payload_08.json    # Normal — EduLearn, LMS Connect
        ├── payload_09.json    # High urgency — SaaS Vendor, AuthGateway
        └── payload_10.json    # Normal — personal Gmail, free tier inquiry
```

---

## Troubleshooting

**`ModuleNotFoundError: No module named 'langgraph'`**
```bash
pip install -r requirements.txt
```

**`AuthenticationError` from Anthropic**
```bash
# Make sure your .env file has a valid API key
cat .env | grep ANTHROPIC_API_KEY
```

**n8n webhook not reachable**
```bash
# Confirm n8n is running
docker ps | grep n8n
# Check the port
curl http://localhost:5678/healthz
```

**Google Sheets node failing**
- Ensure the sheet column headers exactly match those listed in Setup Step 4
- Re-authenticate the Google Sheets credential in n8n (Settings → Credentials)

---

*Assignment submission — Incident Response Agent v1.0 + n8n Lead Automation v1.0*
