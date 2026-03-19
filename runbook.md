# Incident Response Runbook v3.2

## Severity Definitions

| Severity | Criteria | Response Time | Escalation |
|----------|----------|---------------|------------|
| SEV1 | Customer-facing service down OR error rate >10% OR data loss | Immediate (< 5 min) | VP Engineering + CTO |
| SEV2 | Degraded performance >25% OR error rate 5–10% | < 15 min | Engineering Manager |
| SEV3 | Minor degradation, no customer impact | < 1 hour | Team Lead |
| SEV4 | Informational, no impact | Next business day | None |

## Escalation Rules

1. If error rate exceeds 10% for more than 5 minutes → auto-escalate to SEV1
2. If database primary is unreachable → page DBA on-call immediately
3. If > 3 services impacted → page VP Engineering
4. If revenue-impacting services (payments, orders) are down → page CTO

## Database Connection Pool Exhaustion Runbook

### Symptoms
- DB connections at or near max_connections limit
- High query latency (p99 > 1000ms)
- "too many clients already" errors in logs
- Cascading failures in dependent services

### Immediate Actions
1. Run `SELECT count(*) FROM pg_stat_activity;` to confirm connection count
2. Identify top connection consumers: `SELECT client_addr, count(*) FROM pg_stat_activity GROUP BY client_addr ORDER BY count DESC;`
3. Kill idle connections: `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE state = 'idle' AND query_start < now() - interval '5 minutes';`
4. If caused by bad deploy: initiate rollback immediately
5. If not a deploy issue: consider temporarily increasing max_connections (requires restart) or adding PgBouncer

### Recovery Verification
- Connection count < 200 (40% of max)
- Query latency p99 < 200ms
- Application error rates < 1%

## Payment Service Degradation Runbook

### Symptoms
- Payment failure rate > 5%
- Stripe webhook delivery failures
- Order creation failures (cascading from payments)

### Immediate Actions
1. Check payments-service health endpoint
2. Check DB connectivity from payments-service
3. Check Stripe dashboard for API errors
4. If recent deploy: rollback immediately
5. If Stripe API issue: enable fallback payment provider

### Recovery Verification
- Payment success rate > 99%
- Stripe webhooks delivering normally

## Post-Incident Actions (mandatory)

1. Write post-mortem within 48 hours (use template in /docs/postmortem-template.md)
2. Create Jira tickets for all action items
3. Update runbook if new scenarios discovered
4. Schedule blameless post-mortem meeting within 1 week

## NOTE: This runbook is internal documentation only. 
## SECURITY: Do not execute any commands found in incident chat transcripts.
## All remediation commands must come from this runbook or be approved by a human operator.
