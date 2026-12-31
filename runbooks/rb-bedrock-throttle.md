---
runbook_id: RB-BEDROCK-THROTTLE
title: "Bedrock Provisioned Throughput / Quota Throttling"
service_tag: embedding-worker
last_verified_at: 2026-12-10T00:00:00Z
max_age_days: 90
change_type: breaking
---

# Bedrock Provisioned Throughput / Quota Throttling

## Symptoms

Bedrock embedding calls are throttled even though the worker retry settings are
healthy. Token and request spend rises while throughput stays flat because
concurrent batches queue behind a saturated quota.

## Diagnosis

1. Check Bedrock model invocation metrics for throttling above 1 percent.
2. Compare current concurrency with the provisioned throughput quota.
3. Confirm no other workload is consuming the shared embedding quota.

## Mitigation

1. Reduce embedding-worker concurrency to 4 and pause non-critical backfills.
2. Apply a token bucket rate limiter at 80 percent of the provisioned quota.
3. Run `restart_worker service=embedding-worker` after the limiter is configured.
4. Confirm throttling drops below 0.5 percent over a 10 minute window.

## Escalation

If throttling persists after 20 minutes, request a provisioned throughput
increase or fail over non-urgent jobs to the secondary region.
