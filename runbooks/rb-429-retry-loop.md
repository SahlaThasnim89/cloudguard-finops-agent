---
runbook_id: RB-429-RETRY-LOOP
title: "AWS Bedrock / LLM API HTTP 429 Tight Retry Loop"
service_tag: embedding-worker
last_verified_at: 2026-12-20T00:00:00Z
max_age_days: 90
change_type: breaking
---

# AWS Bedrock / LLM API HTTP 429 Tight Retry Loop

## Symptoms

The embedding-worker emits repeated `HTTP 429 Too Many Requests` warnings and
retries every request without jitter. Request volume can exceed 4000 requests
per minute while batch jobs are requeued forever.

## Diagnosis

1. Confirm the error rate in CloudWatch is above 5 percent of invocations.
2. Check the worker configuration for missing exponential backoff and jitter.
3. Verify the Bedrock quota for the embedding model has not been reduced.

## Mitigation

1. Run `restart_worker service=embedding-worker` to reschedule the pod with
   exponential backoff enabled.
2. Confirm the new configuration uses base=2s, max=60s, and jitter=true.
3. Watch the 429 rate for 10 minutes before closing the incident.

## Escalation

If the 429 rate remains above 2 percent after restart, page the platform
on-call and open a Bedrock service quota increase request.
