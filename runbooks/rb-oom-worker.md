---
runbook_id: RB-OOM-CRASHLOOP
title: "Worker OOMKilled / Memory Leak CrashLoop"
service_tag: embedding-worker
last_verified_at: 2026-08-15T00:00:00Z
max_age_days: 90
change_type: breaking
---

# Worker OOMKilled / Memory Leak CrashLoop

## Symptoms

The embedding-worker restarts repeatedly with exit code 137 and Kubernetes events
showing `OOMKilled`. Memory usage climbs steadily until the container limit of
512Mi is exceeded and the pod enters CrashLoopBackOff.

## Diagnosis

1. Inspect pod events for `OOMKilled` and confirm the container memory limit.
2. Check batch size and payload size against the worker memory profile.
3. Review recent deployments for a memory leak or unbounded queue growth.

## Mitigation

1. Reduce batch size to 16 and confirm the memory limit is at least 512Mi.
2. Run `restart_worker service=embedding-worker` to clear leaked buffers.
3. Monitor RSS for 15 minutes and confirm it stays below 80 percent of the limit.

## Escalation

If pods continue to OOMKill after two restarts, roll back the last worker
deployment and escalate to the service owner.
